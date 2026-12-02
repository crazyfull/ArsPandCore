#include "AuthClient.h"

#include "buildServerUrl.h"

#include "Client/clsHTTPFetcher.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>

namespace {

// One request in flight. Owned by the worker and by the HTTP callback, so the callback may finish after the
// AuthClient is gone.
struct Flight
{
    std::mutex mutex;
    std::condition_variable condition;
    bool done = false;
    rizweb::HTTPFetchResponse response;
};

} // namespace

struct AuthClient::Impl
{
    // settings, guarded by |mutex|
    mutable std::mutex mutex;
    std::condition_variable wakeup;
    std::string server;
    std::string user;
    std::string password;
    std::string userField = "username";
    std::string passwordField = "password";
    std::string authField = "authenticated";
    std::string caFile;
    unsigned intervalSeconds = 300;
    unsigned retrySeconds = 30;
    unsigned timeoutSeconds = 20;
    bool verifyTls = true;
    Callback callback;
    AuthResult last;
    bool timerThreadRunning = false;
    bool wakeRequested = false;

    std::atomic<bool> stopRequested { false };
    std::thread worker;
    std::thread::id workerId;
    std::unique_ptr<rizweb::HTTPFetcher> fetcher;       // created by the first request

    Impl()
    {
        last.error = "no request yet";
    }

    rizweb::HTTPFetcher& httpFetcher(const std::string& caFilePath)
    {
        std::lock_guard<std::mutex> lock(mutex);
        if (!fetcher) {
            fetcher.reset(new rizweb::HTTPFetcher());
            if (!caFilePath.empty())
                fetcher->setCaFile(caFilePath);
        }
        return *fetcher;
    }

    AuthResult request(bool abortOnStop);
    void run();
};

AuthResult AuthClient::Impl::request(bool abortOnStop)
{
    std::string serverText, userText, passwordText, userName, passwordName, authName, ca;
    unsigned timeout = 0;
    bool verify = true;
    Callback notify;
    {
        std::lock_guard<std::mutex> lock(mutex);
        serverText = server;
        userText = user;
        passwordText = password;
        userName = userField;
        passwordName = passwordField;
        authName = authField;
        ca = caFile;
        timeout = timeoutSeconds;
        verify = verifyTls;
    }

    AuthResult result;
    std::string url, error;
    if (!buildServerUrl(serverText, url, error)) {
        result = AuthResult::fromHttpAnswer(0, std::string(), error, authName);
    } else {
        JsonValue body = JsonValue::object();
        body.set(userName, userText);
        body.set(passwordName, passwordText);

        rizweb::HTTPFetchRequest http;
        http.method = "POST";
        http.url = url;
        http.header("Content-Type", "application/json");
        http.header("Accept", "application/json");
        http.body = body.dump();
        http.timeoutSeconds = timeout ? timeout : 20;
        http.maxResponseBytes = 1024 * 1024;
        http.followRedirects = false;           // the credentials must not follow a redirect to another place
        http.verifyTLS = verify;

        const std::shared_ptr<Flight> flight = std::make_shared<Flight>();
        httpFetcher(ca).fetchAsync(http, [flight](rizweb::HTTPFetchResponse& response) {
            std::lock_guard<std::mutex> lock(flight->mutex);
            flight->response = std::move(response);
            flight->done = true;
            flight->condition.notify_all();
        });

        std::unique_lock<std::mutex> lock(flight->mutex);
        while (!flight->done && !(abortOnStop && stopRequested.load()))
            flight->condition.wait_for(lock, std::chrono::milliseconds(200));

        if (!flight->done) {
            result = AuthResult::fromHttpAnswer(0, std::string(), "stopped", authName);
        } else {
            const rizweb::HTTPFetchResponse& response = flight->response;
            result = AuthResult::fromHttpAnswer(response.status, response.body, response.completed() ? std::string() : response.error, authName);
            if (!response.completed() && response.error.empty())
                result.error = "no answer from the server";
        }
    }

    {
        std::lock_guard<std::mutex> lock(mutex);
        last = result;
        notify = callback;
    }
    if (notify && !(abortOnStop && stopRequested.load()))
        notify(result);
    return result;
}

void AuthClient::Impl::run()
{
    while (!stopRequested.load()) {
        const AuthResult result = request(true);
        if (stopRequested.load())
            break;
        const auto finished = std::chrono::steady_clock::now();

        std::unique_lock<std::mutex> lock(mutex);
        wakeRequested = false;
        while (!stopRequested.load() && !wakeRequested) {
            // computed again at every wake-up: the interval may have been changed meanwhile
            unsigned wait = intervalSeconds;
            if (result.status == AuthStatus::Failed && retrySeconds > 0 && (wait == 0 || retrySeconds < wait))
                wait = (intervalSeconds == 0) ? 0 : retrySeconds;
            if (wait == 0) {
                wakeup.wait(lock);                  // no timer: only requestNow() / stop() / a new interval
            } else if (wakeup.wait_until(lock, finished + std::chrono::seconds(wait)) == std::cv_status::timeout) {
                break;
            }
        }
    }
}

AuthClient::AuthClient(const std::string& server, const std::string& user, const std::string& password)
    : m_impl(new Impl())
{
    m_impl->server = server;
    m_impl->user = user;
    m_impl->password = password;
}

AuthClient::~AuthClient()
{
    stop();
}

void AuthClient::setServer(const std::string& server)
{
    std::lock_guard<std::mutex> lock(m_impl->mutex);
    m_impl->server = server;
}

void AuthClient::setCredentials(const std::string& user, const std::string& password)
{
    std::lock_guard<std::mutex> lock(m_impl->mutex);
    m_impl->user = user;
    m_impl->password = password;
}

void AuthClient::setIntervalMinutes(unsigned minutes)
{
    setIntervalSeconds(minutes > 4294967u ? 4294967u * 60u : minutes * 60u);
}

void AuthClient::setIntervalSeconds(unsigned seconds)
{
    std::lock_guard<std::mutex> lock(m_impl->mutex);
    m_impl->intervalSeconds = seconds;
    m_impl->wakeup.notify_all();
}

unsigned AuthClient::intervalSeconds() const
{
    std::lock_guard<std::mutex> lock(m_impl->mutex);
    return m_impl->intervalSeconds;
}

void AuthClient::setRetrySeconds(unsigned seconds)
{
    std::lock_guard<std::mutex> lock(m_impl->mutex);
    m_impl->retrySeconds = seconds;
    m_impl->wakeup.notify_all();
}

void AuthClient::setTimeoutSeconds(unsigned seconds)
{
    std::lock_guard<std::mutex> lock(m_impl->mutex);
    m_impl->timeoutSeconds = seconds;
}

void AuthClient::setVerifyTls(bool verify)
{
    std::lock_guard<std::mutex> lock(m_impl->mutex);
    m_impl->verifyTls = verify;
}

void AuthClient::setCaFile(const std::string& pemFile)
{
    std::lock_guard<std::mutex> lock(m_impl->mutex);
    m_impl->caFile = pemFile;
}

void AuthClient::setFieldNames(const std::string& userField, const std::string& passwordField, const std::string& authField)
{
    std::lock_guard<std::mutex> lock(m_impl->mutex);
    m_impl->userField = userField;
    m_impl->passwordField = passwordField;
    m_impl->authField = authField;
}

void AuthClient::setCallback(Callback callback)
{
    std::lock_guard<std::mutex> lock(m_impl->mutex);
    m_impl->callback = std::move(callback);
}

void AuthClient::start()
{
    {
        std::lock_guard<std::mutex> lock(m_impl->mutex);
        if (m_impl->timerThreadRunning)
            return;
        m_impl->timerThreadRunning = true;
    }
    if (m_impl->worker.joinable())
        m_impl->worker.join();              // a thread of an earlier start()/stop()
    m_impl->stopRequested = false;
    m_impl->worker = std::thread([impl = m_impl.get()]() { impl->run(); });
    m_impl->workerId = m_impl->worker.get_id();
}

void AuthClient::stop()
{
    {
        std::lock_guard<std::mutex> lock(m_impl->mutex);
        if (!m_impl->timerThreadRunning && !m_impl->worker.joinable())
            return;
        m_impl->stopRequested = true;
        m_impl->timerThreadRunning = false;
        m_impl->wakeup.notify_all();
    }
    if (m_impl->worker.joinable() && std::this_thread::get_id() != m_impl->workerId)
        m_impl->worker.join();
}

bool AuthClient::isRunning() const
{
    std::lock_guard<std::mutex> lock(m_impl->mutex);
    return m_impl->timerThreadRunning;
}

bool AuthClient::requestNow()
{
    std::lock_guard<std::mutex> lock(m_impl->mutex);
    if (!m_impl->timerThreadRunning)
        return false;
    m_impl->wakeRequested = true;
    m_impl->wakeup.notify_all();
    return true;
}

AuthResult AuthClient::authenticate()
{
    return m_impl->request(false);
}

AuthResult AuthClient::lastResult() const
{
    std::lock_guard<std::mutex> lock(m_impl->mutex);
    return m_impl->last;
}

std::string AuthClient::lastJson() const
{
    std::lock_guard<std::mutex> lock(m_impl->mutex);
    return m_impl->last.json;
}
