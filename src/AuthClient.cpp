#include "AuthClient.h"

#include "AuthSettings.h"
#include "buildAuthRequest.h"

#include "Client/clsHTTPFetcher.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <mutex>

// One lock for everything the timer thread and the callers share. The HTTP answers arrive on RizWEB's thread
// and only touch a State (never the AuthClient), so an answer may come after the client is gone.
struct AuthClient::State
{
    // One request on its way; |response| is valid when |done| is set. Guarded by |mutex|.
    struct Flight
    {
        bool done = false;
        rizweb::HTTPFetchResponse response;
    };

    std::mutex mutex;
    std::condition_variable changed;    // a setting, stop / wake request or an HTTP answer
    AuthSettings settings;
    Callback callback;
    AuthResult last;
    bool running = false;
    bool stopRequested = false;
    bool wakeRequested = false;
};

struct AuthClient::Http
{
    rizweb::HTTPFetcher fetcher;        // its own thread starts with the first request
};

namespace {

// How long to wait after a request before the next one; 0: no timer.
unsigned delayAfter(const AuthSettings& settings, AuthStatus status)
{
    if (settings.intervalSeconds == 0)
        return 0;
    if (status == AuthStatus::Failed && settings.retrySeconds > 0)
        return std::min(settings.retrySeconds, settings.intervalSeconds);
    return settings.intervalSeconds;
}

} // namespace

AuthClient::AuthClient(const std::string& server, const std::string& user, const std::string& password)
    : m_state(std::make_shared<State>())
    , m_http(new Http())
{
    m_state->settings.server = server;
    m_state->settings.user = user;
    m_state->settings.password = password;
    m_state->last.error = "no request yet";
}

AuthClient::~AuthClient()
{
    stop();
}

// ---- settings: change under the lock, wake the timer (it recomputes its wait)

#define AUTH_SET(statement)                                         \
    do {                                                            \
        std::lock_guard<std::mutex> lock(m_state->mutex);           \
        AuthSettings& settings = m_state->settings;                 \
        statement;                                                  \
        m_state->changed.notify_all();                              \
    } while (0)

void AuthClient::setServer(const std::string& server)
{
    AUTH_SET(settings.server = server);
}

void AuthClient::setCredentials(const std::string& user, const std::string& password)
{
    AUTH_SET(settings.user = user; settings.password = password);
}

void AuthClient::setIntervalMinutes(unsigned minutes)
{
    setIntervalSeconds(std::min(minutes, 71582788u) * 60u);       // (the seconds must fit in 32 bits)
}

void AuthClient::setIntervalSeconds(unsigned seconds)
{
    AUTH_SET(settings.intervalSeconds = seconds);
}

void AuthClient::setRetrySeconds(unsigned seconds)
{
    AUTH_SET(settings.retrySeconds = seconds);
}

void AuthClient::setTimeoutSeconds(unsigned seconds)
{
    AUTH_SET(settings.timeoutSeconds = seconds);
}

void AuthClient::setVerifyTls(bool verify)
{
    AUTH_SET(settings.verifyTls = verify);
}

void AuthClient::setFieldNames(const std::string& userField, const std::string& passwordField, const std::string& authField)
{
    AUTH_SET(settings.userField = userField; settings.passwordField = passwordField; settings.authField = authField);
}

#undef AUTH_SET

void AuthClient::setCaFile(const std::string& pemFile)
{
    m_http->fetcher.setCaFile(pemFile);
}

void AuthClient::setCallback(Callback callback)
{
    std::lock_guard<std::mutex> lock(m_state->mutex);
    m_state->callback = std::move(callback);
}

unsigned AuthClient::intervalSeconds() const
{
    std::lock_guard<std::mutex> lock(m_state->mutex);
    return m_state->settings.intervalSeconds;
}

// ---- timer

void AuthClient::start()
{
    if (isRunning())
        return;
    if (m_timer.joinable())
        m_timer.join();                 // the thread of an earlier stop(), which may still be inside its callback

    std::lock_guard<std::mutex> lock(m_state->mutex);
    if (m_state->running)
        return;
    m_state->running = true;
    m_state->stopRequested = false;
    m_state->wakeRequested = false;
    m_timer = std::thread([this]() { timerLoop(); });
}

void AuthClient::stop()
{
    {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        m_state->running = false;
        m_state->stopRequested = true;
        m_state->changed.notify_all();
    }
    // from inside a callback the thread cannot wait for itself: it ends when the callback returns
    if (m_timer.joinable() && m_timer.get_id() != std::this_thread::get_id())
        m_timer.join();
}

bool AuthClient::isRunning() const
{
    std::lock_guard<std::mutex> lock(m_state->mutex);
    return m_state->running;
}

bool AuthClient::requestNow()
{
    std::lock_guard<std::mutex> lock(m_state->mutex);
    if (!m_state->running)
        return false;
    m_state->wakeRequested = true;
    m_state->changed.notify_all();
    return true;
}

void AuthClient::timerLoop()
{
    while (true) {
        const AuthResult result = exchange(true);

        const auto finished = std::chrono::steady_clock::now();
        std::unique_lock<std::mutex> lock(m_state->mutex);
        m_state->wakeRequested = false;
        while (!m_state->stopRequested && !m_state->wakeRequested) {
            // computed at every wake-up: the interval may have been changed meanwhile
            const unsigned delay = delayAfter(m_state->settings, result.status);
            if (delay == 0)
                m_state->changed.wait(lock);
            else if (m_state->changed.wait_until(lock, finished + std::chrono::seconds(delay)) == std::cv_status::timeout)
                break;
        }
        if (m_state->stopRequested)
            return;
    }
}

// ---- one request

AuthResult AuthClient::authenticate()
{
    return exchange(false);
}

// Sends one request and waits for its answer. |abortOnStop|: the timer thread gives up at once when stop() is called.
AuthResult AuthClient::exchange(bool abortOnStop)
{
    AuthSettings settings;
    {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        settings = m_state->settings;
    }

    AuthResult result;
    rizweb::HTTPFetchRequest request;
    std::string error;
    if (!buildAuthRequest(settings, request, error)) {
        result = AuthResult::fromHttpAnswer(0, std::string(), error, settings.authField);
    } else {
        const std::shared_ptr<State> state = m_state;
        const auto flight = std::make_shared<State::Flight>();
        m_http->fetcher.fetchAsync(request, [state, flight](rizweb::HTTPFetchResponse& response) {
            std::lock_guard<std::mutex> lock(state->mutex);
            flight->response = std::move(response);
            flight->done = true;
            state->changed.notify_all();
        });

        std::unique_lock<std::mutex> lock(m_state->mutex);
        m_state->changed.wait(lock, [&] { return flight->done || (abortOnStop && m_state->stopRequested); });
        if (!flight->done) {
            result = AuthResult::fromHttpAnswer(0, std::string(), "stopped", settings.authField);
        } else {
            const rizweb::HTTPFetchResponse& response = flight->response;
            result = AuthResult::fromHttpAnswer(response.status, response.body, response.completed() ? std::string() : response.error, settings.authField);
            if (!response.completed() && response.error.empty())
                result.error = "no answer from the server";
        }
    }

    Callback callback;
    bool stopped = false;
    {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        m_state->last = result;
        callback = m_state->callback;
        stopped = abortOnStop && m_state->stopRequested;
    }
    if (callback && !stopped)
        callback(result);
    return result;
}

// ---- latest result

AuthResult AuthClient::lastResult() const
{
    std::lock_guard<std::mutex> lock(m_state->mutex);
    return m_state->last;
}

std::string AuthClient::lastJson() const
{
    std::lock_guard<std::mutex> lock(m_state->mutex);
    return m_state->last.json;
}
