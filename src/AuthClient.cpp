#include "AuthClient.h"

#include "AuthSettings.h"
#include "buildAuthRequest.h"
#include "buildEndpointUrl.h"

#include "Client/clsHTTPFetcher.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <set>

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
    VpnData data;
    AuthResult last;
    long long clockOffset = 0;          // server clock - local clock (seconds), from the latest answer
    std::set<long long> shown;          // notices displayed in this run
    std::vector<long long> pendingSeen; // displayed, not yet reported to the server
    bool running = false;
    bool stopRequested = false;
    bool wakeRequested = false;
    bool seenRequested = false;
    bool blocked = false;               // the server refused the user name / password (or wants a seller): no new try until they change
};

struct AuthClient::Http
{
    rizweb::HTTPFetcher fetcher;        // its own thread starts with the first request

    // Sends |request| and waits for the answer. false: stopped before it came (|fromTimer| only).
    bool post(const std::shared_ptr<State>& state, rizweb::HTTPFetchRequest request, bool fromTimer,
              int& httpStatus, std::string& body, std::string& transportError)
    {
        const std::shared_ptr<State::Flight> flight = std::make_shared<State::Flight>();
        fetcher.fetchAsync(request, [state, flight](rizweb::HTTPFetchResponse& response) {
            std::lock_guard<std::mutex> lock(state->mutex);
            flight->response = std::move(response);
            flight->done = true;
            state->changed.notify_all();
        });

        std::unique_lock<std::mutex> lock(state->mutex);
        state->changed.wait(lock, [&] { return flight->done || (fromTimer && state->stopRequested); });
        if (!flight->done) {
            transportError = "stopped";
            return false;
        }
        const rizweb::HTTPFetchResponse& response = flight->response;
        httpStatus = response.status;
        body = response.body;
        transportError = response.completed() ? std::string() : (response.error.empty() ? "no answer from the server" : response.error);
        return true;
    }
};

namespace {

const unsigned MinRefreshSeconds = 300;
const unsigned MaxRefreshSeconds = 86400;
const size_t SeenIdsPerRequest = 100;

long long nowSeconds()
{
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

// 30 s, 1 min, 2 min, 5 min (cap) for the default base of 30 s; |failures| >= 1
unsigned backoff(const AuthSettings& settings, unsigned failures)
{
    static const unsigned steps[] = { 1, 2, 4, 10 };
    return settings.retrySeconds * steps[std::min<unsigned>(failures ? failures - 1 : 0, 3)];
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

bool AuthClient::checkServer(const std::string& server, std::string& error)
{
    std::string url;
    return buildEndpointUrl(server, std::string(), url, error);
}

// ---- settings: change under the lock, wake the timer (it recomputes its wait)

#define AUTH_SET(statement)                                         \
    do {                                                            \
        std::lock_guard<std::mutex> lock(m_state->mutex);           \
        AuthSettings& settings = m_state->settings;                 \
        statement;                                                  \
        m_state->changed.notify_all();                              \
    } while (0)

// what the server judges (address, user, password, seller): a timer that waits because of a refusal tries again
#define AUTH_SET_INPUT(statement)                                   \
    AUTH_SET(statement;                                             \
             if (m_state->blocked) {                                \
                 m_state->blocked = false;                          \
                 m_state->wakeRequested = true;                     \
             })

void AuthClient::setServer(const std::string& server)
{
    AUTH_SET_INPUT(settings.server = server);
}

void AuthClient::setCredentials(const std::string& user, const std::string& password)
{
    AUTH_SET_INPUT(settings.user = user; settings.password = password);
}

void AuthClient::setSeller(const std::string& seller)
{
    AUTH_SET_INPUT(settings.seller = seller);
}

void AuthClient::setClientInfo(const std::string& platform, const std::string& osVersion, const std::string& appVersion)
{
    // not an input the server judges: it never lets a blocked timer try again
    AUTH_SET(settings.platform = platform; settings.osVersion = osVersion; settings.appVersion = appVersion);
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

void AuthClient::setMinGapSeconds(unsigned seconds)
{
    AUTH_SET(settings.minGapSeconds = seconds);
}

void AuthClient::setTimeoutSeconds(unsigned seconds)
{
    AUTH_SET(settings.timeoutSeconds = seconds);
}

void AuthClient::setVerifyTls(bool verify)
{
    AUTH_SET(settings.verifyTls = verify);
}

#undef AUTH_SET_INPUT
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
    m_state->blocked = false;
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

namespace {

// Seconds to wait before the next sync; -1: until something changes (a refusal waits for new input).
long long delayAfter(const AuthSettings& settings, const VpnData& data, AuthStatus status, unsigned failures)
{
    switch (status) {
    case AuthStatus::Ok:
    case AuthStatus::AccountDisabled:
        if (settings.intervalSeconds)
            return settings.intervalSeconds;
        return std::min(std::max(data.settings.refreshIntervalSeconds, MinRefreshSeconds), MaxRefreshSeconds);
    case AuthStatus::InvalidCredentials:
    case AuthStatus::SellerRequired:
        return -1;
    case AuthStatus::TooManyAttempts:
        return std::max(backoff(settings, failures), settings.retrySeconds * 10);      // "wait at least 5 minutes"
    default:
        return backoff(settings, failures);
    }
}

} // namespace

void AuthClient::timerLoop()
{
    unsigned failures = 0;
    bool first = true;
    std::chrono::steady_clock::time_point lastStart;

    while (true) {
        {
            // never more than one sync per minimum gap
            std::unique_lock<std::mutex> lock(m_state->mutex);
            while (!first && !m_state->stopRequested) {
                const auto ready = lastStart + std::chrono::seconds(m_state->settings.minGapSeconds);
                if (std::chrono::steady_clock::now() >= ready)
                    break;
                m_state->changed.wait_until(lock, ready);
            }
            if (m_state->stopRequested)
                return;
            m_state->wakeRequested = false;
        }
        first = false;
        lastStart = std::chrono::steady_clock::now();

        const AuthResult result = exchange(true);
        failures = (result.ok() || result.status == AuthStatus::AccountDisabled) ? 0 : failures + 1;
        if (result.ok())
            sendSeen(true);                                     // (the ones that could not be sent earlier)

        const auto finished = std::chrono::steady_clock::now();
        std::unique_lock<std::mutex> lock(m_state->mutex);
        while (!m_state->stopRequested && !m_state->wakeRequested) {
            if (m_state->seenRequested) {
                m_state->seenRequested = false;
                lock.unlock();
                sendSeen(true);
                lock.lock();
                continue;
            }
            // computed at every wake-up: the interval may have been changed meanwhile
            const long long delay = delayAfter(m_state->settings, m_state->data, result.status, failures);
            if (delay < 0)
                m_state->changed.wait(lock);
            else if (m_state->changed.wait_until(lock, finished + std::chrono::seconds(delay)) == std::cv_status::timeout)
                break;
        }
        if (m_state->stopRequested)
            return;
    }
}

// ---- sync

AuthResult AuthClient::sync()
{
    return exchange(false);
}

// Sends one sync request, applies the answer and tells the callback. |fromTimer|: gives up at once when stop() is called.
AuthResult AuthClient::exchange(bool fromTimer)
{
    AuthSettings settings;
    std::string etag;
    {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        settings = m_state->settings;
        etag = m_state->data.etag;
    }

    AuthResult result;
    rizweb::HTTPFetchRequest request;
    std::string error;
    if (!buildSyncRequest(settings, etag, request, error)) {
        result = AuthResult::fromHttpAnswer(0, std::string(), error);
    } else {
        int httpStatus = 0;
        std::string body;
        std::string transportError;
        m_http->post(m_state, request, fromTimer, httpStatus, body, transportError);
        result = AuthResult::fromHttpAnswer(httpStatus, body, transportError);
    }

    Callback callback;
    bool stopped = false;
    {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        State& state = *m_state;
        if (result.ok()) {
            VpnData updated = state.data;                       // applied to a copy: a bad answer changes nothing
            bool changed = false;
            if (updated.apply(result.data["data"], false, changed, error)) {
                state.data = std::move(updated);
                state.clockOffset = state.data.serverTime - nowSeconds();
                result.dataChanged = changed;
            } else {
                result.status = AuthStatus::NetworkError;
                result.error = error;
            }
        } else if (result.status == AuthStatus::InvalidCredentials || result.status == AuthStatus::SellerRequired) {
            if (result.status == AuthStatus::InvalidCredentials) {
                result.dataCleared = state.data.hasContent() || !state.data.account.username.empty();
                state.data.clearContent();                      // (the seller changed or removed the account)
            }
            const AuthSettings& now = state.settings;
            const bool sameInput = now.server == settings.server && now.user == settings.user
                && now.password == settings.password && now.seller == settings.seller;
            if (sameInput)
                state.blocked = true;                           // no new try with the same input
            else
                state.wakeRequested = true;                     // it was changed while this request was on its way
        }
        state.last = result;
        callback = state.callback;
        stopped = fromTimer && state.stopRequested;
    }
    if (callback && !stopped)
        callback(result);
    return result;
}

// ---- data

std::string AuthClient::username() const
{
    std::lock_guard<std::mutex> lock(m_state->mutex);
    return m_state->settings.user;
}

std::string AuthClient::password() const
{
    std::lock_guard<std::mutex> lock(m_state->mutex);
    return m_state->settings.password;
}

VpnData AuthClient::data() const
{
    std::lock_guard<std::mutex> lock(m_state->mutex);
    return m_state->data;
}

std::string AuthClient::dataJson() const
{
    std::lock_guard<std::mutex> lock(m_state->mutex);
    return m_state->data.toJson().dump();
}

bool AuthClient::restoreData(const std::string& json, std::string& error)
{
    JsonValue root;
    if (!JsonValue::parse(json, root, error))
        return false;
    VpnData restored;
    bool changed = false;
    if (!restored.apply(root, true, changed, error))
        return false;
    if (restored.etag.empty()) {
        error = "the saved data has no etag";
        return false;
    }
    std::lock_guard<std::mutex> lock(m_state->mutex);
    m_state->data = std::move(restored);
    return true;
}

void AuthClient::clearData()
{
    std::lock_guard<std::mutex> lock(m_state->mutex);
    m_state->data.clearContent();
}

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

// ---- sessions and password

AuthResult AuthClient::sessions(unsigned limit, long long before)
{
    AuthSettings settings;
    {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        settings = m_state->settings;
    }
    rizweb::HTTPFetchRequest request;
    std::string error;
    if (!buildSessionsRequest(settings, limit, before, request, error))
        return AuthResult::fromHttpAnswer(0, std::string(), error);
    int httpStatus = 0;
    std::string body;
    std::string transportError;
    m_http->post(m_state, request, false, httpStatus, body, transportError);
    return AuthResult::fromHttpAnswer(httpStatus, body, transportError);
}

AuthResult AuthClient::changePassword(const std::string& newPassword)
{
    AuthSettings settings;
    std::string etag;
    {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        settings = m_state->settings;
        etag = m_state->data.etag;
    }
    rizweb::HTTPFetchRequest request;
    std::string error;
    if (!buildPasswordRequest(settings, newPassword, request, error))
        return AuthResult::fromHttpAnswer(0, std::string(), error);
    int httpStatus = 0;
    std::string body;
    std::string transportError;
    m_http->post(m_state, request, false, httpStatus, body, transportError);
    AuthResult result = AuthResult::fromHttpAnswer(httpStatus, body, transportError);

    if (result.status == AuthStatus::NetworkError) {
        // no usable answer: the server may have changed it. Ask it with the NEW password (a sync that sends our etag: a small answer).
        AuthSettings probeSettings = settings;
        probeSettings.password = newPassword;
        rizweb::HTTPFetchRequest probe;
        if (buildSyncRequest(probeSettings, etag, probe, error)) {
            int probeStatus = 0;
            std::string probeBody;
            std::string probeError;
            m_http->post(m_state, probe, false, probeStatus, probeBody, probeError);
            const AuthResult answer = AuthResult::fromHttpAnswer(probeStatus, probeBody, probeError);
            if (answer.ok()) {
                result.status = AuthStatus::Ok;                 // it was changed
                result.error.clear();
            } else if (answer.status == AuthStatus::NetworkError) {
                result.outcomeUnknown = true;
            }                                                   // 401 and the rest: it was not changed
        } else {
            result.outcomeUnknown = true;
        }
    }

    if (result.ok()) {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        m_state->settings.password = newPassword;               // the old one is no longer valid
        if (m_state->blocked) {
            m_state->blocked = false;
            m_state->wakeRequested = true;
        }
        m_state->changed.notify_all();
    }
    return result;
}

// ---- notices

std::vector<VpnNotice> AuthClient::noticesToShow() const
{
    std::lock_guard<std::mutex> lock(m_state->mutex);
    const long long now = nowSeconds() + m_state->clockOffset;
    std::vector<VpnNotice> list;
    for (const VpnNotice& notice : m_state->data.notices)
        if ((notice.endsAt == 0 || notice.endsAt > now) && !m_state->shown.count(notice.id))
            list.push_back(notice);
    std::sort(list.begin(), list.end(), [](const VpnNotice& a, const VpnNotice& b) { return a.id < b.id; });
    return list;
}

void AuthClient::markNoticesShown(const std::vector<long long>& ids)
{
    std::lock_guard<std::mutex> lock(m_state->mutex);
    for (const long long id : ids) {
        m_state->shown.insert(id);
        if (std::find(m_state->pendingSeen.begin(), m_state->pendingSeen.end(), id) == m_state->pendingSeen.end())
            m_state->pendingSeen.push_back(id);
    }
    m_state->seenRequested = true;
    m_state->changed.notify_all();
}

bool AuthClient::flushNoticesSeen()
{
    return sendSeen(false);
}

// Reports the pending ids, 100 per request. true: all were counted (or nothing was pending); false: a request failed, the rest stays.
bool AuthClient::sendSeen(bool fromTimer)
{
    while (true) {
        AuthSettings settings;
        std::vector<long long> ids;
        {
            std::lock_guard<std::mutex> lock(m_state->mutex);
            if (m_state->pendingSeen.empty())
                return true;
            settings = m_state->settings;
            ids.assign(m_state->pendingSeen.begin(),
                       m_state->pendingSeen.begin() + static_cast<std::ptrdiff_t>(std::min(m_state->pendingSeen.size(), SeenIdsPerRequest)));
        }

        rizweb::HTTPFetchRequest request;
        std::string error;
        if (!buildSeenRequest(settings, ids, request, error))
            return false;
        int httpStatus = 0;
        std::string body;
        std::string transportError;
        m_http->post(m_state, request, fromTimer, httpStatus, body, transportError);
        if (!AuthResult::fromHttpAnswer(httpStatus, body, transportError).ok())
            return false;

        std::lock_guard<std::mutex> lock(m_state->mutex);
        for (const long long id : ids)
            m_state->pendingSeen.erase(std::remove(m_state->pendingSeen.begin(), m_state->pendingSeen.end(), id), m_state->pendingSeen.end());
    }
}
