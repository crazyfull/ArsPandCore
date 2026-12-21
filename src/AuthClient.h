#ifndef AUTHCLIENT_H
#define AUTHCLIENT_H

#include "AuthResult.h"
#include "VpnData.h"

#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

// The client of the MikroBase "VPN app API" (https://.../api/client/v1/*), built on RizWEB's HTTP client.
// One request, `sync`, signs the user in and brings the account, settings, VPN servers (configs) and notices; the
// client keeps them (data()), repeats the request on a timer and follows the rules of the document:
//   - the URL is what the user typed + /api/client/v1/sync; only https; the host name is never rewritten
//   - the etag of the data it holds is sent; only a "changed" answer replaces settings, configs and notices
//   - 401 invalid_credentials: the configs / settings / notices are deleted and the timer stops trying the old password
//   - every other failure keeps the data; failures are retried after 30 s, 1 min, 2 min, 5 min; 429: at least 5 min;
//     never more than one sync per 10 s; 409 seller_required waits for setSeller()
//   - the timer period is settings.refreshIntervalSeconds of the server (unless setIntervalSeconds() overrides it)
//
//   AuthClient client("vpn.shop-a.com", "ali", "secret");        // host, host:port or https://host[:port][/prefix]
//   client.setCallback([](const AuthResult& result) {           // every finished request, on the client's thread
//       if (result.ok() && result.dataChanged)
//           show(client.data().configs);                         // or client.dataJson() for the UI layer
//       else if (result.status == AuthStatus::InvalidCredentials)
//           askForANewPassword();
//   });
//   client.start();                                              // first sync now, then every refresh interval
//
// Every function can be called from any thread: the settings are changed under one lock and the timer thread works on a
// copy of them per request. Callbacks run on the timer thread (on the caller's thread for sync()); keep them short, and do
// not destroy the client inside them. The password is only sent to the server: never logged, never kept in a result.
class AuthClient
{
public:
    using Callback = std::function<void(const AuthResult&)>;

    AuthClient(const std::string& server, const std::string& user, const std::string& password);
    ~AuthClient();                      // stops the timer thread
    AuthClient(const AuthClient&) = delete;
    AuthClient& operator=(const AuthClient&) = delete;

    // Import step 1: is |server| an acceptable address (https, a host, a valid port)? Fills |error| when not.
    static bool checkServer(const std::string& server, std::string& error);

    // ---- settings (take effect with the next request)
    void setServer(const std::string& server);
    void setCredentials(const std::string& user, const std::string& password);     // also lets a timer that waits for a new password try again
    void setSeller(const std::string& seller);              // after a SellerRequired answer; sent with every later call
    void setClientInfo(const std::string& platform, const std::string& osVersion, const std::string& appVersion);    // who is asking; sent with every call (see buildAuthRequest.cpp)
    void setIntervalSeconds(unsigned seconds);              // 0 (default): follow the server's refreshIntervalSeconds (300..86400, default 1800)
    void setIntervalMinutes(unsigned minutes);              // same, in minutes
    unsigned intervalSeconds() const;                       // the override (0 = follows the server)
    void setRetrySeconds(unsigned seconds);                 // first wait after a failure (default 30; then x2, x4, x10)
    void setMinGapSeconds(unsigned seconds);                // between two syncs of the timer (default 10, 0 = no limit)
    void setTimeoutSeconds(unsigned seconds);               // one request: connect + TLS + answer (default 20)
    void setVerifyTls(bool verify);                         // default true. The password travels in the request: switch off for tests only
    void setCaFile(const std::string& pemFile);             // private CA bundle instead of the system roots (before the first request)
    void setCallback(Callback callback);                    // every finished sync (also failed ones)

    // ---- timer
    void start();                       // first sync at once, then one per interval; does nothing when running
    void stop();                        // stops the timer; a request in flight is abandoned
    bool isRunning() const;
    bool requestNow();                  // asks the timer thread for an immediate sync (at most one per minimum gap); false when not started

    // ---- one sync, from the calling thread (blocks until the answer, an error or the timeout). Import: call it
    // without data, then save URL, user name, password (secure storage) and dataJson() when the result is Ok.
    AuthResult sync();

    // The account the client signs in with (what setCredentials / the constructor set): the tunnels send the same user name and
    // password to ArsPandServer (ClientConfig::authUsername / authPassword).
    std::string username() const;
    std::string password() const;

    // ---- the data of the latest answers
    VpnData data() const;               // a copy: account, settings, configs, notices, etag
    std::string dataJson() const;       // the same as text (the shape of the server's "data" object): for the UI layer and for saving
    bool restoreData(const std::string& json, std::string& error);     // loads a saved dataJson(): the next sync sends its etag
    void clearData();                   // forget everything (the etag too): the next sync brings it all again
    AuthResult lastResult() const;      // status NetworkError with error "no request yet" before the first one
    std::string lastJson() const;       // the body of the latest answer as received ("" before the first)

    // ---- the connection history and the password (one request each, from the calling thread; not on the UI thread)
    // The sessions of the user, newest first, |limit| 1..100 per page; |before| 0 = the first page, else the "nextBefore" of the
    // previous answer. On Ok |json| is the whole answer ({"ok":true,"data":{"serverTime","nextBefore","sessions":[...]}}). Nothing is
    // saved and the sync data is not touched; a 401 here is handled by the next sync (the caller asks for one).
    AuthResult sessions(unsigned limit, long long before);

    // Changes the password of the account (the saved one is the "old" password). On Ok the client uses the new password from now
    // on (sync, notices, the tunnels of cores created later); the application must save it. If the request got no answer the client
    // asks the server whether the NEW password works (a sync): yes = Ok; no = the password was not changed (status NetworkError);
    // no answer again = |outcomeUnknown| (the old password stays in the client; a later 401 means it was changed).
    AuthResult changePassword(const std::string& newPassword);

    // ---- notices
    // The notices to show now, oldest id first: not ended (endsAt against the server's clock), not shown in this run.
    std::vector<VpnNotice> noticesToShow() const;
    // Call when a notice is displayed on the screen (not when it is downloaded): remembers it for this run and sends
    // notices/seen in the background (kept and re-sent after the next successful sync when it fails).
    void markNoticesShown(const std::vector<long long>& ids);
    bool flushNoticesSeen();            // sends the pending ids now, from the calling thread; true when nothing is left

private:
    struct State;           // settings, data, callback and latest result: one lock, shared with the timer thread
    struct Http;            // RizWEB's HTTP client (kept out of this header)

    AuthResult exchange(bool fromTimer);
    bool sendSeen(bool fromTimer);
    void timerLoop();

    std::shared_ptr<State> m_state;
    std::unique_ptr<Http> m_http;
    std::thread m_timer;
};

#endif // AUTHCLIENT_H
