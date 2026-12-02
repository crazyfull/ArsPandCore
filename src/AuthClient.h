#ifndef AUTHCLIENT_H
#define AUTHCLIENT_H

#include "AuthResult.h"

#include <functional>
#include <memory>
#include <string>

// Sends the user name and password to the server, as JSON with HTTP POST over HTTPS (RizWEB's HTTP client), and
// reads the JSON answer: whether they are valid, and with that the settings / configs the server hands out.
// It can repeat the request by itself on a timer.
//
//   request   POST <server>   Content-Type: application/json   {"username": "...", "password": "..."}
//   answer    {"authenticated": true, ... settings, configs ...}        (member names: see setFieldNames)
//
//   AuthClient auth("example.com:8443", "user", "password");     // server: host, host:port (default 443) or a URL
//   auth.setIntervalMinutes(10);                                  // repeat every 10 minutes (default 5, 0 = only on demand)
//   auth.setCallback([](const AuthResult& result) {               // runs on the client's own thread
//       if (result.authenticated())
//           use(result.json);                                     // the answer as text, for the application (Java / Swift / Qt ...)
//   });
//   auth.start();                                                 // first request now, then every interval
//
// Everything is thread safe. Callbacks run on the client's worker thread (or on the caller's thread for
// authenticate()); keep them short, and do not call stop() or destroy the client inside them.
// The password is only sent to the server; it is never logged or kept in an AuthResult.
class AuthClient
{
public:
    using Callback = std::function<void(const AuthResult&)>;

    AuthClient(const std::string& server, const std::string& user, const std::string& password);
    ~AuthClient();                      // stops the timer thread
    AuthClient(const AuthClient&) = delete;
    AuthClient& operator=(const AuthClient&) = delete;

    // ---- settings (take effect with the next request; the interval also changes the running timer)
    void setServer(const std::string& server);
    void setCredentials(const std::string& user, const std::string& password);
    void setIntervalMinutes(unsigned minutes);              // default 5; 0 = no timer, only start() / requestNow()
    void setIntervalSeconds(unsigned seconds);              // same, finer
    unsigned intervalSeconds() const;
    void setRetrySeconds(unsigned seconds);                 // after a Failed request, ask again after this time instead of waiting for
                                                            // the whole interval (default 30, 0 = wait for the interval)
    void setTimeoutSeconds(unsigned seconds);               // one request: connect + TLS + answer (default 20)
    void setVerifyTls(bool verify);                         // default true: the certificate and host name must be valid. The password
                                                            // travels in the request: switch this off for tests only
    void setCaFile(const std::string& pemFile);             // private CA bundle instead of the system roots (before the first request)
    // Names of the JSON members: the user name and password in the request, the validity flag in the answer.
    void setFieldNames(const std::string& userField, const std::string& passwordField, const std::string& authField);
    void setCallback(Callback callback);                    // every finished request (also failed ones)

    // ---- timer
    void start();                       // first request at once, then one per interval; does nothing when running
    void stop();                        // stops the timer; a request in flight is abandoned
    bool isRunning() const;
    bool requestNow();                  // asks the timer thread for an immediate request; false when not started

    // ---- one request, from the calling thread (blocks until the answer, an error or the timeout)
    AuthResult authenticate();

    // ---- latest result
    AuthResult lastResult() const;      // status Failed with error "no request yet" before the first one
    std::string lastJson() const;       // the latest answer as text ("" before the first answer)

private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

#endif // AUTHCLIENT_H
