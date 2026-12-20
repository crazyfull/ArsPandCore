#ifndef AUTHSETTINGS_H
#define AUTHSETTINGS_H

#include <string>

// Everything AuthClient needs to make a request. One copy is shared with the timer thread under a lock; the
// thread takes a snapshot (a plain copy) per request, so a setting never changes in the middle of one.
struct AuthSettings
{
    std::string server;                             // what the user typed: host, host:port or https://host[:port][/prefix]
    std::string user;
    std::string password;
    std::string seller;                             // only after a 409 seller_required
    std::string platform;                           // what the app tells the server about itself: "android", "ios", ... (empty: not sent)
    std::string osVersion;                          // e.g. "Android 14 (API 34)" (empty: not sent)
    std::string appVersion;                         // the version of the app, e.g. "0.1.0" (empty: not sent)
    unsigned intervalSeconds = 0;                   // 0: follow the server (settings.refreshIntervalSeconds, default 1800)
    unsigned retrySeconds = 30;                     // first wait after a failure; then x2, x4, x10 (30 s, 1 min, 2 min, 5 min)
    unsigned minGapSeconds = 10;                    // never more than one sync per this time
    unsigned timeoutSeconds = 20;
    bool verifyTls = true;
};

#endif // AUTHSETTINGS_H
