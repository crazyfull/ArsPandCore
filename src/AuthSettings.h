#ifndef AUTHSETTINGS_H
#define AUTHSETTINGS_H

#include <string>

// Everything AuthClient needs to make a request. One copy is shared with the timer thread under a lock; the
// thread takes a snapshot (a plain copy) per request, so a setting never changes in the middle of one.
struct AuthSettings
{
    std::string server;
    std::string user;
    std::string password;
    std::string userField = "username";             // member names of the JSON request / answer
    std::string passwordField = "password";
    std::string authField = "authenticated";
    unsigned intervalSeconds = 300;                 // 0: no timer
    unsigned retrySeconds = 30;                     // after a failed request; 0: wait for the interval
    unsigned timeoutSeconds = 20;
    bool verifyTls = true;
};

#endif // AUTHSETTINGS_H
