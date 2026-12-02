#ifndef AUTHRESULT_H
#define AUTHRESULT_H

#include "AuthStatus.h"
#include "JsonValue.h"

#include <string>

// The answer of the server to one authentication request. An application can use |json| (the answer as text,
// exactly as received: pass it on to the UI / other layers) or |data| (the same, parsed: settings, configs, ...).
struct AuthResult
{
    AuthStatus status = AuthStatus::Failed;
    int httpStatus = 0;             // 0: no HTTP answer was received
    std::string error;              // why status is Failed ("" otherwise)
    std::string json;               // body of the answer as received ("" when none)
    JsonValue data;                 // |json| parsed (null when it is not valid JSON)
    long long receivedAtMs = 0;     // when the answer was handled (milliseconds since 1970-01-01 UTC)

    bool authenticated() const { return status == AuthStatus::Authenticated; }

    // Turns an HTTP answer into a result. |authField| names the boolean member of the JSON object that tells whether
    // the user name and password are valid (a JSON string "true" / "false" is accepted too).
    //   - JSON object with the member, true  and HTTP 2xx  -> Authenticated
    //   - JSON object with the member, false (any HTTP status) -> Rejected
    //   - anything else (not JSON, member missing, HTTP error, no answer) -> Failed, with |error|
    // |transportError| is the error of the HTTP layer ("" when an answer arrived).
    static AuthResult fromHttpAnswer(int httpStatus, const std::string& body, const std::string& transportError,
                                     const std::string& authField);
};

#endif // AUTHRESULT_H
