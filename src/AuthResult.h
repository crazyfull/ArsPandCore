#ifndef AUTHRESULT_H
#define AUTHRESULT_H

#include "AuthStatus.h"
#include "JsonValue.h"

#include <string>

// The answer of the server to one request. An application can use |json| (the body as received: pass it on to the UI /
// other layers) or |data| (the same, parsed). The parsed settings, configs and notices are in AuthClient::data().
struct AuthResult
{
    AuthStatus status = AuthStatus::NetworkError;
    int httpStatus = 0;             // 0: no HTTP answer was received
    std::string code;               // the "code" of an error answer ("invalid_credentials", ...), "" otherwise
    std::string error;              // text to show: the server's "error", or ours ("" when status is Ok)
    std::string json;               // body of the answer as received ("" when none)
    JsonValue data;                 // |json| parsed (null when it is not valid JSON)
    bool dataChanged = false;       // sync: settings, configs, notices and etag were replaced by this answer
    bool dataCleared = false;       // sync: InvalidCredentials: the configs, settings, notices and etag were deleted
    bool outcomeUnknown = false;    // changePassword: no answer came, and a check with the new password got none either: the password may or may not be changed
    long long receivedAtMs = 0;     // when the answer was handled (milliseconds since 1970-01-01 UTC)

    bool ok() const;
    bool authenticated() const;     // same as ok(): the server accepted the user name and password

    // Turns an HTTP answer into a result (no state is touched). |transportError| is the error of the HTTP layer
    // ("" when an answer arrived).
    //   transport error / no answer                               -> NetworkError
    //   5xx                                                        -> ServerError
    //   not a JSON object                                          -> NetworkError (a captive portal answers HTML)
    //   2xx with "ok": true                                        -> Ok
    //   401 + "invalid_credentials", 403 + "account_disabled", 409 + "seller_required", 429, 400 -> the status of the same name
    //   anything else                                              -> ServerError
    static AuthResult fromHttpAnswer(int httpStatus, const std::string& body, const std::string& transportError);
};

#endif // AUTHRESULT_H
