#ifndef AUTHSTATUS_H
#define AUTHSTATUS_H

// Outcome of one API call (see the error table of the API document). Only InvalidCredentials means "the user name or
// password is wrong": every other failure must keep the data the application holds.
enum class AuthStatus
{
    Ok,                     // 200 {"ok": true, "data": ...}
    InvalidCredentials,     // 401 invalid_credentials: wrong, or unknown for this domain. The client deleted its configs / settings
    AccountDisabled,        // 403 account_disabled: switched off by the seller; keep the data, show |error|
    SellerRequired,         // 409 seller_required: several sellers have this user name: setSeller(), then sync again
    TooManyAttempts,        // 429 too_many_attempts: wait several minutes
    BadRequest,             // 400 bad_request: a bug of the application; keep the data
    ServerError,            // 5xx, or any other answer the document does not define; keep the data, retry later
    NetworkError            // no connection, timeout, TLS error, or an answer that is not the expected JSON (a captive portal); retry later
};

#endif // AUTHSTATUS_H
