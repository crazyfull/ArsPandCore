#include "AuthResult.h"

#include <chrono>

bool AuthResult::ok() const {
    return status == AuthStatus::Ok;
}

bool AuthResult::authenticated() const {
    return ok();
}

AuthResult AuthResult::fromHttpAnswer(int httpStatus, const std::string& body, const std::string& transportError)
{
    AuthResult result;
    result.httpStatus = httpStatus;
    result.json = body;
    result.receivedAtMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::system_clock::now().time_since_epoch()).count();

    if (!transportError.empty() || httpStatus <= 0) {
        result.error = transportError.empty() ? "no answer from the server" : transportError;
        return result;
    }

    std::string parseError;
    const bool isJson = JsonValue::parse(body, result.data, parseError) && result.data.isObject();
    if (isJson) {
        result.code = result.data["code"].asString();
        result.error = result.data["error"].asString();
    }
    if (result.error.empty())
        result.error = "HTTP " + std::to_string(httpStatus);

    if (httpStatus >= 500) {
        result.status = AuthStatus::ServerError;
        return result;
    }
    if (!isJson) {
        result.error = "HTTP " + std::to_string(httpStatus) + ": the answer is not a JSON object";
        return result;                                              // NetworkError
    }

    const JsonValue& flag = result.data["ok"];
    if (httpStatus >= 200 && httpStatus < 300 && flag.isBool() && flag.asBool()) {
        result.status = AuthStatus::Ok;
        result.error.clear();
        return result;
    }

    if (httpStatus == 401 && result.code == "invalid_credentials")
        result.status = AuthStatus::InvalidCredentials;
    else if (httpStatus == 403 && result.code == "account_disabled")
        result.status = AuthStatus::AccountDisabled;
    else if (httpStatus == 409 && result.code == "seller_required")
        result.status = AuthStatus::SellerRequired;
    else if (httpStatus == 429)
        result.status = AuthStatus::TooManyAttempts;
    else if (httpStatus == 400)
        result.status = AuthStatus::BadRequest;
    else
        result.status = AuthStatus::ServerError;
    return result;
}
