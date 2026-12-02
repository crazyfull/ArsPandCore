#include "AuthResult.h"

#include <chrono>

namespace {

bool readFlag(const JsonValue& value, bool& flag)
{
    if (value.isBool()) {
        flag = value.asBool();
        return true;
    }
    if (value.isString()) {
        const std::string text = value.asString();
        if (text == "true") {
            flag = true;
            return true;
        }
        if (text == "false") {
            flag = false;
            return true;
        }
    }
    return false;
}

} // namespace

bool AuthResult::authenticated() const {
    return status == AuthStatus::Authenticated;
}

AuthResult AuthResult::fromHttpAnswer(int httpStatus, const std::string& body, const std::string& transportError, const std::string& authField)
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
    if (!JsonValue::parse(body, result.data, parseError)) {
        result.error = "HTTP " + std::to_string(httpStatus) + ": the answer is not valid JSON (" + parseError + ")";
        return result;
    }

    bool flag = false;
    if (!result.data.isObject() || !readFlag(result.data[authField], flag)) {
        result.error = httpStatus >= 200 && httpStatus < 300
            ? "the answer has no boolean member \"" + authField + "\""
            : "HTTP " + std::to_string(httpStatus);
        return result;
    }

    if (!flag) {
        result.status = AuthStatus::Rejected;
        return result;
    }

    if (httpStatus < 200 || httpStatus >= 300) {
        result.error = "HTTP " + std::to_string(httpStatus);
        return result;
    }

    result.status = AuthStatus::Authenticated;
    return result;
}
