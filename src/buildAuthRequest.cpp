#include "buildAuthRequest.h"

#include "JsonValue.h"
#include "buildServerUrl.h"

bool buildAuthRequest(const AuthSettings& settings, rizweb::HTTPFetchRequest& request, std::string& error)
{
    if (!buildServerUrl(settings.server, request.url, error))
        return false;

    JsonValue body = JsonValue::object();
    body.set(settings.userField, settings.user);
    body.set(settings.passwordField, settings.password);

    request.method = "POST";
    request.header("Content-Type", "application/json");
    request.header("Accept", "application/json");
    request.body = body.dump();
    request.timeoutSeconds = settings.timeoutSeconds ? settings.timeoutSeconds : 20;
    request.maxResponseBytes = 1024 * 1024;
    request.followRedirects = false;        // the password must not follow a redirect to another place
    request.verifyTLS = settings.verifyTls;
    return true;
}
