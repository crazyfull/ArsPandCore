#include "buildAuthRequest.h"

#include "JsonValue.h"
#include "buildEndpointUrl.h"

namespace {

void fill(const AuthSettings& settings, const JsonValue& body, rizweb::HTTPFetchRequest& request)
{
    request.method = "POST";
    request.header("Content-Type", "application/json");
    request.header("Accept", "application/json");
    request.body = body.dump();
    request.timeoutSeconds = settings.timeoutSeconds ? settings.timeoutSeconds : 20;
    request.maxResponseBytes = 4 * 1024 * 1024;
    request.followRedirects = false;        // the password must not follow a redirect to another place
    request.verifyTLS = settings.verifyTls; // (the host name of the URL is the TLS server name and the Host header)
}

JsonValue credentials(const AuthSettings& settings)
{
    JsonValue body = JsonValue::object();
    body.set("username", settings.user);
    body.set("password", settings.password);
    if (!settings.platform.empty())
        body.set("platform", settings.platform);
    if (!settings.appVersion.empty())
        body.set("appVersion", settings.appVersion);
    return body;
}

} // namespace

bool buildSyncRequest(const AuthSettings& settings, const std::string& etag, rizweb::HTTPFetchRequest& request, std::string& error)
{
    if (!buildEndpointUrl(settings.server, "/api/client/v1/sync", request.url, error))
        return false;
    JsonValue body = credentials(settings);
    if (!etag.empty())
        body.set("etag", etag);
    if (!settings.seller.empty())
        body.set("seller", settings.seller);
    fill(settings, body, request);
    return true;
}

bool buildSeenRequest(const AuthSettings& settings, const std::vector<long long>& ids, rizweb::HTTPFetchRequest& request, std::string& error)
{
    if (!buildEndpointUrl(settings.server, "/api/client/v1/notices/seen", request.url, error))
        return false;
    JsonValue body = credentials(settings);
    JsonValue list = JsonValue::array();
    for (const long long id : ids)
        list.push(id);
    body.set("ids", list);
    if (!settings.seller.empty())
        body.set("seller", settings.seller);
    fill(settings, body, request);
    return true;
}
