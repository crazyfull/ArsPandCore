#include "buildAuthRequest.h"

#include "JsonValue.h"
#include "buildEndpointUrl.h"

namespace {

const char* coreVersion()
{
#ifdef ARSPAND_CORE_VERSION_STRING
    return ARSPAND_CORE_VERSION_STRING;
#else
    return "unknown";
#endif
}

// ArsPand/0.1.0 (android; Android 14 (API 34)) core/1.0.0
std::string userAgent(const AuthSettings& settings)
{
    std::string text = "ArsPand/" + (settings.appVersion.empty() ? std::string("unknown") : settings.appVersion);
    if (!settings.platform.empty() || !settings.osVersion.empty())
        text += " (" + settings.platform + (settings.platform.empty() || settings.osVersion.empty() ? "" : "; ") + settings.osVersion + ")";
    return text + " core/" + coreVersion();
}

void fill(const AuthSettings& settings, const JsonValue& body, rizweb::HTTPFetchRequest& request)
{
    request.method = "POST";
    request.header("Content-Type", "application/json");
    request.header("Accept", "application/json");
    request.header("User-Agent", userAgent(settings));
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
    // who is asking (all optional): the app, the system it runs on and the core inside it
    if (!settings.platform.empty())
        body.set("platform", settings.platform);
    if (!settings.osVersion.empty())
        body.set("osVersion", settings.osVersion);
    if (!settings.appVersion.empty())
        body.set("appVersion", settings.appVersion);
    body.set("coreVersion", coreVersion());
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

bool buildSessionsRequest(const AuthSettings& settings, unsigned limit, long long before, rizweb::HTTPFetchRequest& request, std::string& error)
{
    if (!buildEndpointUrl(settings.server, "/api/client/v1/sessions", request.url, error))
        return false;
    JsonValue body = credentials(settings);
    body.set("limit", static_cast<long long>(limit < 1 ? 50 : (limit > 100 ? 100 : limit)));
    body.set("before", before < 0 ? 0 : before);
    if (!settings.seller.empty())
        body.set("seller", settings.seller);
    fill(settings, body, request);
    return true;
}

bool buildPasswordRequest(const AuthSettings& settings, const std::string& newPassword, rizweb::HTTPFetchRequest& request, std::string& error)
{
    if (!buildEndpointUrl(settings.server, "/api/client/v1/password", request.url, error))
        return false;
    JsonValue body = credentials(settings);
    body.set("newPassword", newPassword);
    if (!settings.seller.empty())
        body.set("seller", settings.seller);
    fill(settings, body, request);
    return true;
}
