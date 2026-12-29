#include "ArsPandCore.h"

#include "AuthClient.h"
#include "ClientApplication.h"
#include "VpnConfigAdapter.h"

#include "clsLog.h"

#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
#include <string>

struct ArsPandAuth
{
    ArsPandAuth(const std::string& server, const std::string& user, const std::string& password)
        : client(server, user, password) {}
    AuthClient client;
};

struct ArsPandCore
{
    explicit ArsPandCore(const ClientConfig& config) : application(config) {}
    ClientApplication application;
};

// The C status values are the AuthStatus values.
static_assert(static_cast<int>(AuthStatus::Ok) == ARSPAND_OK
              && static_cast<int>(AuthStatus::InvalidCredentials) == ARSPAND_INVALID_CREDENTIALS
              && static_cast<int>(AuthStatus::AccountDisabled) == ARSPAND_ACCOUNT_DISABLED
              && static_cast<int>(AuthStatus::SellerRequired) == ARSPAND_SELLER_REQUIRED
              && static_cast<int>(AuthStatus::TooManyAttempts) == ARSPAND_TOO_MANY_ATTEMPTS
              && static_cast<int>(AuthStatus::BadRequest) == ARSPAND_BAD_REQUEST
              && static_cast<int>(AuthStatus::ServerError) == ARSPAND_SERVER_ERROR
              && static_cast<int>(AuthStatus::NetworkError) == ARSPAND_NETWORK_ERROR,
              "ArsPandCore.h and AuthStatus.h must list the same values");

namespace {

thread_local std::string t_lastError;

std::string text(const char* value)
{
    return value ? std::string(value) : std::string();
}

char* duplicate(const std::string& value)
{
    char* copy = static_cast<char*>(std::malloc(value.size() + 1));
    if (!copy)
        return nullptr;
    std::memcpy(copy, value.c_str(), value.size() + 1);
    return copy;
}

unsigned seconds(const JsonValue& value, unsigned fallback)
{
    return value.isNumber() && value.asInt() >= 0 ? static_cast<unsigned>(value.asInt()) : fallback;
}

// The options of arspand_core_create. A member of the wrong type is an error, not silently ignored.
bool readOptions(const char* json, ClientConfig& config, std::string& error)
{
    config.listenAddress = "localhost";                         // both loopbacks: hev-socks5-tunnel connects to ::1 or 127.0.0.1
    config.listenPort = 1080;
    if (!json || !*json)
        return true;

    JsonValue options;
    if (!JsonValue::parse(json, options, error))
        return false;
    if (!options.isObject()) {
        error = "options must be a JSON object";
        return false;
    }

    struct Member { const char* name; JsonValue::Type type; };
    static const Member members[] = {
        { "listenAddress", JsonValue::Type::String }, { "listenPort", JsonValue::Type::Number }, { "verbose", JsonValue::Type::Bool },
        { "tlsVerify", JsonValue::Type::Bool }, { "tlsCaFile", JsonValue::Type::String }, { "sniBypass", JsonValue::Type::Bool },
        { "keepAliveSeconds", JsonValue::Type::Number }, { "handshakeTimeoutSeconds", JsonValue::Type::Number },
        { "udpIdleSeconds", JsonValue::Type::Number }, { "udpIdleScreenOffSeconds", JsonValue::Type::Number },
        { "dnsPort", JsonValue::Type::Number } };
    for (const Member& member : members) {
        const JsonValue* value = options.find(member.name);
        if (value && value->type() != member.type) {
            error = std::string("option \"") + member.name + "\" has the wrong type";
            return false;
        }
    }

    if (options.has("listenAddress"))
        config.listenAddress = options["listenAddress"].asString();
    if (options.has("listenPort")) {
        const long long port = options["listenPort"].asInt();
        if (port < 1 || port > 65535) {
            error = "listenPort must be 1..65535";
            return false;
        }
        config.listenPort = static_cast<uint16_t>(port);
    }
    config.verbose = options["verbose"].asBool(config.verbose);
    config.tlsVerifyPeer = options["tlsVerify"].asBool(config.tlsVerifyPeer);
    config.tlsCaFile = options["tlsCaFile"].asString(config.tlsCaFile);
    config.sniTLSBypass = options["sniBypass"].asBool(config.sniTLSBypass);
    config.keepAliveSeconds = seconds(options["keepAliveSeconds"], config.keepAliveSeconds);
    config.handshakeTimeoutSeconds = seconds(options["handshakeTimeoutSeconds"], config.handshakeTimeoutSeconds);
    config.udpIdleSeconds = seconds(options["udpIdleSeconds"], config.udpIdleSeconds);
    config.udpIdleScreenOffSeconds = seconds(options["udpIdleScreenOffSeconds"], config.udpIdleScreenOffSeconds);
    if (options.has("dnsPort")) {                               // (for tests: real DNS servers listen on 53)
        const long long port = options["dnsPort"].asInt();
        if (port < 1 || port > 65535) {
            error = "dnsPort must be 1..65535";
            return false;
        }
        config.dnsPort = static_cast<uint16_t>(port);
    }
    return true;
}

} // namespace

extern "C" {

const char* arspand_core_version(void)
{
#ifdef ARSPAND_CORE_VERSION_STRING
    return ARSPAND_CORE_VERSION_STRING;
#else
    return "unknown";
#endif
}

int arspand_api_version(void)
{
    return ARSPAND_API_VERSION;
}

void arspand_free(void* pointer)
{
    std::free(pointer);
}

const char* arspand_last_error(void)
{
    return t_lastError.c_str();
}

void arspand_set_log_handler(void (*handler)(int level, const char* message))
{
    netrector::setLogHandler(handler);
}

// ---- ArsPandAuth

int arspand_auth_check_server(const char* server)
{
    std::string error;
    if (AuthClient::checkServer(text(server), error))
        return 1;
    t_lastError = error;
    return 0;
}

ArsPandAuth* arspand_auth_create(const char* server, const char* user, const char* password)
{
    std::string error;
    if (!AuthClient::checkServer(text(server), error)) {
        t_lastError = error;
        return nullptr;
    }
    try {
        return new ArsPandAuth(text(server), text(user), text(password));
    } catch (const std::bad_alloc&) {
        t_lastError = "out of memory";
        return nullptr;
    }
}

void arspand_auth_destroy(ArsPandAuth* auth)
{
    delete auth;
}

void arspand_auth_set_callback(ArsPandAuth* auth, ArsPandAuthCallback callback, void* context)
{
    if (!auth)
        return;
    if (!callback) {
        auth->client.setCallback(nullptr);
        return;
    }
    auth->client.setCallback([callback, context](const AuthResult& result) {       // (only the C function and its context are captured, never the handle)
        callback(context, static_cast<int>(result.status), result.httpStatus, result.dataChanged ? 1 : 0,
                 result.dataCleared ? 1 : 0, result.error.c_str());
    });
}

void arspand_auth_set_server(ArsPandAuth* auth, const char* server)
{
    if (auth)
        auth->client.setServer(text(server));
}

void arspand_auth_set_credentials(ArsPandAuth* auth, const char* user, const char* password)
{
    if (auth)
        auth->client.setCredentials(text(user), text(password));
}

void arspand_auth_set_seller(ArsPandAuth* auth, const char* seller)
{
    if (auth)
        auth->client.setSeller(text(seller));
}

void arspand_auth_set_client_info(ArsPandAuth* auth, const char* platform, const char* os_version, const char* app_version)
{
    if (auth)
        auth->client.setClientInfo(text(platform), text(os_version), text(app_version));
}

void arspand_auth_set_interval_seconds(ArsPandAuth* auth, unsigned seconds)
{
    if (auth)
        auth->client.setIntervalSeconds(seconds);
}

void arspand_auth_set_ca_file(ArsPandAuth* auth, const char* pem_file)
{
    if (auth)
        auth->client.setCaFile(text(pem_file));
}

void arspand_auth_set_verify_tls(ArsPandAuth* auth, int verify)
{
    if (auth)
        auth->client.setVerifyTls(verify != 0);
}

int arspand_auth_sync(ArsPandAuth* auth)
{
    if (!auth) {
        t_lastError = "no handle";
        return ARSPAND_NETWORK_ERROR;
    }
    const AuthResult result = auth->client.sync();
    t_lastError = result.error;
    return static_cast<int>(result.status);
}

void arspand_auth_start(ArsPandAuth* auth)
{
    if (auth)
        auth->client.start();
}

void arspand_auth_stop(ArsPandAuth* auth)
{
    if (auth)
        auth->client.stop();
}

int arspand_auth_request_now(ArsPandAuth* auth)
{
    return auth && auth->client.requestNow() ? 1 : 0;
}

char* arspand_auth_data_json(ArsPandAuth* auth)
{
    return auth ? duplicate(auth->client.dataJson()) : nullptr;
}

int arspand_auth_restore_data(ArsPandAuth* auth, const char* json)
{
    std::string error;
    if (auth && auth->client.restoreData(text(json), error))
        return 1;
    t_lastError = auth ? error : "no handle";
    return 0;
}

void arspand_auth_clear_data(ArsPandAuth* auth)
{
    if (auth)
        auth->client.clearData();
}

char* arspand_auth_last_answer(ArsPandAuth* auth)
{
    return auth ? duplicate(auth->client.lastJson()) : nullptr;
}

char* arspand_auth_notices_json(ArsPandAuth* auth)
{
    if (!auth)
        return nullptr;
    JsonValue list = JsonValue::array();
    for (const VpnNotice& notice : auth->client.noticesToShow()) {
        JsonValue item = JsonValue::object();
        item.set("id", notice.id).set("title", notice.title).set("body", notice.body).set("format", notice.format);
        item.set("direction", notice.direction).set("maxViews", notice.maxViews).set("endsAt", notice.endsAt);
        list.push(item);
    }
    return duplicate(list.dump());
}

void arspand_auth_mark_notices_shown(ArsPandAuth* auth, const long long* ids, int count)
{
    if (!auth || !ids || count <= 0)
        return;
    auth->client.markNoticesShown(std::vector<long long>(ids, ids + count));
}

int arspand_auth_sessions(ArsPandAuth* auth, unsigned limit, long long before, char** answer_json)
{
    if (answer_json)
        *answer_json = nullptr;
    if (!auth) {
        t_lastError = "no handle";
        return ARSPAND_NETWORK_ERROR;
    }
    const AuthResult result = auth->client.sessions(limit, before);
    t_lastError = result.error;
    if (answer_json && !result.json.empty())
        *answer_json = duplicate(result.json);
    return static_cast<int>(result.status);
}

int arspand_auth_change_password(ArsPandAuth* auth, const char* new_password, char** answer_json)
{
    if (answer_json)
        *answer_json = nullptr;
    if (!auth) {
        t_lastError = "no handle";
        return ARSPAND_NETWORK_ERROR;
    }
    const AuthResult result = auth->client.changePassword(text(new_password));
    t_lastError = result.error;
    if (answer_json && !result.json.empty())
        *answer_json = duplicate(result.json);
    return result.outcomeUnknown ? ARSPAND_PASSWORD_UNKNOWN : static_cast<int>(result.status);
}

// ---- ArsPandCore

// The tunnel to |server| of |data| (the options, the DNS server of the settings, the screen-aware tunnel count ...).
static ArsPandCore* createCore(const AuthClient& account, const VpnData& data, const VpnConfig* server, const std::string& missing, const char* options_json)
{
    if (!server) {
        t_lastError = missing;
        return nullptr;
    }

    ClientConfig base;
    std::string error;
    if (!readOptions(options_json, base, error)) {
        t_lastError = error;
        return nullptr;
    }
    ClientConfig config;
    if (!makeClientConfig(*server, data.settings, base, config, error)) {
        t_lastError = error;
        return nullptr;
    }
    // the tunnels log in to ArsPandServer with the account of the sync (a password changed later needs a new core)
    config.authUsername = account.username();
    config.authPassword = account.password();
    if (config.authUsername.empty() || config.authUsername.size() > 255 || config.authPassword.size() > 255) {
        t_lastError = "the user name must be 1..255 bytes and the password at most 255 bytes";
        return nullptr;
    }
    try {
        return new ArsPandCore(config);
    } catch (const std::bad_alloc&) {
        t_lastError = "out of memory";
        return nullptr;
    }
}

ArsPandCore* arspand_core_create(ArsPandAuth* auth, long long config_id, const char* options_json)
{
    if (!auth) {
        t_lastError = "no handle";
        return nullptr;
    }
    const VpnData data = auth->client.data();
    return createCore(auth->client, data, data.findConfig(config_id), "there is no server with id " + std::to_string(config_id), options_json);
}

ArsPandCore* arspand_core_create_named(ArsPandAuth* auth, const char* name, const char* options_json)
{
    if (!auth) {
        t_lastError = "no handle";
        return nullptr;
    }
    const VpnData data = auth->client.data();
    const VpnConfig* server = nullptr;
    for (const VpnConfig& config : data.configs) {
        if (config.name == text(name)) {
            server = &config;
            break;
        }
    }
    return createCore(auth->client, data, server, "there is no server named \"" + text(name) + "\"", options_json);
}

int arspand_core_run(ArsPandCore* core)
{
    return core ? core->application.run(false) : 1;     // no signal handlers inside an app process
}

void arspand_core_stop(ArsPandCore* core)
{
    if (core)
        core->application.requestStop();
}

int arspand_core_connected_tunnels(ArsPandCore* core)
{
    return core ? core->application.connectedTunnelCount() : 0;
}

unsigned arspand_core_server_disconnects(ArsPandCore* core)
{
    return core ? core->application.serverDisconnectCount() : 0;
}

unsigned arspand_core_auth_refused(ArsPandCore* core)
{
    return core ? core->application.authRefusedCount() : 0;
}

char* arspand_core_device_id(ArsPandCore* core)
{
    return core ? duplicate(core->application.deviceIdHex()) : nullptr;
}

unsigned long long arspand_core_uploaded_bytes(ArsPandCore* core)
{
    return core ? core->application.uploadedBytes() : 0;
}

int arspand_core_next_retry_ms(ArsPandCore* core)
{
    return core ? core->application.nextRetryMs() : -1;
}

unsigned long long arspand_core_downloaded_bytes(ArsPandCore* core)
{
    return core ? core->application.downloadedBytes() : 0;
}

unsigned arspand_core_session_number(ArsPandCore* core)
{
    return core ? core->application.sessionNumber() : 0;
}

unsigned long long arspand_core_session_uploaded_bytes(ArsPandCore* core)
{
    return core ? core->application.sessionUploadedBytes() : 0;
}

unsigned long long arspand_core_session_downloaded_bytes(ArsPandCore* core)
{
    return core ? core->application.sessionDownloadedBytes() : 0;
}

int arspand_core_udp_tunnel_up(ArsPandCore* core)
{
    return core ? core->application.udpTunnelUp() : 0;
}

void arspand_core_set_screen_off(ArsPandCore* core, int screen_off)
{
    if (core)
        core->application.setScreenOff(screen_off != 0);
}

void arspand_core_destroy(ArsPandCore* core)
{
    delete core;
}

} // extern "C"
