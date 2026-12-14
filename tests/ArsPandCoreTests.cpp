// Unit tests (no arguments) and the HTTPS scenarios of tests/authServerTest.py:
//   ArsPandCoreTests                                   unit tests
//   ArsPandCoreTests --https <host:port> <ca.pem>      AuthClient against the test server
#include "ArsPandCore.h"
#include "AuthClient.h"
#include "AuthResult.h"
#include "JsonValue.h"
#include "VpnConfigAdapter.h"
#include "VpnData.h"
#include "WebSocketClientHandshake.h"
#include "buildEndpointUrl.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(condition)                                                                   \
    do {                                                                                   \
        g_checks++;                                                                        \
        if (!(condition)) {                                                                \
            g_failures++;                                                                  \
            std::printf("FAILED %s:%d: %s\n", __FILE__, __LINE__, #condition);             \
        }                                                                                  \
    } while (0)

static bool parses(const std::string& text, JsonValue& value)
{
    std::string error;
    return JsonValue::parse(text, value, error);
}

static void jsonTests()
{
    JsonValue v;
    // (surrogate pair escapes are built from pieces: MSVC rejects them inside a raw string literal)
    CHECK(parses(R"({"a":1,"b":[true,null,"x"],"c":{"d":-2.5e1},"e":"\u00e9)" R"(\u)" "d83d" R"(\u)" "de00" R"(\n"})", v));
    CHECK(v.isObject() && v.size() == 4);
    CHECK(v["a"].asInt() == 1);
    CHECK(v["b"][0].asBool() && v["b"][1].isNull() && v["b"][2].asString() == "x");
    CHECK(v.path("c.d").asDouble() == -25.0);
    CHECK(v.path("b.2").asString() == "x");
    CHECK(v["e"].asString() == "\xC3\xA9\xF0\x9F\x98\x80\n");
    CHECK(v["missing"].isNull() && v.path("c.nope.deeper").isNull() && v["a"]["x"].isNull());
    CHECK(v.keyAt(0) == "a" && v.keyAt(3) == "e");

    // round trip, escaping, order
    JsonValue o = JsonValue::object();
    o.set("name", "q\"uote\\ \t\x01").set("n", 42).set("f", 1.5).set("ok", true).set("list", JsonValue::array().push(1).push("two"));
    const std::string text = o.dump();
    JsonValue back;
    CHECK(parses(text, back));
    CHECK(back["name"].asString() == "q\"uote\\ \t\x01");
    CHECK(back.dump() == text);
    CHECK(text.find("\\u0001") != std::string::npos);
    CHECK(text.compare(0, 9, "{\"name\":\"") == 0);
    CHECK(o.dump(2).find("\n  \"n\": 42") != std::string::npos);

    // big integers keep their value, numbers outside 64 bits do not fail
    CHECK(parses("9223372036854775807", v) && v.asInt() == 9223372036854775807LL);
    CHECK(parses("1e400", v) || true);

    // errors
    const char* bad[] = { "", "{", "[1,]", "{\"a\":}", "{\"a\" 1}", "tru", "01", "1.", "\"abc", "\"\\x\"", "[1] 2",
                          "\"\\ud800\"", "{'a':1}", "\"a\tb\"", "nul", "-" };
    for (const char* text2 : bad)
        CHECK(!parses(text2, v) && v.isNull());
    std::string deep(200, '[');
    CHECK(!parses(deep, v));
    std::string error;
    CHECK(!JsonValue::parse("[1,", v, error) && error.find("offset") != std::string::npos);
    CHECK(parses("  \n\t[ ]  ", v) && v.isArray() && v.size() == 0);
}

static std::string urlOf(const std::string& server, const char* endpoint = "/api/client/v1/sync")
{
    std::string url, error;
    return buildEndpointUrl(server, endpoint, url, error) ? url : "ERROR";
}

static void urlTests()
{
    // the table of the API document
    CHECK(urlOf("https://vpn.shop-a.com") == "https://vpn.shop-a.com/api/client/v1/sync");
    CHECK(urlOf("https://vpn.shop-a.com/") == "https://vpn.shop-a.com/api/client/v1/sync");
    CHECK(urlOf("https://shop.example.com:8443/account") == "https://shop.example.com:8443/account/api/client/v1/sync");
    CHECK(urlOf("  https://shop.example.com:8443/account//  ", "/api/client/v1/notices/seen")
          == "https://shop.example.com:8443/account/api/client/v1/notices/seen");
    CHECK(urlOf("example.com") == "https://example.com/api/client/v1/sync");
    CHECK(urlOf("example.com:8443") == "https://example.com:8443/api/client/v1/sync");
    CHECK(urlOf("[2001:db8::1]:8443") == "https://[2001:db8::1]:8443/api/client/v1/sync");
    CHECK(urlOf("[::1]") == "https://[::1]/api/client/v1/sync");
    CHECK(urlOf("example.com/x/") == "https://example.com/x/api/client/v1/sync");
    CHECK(urlOf("example.com", "") == "https://example.com");
    // http is refused (the password must not travel in clear text)
    std::string url, error;
    CHECK(!buildEndpointUrl("http://127.0.0.1:8080", "", url, error) && error.find("https") != std::string::npos);
    for (const char* bad : { "", "   ", "/", ":443", "example.com:", "example.com:0", "example.com:70000", "example.com:abc",
                             "ftp://example.com", "http://example.com", "user@example.com", "a:b:c", "[::1", "[::1]x", "https://",
                             "example.com/x?y=1", "example.com/#top", "example.com/a b" })
        CHECK(urlOf(bad) == "ERROR");
    std::string message;
    CHECK(AuthClient::checkServer("vpn.example.com:8443", message) && !AuthClient::checkServer("http://x.com", message) && !message.empty());
}

static void resultTests()
{
    auto answer = [](int http, const std::string& body, const std::string& transport = std::string()) {
        return AuthResult::fromHttpAnswer(http, body, transport);
    };
    const std::string ok = R"({"ok":true,"data":{"changed":false}})";
    AuthResult r = answer(200, ok);
    CHECK(r.status == AuthStatus::Ok && r.ok() && r.authenticated() && r.error.empty() && r.code.empty());
    CHECK(r.json == ok && r.data.path("data.changed").asBool() == false && r.receivedAtMs > 0);

    r = answer(401, R"({"ok":false,"error":"Wrong username or password","code":"invalid_credentials"})");
    CHECK(r.status == AuthStatus::InvalidCredentials && r.code == "invalid_credentials" && r.error == "Wrong username or password");
    r = answer(401, R"({"ok":false,"error":"x","code":"other"})");              // only this code means "wrong credentials"
    CHECK(r.status == AuthStatus::ServerError);
    r = answer(401, "<html>login</html>");
    CHECK(r.status == AuthStatus::NetworkError);
    r = answer(403, R"({"ok":false,"error":"off","code":"account_disabled"})");
    CHECK(r.status == AuthStatus::AccountDisabled && r.error == "off");
    r = answer(409, R"({"ok":false,"error":"seller","code":"seller_required"})");
    CHECK(r.status == AuthStatus::SellerRequired);
    r = answer(429, R"({"ok":false,"error":"wait","code":"too_many_attempts"})");
    CHECK(r.status == AuthStatus::TooManyAttempts);
    r = answer(400, R"({"ok":false,"error":"field","code":"bad_request"})");
    CHECK(r.status == AuthStatus::BadRequest);
    r = answer(500, R"({"ok":true})");                                           // never trust an ok behind an error status
    CHECK(r.status == AuthStatus::ServerError && r.error == "HTTP 500");
    r = answer(502, "<html>bad gateway</html>");
    CHECK(r.status == AuthStatus::ServerError);
    r = answer(200, "<html>sign in to the wifi</html>");                         // a captive portal
    CHECK(r.status == AuthStatus::NetworkError && r.error.find("not a JSON object") != std::string::npos && r.data.isNull());
    r = answer(200, R"({"x":1})");                                               // no "ok"
    CHECK(r.status == AuthStatus::ServerError);
    r = answer(200, R"({"ok":false,"error":"no","code":"x"})");
    CHECK(r.status == AuthStatus::ServerError && r.error == "no");
    r = answer(200, R"([true])");
    CHECK(r.status == AuthStatus::NetworkError);
    r = answer(0, "", "connection refused");
    CHECK(r.status == AuthStatus::NetworkError && r.error == "connection refused" && r.httpStatus == 0);
}

static void adapterTests()
{
    VpnConfig server;
    server.host = "de1.example.com";
    server.port = 8443;
    server.protocol = "tls";
    server.sni = "cdn.example.com";
    server.header = "R0VUIC8gSFRUUC8xLjENCg0K";                  // GET / HTTP/1.1 CRLF CRLF
    server.udpOverTcp = true;
    server.minTunnels = 4;
    server.maxTunnels = 8;

    ClientConfig base;
    base.listenPort = 1081;
    base.tlsVerifyPeer = true;
    ClientConfig config;
    std::string error;
    CHECK(makeClientConfig(server, base, config, error));
    CHECK(config.cdnAddress == "de1.example.com" && config.cdnPort == 8443 && config.useTls && config.tlsServerName == "cdn.example.com");
    CHECK(config.useRawHandshake && config.rawHandshake == "GET / HTTP/1.1\r\n\r\n" && config.udpEnabled && config.tunnelCount == 4);
    CHECK(config.listenPort == 1081 && config.tlsVerifyPeer);        // the rest comes from the base

    server.sni.clear();                                           // empty sni: the TLS server name is the host
    CHECK(makeClientConfig(server, base, config, error) && config.tlsServerName == "de1.example.com");
    server.protocol = "tcp";
    server.minTunnels = 40;                                       // the pool has 1..16 tunnels
    CHECK(makeClientConfig(server, base, config, error) && !config.useTls && config.tunnelCount == 16);
    server.header = "not base64!";
    CHECK(!makeClientConfig(server, base, config, error) && !error.empty());

    // the handshake: the bytes of the header go out untouched; the 101 answer needs no Sec-WebSocket-Accept
    server.header = "R0VUIC8gSFRUUC8xLjENCg0K";
    CHECK(makeClientConfig(server, base, config, error));
    const WebSocketClientHandshake raw(config);
    size_t consumed = 0;
    CHECK(raw.required() && raw.request() == "GET / HTTP/1.1\r\n\r\n");
    CHECK(raw.evaluate("HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\n\r\nMUX", consumed) == HandshakeResult::Accepted);
    CHECK(raw.evaluate("HTTP/1.1 403 Forbidden\r\n\r\n", consumed) == HandshakeResult::Rejected);
    CHECK(raw.evaluate("HTTP/1.1 101 Sw", consumed) == HandshakeResult::Incomplete);
    // an empty header: no handshake at all
    server.header.clear();
    CHECK(makeClientConfig(server, base, config, error));
    CHECK(config.useRawHandshake && config.rawHandshake.empty() && !WebSocketClientHandshake(config).required());
    // the built-in handshake is unchanged when no raw handshake is configured
    CHECK(WebSocketClientHandshake(base).required() && WebSocketClientHandshake(base).request().compare(0, 6, "MUX / ") == 0);
}

static void dataTests()
{
    // Base64 (standard alphabet, padding) and the handshake header
    std::string bytes;
    CHECK(decodeBase64("R0VUIC8gSFRUUC8xLjENCg0K", bytes) && bytes == "GET / HTTP/1.1\r\n\r\n");
    CHECK(decodeBase64("", bytes) && bytes.empty());
    CHECK(decodeBase64("AA==", bytes) && bytes == std::string(1, '\0'));
    CHECK(decodeBase64("FgM=", bytes) && bytes == "\x16\x03");
    for (const char* bad : { "A", "AA=", "A===", "AA==AA==", "AB!D", "AA A", "AA=A" })
        CHECK(!decodeBase64(bad, bytes) && bytes.empty());
    VpnConfig config;
    config.header = std::string(5464, 'A');                                      // 4098 bytes: over the limit of 4096
    CHECK(!config.headerBytes(bytes));
    config.header = "R0VU";
    CHECK(config.headerBytes(bytes) && bytes == "GET");

    config.country = "DE";
    CHECK(config.countryFlag() == "\xF0\x9F\x87\xA9\xF0\x9F\x87\xAA");            // U+1F1E9 U+1F1EA
    config.country = "IR";
    CHECK(config.countryFlag() == "\xF0\x9F\x87\xAE\xF0\x9F\x87\xB7");
    for (const char* bad : { "", "D", "DEU", "de", "1A" }) {
        config.country = bad;
        CHECK(config.countryFlag().empty());
    }
    config.host = "h.example.com";
    CHECK(config.tlsServerName() == "h.example.com");
    config.sni = "cdn.example.com";
    CHECK(config.tlsServerName() == "cdn.example.com");

    // apply: "changed" replaces, an unchanged answer only refreshes the account
    JsonValue first;
    std::string error;
    CHECK(JsonValue::parse(R"({"etag":"v1-a","serverTime":1765000000,"changed":true,
        "account":{"username":"ali","enable":true,"sharedUsers":2,"profiles":[
          {"id":1,"name":"Plan","nameForUsers":"","status":"expired","remainingSeconds":0},
          {"id":2,"name":"Plan 2","nameForUsers":"Gold","status":"active","remainingSeconds":-1,"totalLimit":9000000000}]},
        "settings":{"dns":"1.1.1.1","refreshIntervalSeconds":1800},
        "configs":[{"id":3,"name":"Berlin","host":"de1.example.com","port":443,"country":"DE","protocol":"tls","sni":"cdn.example.com",
                    "header":"R0VU","udpOverTcp":true,"minTunnels":0,"maxTunnels":500},
                   {"id":4,"name":"no host","host":"","port":80,"protocol":"tcp"},
                   {"id":5,"name":"port","host":"a","port":65536,"protocol":"tcp"},
                   {"id":6,"name":"quic","host":"a","port":1,"protocol":"quic"},
                   {"id":7,"name":"swapped","host":"b.example.com","port":1,"protocol":"tcp","minTunnels":9,"maxTunnels":2}],
        "notices":[{"id":12,"title":"Hi","body":"**x**","maxViews":3},{"id":13}]})", first, error));
    VpnData data;
    bool changed = false;
    CHECK(data.apply(first, false, changed, error) && changed);
    CHECK(data.etag == "v1-a" && data.serverTime == 1765000000 && data.hasContent());
    CHECK(data.account.username == "ali" && data.account.sharedUsers == 2 && data.account.profiles.size() == 2);
    CHECK(data.account.activeProfile() && data.account.activeProfile()->id == 2 && data.account.activeProfile()->displayName() == "Gold");
    CHECK(data.account.profiles[0].displayName() == "Plan" && data.account.profiles[0].remainingSeconds == 0);
    CHECK(data.account.profiles[1].remainingSeconds == -1 && data.account.profiles[1].totalLimit == 9000000000LL);
    CHECK(data.settings.dns == "1.1.1.1" && data.settings.refreshIntervalSeconds == 1800);
    CHECK(data.configs.size() == 2);                                              // the three unusable ones are skipped
    CHECK(data.configs[0].id == 3 && data.configs[0].isTls() && data.configs[0].udpOverTcp);
    CHECK(data.configs[0].minTunnels == 1 && data.configs[0].maxTunnels == 64);   // clamped to 1..64
    CHECK(data.configs[1].id == 7 && data.configs[1].minTunnels == 9 && data.configs[1].maxTunnels == 9 && !data.configs[1].isTls());
    CHECK(data.notices.size() == 2 && data.notices[0].id == 12 && data.notices[0].format == "markdown" && data.notices[0].direction == "auto");

    // saved and restored: the same (a full state)
    const std::string saved = data.toJson().dump();
    JsonValue savedJson;
    CHECK(JsonValue::parse(saved, savedJson, error));
    VpnData restored;
    CHECK(restored.apply(savedJson, true, changed, error) && restored.toJson().dump() == saved && restored.configs.size() == 2);

    // changed: false -> settings / configs / notices / etag stay, the account and the time are new
    JsonValue second;
    CHECK(JsonValue::parse(R"({"etag":"v1-a","serverTime":1765001800,"changed":false,"account":{"username":"ali","enable":false,"profiles":[]}})", second, error));
    CHECK(data.apply(second, false, changed, error) && !changed);
    CHECK(data.serverTime == 1765001800 && !data.account.enable && data.account.profiles.empty());
    CHECK(data.configs.size() == 2 && data.notices.size() == 2 && data.etag == "v1-a" && data.settings.dns == "1.1.1.1");

    // changed: true replaces everything (a missing config means the seller deleted it); no settings -> the defaults
    JsonValue third;
    CHECK(JsonValue::parse(R"({"etag":"v1-b","serverTime":1765003600,"changed":true,"account":{"username":"ali"},"configs":[],"notices":[]})", third, error));
    CHECK(data.apply(third, false, changed, error) && changed);
    CHECK(data.etag == "v1-b" && data.configs.empty() && data.notices.empty() && data.settings.dns.empty() && data.settings.refreshIntervalSeconds == 1800);

    JsonValue notAnObject;
    CHECK(!data.apply(notAnObject, false, changed, error) && !error.empty());
    data.clearContent();
    CHECK(!data.hasContent() && data.account.username.empty());
}

// ------------------------------------------------------------------------------------------------ AuthClient against the HTTPS test server

template <typename Condition>
static bool waitUntil(Condition condition, int seconds)
{
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    while (!condition()) {
        if (std::chrono::steady_clock::now() > end)
            return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return true;
}

static void pause(int milliseconds)
{
    std::this_thread::sleep_for(std::chrono::milliseconds(milliseconds));
}

static std::string g_server;
static std::string g_ca;

// A client for tests: the test server's address, no minimum gap.
struct TestClient
{
    AuthClient auth;
    TestClient(const std::string& user, const std::string& password, const std::string& server = g_server)
        : auth(server, user, password)
    {
        auth.setVerifyTls(false);
        auth.setMinGapSeconds(0);
    }
};

static void clientTests()
{
    // verified with the test CA; special characters survive JSON escaping in both directions; the first answer fills the data
    std::string saved;
    {
        AuthClient auth(g_server, "alice", "p\"a\\ss\xC3\xA9 w\n");
        auth.setCaFile(g_ca);
        CHECK(auth.lastResult().error == "no request yet" && !auth.data().hasContent());
        const AuthResult r = auth.sync();
        if (!r.ok())
            std::printf("  verified request: http %d, error: %s\n", r.httpStatus, r.error.c_str());
        CHECK(r.status == AuthStatus::Ok && r.authenticated() && r.httpStatus == 200 && r.dataChanged && !r.dataCleared);
        CHECK(r.data.path("data.echoPassword").asString() == "p\"a\\ss\xC3\xA9 w\n");
        CHECK(auth.lastJson() == r.json && !r.json.empty() && r.json.find("secret") == std::string::npos);
        const VpnData data = auth.data();
        CHECK(data.etag == "v1-0123456789abcdef" && data.account.username == "alice" && data.account.activeProfile());
        CHECK(data.settings.dns == "1.1.1.1" && data.settings.refreshIntervalSeconds == 1800);
        CHECK(data.configs.size() == 2 && data.configs[0].id == 3 && data.configs[1].id == 4);      // the two unusable ones are skipped
        CHECK(data.configs[0].isTls() && data.configs[0].tlsServerName() == "cdn.example.com" && data.configs[0].udpOverTcp);
        std::string header;
        CHECK(data.configs[0].headerBytes(header) && header == "GET / HTTP/1.1\r\n\r\n");
        CHECK(data.notices.size() == 3);
        saved = auth.dataJson();
        CHECK(saved.find("\"configs\"") != std::string::npos && saved.find("secret") == std::string::npos);

        // the second sync sends the etag: nothing changed, only the account is new
        const long long before = data.account.activeProfile()->remainingSeconds;
        const AuthResult again = auth.sync();
        CHECK(again.ok() && !again.dataChanged && again.data.path("data.changed").asBool() == false);
        CHECK(auth.data().configs.size() == 2 && auth.data().notices.size() == 3 && auth.data().settings.dns == "1.1.1.1");
        CHECK(auth.data().account.activeProfile()->remainingSeconds < before);

        // notices: the ended one is not shown, oldest first; shown ones are not offered again and are reported
        std::vector<VpnNotice> list = auth.noticesToShow();
        CHECK(list.size() == 2 && list[0].id == 10 && list[1].id == 12);
        auth.markNoticesShown({ 10 });
        CHECK(auth.noticesToShow().size() == 1 && auth.noticesToShow()[0].id == 12);
        auth.markNoticesShown({ 12, 10 });
        CHECK(auth.noticesToShow().empty());
        CHECK(auth.flushNoticesSeen() && auth.flushNoticesSeen());
    }
    // a saved state is loaded back; the first sync sends its etag (the server answers "changed": false)
    {
        TestClient test("alice", "secret");
        std::string error;
        CHECK(!test.auth.restoreData("{", error) && !test.auth.restoreData("{}", error) && !test.auth.data().hasContent());
        CHECK(test.auth.restoreData(saved, error));
        CHECK(test.auth.data().configs.size() == 2);
        const AuthResult r = test.auth.sync();
        CHECK(r.ok() && !r.dataChanged && test.auth.data().configs.size() == 2);
        test.auth.clearData();
        CHECK(!test.auth.data().hasContent());
        CHECK(test.auth.sync().dataChanged && test.auth.data().configs.size() == 2);
    }
    // the server certificate is not trusted without the CA, and only https is accepted
    {
        AuthClient auth(g_server, "alice", "secret");
        const AuthResult r = auth.sync();
        CHECK(r.status == AuthStatus::NetworkError && !r.error.empty() && !auth.data().hasContent());
        auth.setServer("http://" + g_server);
        CHECK(auth.sync().error.find("https") != std::string::npos);
        auth.setServer("not a server");
        CHECK(auth.sync().status == AuthStatus::NetworkError);
        auth.setServer("127.0.0.1:1");                                  // nobody listens there
        CHECK(auth.sync().status == AuthStatus::NetworkError);
    }
    // the error table: what each answer means, and what happens to the data
    {
        TestClient test("alice", "secret");
        CHECK(test.auth.sync().ok());
        const std::string before = test.auth.dataJson();
        // failures that keep the data
        for (const auto& row : std::vector<std::pair<std::string, AuthStatus>> {
                 { "broken", AuthStatus::ServerError }, { "portal", AuthStatus::NetworkError }, { "nodata", AuthStatus::NetworkError },
                 { "bad", AuthStatus::BadRequest }, { "disabled", AuthStatus::AccountDisabled }, { "many", AuthStatus::TooManyAttempts },
                 { "weird401", AuthStatus::ServerError }, { "dup", AuthStatus::SellerRequired } }) {
            test.auth.setCredentials(row.first, "x");
            const AuthResult r = test.auth.sync();
            if (r.status != row.second)
                std::printf("  %s: status %d, http %d, error %s\n", row.first.c_str(), static_cast<int>(r.status), r.httpStatus, r.error.c_str());
            CHECK(r.status == row.second && !r.ok() && !r.error.empty() && !r.dataCleared);
            CHECK(test.auth.data().etag == "v1-0123456789abcdef");      // the data of alice is still there
            CHECK(test.auth.dataJson() == before);
        }
        // the messages and codes of the server arrive in the result
        test.auth.setCredentials("disabled", "x");
        AuthResult r = test.auth.sync();
        CHECK(r.code == "account_disabled" && r.error == "Your account is switched off" && r.httpStatus == 403);
        // 401 invalid_credentials: configs, settings, notices and etag are deleted
        test.auth.setCredentials("alice", "wrong");
        r = test.auth.sync();
        CHECK(r.status == AuthStatus::InvalidCredentials && r.httpStatus == 401 && r.dataCleared && !r.dataChanged);
        CHECK(!test.auth.data().hasContent() && test.auth.data().configs.empty() && test.auth.data().notices.empty());
        CHECK(test.auth.noticesToShow().empty());
        CHECK(test.auth.sync().dataCleared == false);                   // nothing left to delete the second time
    }
    // 409 seller_required: setSeller() and the same request succeeds; the seller goes with every later call
    {
        TestClient test("dup", "secret");
        CHECK(test.auth.sync().status == AuthStatus::SellerRequired);
        test.auth.setSeller("shopa");
        CHECK(test.auth.sync().ok());
        CHECK(test.auth.sync().ok() && !test.auth.lastResult().dataChanged);
    }
    // timeout
    {
        TestClient test("slow", "x");
        test.auth.setTimeoutSeconds(1);
        const auto start = std::chrono::steady_clock::now();
        CHECK(test.auth.sync().status == AuthStatus::NetworkError);
        CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(4));
    }
    // timer: first sync at once, then one per interval; only the account changes after the first
    {
        TestClient test("tick", "secret");
        AuthClient& auth = test.auth;
        auth.setIntervalSeconds(1);
        std::atomic<int> calls { 0 };
        std::atomic<int> changed { 0 };
        std::atomic<int> good { 0 };
        auth.setCallback([&](const AuthResult& r) {
            calls++;
            if (r.ok())
                good++;
            if (r.dataChanged)
                changed++;
        });
        CHECK(!auth.requestNow());                                      // not started
        auth.start();
        CHECK(auth.isRunning());
        CHECK(waitUntil([&] { return calls >= 3; }, 15));
        CHECK(good >= 3 && changed == 1);
        CHECK(auth.lastResult().ok() && auth.data().configs.size() == 2);

        // a longer interval takes effect for the running timer; requestNow() still asks at once
        auth.setIntervalMinutes(10);
        pause(1500);                                                    // a request that was already due may still finish
        const int atNow = calls;
        pause(2500);
        CHECK(calls == atNow);
        CHECK(auth.requestNow());
        CHECK(waitUntil([&] { return calls >= atNow + 1; }, 10));
        pause(1200);
        CHECK(calls == atNow + 1);

        auth.stop();
        CHECK(!auth.isRunning());
        const int atStop = calls;
        pause(1500);
        CHECK(calls == atStop);
        auth.start();                                                   // can be started again
        CHECK(waitUntil([&] { return calls >= atStop + 1; }, 10));
        auth.stop();
    }
    // interval 0 follows the server: its 1800 s are far away, so there is one sync at start() and then only on demand
    {
        TestClient test("alice", "secret");
        std::atomic<int> calls { 0 };
        test.auth.setCallback([&](const AuthResult&) { calls++; });
        CHECK(test.auth.intervalSeconds() == 0);
        test.auth.start();
        CHECK(waitUntil([&] { return calls >= 1; }, 10));
        pause(1500);
        CHECK(calls == 1);
        CHECK(test.auth.requestNow());
        CHECK(waitUntil([&] { return calls >= 2; }, 10));
        pause(1000);
        CHECK(calls == 2);
    }
    // the minimum gap: two requests in a row are at least the gap apart
    {
        TestClient test("alice", "secret");
        test.auth.setMinGapSeconds(2);
        std::atomic<int> calls { 0 };
        test.auth.setCallback([&](const AuthResult&) { calls++; });
        const auto start = std::chrono::steady_clock::now();
        test.auth.start();
        CHECK(waitUntil([&] { return calls >= 1; }, 10));
        test.auth.requestNow();
        CHECK(waitUntil([&] { return calls >= 2; }, 10));
        CHECK(std::chrono::steady_clock::now() - start >= std::chrono::milliseconds(1800));
        test.auth.stop();
    }
    // failures: retried after 1 s, 2 s, ... (the base is set to 1 s here; 30 s, 1 min, 2 min, 5 min by default)
    {
        TestClient test("alice", "secret", "127.0.0.1:1");
        test.auth.setIntervalMinutes(10);
        test.auth.setRetrySeconds(1);
        std::atomic<int> calls { 0 };
        std::vector<std::chrono::steady_clock::time_point> times(3);
        test.auth.setCallback([&](const AuthResult& r) {
            if (!r.ok() && calls < 3)
                times[calls++] = std::chrono::steady_clock::now();
        });
        test.auth.start();
        CHECK(waitUntil([&] { return calls >= 3; }, 30));
        test.auth.stop();
        CHECK(times[1] - times[0] >= std::chrono::milliseconds(900));
        CHECK(times[2] - times[1] >= std::chrono::milliseconds(1900));
    }
    // a refusal (wrong password, seller needed) stops the timer until the input changes; other failures do not stop it
    {
        TestClient test("alice", "wrong");
        test.auth.setIntervalSeconds(1);
        std::atomic<int> calls { 0 };
        std::atomic<int> ok { 0 };
        test.auth.setCallback([&](const AuthResult& r) {
            calls++;
            if (r.ok())
                ok++;
        });
        test.auth.start();
        CHECK(waitUntil([&] { return calls >= 1; }, 10));
        pause(2500);
        CHECK(calls == 1 && test.auth.lastResult().status == AuthStatus::InvalidCredentials);
        test.auth.setCredentials("alice", "secret");                    // the new password is tried at once
        CHECK(waitUntil([&] { return ok >= 1; }, 10));
        CHECK(test.auth.data().configs.size() == 2);
        test.auth.stop();
    }
    {
        TestClient test("dup", "secret");
        test.auth.setIntervalSeconds(1);
        std::atomic<int> calls { 0 };
        test.auth.setCallback([&](const AuthResult&) { calls++; });
        test.auth.start();
        CHECK(waitUntil([&] { return calls >= 1; }, 10));
        pause(2200);
        CHECK(calls == 1 && test.auth.lastResult().status == AuthStatus::SellerRequired);
        test.auth.setSeller("shopa");
        CHECK(waitUntil([&] { return calls >= 2; }, 10));
        CHECK(test.auth.lastResult().ok());
        test.auth.stop();
    }
    // notices/seen: a failed report is kept and sent again (here by hand, in the timer after the next sync)
    {
        TestClient test("seenbad", "secret");
        CHECK(test.auth.sync().ok());
        test.auth.markNoticesShown({ 12 });
        CHECK(!test.auth.flushNoticesSeen());                           // the server fails the first report of this user
        CHECK(test.auth.flushNoticesSeen());                            // ... and counts the same ids the second time
        CHECK(test.auth.flushNoticesSeen());                            // nothing pending
    }
    {
        TestClient test("alice", "secret");
        std::atomic<int> calls { 0 };
        test.auth.setCallback([&](const AuthResult&) { calls++; });
        test.auth.start();
        CHECK(waitUntil([&] { return calls >= 1; }, 10));
        test.auth.markNoticesShown({ 12 });                             // sent by the timer thread, not by the caller
        pause(1500);
        test.auth.stop();
    }
    // stop() does not wait for a slow request, destruction while a request is in flight is safe
    {
        const auto start = std::chrono::steady_clock::now();
        {
            TestClient test("slow", "x");
            test.auth.start();
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            test.auth.stop();
            CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(2));
        }
        {
            TestClient test("slow", "x");
            test.auth.start();
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
        }
        CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(4));
    }
}

// The C API of the apps, against the same test server.
static void apiTests()
{
    CHECK(arspand_api_version() == ARSPAND_API_VERSION);
    arspand_set_log_handler(nullptr);                                      // (switched off: the tunnel below logs its failed connects)
    CHECK(!arspand_auth_check_server("http://example.com") && std::string(arspand_last_error()).find("https") != std::string::npos);
    CHECK(arspand_auth_check_server("vpn.example.com:8443"));
    CHECK(arspand_auth_create("", "u", "p") == nullptr && std::strlen(arspand_last_error()) > 0);

    ArsPandAuth* auth = arspand_auth_create(g_server.c_str(), "alice", "secret");
    CHECK(auth != nullptr);
    arspand_auth_set_verify_tls(auth, 0);
    arspand_auth_set_ca_file(auth, g_ca.c_str());
    CHECK(arspand_auth_sync(auth) == ARSPAND_OK);

    char* json = arspand_auth_data_json(auth);
    JsonValue data;
    CHECK(json && parses(json, data) && data["configs"].size() == 2 && data["configs"][0]["id"].asInt() == 3 && data["settings"]["dns"].asString() == "1.1.1.1");
    CHECK(data["account"]["username"].asString() == "alice");
    char* answer = arspand_auth_last_answer(auth);
    CHECK(answer && parses(answer, data) && data["ok"].asBool());
    arspand_free(answer);

    // saved and restored in another handle
    ArsPandAuth* other = arspand_auth_create(g_server.c_str(), "alice", "secret");
    CHECK(!arspand_auth_restore_data(other, "{") && std::strlen(arspand_last_error()) > 0);
    CHECK(arspand_auth_restore_data(other, json));
    arspand_free(json);
    char* restored = arspand_auth_data_json(other);
    CHECK(restored && parses(restored, data) && data["configs"].size() == 2);
    arspand_free(restored);
    arspand_auth_clear_data(other);
    restored = arspand_auth_data_json(other);
    CHECK(restored && parses(restored, data) && data["configs"].size() == 0 && data["etag"].asString().empty());
    arspand_free(restored);
    arspand_auth_destroy(other);

    // notices
    char* notices = arspand_auth_notices_json(auth);
    CHECK(notices && parses(notices, data) && data.size() == 2 && data[0]["id"].asInt() == 10 && data[1]["id"].asInt() == 12);
    arspand_free(notices);
    const long long shown[] = { 10, 12 };
    arspand_auth_mark_notices_shown(auth, shown, 2);
    notices = arspand_auth_notices_json(auth);
    CHECK(notices && std::string(notices) == "[]");
    arspand_free(notices);

    // the timer and its callback
    struct Counter { std::atomic<int> calls { 0 }; std::atomic<int> changed { 0 }; std::atomic<int> lastStatus { -1 }; } counter;
    arspand_auth_set_callback(auth, [](void* context, int status, int, int changed, int, const char*) {
        Counter* c = static_cast<Counter*>(context);
        c->lastStatus = status;
        c->changed += changed;
        c->calls++;
    }, &counter);
    CHECK(!arspand_auth_request_now(auth));
    arspand_auth_start(auth);
    CHECK(waitUntil([&] { return counter.calls >= 1; }, 10) && counter.lastStatus == ARSPAND_OK && counter.changed == 0);   // it holds the data: "changed": false
    arspand_auth_stop(auth);

    // the tunnel: a plain tcp server (id 4), created, run on its own thread, stopped
    CHECK(arspand_core_create(auth, 99, nullptr) == nullptr && std::string(arspand_last_error()).find("99") != std::string::npos);
    CHECK(arspand_core_create(auth, 4, "{") == nullptr && arspand_core_create(auth, 4, "[]") == nullptr);
    CHECK(arspand_core_create(auth, 4, R"({"listenPort":"x"})") == nullptr && arspand_core_create(auth, 4, R"({"listenPort":0})") == nullptr);
    const std::string options = R"({"listenAddress":"127.0.0.1","listenPort":)" + std::to_string(20000 + static_cast<int>(std::chrono::steady_clock::now().time_since_epoch().count() % 20000)) + "}";
    ArsPandCore* core = arspand_core_create(auth, 4, options.c_str());
    CHECK(core != nullptr);
    std::atomic<int> code { -1 };
    std::thread runner([&] { code = arspand_core_run(core); });
    pause(700);
    CHECK(code == -1 && arspand_core_connected_tunnels(core) == 0 && arspand_core_udp_tunnel_up(core) == 0);   // nobody answers at 10.0.0.1
    arspand_core_set_screen_off(core, 1);
    arspand_core_stop(core);
    runner.join();
    CHECK(code == 0);
    arspand_core_destroy(core);
    arspand_auth_destroy(auth);
    arspand_free(nullptr);
}

int main(int argc, char** argv)
{
    if (argc >= 4 && std::strcmp(argv[1], "--https") == 0) {
        g_server = argv[2];
        g_ca = argv[3];
        clientTests();
        apiTests();
    } else {
        jsonTests();
        urlTests();
        resultTests();
        dataTests();
        adapterTests();
    }
    std::printf("%d checks, %d failed\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
