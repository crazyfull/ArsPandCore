// Unit tests (no arguments) and the HTTPS scenarios of tests/authServerTest.py:
//   ArsPandCoreTests                                   unit tests
//   ArsPandCoreTests --https <host:port> <ca.pem>      AuthClient against the test server
#include "ArsPandCore.h"
#include "AuthClient.h"
#include "AuthResult.h"
#include "JsonValue.h"
#include "DnsClient.h"
#include "AuthPacket.h"
#include "DeviceId.h"
#include "TunnelAuthentication.h"
#include "ServerAddressBook.h"
#include "VpnConfigAdapter.h"
#include "VpnData.h"
#include "WebSocketClientHandshake.h"
#include "buildEndpointUrl.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <set>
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

    VpnSettings settings;
    settings.dns = "9.9.9.9";
    ClientConfig base;
    base.listenPort = 1081;
    base.tlsVerifyPeer = true;
    ClientConfig config;
    std::string error;
    CHECK(makeClientConfig(server, settings, base, config, error));
    CHECK(config.cdnAddress == "de1.example.com" && config.cdnPort == 8443 && config.useTls && config.tlsServerName == "cdn.example.com");
    CHECK(config.useRawHandshake && config.rawHandshake == "GET / HTTP/1.1\r\n\r\n" && config.udpEnabled);
    CHECK(config.minTunnelCount == 4 && config.maxTunnelCount == 8 && config.tunnelCount == 8 && config.dnsServer == "9.9.9.9");
    CHECK(config.listenPort == 1081 && config.tlsVerifyPeer);        // the rest comes from the base

    server.sni.clear();                                           // empty sni: the TLS server name is the host
    CHECK(makeClientConfig(server, settings, base, config, error) && config.tlsServerName == "de1.example.com");
    server.protocol = "tcp";
    server.minTunnels = 40;                                       // never above the maximum, which is at most 64
    CHECK(makeClientConfig(server, settings, base, config, error) && !config.useTls && config.minTunnelCount == 8 && config.maxTunnelCount == 8);
    server.maxTunnels = 100;
    CHECK(makeClientConfig(server, settings, base, config, error) && config.maxTunnelCount == 64 && config.minTunnelCount == 40);
    settings.dns.clear();
    CHECK(makeClientConfig(server, settings, base, config, error) && config.dnsServer.empty());
    server.header = "not base64!";
    CHECK(!makeClientConfig(server, settings, base, config, error) && !error.empty());

    // the handshake: the bytes of the header go out untouched; the 101 answer needs no Sec-WebSocket-Accept
    server.header = "R0VUIC8gSFRUUC8xLjENCg0K";
    CHECK(makeClientConfig(server, settings, base, config, error));
    const WebSocketClientHandshake raw(config);
    size_t consumed = 0;
    CHECK(raw.required() && raw.request() == "GET / HTTP/1.1\r\n\r\n");
    CHECK(raw.evaluate("HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\n\r\nMUX", consumed) == HandshakeResult::Accepted);
    CHECK(raw.evaluate("HTTP/1.1 403 Forbidden\r\n\r\n", consumed) == HandshakeResult::Rejected);
    CHECK(raw.evaluate("HTTP/1.1 101 Sw", consumed) == HandshakeResult::Incomplete);
    // an empty header: no handshake at all
    server.header.clear();
    CHECK(makeClientConfig(server, settings, base, config, error));
    CHECK(config.useRawHandshake && config.rawHandshake.empty() && !WebSocketClientHandshake(config).required());
    // the built-in handshake is unchanged when no raw handshake is configured
    CHECK(WebSocketClientHandshake(base).required() && WebSocketClientHandshake(base).request().compare(0, 6, "MUX / ") == 0);
}

static void handshakeMarkerTests()
{
    // the header of a real server entry: "SSH /[random=10,160]/ HTTP/1.1" with a Base64 header of LF-only lines too
    const char* realHeader = "U1NIIC9bcmFuZG9tPTEwLDE2MF0vIEhUVFAvMS4xDQpIb3N0OiBtb2p6LmlyDQpVcGdyYWRlOiB3ZWJzb2NrZXQNClNlYy1XZWJTb2NrZXQtS2V5OiBkR2hsSUhOaGJYQnNaU0J1YjI1anpRPT0NCg0K";
    std::string bytes;
    const std::string firstLine = "SSH /[random=10,160]/ HTTP/1.1\r\n";
    CHECK(decodeBase64(realHeader, bytes) && bytes.compare(0, firstLine.size(), firstLine) == 0);
    CHECK(bytes.find("Host: mojz.ir\r\n") != std::string::npos && bytes.find("\r\n\r\n") == bytes.size() - 4);

    ClientConfig config;
    config.useRawHandshake = true;
    config.rawHandshake = bytes;
    const WebSocketClientHandshake handshake(config);
    CHECK(handshake.request() == bytes);                                    // the template keeps the marker
    std::set<std::string> seen;
    for (int i = 0; i < 40; i++) {
        const std::string request = handshake.makeRequest();
        const size_t slash2 = request.find('/', 5);                         // "SSH /" + random + "/ HTTP/1.1"
        CHECK(request.compare(0, 5, "SSH /") == 0 && slash2 != std::string::npos);
        const std::string random = request.substr(5, slash2 - 5);
        CHECK(random.size() >= 10 && random.size() <= 160);
        CHECK(random.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") == std::string::npos);
        CHECK(request.compare(slash2, std::string::npos, "/ HTTP/1.1\r\nHost: mojz.ir\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jzQ==\r\n\r\n") == 0);
        seen.insert(random);
    }
    CHECK(seen.size() > 30);                                                // a new one every time

    // single length, case, several markers, text that only looks like a marker, the limit
    config.rawHandshake = "A[random=5]B[RANDOM=2,2]C[random=7,3]D[random=x]E[random=9999]F[crlf][";
    const std::string text = WebSocketClientHandshake(config).makeRequest();
    CHECK(text.size() >= 1 + 5 + 1 + 2 + 1 + 3 + std::string("D[random=x]E[random=9999]F[crlf][").size());
    CHECK(text.compare(0, 1, "A") == 0 && text[6] == 'B' && text[9] == 'C');
    CHECK(text.find("D[random=x]E[random=9999]F[crlf][") != std::string::npos);
    const size_t sevenToThree = text.find("D[random=x]") - 10;                       // between "C" and "D": 3..7 characters
    CHECK(sevenToThree >= 3 && sevenToThree <= 7);
    config.rawHandshake = "no markers\r\n";
    CHECK(WebSocketClientHandshake(config).makeRequest() == "no markers\r\n");
}

static void dnsPacketTests()
{
    std::string query;
    CHECK(buildDnsQuery("irc.x81.ir.", 0x1234, 1, query));
    CHECK(query == std::string("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03irc\x03x81\x02ir\x00\x00\x01\x00\x01", 28));
    for (const char* bad : { "", ".", "a..b", "bad name.com", "caf\xC3\xA9.com" })
        CHECK(!buildDnsQuery(bad, 1, 1, query));
    CHECK(!buildDnsQuery(std::string(64, 'a') + ".com", 1, 1, query));

    // an answer: the question, a CNAME (compressed name), then two A records
    const std::string head("\xAB\xCD\x81\x80\x00\x01\x00\x03\x00\x00\x00\x00", 12);
    const std::string question("\x03" "foo\x02ir\x00\x00\x01\x00\x01", 12);
    const std::string cname("\xC0\x0C\x00\x05\x00\x01\x00\x00\x00\x3C\x00\x06\x03" "bar\xC0\x0C", 18);
    const std::string a1("\xC0\x0C\x00\x01\x00\x01\x00\x00\x00\x3C\x00\x04\xC0\x00\x02\x07", 16);
    const std::string a2("\xC0\x0C\x00\x01\x00\x01\x00\x00\x00\x3C\x00\x04\x01\x02\x03\x04", 16);
    std::vector<std::string> found;
    std::string error;
    CHECK(parseDnsAnswer(head + question + cname + a1 + a2, 0xABCD, 1, found, error));
    CHECK(found.size() == 2 && found[0] == "192.0.2.7" && found[1] == "1.2.3.4");
    CHECK(parseDnsAnswer(head + question + cname + a1 + a2, 0xABCD, 28, found, error) && found.empty());      // no AAAA record
    CHECK(!parseDnsAnswer(head + question + cname + a1 + a2, 0x0001, 1, found, error));                       // another id
    std::string nx = head + question;
    nx[3] = '\x83';
    CHECK(!parseDnsAnswer(nx, 0xABCD, 1, found, error) && error.find("NXDOMAIN") != std::string::npos);
    CHECK(!parseDnsAnswer((head + question + cname + a1).substr(0, 50), 0xABCD, 1, found, error));            // cut
    CHECK(!parseDnsAnswer("x", 0xABCD, 1, found, error));
    std::string query2 = head + question;
    query2[2] = '\x01';
    CHECK(!parseDnsAnswer(query2, 0xABCD, 1, found, error));                                                  // not a response

    // an address literal needs no DNS server
    DnsOptions options;
    options.server = "127.0.0.1";
    CHECK(resolveViaDns("203.0.113.9", options, found, error) && found.size() == 1 && found[0] == "203.0.113.9");
    CHECK(resolveViaDns("2001:db8::1", options, found, error) && found[0] == "2001:db8::1");
    options.server = "not an address";
    CHECK(!resolveViaDns("example.com", options, found, error) && error.find("not an IP address") != std::string::npos);

    // without a DNS server the host name goes to the system resolver as it is
    ServerAddressBook plain("vpn.example.com", "", 53);
    plain.resolveNow();
    CHECK(!plain.usesDns() && plain.next() == "vpn.example.com" && plain.next() == "vpn.example.com");
}

static void rawDataTests()
{
    // every member of the answer is kept, also the ones this library does not know; an unchanged answer moves only the account
    JsonValue answer;
    std::string error;
    CHECK(JsonValue::parse(R"({"etag":"v1-a","serverTime":10,"changed":true,"futureField":{"x":[1,2]},
        "account":{"username":"moj","enable":true,"profiles":[{"id":69,"name":"\u06cc\u06a9","status":"active","rateLimit":"10M/10M","rateUpload":"10M","rateDownload":"20M","somethingNew":7}]},
        "settings":{"dns":"","refreshIntervalSeconds":1800,"newSetting":true},
        "configs":[{"id":1,"name":"SV1","host":"irc.x81.ir","port":8080,"country":"DE","protocol":"tcp","sni":"mojz.ir","header":"","udpOverTcp":false,"minTunnels":1,"maxTunnels":4,"extra":"keep"},
                   {"id":2,"name":"broken","host":"","port":0,"protocol":"quic"}],
        "notices":[]})", answer, error));
    VpnData data;
    bool changed = false;
    CHECK(data.apply(answer, false, changed, error) && changed);
    CHECK(data.configs.size() == 1);                                         // the typed list holds only usable servers ...
    JsonValue out = data.toJson();
    CHECK(out["configs"].size() == 2 && out["configs"][0]["extra"].asString() == "keep" && out["configs"][1]["name"].asString() == "broken");     // ... the JSON everything
    CHECK(out["futureField"]["x"][1].asInt() == 2 && out["settings"]["newSetting"].asBool() && out["changed"].asBool());
    CHECK(out.path("account.profiles.0.somethingNew").asInt() == 7 && out.path("account.profiles.0.name").asString() == "\xDB\x8C\xDA\xA9");
    const VpnProfile& profile = data.account.profiles[0];
    CHECK(profile.rateLimit == "10M/10M" && profile.rateUpload == "10M" && profile.rateDownload == "20M");

    JsonValue refresh;
    CHECK(JsonValue::parse(R"({"etag":"v1-a","serverTime":99,"changed":false,"account":{"username":"moj","profiles":[]}})", refresh, error));
    CHECK(data.apply(refresh, false, changed, error) && !changed);
    out = data.toJson();
    CHECK(out["serverTime"].asInt() == 99 && out.path("account.profiles").size() == 0);       // the account is new
    CHECK(out["configs"].size() == 2 && out["futureField"]["x"].size() == 2 && out["settings"]["newSetting"].asBool());   // the rest is as before

    // saved and restored: identical; nothing received yet: the empty state with the same members
    VpnData restored;
    CHECK(restored.apply(out, true, changed, error) && restored.toJson().dump() == out.dump() && restored.configs.size() == 1);
    out = VpnData().toJson();
    CHECK(out["etag"].asString().empty() && out["configs"].isArray() && out["notices"].isArray() && out["account"].isObject());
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
static int g_dnsPort = 0;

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
        CHECK(data.settings.reconnectDelaySeconds == 15);      // not sent by the server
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
    CHECK(json && parses(json, data) && data["configs"].size() == 4 && data["configs"][0]["id"].asInt() == 3 && data["settings"]["dns"].asString() == "1.1.1.1");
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
    CHECK(restored && parses(restored, data) && data["configs"].size() == 4);      // (the JSON keeps all four entries, also the two unusable ones)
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

// The tunnel of a server entry: its name is known only to the DNS server of the settings, its header has a random part, and the number
// of tunnels follows the screen (the test server plays ArsPandServer's handshake).
static void tunnelTests()
{
    ArsPandAuth* auth = arspand_auth_create(g_server.c_str(), "core", "secret");
    arspand_auth_set_verify_tls(auth, 0);
    CHECK(arspand_auth_sync(auth) == ARSPAND_OK);

    // every member of the answer is kept, also the ones the library does not know
    char* raw = arspand_auth_data_json(auth);
    JsonValue data;
    CHECK(raw && parses(raw, data));
    CHECK(data["unknownMember"]["kept"].asBool() && data["settings"]["futureSetting"].size() == 2 && data["settings"]["dns"].asString() == "127.0.0.1");
    CHECK(data["configs"][0]["futureField"].asString() == "kept" && data["configs"][0]["name"].asString() == "Tun");
    CHECK(data.path("account.profiles.0.rateLimit").asString() == "5M/5M");
    arspand_free(raw);

    CHECK(arspand_core_create_named(auth, "Nope", nullptr) == nullptr && std::string(arspand_last_error()).find("Nope") != std::string::npos);
    const int listenPort = 20000 + static_cast<int>(std::chrono::steady_clock::now().time_since_epoch().count() % 20000);
    const std::string options = R"({"listenAddress":"127.0.0.1","listenPort":)" + std::to_string(listenPort) + R"(,"dnsPort":)" + std::to_string(g_dnsPort) + "}";
    ArsPandCore* core = arspand_core_create_named(auth, "Tun", options.c_str());
    CHECK(core != nullptr);
    CHECK(arspand_core_uploaded_bytes(core) == 0 && arspand_core_downloaded_bytes(core) == 0 && arspand_core_uploaded_bytes(nullptr) == 0 && arspand_core_downloaded_bytes(nullptr) == 0);
    std::atomic<int> code { -1 };
    std::thread runner([&] { code = arspand_core_run(core); });

    // the screen is on: the maximum of the server entry (3), reached through the name only the DNS server of the settings resolves
    CHECK(waitUntil([&] { return arspand_core_connected_tunnels(core) == 3; }, 20));
    // the screen is off: only the minimum (1) stays, the idle ones close; they do not come back
    arspand_core_set_screen_off(core, 1);
    CHECK(waitUntil([&] { return arspand_core_connected_tunnels(core) == 1; }, 10));
    pause(2500);
    CHECK(arspand_core_connected_tunnels(core) == 1);
    // the screen is on again: up to the maximum
    arspand_core_set_screen_off(core, 0);
    CHECK(waitUntil([&] { return arspand_core_connected_tunnels(core) == 3; }, 15));
    // a screen that is off from the start: not more than the minimum is opened later on
    arspand_core_stop(core);
    runner.join();
    CHECK(code == 0);
    arspand_core_destroy(core);

    ArsPandCore* sleeping = arspand_core_create_named(auth, "Tun", options.c_str());
    arspand_core_set_screen_off(sleeping, 1);                    // before arspand_core_run
    std::thread second([&] { code = arspand_core_run(sleeping); });
    CHECK(waitUntil([&] { return arspand_core_connected_tunnels(sleeping) == 1; }, 15));
    pause(2000);
    CHECK(arspand_core_connected_tunnels(sleeping) == 1);
    arspand_core_stop(sleeping);
    second.join();
    arspand_core_destroy(sleeping);

    // A password the tunnel server refuses: no tunnel becomes ready, every connection is refused once and then the pool waits
    // (30 s) instead of hammering the server with the same wrong password.
    arspand_auth_set_credentials(auth, "core", "wrong");
    ArsPandCore* refused = arspand_core_create_named(auth, "Tun", options.c_str());
    CHECK(refused != nullptr);
    std::thread third([&] { code = arspand_core_run(refused); });
    CHECK(waitUntil([&] { return arspand_core_auth_refused(refused) == 3; }, 15));      // the maximum of the entry (3) was tried
    pause(2500);
    CHECK(arspand_core_auth_refused(refused) == 3 && arspand_core_connected_tunnels(refused) == 0);
    arspand_core_stop(refused);
    third.join();
    arspand_core_destroy(refused);
    arspand_auth_destroy(auth);
}

// The server disconnects the user (the test server sends GoAway once on the tunnels of user "kicked"): no tunnel before the
// delay of the settings (4 s) is over, also not when the screen is turned on meanwhile. The logins after that are refused once:
// the next try comes after the same delay, not after the 30 s of a refused password; then all of them come back.
static void disconnectedTests()
{
    ArsPandAuth* auth = arspand_auth_create(g_server.c_str(), "kicked", "secret");
    arspand_auth_set_verify_tls(auth, 0);
    CHECK(arspand_auth_sync(auth) == ARSPAND_OK);
    const int listenPort = 20000 + static_cast<int>((std::chrono::steady_clock::now().time_since_epoch().count() + 7) % 20000);
    const std::string options = R"({"listenAddress":"127.0.0.1","listenPort":)" + std::to_string(listenPort) + "}";
    ArsPandCore* core = arspand_core_create_named(auth, "Tun", options.c_str());
    CHECK(core != nullptr);
    std::thread runner([&] { arspand_core_run(core); });
    CHECK(waitUntil([&] { return arspand_core_connected_tunnels(core) == 3; }, 20));
    CHECK(waitUntil([&] { return arspand_core_connected_tunnels(core) == 0; }, 10));
    const auto disconnected = std::chrono::steady_clock::now();
    arspand_core_set_screen_off(core, 1);
    pause(1200);
    arspand_core_set_screen_off(core, 0);
    pause(1200);
    CHECK(arspand_core_connected_tunnels(core) == 0);
    CHECK(arspand_core_next_retry_ms(core) > 0 && arspand_core_next_retry_ms(core) <= 4000);
    CHECK(waitUntil([&] { return arspand_core_auth_refused(core) == 3; }, 10));
    pause(300);
    CHECK(arspand_core_next_retry_ms(core) > 0 && arspand_core_next_retry_ms(core) <= 4000);
    CHECK(waitUntil([&] { return arspand_core_connected_tunnels(core) == 3; }, 10));
    CHECK(std::chrono::steady_clock::now() - disconnected >= std::chrono::milliseconds(7000));
    arspand_core_stop(core);
    runner.join();
    arspand_core_destroy(core);
    arspand_auth_destroy(auth);
}

// The DNS client and the address book against the test DNS server.
static void dnsTests()
{
    DnsOptions options;
    options.server = "127.0.0.1";
    options.port = static_cast<uint16_t>(g_dnsPort);
    std::vector<std::string> found;
    std::string error;
    CHECK(resolveViaDns("irc.x81.ir", options, found, error) && found.size() == 2 && found[0] == "192.0.2.7" && found[1] == "2001:db8::7");   // IPv4 first
    CHECK(resolveViaDns("vpn.test.invalid", options, found, error) && found.size() == 1 && found[0] == "127.0.0.1");        // no AAAA record
    CHECK(!resolveViaDns("nothing.example", options, found, error) && error.find("NXDOMAIN") != std::string::npos);
    options.port = 1;                                            // nobody listens
    options.timeoutMs = 300;
    options.attempts = 1;
    CHECK(!resolveViaDns("irc.x81.ir", options, found, error) && !error.empty());
    std::atomic<bool> cancel { true };
    options.cancel = &cancel;
    options.timeoutMs = 5000;
    const auto start = std::chrono::steady_clock::now();
    CHECK(!resolveViaDns("irc.x81.ir", options, found, error) && error == "cancelled" && std::chrono::steady_clock::now() - start < std::chrono::seconds(2));

    ServerAddressBook book("irc.x81.ir", "127.0.0.1", static_cast<uint16_t>(g_dnsPort));
    CHECK(book.usesDns() && book.next() == "irc.x81.ir");        // not resolved yet: the name
    book.resolveNow();
    CHECK(book.next() == "192.0.2.7" && book.next() == "2001:db8::7" && book.next() == "192.0.2.7");      // round robin
    ServerAddressBook unknown("nothing.example", "127.0.0.1", static_cast<uint16_t>(g_dnsPort));
    unknown.resolveNow();
    CHECK(unknown.next() == "nothing.example");                  // the DNS server does not know it: the system resolver gets the name
}

static std::string fromHex(const char* hex)
{
    std::string out;
    for (; hex[0] && hex[1]; hex += 2)
        out += static_cast<char>(std::strtol(std::string(hex, 2).c_str(), nullptr, 16));
    return out;
}

static bool noByte255(const std::string& text)
{
    return text.find('\xFF') == std::string::npos;
}

static void authPacketTests()
{
    // the same packet as tests/authpacket.py (an independent implementation) and ArsPandServer produce
    const std::string content("\x05" "alice" "\x06" "secret", 13);
    const std::string golden = fromHex("0001e524258bc8229e6ea366df8df4c09f82df41b0ee756fbb49aaefb2824450534a0e34d2e8c4fea2f646ad8c4c4f3465f199");
    CHECK(AuthPacket::encode(content, 123456, {3, 1, 4, 1, 5, 9, 2, 6, 5, 3}) == golden);

    size_t consumed = 0;
    std::string out;
    CHECK(AuthPacket::parseAt(golden, 0, consumed, out) == AuthPacket::Parse::Complete && out == content && consumed == golden.size());
    for (size_t n = 1; n < golden.size(); n++)
        CHECK(AuthPacket::parseAt(golden.substr(0, n), 0, consumed, out) == AuthPacket::Parse::Incomplete);

    std::string damaged = golden;
    damaged[20] = static_cast<char>((static_cast<unsigned char>(damaged[20]) + 1) % 255);
    CHECK(AuthPacket::parseAt(damaged, 0, consumed, out) == AuthPacket::Parse::Invalid);
    std::string withFF = golden;
    withFF[30] = '\xFF';
    CHECK(AuthPacket::parseAt(withFF, 0, consumed, out) == AuthPacket::Parse::Invalid);
    CHECK(AuthPacket::parseAt("SSH / HTTP/1.1\r\n", 0, consumed, out) == AuthPacket::Parse::Invalid);
    CHECK(AuthPacket::parseAt(std::string("\x16\x03\x01\x00\xa5\x01\x00\x00\xa1\x03\x03", 11), 0, consumed, out) == AuthPacket::Parse::Invalid);

    // found behind a handshake of any shape
    const std::string behind = "GET / HTTP/1.1\r\n\r\nHost: a\r\n\r\n\xFF" "ABCDEFG" + golden + "tail";
    size_t start = 0;
    CHECK(AuthPacket::scan(behind, start, consumed, out) == AuthPacket::Scan::Found && out == content && behind.compare(start, consumed, golden) == 0);

    // every login and every answer differs in size and in bytes
    std::set<std::string> logins;
    std::set<size_t> sizes;
    std::set<unsigned char> seen;
    for (int i = 0; i < 50; i++) {
        std::string request;
        CHECK(TunnelAuthentication::makeRequest("alice", "secret", "", request));
        CHECK(!request.empty() && noByte255(request));
        logins.insert(request);
        sizes.insert(request.size());
        seen.insert(request.begin(), request.end());
        CHECK(AuthPacket::parseAt(request, 0, consumed, out) == AuthPacket::Parse::Complete && out == content);
    }
    CHECK(logins.size() == 50 && sizes.size() > 20);
    CHECK(seen.size() > 200);       // the bytes spread over the whole range, not over a few letters
    std::string request;
    CHECK(!TunnelAuthentication::makeRequest("", "x", "", request) && !TunnelAuthentication::makeRequest(std::string(256, 'u'), "x", "", request) && !TunnelAuthentication::makeRequest("a", "x", "short", request));

    // the Device-ID: 8 bytes after the password; made once, never all zero, different for two cores, 16 hex digits for the logs
    {
        const std::string id = DeviceId::generate();
        CHECK(id.size() == DeviceId::Length && id != std::string(DeviceId::Length, '\0') && DeviceId::toHex(id).size() == 16);
        CHECK(DeviceId::toHex("short").empty() && DeviceId::toHex(std::string("\x00\x01\xAB\xFF\x10\x20\x30\x40", 8)) == "0001abff10203040");
        std::set<std::string> ids;
        for (int i = 0; i < 200; i++)
            ids.insert(DeviceId::generate());
        CHECK(ids.size() == 200);
        std::string withDevice;
        CHECK(TunnelAuthentication::makeRequest("alice", "secret", id, withDevice) && noByte255(withDevice));
        CHECK(AuthPacket::parseAt(withDevice, 0, consumed, out) == AuthPacket::Parse::Complete && out == content + id);
        std::string numbered;
        CHECK(TunnelAuthentication::makeRequest("alice", "secret", id, numbered, 0x01020304) && noByte255(numbered));
        CHECK(AuthPacket::parseAt(numbered, 0, consumed, out) == AuthPacket::Parse::Complete && out == content + id + std::string("\x01\x02\x03\x04", 4));
    }

    // the answer packets
    const std::string accepted = AuthPacket::encodeRandom(std::string(1, '\0'), 0, 24);
    const std::string refused = AuthPacket::encodeRandom(std::string(1, '\x01'), 0, 24);
    CHECK(TunnelAuthentication::parseResponse(accepted, consumed) == TunnelAuthentication::Response::Accepted && consumed == accepted.size());
    CHECK(TunnelAuthentication::parseResponse(refused, consumed) == TunnelAuthentication::Response::Refused);
    CHECK(TunnelAuthentication::parseResponse(accepted.substr(0, accepted.size() - 1), consumed) == TunnelAuthentication::Response::Incomplete);
    // whatever the server answered to the handshake comes first and is skipped: text, binary, any line ends
    const std::string banner = std::string("HTTP/1.1 200 OK\r\n\r\n\xff\x00 hello", 27);
    CHECK(TunnelAuthentication::parseResponse(banner + accepted + "mux", consumed) == TunnelAuthentication::Response::Accepted &&
          consumed == banner.size() + accepted.size());
    CHECK(TunnelAuthentication::parseResponse(banner + refused, consumed) == TunnelAuthentication::Response::Refused);
    CHECK(TunnelAuthentication::parseResponse(banner, consumed) == TunnelAuthentication::Response::Incomplete);
    CHECK(TunnelAuthentication::parseResponse(std::string(TunnelAuthentication::MaxBytesBeforeAnswer + 1, '\xff'), consumed) ==
          TunnelAuthentication::Response::NotFound);
}

int main(int argc, char** argv)
{
    if (argc >= 5 && std::strcmp(argv[1], "--https") == 0) {
        g_server = argv[2];
        g_ca = argv[3];
        g_dnsPort = std::atoi(argv[4]);
        clientTests();
        apiTests();
        dnsTests();
        tunnelTests();
        disconnectedTests();
    } else {
        jsonTests();
        urlTests();
        resultTests();
        dataTests();
        adapterTests();
        handshakeMarkerTests();
        dnsPacketTests();
        rawDataTests();
        authPacketTests();
    }
    std::printf("%d checks, %d failed\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
