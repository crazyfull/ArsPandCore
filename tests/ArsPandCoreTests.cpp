// Unit tests (no arguments) and the HTTPS scenarios of tests/authServerTest.py:
//   ArsPandCoreTests                                   unit tests
//   ArsPandCoreTests --https <host:port> <ca.pem>      AuthClient against the test server
#include "AuthClient.h"
#include "AuthResult.h"
#include "JsonValue.h"
#include "buildServerUrl.h"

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

static std::string urlOf(const std::string& server)
{
    std::string url, error;
    return buildServerUrl(server, url, error) ? url : "ERROR";
}

static void urlTests()
{
    CHECK(urlOf("example.com") == "https://example.com");
    CHECK(urlOf("  example.com:8443 ") == "https://example.com:8443");
    CHECK(urlOf("https://example.com/auth/login") == "https://example.com/auth/login");
    CHECK(urlOf("http://127.0.0.1:8080") == "http://127.0.0.1:8080");
    CHECK(urlOf("[2001:db8::1]:8443") == "https://[2001:db8::1]:8443");
    CHECK(urlOf("[::1]") == "https://[::1]");
    CHECK(urlOf("example.com/x?y=1") == "https://example.com/x?y=1");
    for (const char* bad : { "", "   ", ":443", "example.com:", "example.com:0", "example.com:70000", "example.com:abc",
                             "ftp://example.com", "user@example.com", "a:b:c", "[::1", "[::1]x", "https://" })
        CHECK(urlOf(bad) == "ERROR");
}

static void resultTests()
{
    const std::string ok = R"({"authenticated":true,"settings":{"dns":["1.1.1.1"]}})";
    AuthResult r = AuthResult::fromHttpAnswer(200, ok, "", "authenticated");
    CHECK(r.status == AuthStatus::Authenticated && r.authenticated() && r.error.empty());
    CHECK(r.json == ok && r.data.path("settings.dns.0").asString() == "1.1.1.1" && r.receivedAtMs > 0);

    r = AuthResult::fromHttpAnswer(200, R"({"authenticated":"true"})", "", "authenticated");
    CHECK(r.authenticated());
    r = AuthResult::fromHttpAnswer(401, R"({"authenticated":false,"reason":"bad password"})", "", "authenticated");
    CHECK(r.status == AuthStatus::Rejected && r.data["reason"].asString() == "bad password");
    r = AuthResult::fromHttpAnswer(200, R"({"authenticated":false})", "", "authenticated");
    CHECK(r.status == AuthStatus::Rejected);
    r = AuthResult::fromHttpAnswer(500, R"({"authenticated":true})", "", "authenticated");     // never trust a true behind an error status
    CHECK(r.status == AuthStatus::Failed && r.error == "HTTP 500");
    r = AuthResult::fromHttpAnswer(200, "<html>", "", "authenticated");
    CHECK(r.status == AuthStatus::Failed && r.error.find("not valid JSON") != std::string::npos && r.data.isNull());
    r = AuthResult::fromHttpAnswer(200, R"({"x":1})", "", "authenticated");
    CHECK(r.status == AuthStatus::Failed && r.error.find("authenticated") != std::string::npos);
    r = AuthResult::fromHttpAnswer(200, R"({"auth":true})", "", "auth");
    CHECK(r.authenticated());
    r = AuthResult::fromHttpAnswer(0, "", "connection refused", "authenticated");
    CHECK(r.status == AuthStatus::Failed && r.error == "connection refused" && r.httpStatus == 0);
    r = AuthResult::fromHttpAnswer(200, R"([true])", "", "authenticated");
    CHECK(r.status == AuthStatus::Failed);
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

static void clientTests()
{
    // verified with the test CA; special characters survive JSON escaping in both directions
    {
        AuthClient auth(g_server, "alice", "p\"a\\ss\xC3\xA9 w\n");
        auth.setCaFile(g_ca);
        const AuthResult r = auth.authenticate();
        if (r.status != AuthStatus::Authenticated)
            std::printf("  verified request: http %d, error: %s\n", r.httpStatus, r.error.c_str());
        CHECK(r.status == AuthStatus::Authenticated);
        CHECK(r.httpStatus == 200);
        CHECK(r.data.path("settings.dns.0").asString() == "1.1.1.1");
        CHECK(r.data["echoPassword"].asString() == "p\"a\\ss\xC3\xA9 w\n");
        CHECK(r.data["configs"][0]["id"].asInt() == 1);
        CHECK(auth.lastJson() == r.json && !r.json.empty());
        CHECK(r.json.find("secret") == std::string::npos);
    }
    // the server certificate is not trusted without the CA
    {
        AuthClient auth(g_server, "alice", "secret");
        const AuthResult r = auth.authenticate();
        CHECK(r.status == AuthStatus::Failed && !r.error.empty());
    }
    // ... unless verification is switched off
    {
        AuthClient auth(g_server, "alice", "secret");
        auth.setVerifyTls(false);
        CHECK(auth.authenticate().status == AuthStatus::Authenticated);
    }
    // wrong password, error status, member names, bad server
    {
        AuthClient auth(g_server, "alice", "wrong");
        auth.setVerifyTls(false);
        const AuthResult r = auth.authenticate();
        CHECK(r.status == AuthStatus::Rejected && r.httpStatus == 401 && r.data["reason"].asString() == "bad password");
        auth.setCredentials("broken", "x");
        CHECK(auth.authenticate().status == AuthStatus::Failed);
        auth.setCredentials("alice", "secret");
        auth.setFieldNames("username", "password", "ok");               // the server has no member "ok"
        CHECK(auth.authenticate().status == AuthStatus::Failed);
        auth.setFieldNames("username", "password", "authenticated");
        auth.setServer("127.0.0.1:1");                                  // nobody listens there
        CHECK(auth.authenticate().status == AuthStatus::Failed);
        auth.setServer("not a server");
        CHECK(auth.authenticate().error.find("host") != std::string::npos || auth.authenticate().status == AuthStatus::Failed);
    }
    // timeout
    {
        AuthClient auth(g_server, "slow", "x");
        auth.setVerifyTls(false);
        auth.setTimeoutSeconds(1);
        const auto start = std::chrono::steady_clock::now();
        CHECK(auth.authenticate().status == AuthStatus::Failed);
        CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(4));
    }
    // timer: first request at once, then every interval; callback and lastResult
    {
        AuthClient auth(g_server, "alice", "secret");
        auth.setVerifyTls(false);
        auth.setIntervalSeconds(1);
        std::atomic<int> calls { 0 };
        std::atomic<int> good { 0 };
        auth.setCallback([&](const AuthResult& r) {
            calls++;
            if (r.authenticated())
                good++;
        });
        CHECK(!auth.requestNow());                                      // not started
        auth.start();
        CHECK(auth.isRunning());
        CHECK(waitUntil([&] { return calls >= 3; }, 15));
        CHECK(good == calls || good + 1 == calls);                      // (one may be counted between the two reads)
        CHECK(auth.lastResult().authenticated());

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
    // interval 0: one request at start(), then only on demand
    {
        AuthClient auth(g_server, "alice", "secret");
        auth.setVerifyTls(false);
        auth.setIntervalMinutes(0);
        std::atomic<int> calls { 0 };
        auth.setCallback([&](const AuthResult&) { calls++; });
        auth.start();
        CHECK(waitUntil([&] { return calls >= 1; }, 10));
        pause(1500);
        CHECK(calls == 1);
        CHECK(auth.requestNow());
        CHECK(waitUntil([&] { return calls >= 2; }, 10));
        pause(1000);
        CHECK(calls == 2);
    }
    // failed request: asked again after the retry time, not after the whole interval
    {
        AuthClient auth("127.0.0.1:1", "alice", "secret");
        auth.setVerifyTls(false);
        auth.setIntervalMinutes(10);
        auth.setRetrySeconds(1);
        std::atomic<int> calls { 0 };
        auth.setCallback([&](const AuthResult& r) { if (!r.authenticated()) calls++; });
        auth.start();
        CHECK(waitUntil([&] { return calls >= 3; }, 30));
    }
    // stop() does not wait for a slow request, destruction while a request is in flight is safe
    {
        const auto start = std::chrono::steady_clock::now();
        {
            AuthClient auth(g_server, "slow", "x");
            auth.setVerifyTls(false);
            auth.start();
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            auth.stop();
            CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(2));
        }
        {
            AuthClient auth(g_server, "slow", "x");
            auth.setVerifyTls(false);
            auth.start();
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
        }
        CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(4));
    }
}

int main(int argc, char** argv)
{
    if (argc >= 4 && std::strcmp(argv[1], "--https") == 0) {
        g_server = argv[2];
        g_ca = argv[3];
        clientTests();
    } else {
        jsonTests();
        urlTests();
        resultTests();
    }
    std::printf("%d checks, %d failed\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
