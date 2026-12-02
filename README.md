# ArsPandCore

Entry side of the SOCKS5-over-mux tunnel. It listens for SOCKS5 connections (default
`0.0.0.0:1080`), carries each one over a mux (Yamux) stream to `ArsPandServer`, and relays the
answers back. Built on netRectorClient (portable `poll()`/`select()` event loop: Linux, Android, iOS/macOS, Windows).

```
application -> SOCKS5 -> ArsPandCore ==(mux tunnel, optional CDN)==> ArsPandServer -> target
```

* The SOCKS5 greeting is answered locally; the `CONNECT` request and the reply travel through the
  tunnel, so no extra round trip is added.
* 1 - 16 tunnels (`--tunnels`, default 1). New connections are spread over the ready tunnels
  round-robin. A lost tunnel is reconnected automatically (0.5 s, doubling up to 10 s); while no
  tunnel is ready, new SOCKS5 requests are answered with "general failure".
* Single event-loop thread. netRectorClient has no timers, so the main loop runs in short slices
  (`runOnce(100 ms)`) and `TunnelPool::tick()` starts the reconnects that are due. (The netRector
  version's `--threads` option does not exist here.)

## Handshake

Right after the TCP connection to the CDN (ip:port) is established, and before anything else, the
client sends the websocket-style upgrade request and waits for the 101 response. Only then are
Yamux frames exchanged.

```
GET / HTTP/1.1                                 HTTP/1.1 101 Switching Protocols
Host: sv1.server.ir                              upgrade: websocket
Upgrade: websocket                  <--->      Sec-WebSocket-Accept: dGhlIHNhbXBsZSBub25jzQ=
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jzQ==
Sec-WebSocket-Version: 13
```

The request is built from `--host`, `--path`, `--ws-key` and any number of `--header` lines; the
response must be `101` with the expected `Sec-WebSocket-Accept` (`--ws-accept ""` skips that check).

## TLS (HTTPS)

`--tls` wraps every tunnel in TLS; the websocket-style handshake request is then sent *inside* the
TLS session (so a CDN sees ordinary HTTPS).

* **No certificate or key is needed on the client.**
* By default the server certificate is **not verified**: self-signed, expired or mismatching
  certificates are accepted (this encrypts, but does not authenticate the server). Use
  `--tls-verify` (system CAs; on iOS and Windows only with `--tls-ca`) or `--tls-ca FILE` (your own
  CA / the server's certificate) to verify the chain and the host name.
* `--sni NAME` sets the TLS server name (and the name checked when verifying); default: `--host`; the CDN address (`--cdn`) is never used as the SNI. If both are empty no SNI is sent.
* `ArsPandServer` (netRector) generates a self-signed certificate when it is started with
  `--tls` and no `--tls-cert/--tls-key`.

## Build

ArsPandCore is a **static library** (the core of the iOS, Android and desktop apps). It needs
[netRectorClient](https://github.com/crazyfull/netRectorClient),
[RizWEB](https://github.com/crazyfull/RizWEB) and a **patched BoringSSL**
(`SSL_set_record_protocol_version` / `TLS_CL_VERSION`); CMake takes care of all three.

```sh
cmake -S . -B build
cmake --build build -j
cmake --install build --prefix dist
```

In Qt Creator just open `CMakeLists.txt` and pick a kit (desktop, Android, iOS): nothing else is needed
(CMake 3.22 or newer, git in `PATH`).

| target | result |
|---|---|
| `ArsPandCore` | `libArsPandCore.a`: the library (all of `src/` except `main.cpp`) |
| `ArsPandCoreBundle` | `bundle/libArsPandCore_full.a`: ArsPandCore + netRectorClient + RizWEB + BoringSSL in **one** archive |
| `ArsPandCoreCli` | command line program (`src/main.cpp`), for tests and servers; not built for Android / iOS |

`cmake --install` produces a prefix an application can use: `lib/libArsPandCore_full.a`, `include/` (ArsPandCore,
netRectorClient, RizWEB, boringssl) and `lib/cmake/ArsPandCore`, so a CMake application only needs
`find_package(ArsPandCore REQUIRED)` and `target_link_libraries(app PRIVATE ArsPandCore::ArsPandCore)`
(see `tests/consume`).

### Dependencies (`cmake/ArsPandDependencies.cmake`)

Each one comes from, in this order: the option, a sibling directory (`../netRectorClient`, `../RizWEB`,
`../boringssl`), or GitHub (shallow fetch into `.deps/`, shared by all build directories).

| option | meaning |
|---|---|
| `-DARSPAND_NETRECTORCLIENT_DIR=` / `-DARSPAND_RIZWEB_DIR=` | use this checkout |
| `-DARSPAND_NETRECTORCLIENT_REF=` / `-DARSPAND_RIZWEB_REF=` | branch / tag / commit fetched from GitHub (default `master`) |
| `-DARSPAND_BORINGSSL_DIR=` | BoringSSL **source** checkout; it is patched in place (safe to repeat) and built with the project |
| `-DARSPAND_BORINGSSL_REF=` | BoringSSL commit fetched from GitHub (default: the commit pinned in `cmake/ArsPandDependencies.cmake`) |
| `-DARSPAND_BORINGSSL_INCLUDE_DIR=` + `-DARSPAND_BORINGSSL_LIB_DIR=` | an **already built, patched** BoringSSL (e.g. `.../boringssl/build/include` and `.../boringssl/build/x86_64`); configure stops if it is not patched |

The patch is applied by CMake itself (`cmake/PatchBoringSSL.cmake`; also usable alone:
`cmake -DBORINGSSL_SRC=<dir> -P cmake/PatchBoringSSL.cmake`), before BoringSSL is compiled.

Other options: `ARSPAND_BUILD_CLI`, `ARSPAND_STATIC_CLI` (fully static CLI on Linux), `ARSPAND_BUNDLE`
(the merged archive, default ON), `ARSPAND_USE_RIZWEB`, `ARSPAND_RIZWEB_ZLIB` (RizWEB uses zlib when found,
default OFF so the bundle needs no system library), `ARSPAND_MSVC_STATIC_RUNTIME` (default OFF = `/MD`, what Qt's
MSVC kits use; the application and the library must use the same runtime), `ARSPAND_INSTALL`.

### GitHub workflow (`.github/workflows/build.yml`)

**Manual only**: *Actions → Build → Run workflow* (nothing runs on push or pull request). It builds ten
targets, each from scratch with the patched BoringSSL:

| platform | architectures |
|---|---|
| Linux, macOS, Windows | x86_64, arm64 |
| Android 5.0+ (API 21, NDK 27) | armeabi-v7a, arm64-v8a, x86, x86_64 |

The desktop jobs run the CLI and link a test application against the installed package (`tests/consume`); every
job uploads `ArsPandCore-<platform>-<arch>.tar.gz` / `.zip` as an artifact. With *publish_release* the archives are
also attached to a GitHub release (`release_tag`). The arm64 Linux build is a cross build
(`cmake/toolchains/linux-aarch64.cmake`, clang + the gcc cross libraries, tested under qemu); Windows arm64,
macOS x86_64 and the Android builds are cross builds that are only compiled and linked, not run.

### Other platforms

* Android / iOS: select the kit in Qt Creator, or pass the platform toolchain file; the dependencies are built
  with the same toolchain (nothing to prepare). The CLI is skipped there. Android by hand:
  `cmake -S . -B build-android -DCMAKE_TOOLCHAIN_FILE=$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake -DANDROID_ABI=armeabi-v7a -DANDROID_PLATFORM=android-21`
  (ABIs: `armeabi-v7a`, `arm64-v8a`, `x86`, `x86_64`; API 21 = Android 5.0).
* On a phone call the logic of `ClientApplication::run()` from your own thread instead of using the signal handler.

## Authentication client (`AuthClient`)

Sends the user name and password to the server and reads the JSON answer, once or on a timer. The HTTP part is
RizWEB's `HTTPFetcher` (HTTPS, certificate and host name verified, DNS failover); the header needs nothing but the C++
standard library, so every application layer (Android JNI, Swift, Qt, Windows) can include it.

```cpp
#include "AuthClient.h"

AuthClient auth("example.com:8443", "user", "password");   // server: host, host:port (default 443) or https://host[:port]/path
auth.setIntervalMinutes(10);                                // repeat every 10 minutes (default 5; 0 = only start() / requestNow())
auth.setCallback([](const AuthResult& result) {             // every finished request, on the client's thread
    if (result.authenticated()) {
        std::string json = result.json;                      // the answer as text: hand it to the app / UI as it is
        auto dns = result.data.path("settings.dns.0").asString();   // or read it here
    }
});
auth.start();                                               // first request now, then every interval
// ... auth.requestNow(); auth.setIntervalMinutes(30); auth.setCredentials(u, p); auth.lastResult(); auth.stop();
AuthResult r = auth.authenticate();                         // or one blocking request, no timer
```

* Request: `POST <server>`, `Content-Type: application/json`, body `{"username":"...","password":"..."}`.
* Answer: a JSON object with the boolean `authenticated` (a JSON string `"true"` / `"false"` is accepted too); `true` with an
  HTTP 2xx status means the user is valid, `false` means rejected, and every other answer (no connection, timeout, HTTP
  error, not JSON, member missing) is a failed request with `AuthResult::error`. Everything else in the object (settings,
  configs, ...) is in `result.data` (`JsonValue`: `[]`, `path("a.b.0")`, `asString/asInt/asBool/asDouble`, `dump()`)
  and, as text, in `result.json`.
* `setFieldNames(userField, passwordField, authField)` changes the three member names.
* `AuthStatus`: `Authenticated`, `Rejected`, `Failed`. A failed request is repeated after `setRetrySeconds` (default 30)
  instead of after the whole interval; `setTimeoutSeconds` (default 20) limits one request.
* The certificate must be valid (`setCaFile` for a private CA); `setVerifyTls(false)` is for tests only: the password
  is in the request. Redirects are not followed, the password is never logged and never kept in a result.
* Callbacks run on the client's thread: keep them short, and call `stop()` / destroy the client from another thread
  (on Android attach the thread to the JVM before calling Java from the callback).
* `JsonValue` (parse, read, build, `dump`) is public as well: `JsonValue::parse(text, value, error)`.
* Needs RizWEB (`ARSPAND_USE_RIZWEB`, on by default). Tests: `-DARSPAND_BUILD_TESTS=ON`, then `ctest` (unit tests and an
  HTTPS test server written in Python; needs `openssl` and `python3`, otherwise the server part is skipped).

## Configuration

Static defaults live in `src/DefaultClientConfig.h` (edit + rebuild). Every value can be
overridden at run time:

| option | default | meaning |
|---|---|---|
| `--listen IP:PORT` | `0.0.0.0:1080` | local SOCKS5 listener (`127.0.0.1`, `::1` or `localhost`: listens on IPv4 **and** IPv6 loopback, same port) |
| `--cdn IP:PORT` | `irc.cdn.ir:8080` | where the tunnels connect (CDN edge or the server) |
| `--host NAME` | `mojz.ir` | `Host` header of the upgrade request |
| `--path PATH` | `/` | request path |
| `--ws-key KEY` | `dGhlIHNhbXBsZSBub25jzQ==` | `Sec-WebSocket-Key` (must match the server) |
| `--ws-accept VALUE` | `dGhlIHNhbXBsZSBub25jzQ=` | expected `Sec-WebSocket-Accept`, empty = no check |
| `--header LINE` | - | extra request header, repeatable |
| `--tls` | off | wrap the tunnels in TLS (no cert needed, no verification) |
| `--tls-verify` / `--tls-ca FILE` | off | verify the server certificate (system CAs / given CA) |
| `--sni NAME` | `--host` | TLS server name |
| `--tunnels N` | 1 | number of mux tunnels, 1-16 |
| `--keepalive SEC` | 30 | mux ping interval, 0 = off |
| `--handshake-timeout SEC` | 10 | time allowed for connect + handshake |
| `--max-streams N` | 32768 | concurrent streams per tunnel (keep <= the server's) |
| `--udp` | off | carry UDP too: UDP-over-TCP (SOCKS5 command 0x05, hev `udp: 'tcp'`) on a separate tunnel |
| `--udp-idle SEC` | 60 | close the UDP tunnel after SEC without datagrams, 0 = never |
| `--udp-idle-screen-off SEC` | 15 | same, while `ClientApplication::setScreenOff(true)` is in effect |
| `--udp-keepalive SEC` | 30 | mux ping interval of the UDP tunnel |
| `--udp-max-streams N` | 256 | concurrent UDP flows (keep <= the server's `--udp-max-streams`) |
| `-v` | | debug log |

With `--udp` the UDP tunnel is not part of the `--tunnels` pool: it connects when the first UDP flow arrives,
uses the same handshake/TLS, and is closed when idle; the next flow reconnects it. Without `--udp` a UDP request
is answered with "command not supported".

## Source layout

One class or function per file. Classes and enums are `PascalCase`, functions and methods
`camelCase`.

| file | role |
|---|---|
| `main.cpp`, `ClientApplication` | start-up, event loop, listener |
| `TunnelPool` (+ `TunnelSlot`) | the tunnels: reconnect (tick-driven), round-robin stream assignment |
| `ClientTunnel` | one tunnel connection: handshake, then Yamux |
| `WebSocketClientHandshake` | builds the request, validates the 101 response |
| `LocalSocksConnection` | one SOCKS5 client: greeting, then relay through a stream with back-pressure |
| `Socks5GreetingParser`, `Socks5Reply` | SOCKS5 pieces needed on the client |
| `TerminationSignal` | portable Ctrl+C / SIGTERM flag |
| `ClientConfig`, `DefaultClientConfig.h`, `ClientCommandLine` | configuration |
