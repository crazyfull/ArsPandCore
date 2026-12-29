# ArsPandCore

Entry side of the SOCKS5-over-mux tunnel. It listens for SOCKS5 connections (default
`0.0.0.0:1080`), carries each one over a mux (Yamux) stream to `ArsPandServer`, and relays the
answers back. Built on netRectorClient (portable `poll()`/`select()` event loop: Linux, Android, iOS/macOS, Windows).

```
application -> SOCKS5 -> ArsPandCore ==(mux tunnel, optional CDN)==> ArsPandServer -> target
```

* The SOCKS5 greeting is answered locally; the `CONNECT` request and the reply travel through the
  tunnel, so no extra round trip is added.
* 1 - 64 tunnels (`--tunnels`, default 1). New connections are spread over the ready tunnels
  round-robin. A server of the VPN API has a minimum and a maximum: up to the maximum while the screen is on, only the
  minimum while it is off (the extra tunnels are closed when they carry no stream; `ClientApplication::setScreenOff`). A lost tunnel is reconnected automatically (after 5 s, then 10, 15, ... up to 30 s); while no
  tunnel is ready, new SOCKS5 requests are answered with "general failure".
* Single event-loop thread. netRectorClient has no timers, so the main loop runs in short slices
  (`runOnce(100 ms)`) and `TunnelPool::tick()` starts the reconnects that are due. (The netRector
  version's `--threads` option does not exist here.)

## Tunnel protocol: handshake, login, mux

A tunnel connection to ArsPandServer has three phases (byte layouts: ArsPandServer's `docs/PROTOCOL.md`):

1. **Handshake**: right after TCP (and TLS, if used) the client sends the handshake and waits for the first bytes of the answer.
   The header is sent as it is and may be **any bytes** (text with or without line ends, binary, blank lines inside);
   ArsPandServer does not parse it and accepts every handshake. **The answer may be anything too** (see "The answer of the server").
2. **Login**: the client sends the **user name and password of the VPN account** (the ones used for the sync) as an **auth packet**
   (bytes 0..254 only, a different size and different bytes every time, `src/AuthPacket.h`; content `ULEN UNAME PLEN PASSWD DEVICE_ID CONNECTION`, where DEVICE_ID is 8 random bytes made once per core and CONNECTION is the connection number, see below) and waits for the answer
   packet (content `00` = accepted). Any other answer (content `01`) means the server refused the account:
   the client closes that connection, counts it (`ClientApplication::authRefusedCount()`, `arspand_core_auth_refused()`), logs
   `refused the user name / password` and tries the next connection only after 30 s (a wrong password is not retried every half second).
   The login follows the handshake at once (an entry without a header sends it as the very first bytes). `ClientConfig::authUsername`
   empty = no login step (only for a server that does not ask for one). At most 255 bytes each; the password is never logged.
3. **Mux**: only now are Yamux frames exchanged, and the tunnel counts as connected.

   **GoAway (code 0) from the server** means that the user was disconnected (panel or RADIUS). The client closes all tunnels and opens none for
   `settings.reconnectDelaySeconds` seconds of the VPN API (default 15; also the manual mode of the CLI), then connects again. A login refused during that return is tried again after the same delay.

   **Device-ID.** Every tunnel of the same user logs in with the same user name and password, so the server cannot tell the tunnels of one
   connection from the tunnels of another device. The core therefore makes a **Device-ID** (8 random bytes from the operating system's
   random source, never all zero, `src/DeviceId.h`) once, when it is created, and sends the same value in the login of **all** its tunnels,
   also after a tunnel reconnected. A new core (every Connect, every launch of the app) makes a new one; nothing is stored. ArsPandServer
   keeps one session per (user name, Device-ID) and shows the Device-ID as 16 hex digits in its panel; the core logs the same text
   (`device id ...`) and `arspand_core_device_id()` returns it so an app can show it in its diagnostics. A server of the first versions
   (before the Device-ID) refuses the longer login: update ArsPandServer first.

   **Sessions end together.** When no tunnel is logged in any more (all dropped, or the server disconnected the user) the session is over:
   the core adds one to the connection number (4 bytes, big-endian, after the Device-ID) and starts its session counters from zero; a
   server that still has tunnels of the old session ends it when it sees the higher number. A server before ArsPandServer 2.6.0 refuses a
   login with the number; the core then logs in without it (and the two can disagree about where a session ends).

The credentials cross the network: use `tls` entries (or a CDN with TLS) when the path is not trusted.

### Handshake

**Servers of the VPN API (the apps).** The handshake is the **`header` of the server entry**: Base64 of the bytes, decoded and
sent exactly as they are. Nothing is built by the client, so the seller decides method, path, `Host`, line endings and
extra lines. Two details:

* `[random=10,160]` in the header is replaced by a random string of 10 to 160 letters and digits, **new for every
  connection** (`[random=N]`: exactly N; the order of the two numbers does not matter, up to 2048). The server cannot
  do this for the client, because every tunnel needs its own. Text that only looks like a marker is sent as it is.
* An empty `header` means **no handshake**: the mux protocol starts right after TCP / TLS.

**The answer of the server** is whatever the tunnel of ArsPandServer is configured to send: a websocket `101`, another HTTP status, a
banner without any line end, binary data. The client does not parse it. Its first bytes are the signal to send the login, and the answer
to the login is searched for in everything that arrives from then on, so the rest of the handshake answer is skipped even when it
arrives in several pieces (at most 16 KiB before the answer to the login; then the connection is closed). Consequences:

* A wrong server, CDN page or middlebox is no longer recognised at the handshake: the login is sent to it (an auth packet: obfuscated,
  **not** encrypted, so use `tls` when the path is not trusted) and the tunnel ends with the handshake timeout or a closed connection.
* The answer must not be empty: the client waits for it before it logs in.
* Without a login (`authUsername` empty, only for a server that asks for none) nothing marks the end of the answer, so it has to be an
  HTTP `101` response that ends with a blank line, as before.

**The command line tool** keeps its fixed, built-in handshake (it is for tests):

```
MUX / HTTP/1.1                                 HTTP/1.1 101 Switching Protocols
Host: sv1.server.ir                              upgrade: websocket
upgrade: websocket                  <--->      Sec-WebSocket-Accept: <computed from the key, RFC 6455>
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jzQ==
Sec-WebSocket-Version: 13
```

(The built-in request is shown with a websocket answer, but the answer is not checked. `--ws-accept VALUE` asks for an HTTP `101`
answer with exactly that Accept value.)

built from `--host`, `--path`, `--ws-key` and any number of `--header` lines; the response must be `101` with the
expected `Sec-WebSocket-Accept` (`--ws-accept ""` skips that check). These options do not exist in the apps.

## DNS of the server host

With a DNS server (`ClientConfig::dnsServer`, filled from `settings.dns` of the VPN API; the C API does it by itself) the host of the
server entry is resolved by `DnsClient` (UDP, A and AAAA, IPv4 first) with **that** server instead of the system resolver, because the
phone's own DNS may answer wrongly for it. It is done once before the tunnels start and again in the background (at most every 30 s)
after connect failures. TLS name and handshake keep the names of the entry; only the address that is connected to is the resolved one.
If the DNS server gives no address the name goes to the system resolver, so the VPN still connects. An empty `settings.dns` changes nothing.
The same DNS server belongs in the VPN layer of the app (it is the DNS of the traffic that goes through the tunnel).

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

## Account and apps

`AuthClient` is the client of the MikroBase "VPN app API" (`/api/client/v1/sync`, `/api/client/v1/notices/seen`): it signs the
user in, keeps the account, settings, VPN servers and notices (`VpnData`), and repeats the request on a timer with the retry rules of
the API. The HTTP part is RizWEB's `HTTPFetcher` (HTTPS only, certificate and host name verified, redirects not followed).

```cpp
#include "AuthClient.h"

AuthClient client("vpn.shop-a.com", "ali", "secret");    // host, host:port or https://host[:port][/prefix]
client.setCallback([&](const AuthResult& result) {       // every finished sync, on the client's thread
    if (result.ok() && result.dataChanged)
        use(client.data().configs);                       // or client.dataJson() for the UI layer
    else if (result.status == AuthStatus::InvalidCredentials)
        askForANewPassword();                             // the client already deleted its configs / settings / notices
});
client.start();                                          // first sync now, then every refreshIntervalSeconds of the server
```

Then `makeClientConfig(config, base, tunnelConfig, error)` (`VpnConfigAdapter.h`) turns a server of the list into the
configuration of `ClientApplication`: host, port, TCP or TLS with the right SNI, the Base64 handshake header sent as it is, UDP over TCP, the minimum / maximum number of tunnels, and the DNS server of the settings. The app only selects a server: everything the tunnel needs is taken from its entry.

**The apps use the C API** (`ArsPandCore.h`, plain C, JSON for the data): `arspand_auth_*` for the account and
`arspand_core_*` for the tunnel. **Full guide for the Android and iOS apps (architecture, life cycle, JNI and Swift sketches, rules, repositories):
[docs/ArsPandCore.md](docs/ArsPandCore.md).**

* Statuses (`AuthStatus`): `Ok`, `InvalidCredentials` (401: data deleted), `AccountDisabled` (403), `SellerRequired` (409: `setSeller`),
  `TooManyAttempts` (429), `BadRequest` (400), `ServerError` (5xx and anything undefined), `NetworkError` (no connection, TLS, timeout,
  not JSON). Only `InvalidCredentials` deletes the data.
* Timer: the server's `refreshIntervalSeconds` (override: `setIntervalSeconds`); failures are retried after 30 s, 1, 2, 5 min
  (`setRetrySeconds` = the first wait), 429 waits at least 5 min, never more than one sync per 10 s (`setMinGapSeconds`); a refusal (401 / 409)
  waits for new input (`setCredentials`, `setSeller`, `setServer`).
* The etag of the data it holds is sent; `restoreData` / `dataJson` save and load the state (the password is never in it).
* Notices: `noticesToShow()` (not ended, not shown in this run), `markNoticesShown(ids)` (reported in the background, re-sent after a failure).
* The certificate must be valid (`setCaFile` for a private CA; **iOS and Windows have no system CA directory: give a PEM bundle**).
  `setVerifyTls(false)` is for tests only. The password is never logged and never kept in a result.
* Callbacks run on the client's thread: keep them short, and call `stop()` / destroy the client from another thread.
* Needs RizWEB (`ARSPAND_USE_RIZWEB`, on by default). Tests: `-DARSPAND_BUILD_TESTS=ON`, then `ctest` (unit tests, and an HTTPS test server
  written in Python that plays the API; needs `openssl` and `python3`, otherwise that part is skipped).

## The command line program

`ArsPandCoreCli` has no built-in server: it signs in to your VPN server, shows what the account may use and connects to the entry you pick.

```
ArsPandCoreCli --server https://vpn.example.com:2053 --user ali --password secret
```

1. It signs in (`POST /api/client/v1/sync`) and prints the account (plans, time and traffic left) and the notices.
2. It lists the servers of the account (`[id] name country protocol host:port tunnels min-max`).
3. You choose one (`--config NAME|ID`; without it you are asked, and with a single entry it is taken). Everything the tunnel needs (host, port,
   TCP/TLS, SNI, handshake header, UDP, minimum / maximum tunnels, DNS) comes from that entry; then the local SOCKS5 listener
   (`--listen`, default `0.0.0.0:1080`) starts and the sync timer keeps running. A refused account stops the program; a changed entry is reported
   (restart to apply it).

Without `--password` the `ARSPAND_PASSWORD` variable is used, else the password is asked for (not echoed): a password given as an
argument is visible to other users of the machine. `--list` only signs in and shows the account and servers. `--seller NAME` answers a
`seller_required`. Exit codes: 0 clean stop, 1 cannot listen, 2 usage / bad choice, 3 TLS unavailable, 4 account refused, 5 no connection to the server, 6 user name / password longer than 255 bytes. The tunnels log in to ArsPandServer with the same user name and password.

The HTTPS certificate of `--server` is verified against the system roots (Windows: exported from the "ROOT" store of Windows; macOS and Linux:
the usual bundle files); `--ca FILE` uses a private CA instead, `--insecure` turns the check off (tests only). The tunnel certificate of TLS entries
is verified only with `--tls-verify` / `--tls-ca`.

**Manual mode** (no account, for tests and servers): `--cdn IP:PORT` with the options in the table below sets everything by hand. There is no default
tunnel address any more.

## Configuration

Static defaults live in `src/DefaultClientConfig.h` (edit + rebuild). Every value can be
overridden at run time. The tunnel options below (`--host`, `--path`, `--ws-key`, `--tunnels`, ...) are the manual mode; in account mode the
server entry decides them.

| option | default | meaning |
|---|---|---|
| `--listen IP:PORT` | `0.0.0.0:1080` | local SOCKS5 listener (`127.0.0.1`, `::1` or `localhost`: listens on IPv4 **and** IPv6 loopback, same port) |
| `--cdn IP:PORT` | none | **manual mode:** where the tunnels connect (CDN edge or the server) |
| `--host NAME` | `mojz.ir` | `Host` header of the upgrade request |
| `--path PATH` | `/` | request path |
| `--ws-key KEY` | `dGhlIHNhbXBsZSBub25jzQ==` | `Sec-WebSocket-Key` (must match the server) |
| `--ws-accept VALUE` | `dGhlIHNhbXBsZSBub25jzQ=` | expected `Sec-WebSocket-Accept`, empty = no check |
| `--header LINE` | - | extra request header, repeatable |
| `--tls` | off | wrap the tunnels in TLS (no cert needed, no verification) |
| `--tls-verify` / `--tls-ca FILE` | off | verify the server certificate (system CAs / given CA) |
| `--sni NAME` | `--host` | TLS server name |
| `--tunnels N` | 1 | number of mux tunnels, 1-64 |
| `--keepalive SEC` | 30 | mux ping interval, 0 = off |
| `--handshake-timeout SEC` | 10 | time allowed for connect + handshake + login |
| `--max-streams N` | 32768 | concurrent streams per tunnel (keep <= the server's) |
| `--udp` | off (the server entry may switch it on) | carry UDP too: UDP-over-TCP (SOCKS5 command 0x05, hev `udp: 'tcp'`) on a separate tunnel |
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
| `ClientTunnel` | one tunnel connection: handshake, login, then Yamux |
| `TunnelAuthentication` | the login: an auth packet with the user name and password, and its answer |
| `WebSocketClientHandshake` | builds the request, validates the 101 response |
| `LocalSocksConnection` | one SOCKS5 client: greeting, then relay through a stream with back-pressure |
| `Socks5GreetingParser`, `Socks5Reply` | SOCKS5 pieces needed on the client |
| `TerminationSignal` | portable Ctrl+C / SIGTERM flag |
| `ClientConfig`, `DefaultClientConfig.h`, `ClientCommandLine` | configuration |
| `ArsPandCore.h`, `ArsPandCoreApi.cpp` | the C API of the apps |
| `DnsClient`, `ServerAddressBook` | resolves the server host with the DNS server of the settings |
| `AuthClient`, `AuthResult`, `AuthSettings`, `buildAuthRequest`, `buildEndpointUrl` | the sync client |
| `VpnData`, `VpnConfigAdapter` | account / servers / notices model; server -> tunnel configuration |
