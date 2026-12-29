# ArsPandCore: guide for the Android and iOS apps

ArsPandCore is the static library that every ArsPand app (Android, iOS, desktop) is built on. The app only draws the
screens and owns the system VPN layer; **everything else is in this library**: signing in to the MikroBase server,
keeping the VPN servers and notices, and the tunnel itself.

* [1. Architecture](#1-architecture)
* [2. What is in the library](#2-what-is-in-the-library)
* [3. Getting the library](#3-getting-the-library)
* [4. The life of the app](#4-the-life-of-the-app)
* [5. C API reference](#5-c-api-reference)
* [6. The data (JSON)](#6-the-data-json)
* [7. Android](#7-android)
* [8. iOS](#8-ios)
* [9. Rules the app must follow](#9-rules-the-app-must-follow)
* [10. Limits and open points](#10-limits-and-open-points)
* [11. Repositories](#11-repositories)

The server side of the contract is `docs/VPN_APP_API.md` in the MikroBase repository (referred to as *the API document*).

---

## 1. Architecture

```
 user types: URL, username, password
        |
 +------v-------------------------------------------------------------+
 | App (UI)                          Android: Kotlin / Java            |
 |  - screens, secure storage        iOS: Swift                        |
 |  - owns the system VPN layer: VpnService / NEPacketTunnelProvider   |
 +------+-----------------------------------------+--------------------+
        | C API (ArsPandCore.h)                   | TUN device
 +------v-----------------+              +--------v------------------+
 | ArsPandCore.a          |  SOCKS5      | hev-socks5-tunnel         |
 |  ArsPandAuth: sync API |<-------------+  (tun2socks)              |
 |  ArsPandCore: tunnels  |  127.0.0.1 / ::1                         |
 +------+-----------------+              +---------------------------+
        | mux tunnels (TCP or TLS), handshake header from the server
        v
   ArsPandServer (optionally behind a CDN)
```

* The **auth part** (`ArsPandAuth`) talks HTTPS to `<url>/api/client/v1/sync` and `.../notices/seen` (RizWEB's HTTP client).
* The **core part** (`ArsPandCore`) opens N mux tunnels to the chosen server and offers a **local SOCKS5 port**.
  hev-socks5-tunnel (a separate library, part of the app) turns the TUN packets into SOCKS5 connections to that port.
* The app never carries traffic itself. DNS is the app's job: give `settings.dns` to `VpnService.Builder.addDnsServer`
  (Android) or `NEPacketTunnelNetworkSettings.dnsSettings` (iOS).
* iOS: the core runs in the **Packet Tunnel extension** (a separate process with a small memory limit), the auth part
  can run in the app or in the extension; see section 8.

## 2. What is in the library

| piece | header | role |
|---|---|---|
| C API | `ArsPandCore.h` | the only header an app needs: `arspand_auth_*`, `arspand_core_*` |
| `AuthClient` | `AuthClient.h` | the sync client (C++; the C API wraps it). Timer, etag, retry rules, notices |
| `VpnData` | `VpnData.h` | account, settings, servers, notices as C++ structures; Base64 header, flag emoji |
| `makeClientConfig` | `VpnConfigAdapter.h` | server of the API (+ settings) -> tunnel configuration |
| `DnsClient`, `ServerAddressBook` | `DnsClient.h` | resolves the server host with the DNS server of the settings |
| `ClientApplication` | `ClientApplication.h` | the tunnel engine (C++; the C API wraps it) |
| `JsonValue` | `JsonValue.h` | small JSON parser / builder, no dependencies |

A C++ app (Qt, Windows) can use the C++ classes directly; Android (JNI) and iOS (Swift) use the C API.

## 3. Getting the library

**Releases.** The manual workflow *Actions -> Build -> Run workflow* (with *publish_release* and a tag) builds ten
archives: `ArsPandCore-<platform>-<arch>`. Each has `lib/libArsPandCore_full.a` (ArsPandCore + netRectorClient + RizWEB +
the patched BoringSSL in one file), `include/ArsPandCore/*.h` and a CMake package (`find_package(ArsPandCore)`).

| platform | archives |
|---|---|
| Android 5.0+ (API 21) | `android-armeabi-v7a`, `android-arm64-v8a`, `android-x86`, `android-x86_64` |
| Linux / macOS / Windows | `x86_64`, `arm64` each |
| iOS | not in the workflow yet (section 8.1) |

An app needs only `libArsPandCore_full.a` and `ArsPandCore.h`. Do **not** link BoringSSL, RizWEB or netRectorClient
again next to it (duplicate symbols), and do not use another BoringSSL in the same process: the library needs the
patched one that is inside.

**From source.** `cmake -S . -B build && cmake --build build` (Qt Creator: open `CMakeLists.txt`). All dependencies are
fetched and patched by CMake. Details: `README.md`, section Build.

## 4. The life of the app

The numbers are the sections of the API document.

**First start (import, 7.1)**

1. The user types URL, username, password. `arspand_auth_check_server(url)`: refuses `http://`, bad hosts and ports.
2. `arspand_auth_create(url, user, password)`, then `arspand_auth_sync()` **on a worker thread**.
3. `ARSPAND_OK`: save URL, username and password in the **secure storage** (Android Keystore / iOS Keychain) and the text
   of `arspand_auth_data_json()` (it holds the etag). Show the servers and the notices.
   `ARSPAND_INVALID_CREDENTIALS`: show "wrong username or password", save nothing.
   `ARSPAND_SELLER_REQUIRED`: ask the user for the seller name, `arspand_auth_set_seller()`, sync again; save the seller too.
   Anything else: show `arspand_last_error()`, save nothing.

**Every later start**

1. Read the secrets from the secure storage, `arspand_auth_create`, `arspand_auth_restore_data(saved json)` (so the first
   sync sends the etag and the old servers are shown at once, even offline), `arspand_auth_set_callback`, `arspand_auth_start`.
2. The timer syncs now and then every `refreshIntervalSeconds` of the server (default 30 min; 5 min .. 24 h). Failures are
   retried after 30 s, 1 min, 2 min, 5 min; a 429 waits at least 5 min; never more than one sync per 10 s. The app does none of this.
3. In the callback: `data_changed` -> read the new JSON, update the list and **save it again**. `status != OK` -> see the table in
   section 9. Always forward to the UI thread; the callback runs on the library's thread.
4. When the app comes to the foreground call `arspand_auth_request_now()`.

**Connect (7.6)**

1. The user picks a server (default: the first). `arspand_core_create(auth, id, options)`; `arspand_core_run()` on its **own thread**.
2. Start hev-socks5-tunnel with the SOCKS5 address of the core (`127.0.0.1:1080` and `::1:1080` by default) and give the VPN layer the DNS server.
3. The UI shows `arspand_core_connected_tunnels()` (poll once a second). For the transferred data poll `arspand_core_uploaded_bytes()` /
   `arspand_core_downloaded_bytes()` too (section 5.1).
4. Disconnect: `arspand_core_stop()`, join the thread, `arspand_core_destroy()`, stop hev.

**Notices (7.5)**

After a successful sync take `arspand_auth_notices_json()`, show them one by one (oldest first), and call
`arspand_auth_mark_notices_shown({id})` **when the dialog is on the screen**. The library keeps what was shown in this run,
reports it to the server in the background and re-sends after a failure.

**Wrong password later (7.3).** The callback gets `ARSPAND_INVALID_CREDENTIALS` with `data_cleared = 1`. The library
already deleted its copy of settings, servers and notices and stopped trying: the app must **disconnect, delete its saved
copy** of the data, keep URL and username, and ask for a new password (`arspand_auth_set_credentials()` makes the timer try at once).

**Refused tunnel login.** ArsPandServer checks the same user name and password at every tunnel connection. If `arspand_core_auth_refused()` grows
(or the log shows `refused the user name / password`) the account no longer works on that server: call `arspand_auth_sync` (it answers
`INVALID_CREDENTIALS` when the password really changed; "Wrong password later" above), and after a new password create a new core. The library
retries a refused tunnel only every 30 s on its own.

**Disconnected by the server.** When the user is disconnected (ArsPandServer panel, or the RADIUS server), ArsPandServer sends a Yamux GoAway.
The library then closes all tunnels (the UDP one too), opens none for `settings.reconnectDelaySeconds` seconds (default 15, at most 3600) and then
connects again by itself; turning the screen on or off does not shorten the wait. `arspand_core_connected_tunnels()` is 0 meanwhile and
`arspand_core_next_retry_ms()` counts the wait down, so the app needs nothing new. The value is the one the core was created with: a changed
setting counts from the next Connect. If the login is refused after that wait, the next tries use the same delay (not the 30 s of a refused
password) until a tunnel is accepted. A lost network is not a disconnect: those tunnels are reconnected at once, as before.

## 5. C API reference

All in `ArsPandCore.h` (comments there are the full reference). Summary:

| function | meaning |
|---|---|
| `arspand_api_version()` | compare with `ARSPAND_API_VERSION` of the header you built against |
| `arspand_set_log_handler(fn)` | `fn(level, message)`; 0 error, 1 warning, 2 info, 3 debug. Set first |
| `arspand_last_error()` | text for the last failed call **of this thread** |
| `arspand_free(p)` | frees every `char*` returned by the library |
| `arspand_auth_check_server(url)` | 1 = acceptable address |
| `arspand_auth_create / destroy` | the account handle |
| `arspand_auth_set_callback(fn, ctx)` | `fn(ctx, status, http_status, data_changed, data_cleared, message)` on the timer thread |
| `arspand_auth_set_credentials / _seller / _server` | change the input; a timer that waits for it tries again |
| `arspand_auth_set_client_info(platform, os_version, app_version)` | `"android"` / `"ios"`, `"Android 14 (API 34)"`, `"0.1.0"`; sent as `platform`, `osVersion`, `appVersion` in the body of every request (sync and notices/seen), plus `coreVersion` (added by the core, = `arspand_core_version()`) and a header `User-Agent: ArsPand/<app> (<platform>; <os>) core/<core>`. Call it right after create. Empty = not sent |
| `arspand_core_version()` | the version of the library (CMake `project(... VERSION)`) |
| `arspand_core_next_retry_ms(core)` | ms until the next automatic reconnect try (as of the last loop slice, count down yourself); `-1` = none waiting. Back-off: 5, 10, 15, ... up to 30 s (a successful login starts it again at 5 s); 30 s after a refused login, `settings.reconnectDelaySeconds` after a disconnect by the server. For a "next try in N s" line under the Connect button |
| `arspand_auth_set_interval_seconds(n)` | 0 (default) = follow the server |
| `arspand_auth_set_ca_file(path)` | PEM bundle; **required on iOS** (section 8.3) |
| `arspand_auth_set_verify_tls(0)` | tests only |
| `arspand_auth_sync()` | one blocking sync, returns the status |
| `arspand_auth_sessions(auth, limit, before, &answer)` | the connection history (`POST sessions`), newest first, one page per call; `answer` is the JSON body as received (free it with `arspand_free`); `before` = 0 or the `nextBefore` of the previous page. One blocking request: not on the UI thread; call it only when the user opens the screen |
| `arspand_auth_change_password(auth, new, &answer)` | `POST password`. `ARSPAND_OK`: the library already uses the new password; **save it**; stop and recreate a running core (its tunnels still log in with the old one). `ARSPAND_BAD_REQUEST` + `weak_password` in `answer`: not 4 to 64 chars. `ARSPAND_PASSWORD_UNKNOWN` (100): no answer and the check with the new password got none either; the old one stays, a later 401 of a sync means it was changed. `ARSPAND_INVALID_CREDENTIALS`: the old password is wrong; sync |
| `arspand_auth_start / stop / request_now` | the timer |
| `arspand_auth_data_json()` | account, settings, servers, notices, etag (section 6) |
| `arspand_auth_restore_data(json) / clear_data()` | load a saved copy / forget everything |
| `arspand_auth_last_answer()` | the raw body of the last answer |
| `arspand_auth_notices_json()`, `_mark_notices_shown(ids, n)` | notices to show / report |
| `arspand_core_create(auth, id, options_json)`, `arspand_core_create_named(auth, name, options_json)` | tunnel to the server with this id / name (the first with that name); options below |
| `arspand_core_run / stop / destroy` | `run` blocks: own thread. 0 = clean stop, 1 = SOCKS5 port cannot be opened, 3 = TLS not available, 6 = user name / password longer than 255 bytes |
| `arspand_core_server_disconnects(core)` | how many times the server disconnected the user (GoAway). When it grows the server session is over: an app restarts its "this connection" time and traffic |
| `arspand_core_session_number / _session_uploaded_bytes / _session_downloaded_bytes` | **the current session**, by the server's rule: it is over when no tunnel is logged in (all dropped or a disconnect). The counters start from 0 again and the number goes up. A "this connection" page shows these (restart its duration when the number grows) |
| `arspand_core_auth_refused(core)` | how many tunnel connections ArsPandServer refused because of the user name / password. When it grows: `arspand_auth_sync` (the password may have changed; section 4) and create a new core |
| `arspand_core_uploaded_bytes / arspand_core_downloaded_bytes` | **the traffic of this connection**: bytes the apps of the phone sent into / received from the tunnels since `arspand_core_run` started, summed over all connected tunnels (and UDP). See section 5.1 |
| `arspand_core_connected_tunnels / udp_tunnel_up / set_screen_off` | state; **screen off: only `minTunnels` stay and the UDP idle time is shorter; on: up to `maxTunnels`**. Call it from the screen on/off events, also before `arspand_core_run` |

Status values: `ARSPAND_OK 0`, `INVALID_CREDENTIALS 1`, `ACCOUNT_DISABLED 2`, `SELLER_REQUIRED 3`, `TOO_MANY_ATTEMPTS 4`,
`BAD_REQUEST 5`, `SERVER_ERROR 6`, `NETWORK_ERROR 7`.

`options_json` of `arspand_core_create` (NULL = defaults; a member of the wrong type is an error):

```json
{"listenAddress":"localhost","listenPort":1080,"verbose":false,"tlsVerify":false,"tlsCaFile":"",
 "sniBypass":false,"keepAliveSeconds":30,"handshakeTimeoutSeconds":10,"udpIdleSeconds":60,"udpIdleScreenOffSeconds":15,"dnsPort":53}
```

**The app only selects a server** (`arspand_core_create(auth, id, ...)` or `arspand_core_create_named(auth, "SV1", ...)`); everything the
tunnel needs is taken from that entry and from the settings of the same data:

| from the server entry | used for |
|---|---|
| `host`, `port` | where the tunnels connect |
| `protocol` | `tls`: TLS with the server name `sni` (or `host` when `sni` is empty); `tcp`: plain |
| `header` | the handshake: Base64 decoded and sent **as it is** as the first bytes of every connection; `[random=10,160]` in it becomes a new random string (10..160 letters and digits) for every connection; an empty header = no handshake, the login starts at once. The answer of the server may be any bytes (it is set on the server's tunnel) and is not checked |
| `udpOverTcp` | UDP over the tunnel |
| `minTunnels`, `maxTunnels` | the screen-aware number of tunnels: **up to `maxTunnels` while the screen is on, `minTunnels` while it is off** (`arspand_core_set_screen_off`); the extra tunnels are closed when they carry no stream, and open again when the screen turns on |
| `settings.dns` | the DNS server that resolves `host` (UDP, with the system resolver as the fallback); empty = the system resolver |

**The login.** After the handshake and before any mux frame every tunnel connection sends the **user name and password of the account the
sync used** (`arspand_auth_create` / `set_credentials`; the core copies them when it is created, so a changed password needs a new core)
and waits for ArsPandServer's answer (auth packets of bytes 0..254, a different size and different bytes every time; see the README "Tunnel protocol"). A tunnel counts as connected
(`arspand_core_connected_tunnels`) only after the server accepted the login. If it refuses (`arspand_core_auth_refused` grows, a warning
`refused the user name / password` is logged), the connection is closed and the next try of that tunnel waits 30 s.

The app never resolves the host name itself and never replaces it by an IP. `country`, `name` and the rest are for the UI.

### 5.1 Traffic counters (uploaded / downloaded bytes)

```c
unsigned long long arspand_core_uploaded_bytes(ArsPandCore* core);     /* apps -> tunnels */
unsigned long long arspand_core_downloaded_bytes(ArsPandCore* core);   /* tunnels -> apps */
```

* **What is counted:** the payload of the mux streams, i.e. everything the apps of the phone push through the local SOCKS5 port: the data
  of every TCP connection and UDP flow, over **all tunnels together**. Each connection adds 10 bytes up (the SOCKS5 request) and 10 bytes
  down (its reply). The handshake, the login, the mux frame headers, TLS and the sync API are **not** counted. It is what the user
  "used", not the bytes on the wire (those are a bit more).
* **Since when:** since `arspand_core_run` started, i.e. **per connection**. A new core (every Connect) starts from 0. The values stay readable
  after `arspand_core_stop` until `arspand_core_destroy`, so the app can read the final numbers after the stop. They never decrease while
  the core runs; a tunnel that reconnects does not reset them.
* **Freshness:** refreshed by the event loop after every slice (at most about a second old). Poll once a second; it is a cheap atomic read.
  The functions are thread-safe and return 0 for a NULL core.
* **Speed:** the app computes it: `(now - before) / seconds` between two polls.
* **Totals over many connections** (e.g. "this month") are the app's job: add the final numbers of each core to a saved total. Note that the
  server's own accounting (`profiles[].totalRemaining` in the sync data) is the real quota; these counters are for showing the live session.
* Tested end to end against ArsPandServer: 3 connections with 300000 bytes each way gave `up = down = 900030` (900000 + 3 x 10).
  The CLI prints the same numbers at exit: `traffic of the applications: uploaded N bytes, downloaded M bytes`.

## 6. The data (JSON)

`arspand_auth_data_json()` has the shape of the `data` object of the server's answer (API document, sections 4 and 6):

```json
{"etag":"v1-...","serverTime":1765000000,"changed":true,
 "account":{"username":"ali","enable":true,"sharedUsers":1,"profiles":[{"id":1,"name":"Plan","nameForUsers":"Gold","status":"active",
            "remainingSeconds":86400,"totalRemaining":5000000000,"totalLimit":9000000000, "...":"see 6.4"}]},
 "settings":{"dns":"1.1.1.1","refreshIntervalSeconds":1800,"reconnectDelaySeconds":15},
 "configs":[{"id":3,"name":"Berlin","host":"de1.example.com","port":443,"country":"DE","protocol":"tls","sni":"cdn.example.com",
             "header":"R0VU...","udpOverTcp":true,"minTunnels":2,"maxTunnels":8}],
 "notices":[{"id":12,"title":"Welcome","body":"**Hello**","format":"markdown","direction":"auto","maxViews":3,"endsAt":0}]}
```

Differences from the raw answer: it is always the **complete** current state (the library applies `changed: false` answers
itself: only `account` and `serverTime` move) and `changed` is always `true`. **Nothing else is filtered or renamed**: every member the
server sent is in it, also the ones this version of the library does not know (a new profile field, a new setting, a new top-level
object) and also server entries the library cannot use (no host, bad port, protocol other than tcp / tls: `arspand_core_create` refuses
those). So the app can read, show and store any new field of the server without a new library; save the text as it is. Everything in the
app's UI comes from this one JSON.

What the **app** still does with it:

* **Flags**: `country` is two capital letters. Android and iOS: show the regional-indicator emoji (`U+1F1E6 + letter - 'A'` for each
  letter; "DE" -> two code points), a globe icon for `""`. Windows has no flag emoji: bundle SVG flags. (C++: `VpnConfig::countryFlag()`.)
* **Notices**: render the Markdown subset of the API document (6.3) yourself: headings `#`..`###`, `**bold**`, `*italic*`/`_italic_`, `~~strike~~`,
  `` `code` ``, links with the schemes `http`, `https`, `tg`, `mailto` only (anything else is plain text), `-`/`*` lists, `>` quotes;
  never interpret HTML. `direction` `rtl`/`ltr`/`auto` is the direction of the whole message (Persian text needs it).
* **Profiles** (`account.profiles`): show the first `active` one: used = limit - remaining; `remainingSeconds == -1` = not limited;
  prefer `nameForUsers`. Compare `endsAt`/`expiresAt` with `serverTime`, not with the phone's clock.
* **DNS**: `settings.dns` is used by the core to resolve the server host. Give the same address to the VPN layer (the DNS of the
  traffic that goes through the tunnel); "" = the phone's own.

## 7. Android

Minimum: Android 5.0 (API 21), ABIs `armeabi-v7a`, `arm64-v8a`, `x86`, `x86_64` (x86 = emulators).

### 7.1 Build

Put the four archives in the repository of the app, for example `third_party/ArsPandCore/<abi>/{lib,include}`, and link from the
app's `CMakeLists.txt` (NDK 27, `-DANDROID_PLATFORM=android-21`, **`ANDROID_STL=c++_static`**: the library is built with it, and a
Qt or other `c++_shared` app must use the same STL on both sides):

```cmake
set(ARS ${CMAKE_SOURCE_DIR}/third_party/ArsPandCore/${ANDROID_ABI})
add_library(arspand STATIC IMPORTED)
set_target_properties(arspand PROPERTIES IMPORTED_LOCATION ${ARS}/lib/libArsPandCore_full.a)
add_library(arspandjni SHARED arspand_jni.cpp)
target_include_directories(arspandjni PRIVATE ${ARS}/include/ArsPandCore)
target_link_libraries(arspandjni arspand log)
```

### 7.2 JNI bridge (sketch)

One `native` class; the long-running calls block, so Kotlin calls them from its own threads.

```cpp
// arspand_jni.cpp
#include "ArsPandCore.h"
#include <jni.h>
static JavaVM* g_vm; static jobject g_listener;     // global ref to the Kotlin listener

JNIEXPORT jint JNI_OnLoad(JavaVM* vm, void*) { g_vm = vm; return JNI_VERSION_1_6; }

static void onSync(void*, int status, int http, int changed, int cleared, const char* message) {
    JNIEnv* env; bool attached = g_vm->GetEnv((void**)&env, JNI_VERSION_1_6) != JNI_OK;
    if (attached) g_vm->AttachCurrentThread(&env, nullptr);          // the callback runs on the library's thread
    jclass c = env->GetObjectClass(g_listener);
    env->CallVoidMethod(g_listener, env->GetMethodID(c, "onSync", "(IIZZLjava/lang/String;)V"),
                        status, http, changed != 0, cleared != 0, env->NewStringUTF(message));
    if (attached) g_vm->DetachCurrentThread();
}

extern "C" JNIEXPORT jlong JNICALL Java_app_ArsPand_authCreate(JNIEnv* env, jclass, jstring url, jstring user, jstring pass) { /* GetStringUTFChars, arspand_auth_create */ }
extern "C" JNIEXPORT jstring JNICALL Java_app_ArsPand_authDataJson(JNIEnv* env, jclass, jlong h) {
    char* json = arspand_auth_data_json((ArsPandAuth*)h); jstring s = env->NewStringUTF(json); arspand_free(json); return s; }
// ... one thin function per C function; the core: coreCreate(auth, id, options), coreRun (blocks), coreStop, coreConnected,
//     coreUploadedBytes / coreDownloadedBytes (jlong, from arspand_core_uploaded_bytes / arspand_core_downloaded_bytes)
```

`NewStringUTF` wants *modified* UTF-8: Persian text is fine, but 4-byte characters (flag emoji, some emoji in notices) are not. Return the
JSON through `NewByteArray` and decode it as UTF-8 in Kotlin: `String(bytes, Charsets.UTF_8)`.

### 7.3 The app

* `VpnService` subclass: `Builder().addAddress(...).addRoute("0.0.0.0", 0).addDnsServer(settings.dns).establish()`, then hev-socks5-tunnel with the TUN
  descriptor and the core's SOCKS5 port. Keep the core thread and the sync timer in the **service**, not in an activity.
  Run it as a foreground service (notification), `START_STICKY`.
* The **app itself** must be excluded from the VPN (`addDisallowedApplication(packageName)`): the sync request must not go through the tunnel.
* Secrets: `EncryptedSharedPreferences` (or Keystore) for URL, username, password, seller and the saved data JSON. Never log the password,
  never put it in an intent.
* Certificates: Android's system CA directory is used automatically; `arspand_auth_set_ca_file` is not needed.
* Screen on/off: a `BroadcastReceiver` for `ACTION_SCREEN_OFF/ON` -> `arspand_core_set_screen_off`.
* Network changes: when the default network changes, `arspand_auth_request_now()`; the core reconnects lost tunnels by itself.
* `android:usesCleartextTraffic="false"`: the library does only HTTPS anyway.
* A working JNI / service example (with the old mux core) is in netRectorClient `example/android-mux-tunnel`.

## 8. iOS

### 8.1 Build (not verified yet)

The workflow does not build iOS. The library is portable and the CMake files treat Apple platforms like macOS (the archive is merged with
`libtool -static`), but **nobody has built or run it on iOS yet**: expect to fix small things on the first try. Plan:

```sh
cmake -S . -B build-ios -G Xcode -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_DEPLOYMENT_TARGET=15.0 \
      -DCMAKE_OSX_ARCHITECTURES=arm64 -DARSPAND_BUILD_CLI=OFF
cmake --build build-ios --config Release -- -sdk iphoneos          # and again with -sdk iphonesimulator (arm64;x86_64)
xcodebuild -create-xcframework -library <device>/libArsPandCore_full.a -headers include \
           -library <simulator>/libArsPandCore_full.a -headers include -output ArsPandCore.xcframework
```

Add `ArsPandCore.h` and a `module.modulemap` (`module ArsPandCore { header "ArsPandCore.h" export * }`) to the headers directory, and Swift can
`import ArsPandCore` and call the functions directly (the C API has no C++ in it). The iOS example in netRectorClient
(`example/ios-mux-tunnel`, with `scripts/buildNativeCore.sh` and `docs/ios-network-extension-guide.md`) shows the working extension setup, hev
integration and its pitfalls; read that guide first.

### 8.2 Structure

* **Packet Tunnel extension** (target `NEPacketTunnelProvider`): `arspand_core_create` / `run` on a thread, hev-socks5-tunnel on the utun
  descriptor, `NEPacketTunnelNetworkSettings` with `settings.dns`. The extension's memory limit is small (about 50 MB on iOS 15+, less on older versions; see the iOS guide in netRectorClient): keep the log off
  (`verbose: false`) and do not keep the notices or big strings in it.
* **App**: the screens, and the `ArsPandAuth` (sync, notices). Share the saved data JSON with the extension through the **Keychain access group**
  or an **App Group** container (not `UserDefaults.standard`). The extension reads the chosen server id and calls `arspand_core_create` with an
  `ArsPandAuth` it restored from that JSON (`arspand_auth_restore_data`), or the app passes the one server entry in the provider configuration.
* Secrets in the **Keychain** (kSecAttrAccessibleAfterFirstUnlock, because the extension starts in the background).
* A sync made while the VPN is on goes through the tunnel. If the saved server list is stale and the tunnel cannot come up, the sync has to work
  without it: sync before connecting (the app, not the extension, does the first sync). Not tested.

### 8.3 Certificates

iOS has no CA directory that the library can read. Bundle a PEM file of root certificates (for example Mozilla's `cacert.pem`) in the app and give its
path: `arspand_auth_set_ca_file(auth, path)`. The same for the tunnel, if you turn certificate checking on: `"tlsVerify":true,"tlsCaFile":path`.
Without it the API request fails (`ARSPAND_NETWORK_ERROR`, "can not load CA certificates"). Never switch verification off to work around this.

### 8.4 Swift sketch

```swift
let auth = arspand_auth_create(url, user, password)
arspand_auth_set_ca_file(auth, Bundle.main.path(forResource: "cacert", ofType: "pem"))
let context = Unmanaged.passRetained(self).toOpaque()
arspand_auth_set_callback(auth, { ctx, status, http, changed, cleared, message in
    let me = Unmanaged<AccountController>.fromOpaque(ctx!).takeUnretainedValue()
    DispatchQueue.main.async { me.synced(status: Int(status), changed: changed != 0, cleared: cleared != 0,
                                          message: String(cString: message!)) }    // copy the message now: it is valid during the call only
}, context)
arspand_auth_start(auth)

func currentData() -> Data? {
    guard let raw = arspand_auth_data_json(auth) else { return nil }
    defer { arspand_free(raw) }
    return String(cString: raw).data(using: .utf8)               // JSONDecoder
}
```

## 9. Rules the app must follow

(From the API document; the library does the first four itself, the app does the rest.)

| rule | who |
|---|---|
| Only `https`; the host name decides the seller, never connect by IP, never rewrite the host | library |
| Send the etag; replace (not merge) settings / configs / notices when changed | library |
| Retry 30 s / 1 / 2 / 5 min, 429 >= 5 min, at most one sync per 10 s | library |
| Only 401 `invalid_credentials` deletes data; every other failure keeps it | library |
| After 401: disconnect, delete the saved copy, keep URL and username, ask for a new password | **app** |
| `arspand_core_auth_refused()` grows: sync again, and create a new core after a new password (the core keeps the password it was created with) | **app** |
| 403 `account_disabled`: keep the data, show the message, may refuse to start tunnels | **app** |
| Save URL, username, password (and seller) in the OS secure storage after the first successful sync; never log or put in a URL | **app** |
| Sync at start, after every foreground (`request_now`), then by the timer | **app** (timer: library) |
| Show notices after the user is in the app; report each when it is **displayed** | **app** |
| Treat every server string as untrusted text: no HTML, no script, links only with the four schemes | **app** |
| If the connected server vanished or changed after a refresh, tell the user; never drop a working connection just because of a refresh | **app** |

Statuses in the callback:

| status | meaning | the app |
|---|---|---|
| `OK` | data fresh (`data_changed` tells if it changed) | update the UI, save the JSON |
| `INVALID_CREDENTIALS` | account removed / password changed | section 4, "Wrong password later" |
| `ACCOUNT_DISABLED` | switched off | show `message`, keep data |
| `SELLER_REQUIRED` | several sellers have this username | ask for the seller, `set_seller` |
| `TOO_MANY_ATTEMPTS` | too many wrong passwords | keep data; the library waits 5 min |
| `BAD_REQUEST` | a bug | log it, keep data |
| `SERVER_ERROR`, `NETWORK_ERROR` | server down, offline, captive portal | keep data, the library retries |

**Threads.** Every function may be called from any thread, except: `arspand_auth_sync` and `arspand_core_run` block and must not run on the UI thread; callbacks run on the library's thread (attach it to the JVM on Android); never destroy a handle
inside its own callback; call `arspand_core_destroy` only after `arspand_core_run` returned.

## 10. Limits and open points

* **iOS is not built or tested yet** (section 8.1). Android is built for the four ABIs and compiled, but not run, in CI. The Linux build runs the tests.
* The number of tunnels follows only the **screen** (max on, min off). It does not grow or shrink with the load.
* An empty `header` means "no handshake" and a non-empty one is sent as it is. The server may answer it with **any bytes** (not empty):
  the answer is not checked, the login follows its first bytes (README "Handshake"). ArsPandServer accepts every handshake, also a request with only the login (no handshake).
* `[random=a,b]` in a header (random letters and digits, a..b of them, new for every connection) is not in the API document; it is in the data of
  the real server, and only the client can make it per connection. ArsPandServer accepts any text, so letters and digits are fine.
* The login is the account of the sync: when the password changes, the app signs in again and creates a new core (a running core keeps the old one).
* The DNS server is asked directly over UDP (port 53), outside the tunnel, before the tunnel exists. On Android the app must be excluded from its own VPN
  (`addDisallowedApplication`) so that this and the sync request do not loop into the tunnel.
* `listenAddress` defaults to `localhost` (both loopbacks) in the C API; the command line tool still defaults to `0.0.0.0`.
* Windows: flags need bundled SVGs; the Windows build only links the library and needs a TUN layer (e.g. wintun + hev) of its own.
* There is no C API for the CLI-only options (`--header`, `--ws-key`, ...): they belong to the old fixed handshake, which the server header replaces.

## 11. Repositories

Recommended split (decision for the owner; nothing depends on it technically):

| repository | contents |
|---|---|
| `ArsPandCore` (this) | the library, the C API, the CI that publishes the archives |
| `ArsPandAndroid` | Gradle app, JNI bridge, `VpnService`, hev-socks5-tunnel; downloads the four Android archives of a **pinned core release** |
| `ArsPandiOS` | Xcode project (app + Packet Tunnel extension), Swift wrappers, hev-socks5-tunnel; consumes the xcframework of a pinned core release |
| `ArsPandDesktop` (later) | Qt app consuming the desktop archives |
| `ArsPandServer` | the server (already planned) |

Why: the apps have different toolchains, signing secrets, store release cadences and CI runners (Gradle and Play signing; Xcode, certificates and
the Network Extension entitlement), and a bug fix in the core must not force a store release of the other platform. Keep the shared pieces in
one place: the C API header and the data contract live in ArsPandCore; each app pins a core release tag and updates it deliberately.
