#ifndef ARSPANDCORE_H
#define ARSPANDCORE_H

/* ArsPandCore: the C API for the apps (Android JNI, iOS / Swift, Windows, Qt).
 *
 * Plain C, so every language can call it. Strings are UTF-8. A string returned as `char*` belongs to the caller: free it
 * with arspand_free(). Handles are created and destroyed by the caller. The functions are thread-safe unless noted.
 *
 *   1. ArsPandAuth   the account: sign in to the MikroBase server (sync), keep the settings / servers / notices, refresh on a timer
 *   2. ArsPandCore   the tunnel: connects to one of the servers and listens for SOCKS5 on the phone (hev-socks5-tunnel connects to it)
 *
 * The data of the server is handed to the application as JSON (arspand_auth_data_json): its shape is the "data" object of the
 * server's answer, see docs/ArsPandCore.md. The auth part needs the library to be built with RizWEB (ARSPAND_USE_RIZWEB, on by default).
 */

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ARSPAND_API_VERSION 1

/* result of a sync (the status of the callback and of arspand_auth_sync) */
enum {
    ARSPAND_OK = 0,                     /* 200: the data is in arspand_auth_data_json() */
    ARSPAND_INVALID_CREDENTIALS = 1,    /* 401: wrong user name / password; the configs, settings and notices were deleted */
    ARSPAND_ACCOUNT_DISABLED = 2,       /* 403: switched off by the seller; keep the data, show the message */
    ARSPAND_SELLER_REQUIRED = 3,        /* 409: ask for the seller name, arspand_auth_set_seller(), sync again */
    ARSPAND_TOO_MANY_ATTEMPTS = 4,      /* 429: wait several minutes */
    ARSPAND_BAD_REQUEST = 5,            /* 400: a bug of the application */
    ARSPAND_SERVER_ERROR = 6,           /* 5xx or an answer the API does not define: keep the data, retry later */
    ARSPAND_NETWORK_ERROR = 7           /* no connection, timeout, TLS error, not JSON: keep the data, retry later */
};

const char* arspand_core_version(void);            /* the version of this library, e.g. "1.0.0" (also sent to the API as coreVersion) */
int arspand_api_version(void);                      /* ARSPAND_API_VERSION of the library: compare with the header you compiled against */
void arspand_free(void* pointer);                   /* frees what a function returned (NULL is fine) */
const char* arspand_last_error(void);               /* why the last call of this thread failed; valid until its next call */

/* The log of the library (level: 0 error, 1 warning, 2 info, 3 debug). Set it before anything else; it is called from
 * the library's threads. NULL switches the log off. */
void arspand_set_log_handler(void (*handler)(int level, const char* message));

/* ------------------------------------------------------------------------------------------------ ArsPandAuth */

typedef struct ArsPandAuth ArsPandAuth;

/* Called on the library's thread after every finished sync of the timer (not for arspand_auth_sync). |message| is the text to show
 * (the server's, or ours), "" when status is ARSPAND_OK; it is valid during the call only. When |data_changed| is set the
 * settings / configs / notices are new: read them with arspand_auth_data_json(). |data_cleared|: they were deleted (401). Keep it short;
 * do not destroy the handle inside it. On Android attach the thread to the JVM first (JavaVM::AttachCurrentThread). */
typedef void (*ArsPandAuthCallback)(void* context, int status, int http_status, int data_changed, int data_cleared, const char* message);

/* Import step 1: is |server| an acceptable address (https, a host, a valid port)? 1 = yes; 0 = no, arspand_last_error() says why. */
int arspand_auth_check_server(const char* server);

/* |server| is what the user typed: host, host:port or https://host[:port][/prefix]. NULL on error (arspand_last_error). */
ArsPandAuth* arspand_auth_create(const char* server, const char* user, const char* password);
void arspand_auth_destroy(ArsPandAuth* auth);       /* stops the timer; do not call it from the callback */

void arspand_auth_set_callback(ArsPandAuth* auth, ArsPandAuthCallback callback, void* context);
void arspand_auth_set_server(ArsPandAuth* auth, const char* server);
void arspand_auth_set_credentials(ArsPandAuth* auth, const char* user, const char* password);   /* also lets a timer that waits for a new password try again */
void arspand_auth_set_seller(ArsPandAuth* auth, const char* seller);
void arspand_auth_set_client_info(ArsPandAuth* auth, const char* platform, const char* os_version, const char* app_version);   /* who is asking, sent with every request: platform ("android", "ios"), os_version ("Android 14 (API 34)"), app_version ("0.1.0"); the core adds its own coreVersion and a User-Agent. Call it right after create. NULL or empty = not sent */
void arspand_auth_set_interval_seconds(ArsPandAuth* auth, unsigned seconds);    /* 0 (default): the server's refreshIntervalSeconds */
void arspand_auth_set_ca_file(ArsPandAuth* auth, const char* pem_file);         /* iOS and Windows have no system CA directory: give a PEM bundle (before the first request) */
void arspand_auth_set_verify_tls(ArsPandAuth* auth, int verify);                /* default 1; 0 for tests only */

int arspand_auth_sync(ArsPandAuth* auth);           /* one sync from the calling thread (blocks, up to the timeout); returns the status. Not on the UI thread */
void arspand_auth_start(ArsPandAuth* auth);         /* the timer: a sync now, then one per refresh interval, with the retry rules of the API */
void arspand_auth_stop(ArsPandAuth* auth);
int arspand_auth_request_now(ArsPandAuth* auth);    /* 1 when the timer was asked for a sync, 0 when it is not started */

char* arspand_auth_data_json(ArsPandAuth* auth);                /* account, settings, configs, notices, etag, serverTime as JSON; free it */
int arspand_auth_restore_data(ArsPandAuth* auth, const char* json);     /* load a saved arspand_auth_data_json(): 1 = ok, 0 = invalid. The next sync sends its etag */
void arspand_auth_clear_data(ArsPandAuth* auth);
char* arspand_auth_last_answer(ArsPandAuth* auth);              /* the body of the latest answer exactly as received, "" before the first; free it */

char* arspand_auth_notices_json(ArsPandAuth* auth);             /* JSON array of the notices to show now (not ended, not shown in this run), oldest first; free it */
void arspand_auth_mark_notices_shown(ArsPandAuth* auth, const long long* ids, int count);   /* call when a notice is on the screen: counted by the server in the background */

/* The connection history (RADIUS sessions) of the user, newest first. Call it only when the user opens that screen, never in the background.
 * One request from the calling thread (blocks, up to the timeout; not on the UI thread). |limit| 1..100, |before| 0 = first page, else the
 * "nextBefore" of the previous answer. Returns the status (ARSPAND_OK...); arspand_last_error() has the text of a failure. When |answer_json|
 * is not NULL it receives the body of the answer exactly as received (free it with arspand_free; NULL when none came):
 * {"ok":true,"data":{"serverTime":..,"nextBefore":..,"sessions":[{"id","active","startedAt","endedAt","durationSeconds","framedIp",
 * "downloadBytes","uploadBytes","terminateCause"}]}}. ARSPAND_INVALID_CREDENTIALS: ask for a sync (the password changed or the account is gone). */
int arspand_auth_sessions(ArsPandAuth* auth, unsigned limit, long long before, char** answer_json);

/* Changes the password of the account: the saved password is the old one. ARSPAND_OK: the library uses the new password from now on (sync,
 * notices, cores created later; a running core keeps the old one: stop and create it again) and the application MUST save it. ARSPAND_BAD_REQUEST
 * with "code":"weak_password" in |answer_json|: not 4 to 64 characters. ARSPAND_PASSWORD_UNKNOWN: no answer came and the server could not be
 * asked either: the password may be changed; the old one stays in the library (a later ARSPAND_INVALID_CREDENTIALS of a sync means it was).
 * |answer_json| as above. ARSPAND_INVALID_CREDENTIALS: the old password is wrong; ask for a sync. */
#define ARSPAND_PASSWORD_UNKNOWN 100
int arspand_auth_change_password(ArsPandAuth* auth, const char* new_password, char** answer_json);

/* ------------------------------------------------------------------------------------------------ ArsPandCore */

typedef struct ArsPandCore ArsPandCore;

/* Creates the tunnel to the server |config_id| of |auth| (an "id" of arspand_auth_data_json()). Everything the tunnel needs comes from that
 * server entry and from the settings of the same data: address, TCP or TLS and the TLS name, the handshake header, UDP, the number of
 * tunnels (max while the screen is on, min while it is off: arspand_core_set_screen_off), and the DNS server that resolves the host of the
 * server. The app only selects the server. The tunnel does not start yet.
 * |options_json| may be NULL or a JSON object; every member is optional:
 *   "listenAddress"  "localhost" (default: both loopbacks) | "127.0.0.1" | "::1" | an address
 *   "listenPort"     SOCKS5 port, default 1080
 *   "verbose"        debug log
 *   "tlsVerify"      verify the server certificate (default false); "tlsCaFile": PEM bundle (iOS, Windows)
 *   "sniBypass"      record-layer SNI bypass of TLS tunnels (needs the patched BoringSSL, ArsPandServer)
 *   "keepAliveSeconds", "handshakeTimeoutSeconds", "udpIdleSeconds", "udpIdleScreenOffSeconds"
 *   "dnsPort"        port of the DNS server of the settings (tests only; 53)
 * NULL on error (unknown id, bad header, bad options): arspand_last_error(). */
ArsPandCore* arspand_core_create(ArsPandAuth* auth, long long config_id, const char* options_json);

/* The same, the server picked by its name (the first with that name). */
ArsPandCore* arspand_core_create_named(ArsPandAuth* auth, const char* name, const char* options_json);

/* Runs the tunnel on the calling thread until arspand_core_stop(). Returns 0 after a clean stop, 1 when the SOCKS5 port
 * cannot be opened. Give it its own thread. */
int arspand_core_run(ArsPandCore* core);
void arspand_core_stop(ArsPandCore* core);          /* thread-safe; may be called before arspand_core_run (it then returns at once) */
int arspand_core_connected_tunnels(ArsPandCore* core);      /* tunnels that finished the handshake AND the login right now */
unsigned arspand_core_server_disconnects(ArsPandCore* core);   /* how many times the server disconnected the user (GoAway: the panel or RADIUS) since the start; when it grows, the server session is over and the next connection is a new one */
unsigned arspand_core_auth_refused(ArsPandCore* core);      /* tunnel connections ArsPandServer refused because of the user name / password since the start; when it grows: sign in again (arspand_auth_sync), the password may have changed, and create a new core */
char* arspand_core_device_id(ArsPandCore* core);                          /* the Device-ID of this core as 16 hex digits (8 random bytes made when the core was created and sent in the login of every tunnel; ArsPandServer shows the same text). Free with arspand_free. NULL for a NULL core */
unsigned long long arspand_core_uploaded_bytes(ArsPandCore* core);      /* bytes the apps of the phone sent into the tunnels since arspand_core_run started (stream payload, all tunnels and UDP; not handshake / login / mux headers / TLS). Updated after every loop slice (at most about a second old); stays readable after the stop. It counts one connection: a new core starts from 0. */
int arspand_core_next_retry_ms(ArsPandCore* core);                      /* milliseconds until the next try to connect a tunnel that is down, as of the last loop slice (at most about a second old; count down yourself between calls). -1: no try is waiting (all tunnels are connected, or a try is running right now). Retries are automatic: 5 s after the first failure, 5 s more after each next one, up to 30 s (30 s after the server refused the login; settings.reconnectDelaySeconds, default 15 s, after the server disconnected the user). Used for "Connecting... next try in N s". */
unsigned long long arspand_core_downloaded_bytes(ArsPandCore* core);    /* the same for the bytes received from the tunnels */
/* The session, by the same rule as ArsPandServer: it is over when no tunnel is logged in (all dropped, or the server disconnected
 * the user); the next login tells the server, which ends what it still has of it. For a "this connection" page use these: */
unsigned arspand_core_session_number(ArsPandCore* core);                        /* 1 for the first session, one more after each one that ended (restart the "connected since" time when it grows) */
unsigned long long arspand_core_session_uploaded_bytes(ArsPandCore* core);      /* like arspand_core_uploaded_bytes, of the current session only */
unsigned long long arspand_core_session_downloaded_bytes(ArsPandCore* core);
int arspand_core_udp_tunnel_up(ArsPandCore* core);          /* 1 while the UDP tunnel is connected (or connecting) */
void arspand_core_set_screen_off(ArsPandCore* core, int screen_off);    /* 1: only the server's minTunnels stay (idle extra ones close), shorter UDP idle time; 0: up to maxTunnels */
void arspand_core_destroy(ArsPandCore* core);       /* after arspand_core_run has returned */

#ifdef __cplusplus
}
#endif

#endif /* ARSPANDCORE_H */
