#ifndef VPNDATA_H
#define VPNDATA_H

#include "DefaultClientConfig.h"

#include "JsonValue.h"

#include <string>
#include <vector>

// The data the server hands out (docs: MikroBase "VPN app API", sections 4 and 6). Plain structures, only the
// C++ standard library: the application layers (JNI, Swift, Qt) can read them directly.

// One plan of the customer (account.profiles[]). Informational: nothing here is needed to connect.
struct VpnProfile
{
    long long id = 0;
    long long profileId = 0;
    std::string name;
    std::string nameForUsers;                   // show this one when it is not empty (displayName())
    std::string status;                         // "active" / "waiting" / "expired"
    long long assignedAt = 0;                   // Unix seconds, 0 = not set
    long long startedAt = 0;
    long long expiresAt = 0;
    long long endedAt = 0;
    long long remainingSeconds = -1;            // -1 = time is not limited
    long long downloadRemaining = 0;            // bytes left (0 together with a 0 limit = not limited)
    long long uploadRemaining = 0;
    long long totalRemaining = 0;
    long long validitySeconds = 0;
    long long downloadLimit = 0;                // bytes, 0 = unlimited
    long long uploadLimit = 0;
    long long totalLimit = 0;
    std::string rateLimit;                      // speed limits as the seller wrote them ("" = none)
    std::string rateUpload;
    std::string rateDownload;

    const std::string& displayName() const;
};

// The customer's state. Always present in an answer and changing all the time (remaining volume / time).
struct VpnAccount
{
    std::string username;
    bool enable = false;
    int sharedUsers = 0;
    std::vector<VpnProfile> profiles;

    const VpnProfile* activeProfile() const;    // the first profile with status "active", or nullptr
};

struct VpnSettings
{
    std::string dns;                            // IPv4 / IPv6 address the tunnel MUST use; "" = use the phone's own DNS
    unsigned refreshIntervalSeconds = 1800;     // how often to ask again while the app runs
    unsigned reconnectDelaySeconds = DefaultClientConfig::ReconnectDelayAfterDisconnectSeconds;    // wait after the server disconnected the user
};

// One VPN server, in the order the seller wants (keep it in the UI).
struct VpnConfig
{
    long long id = 0;                           // stable: keep the user's selection by it
    std::string name;
    std::string host;                           // domain or IP to connect to
    int port = 0;                               // TCP port, 1..65535
    std::string country;                        // ISO 3166-1 alpha-2 in capitals, or ""
    std::string protocol;                       // "tcp" or "tls": use exactly this transport
    std::string sni;                            // TLS server name ("" = host); with tcp it is already inside |header|
    std::string header;                         // Base64 of the handshake bytes, "" = none (headerBytes() decodes it)
    bool udpOverTcp = false;
    int minTunnels = 1;                         // >= 1
    int maxTunnels = 1;                         // >= minTunnels, <= 64

    // Reads one element of "configs". false: it cannot be used (no host, port outside 1..65535, protocol other than tcp / tls).
    // min / max tunnels are clamped to 1..64 (max >= min).
    static bool fromJson(const JsonValue& json, VpnConfig& config);

    bool isTls() const;
    const std::string& tlsServerName() const;   // |sni|, or |host| when |sni| is empty
    bool headerBytes(std::string& bytes) const; // decodes |header| (false: not valid Base64 or longer than 4096 bytes)
    std::string countryFlag() const;            // the flag as two regional-indicator emoji (UTF-8), "" when |country| is not set
};

// A message for the user (Markdown subset, see the API document).
struct VpnNotice
{
    long long id = 0;
    std::string title;
    std::string body;
    std::string format;                         // "markdown" in v1
    std::string direction;                      // "auto", "rtl" or "ltr"
    long long maxViews = 0;                     // 0 = every time until the seller removes it
    long long endsAt = 0;                       // Unix seconds after which it must not be shown, 0 = no end
};

// Everything one `sync` leaves in the client. The typed members are what the library itself needs; |raw| is the complete
// "data" object exactly as the server sent it (every member, also the ones this version does not know), which the
// applications read through toJson(): new server fields reach the apps without a new library.
struct VpnData
{
    std::string etag;                           // of settings + configs + notices; "" = nothing received yet
    long long serverTime = 0;                   // server clock (Unix seconds) at the last answer
    VpnAccount account;
    VpnSettings settings;
    std::vector<VpnConfig> configs;
    std::vector<VpnNotice> notices;
    JsonValue raw;                              // the "data" object as received (replaced as a whole when "changed", the account always)

    bool hasContent() const { return !etag.empty(); }
    const VpnConfig* findConfig(long long id) const;        // nullptr when there is none with this id

    // Applies the "data" object of a successful answer. |account| and |serverTime| are always replaced. Settings,
    // configs, notices and the etag are replaced as a whole (never merged) when the answer says "changed": true,
    // or when |full| is set (restoring a saved state). Configs that cannot be used (no host, port outside 1..65535,
    // protocol other than tcp / tls) are skipped. Returns false with |error| when |data| is not an object.
    bool apply(const JsonValue& data, bool full, bool& changed, std::string& error);

    // |raw|, with "changed": true: the same members as the server's "data" object, complete. It can be saved and given to
    // apply(..., full = true) later. Nothing is filtered: also servers this library cannot use are in it.
    JsonValue toJson() const;
    void clearContent();                        // settings, configs, notices and etag (account too) are deleted
};

bool decodeBase64(const std::string& text, std::string& bytes);

#endif // VPNDATA_H
