#include "VpnData.h"

#include <algorithm>

namespace {

const size_t MaxHeaderBytes = 4096;

std::string text(const JsonValue& object, const char* key)
{
    return object[key].asString();
}

long long number(const JsonValue& object, const char* key, long long fallback = 0)
{
    return object[key].asInt(fallback);
}

VpnProfile readProfile(const JsonValue& json)
{
    VpnProfile profile;
    profile.id = number(json, "id");
    profile.profileId = number(json, "profileId");
    profile.name = text(json, "name");
    profile.nameForUsers = text(json, "nameForUsers");
    profile.status = text(json, "status");
    profile.assignedAt = number(json, "assignedAt");
    profile.startedAt = number(json, "startedAt");
    profile.expiresAt = number(json, "expiresAt");
    profile.endedAt = number(json, "endedAt");
    profile.remainingSeconds = number(json, "remainingSeconds", -1);
    profile.downloadRemaining = number(json, "downloadRemaining");
    profile.uploadRemaining = number(json, "uploadRemaining");
    profile.totalRemaining = number(json, "totalRemaining");
    profile.validitySeconds = number(json, "validitySeconds");
    profile.downloadLimit = number(json, "downloadLimit");
    profile.uploadLimit = number(json, "uploadLimit");
    profile.totalLimit = number(json, "totalLimit");
    return profile;
}

JsonValue writeProfile(const VpnProfile& p)
{
    JsonValue json = JsonValue::object();
    json.set("id", p.id).set("profileId", p.profileId).set("name", p.name).set("nameForUsers", p.nameForUsers);
    json.set("status", p.status).set("assignedAt", p.assignedAt).set("startedAt", p.startedAt);
    json.set("expiresAt", p.expiresAt).set("endedAt", p.endedAt).set("remainingSeconds", p.remainingSeconds);
    json.set("downloadRemaining", p.downloadRemaining).set("uploadRemaining", p.uploadRemaining);
    json.set("totalRemaining", p.totalRemaining).set("validitySeconds", p.validitySeconds);
    json.set("downloadLimit", p.downloadLimit).set("uploadLimit", p.uploadLimit).set("totalLimit", p.totalLimit);
    return json;
}

VpnAccount readAccount(const JsonValue& json)
{
    VpnAccount account;
    account.username = text(json, "username");
    account.enable = json["enable"].asBool();
    account.sharedUsers = static_cast<int>(number(json, "sharedUsers"));
    const JsonValue& profiles = json["profiles"];
    for (size_t i = 0; i < profiles.size(); i++)
        account.profiles.push_back(readProfile(profiles[i]));
    return account;
}

JsonValue writeAccount(const VpnAccount& account)
{
    JsonValue profiles = JsonValue::array();
    for (const VpnProfile& profile : account.profiles)
        profiles.push(writeProfile(profile));
    JsonValue json = JsonValue::object();
    json.set("username", account.username).set("enable", account.enable).set("sharedUsers", account.sharedUsers);
    json.set("profiles", profiles);
    return json;
}

VpnSettings readSettings(const JsonValue& json)
{
    VpnSettings settings;
    settings.dns = text(json, "dns");
    const long long interval = number(json, "refreshIntervalSeconds", 0);
    if (interval > 0)
        settings.refreshIntervalSeconds = static_cast<unsigned>(std::min<long long>(interval, 86400));
    return settings;
}

bool readConfig(const JsonValue& json, VpnConfig& config)
{
    if (!json.isObject())
        return false;
    config.id = number(json, "id");
    config.name = text(json, "name");
    config.host = text(json, "host");
    const long long port = number(json, "port");
    config.country = text(json, "country");
    config.protocol = text(json, "protocol");
    config.sni = text(json, "sni");
    config.header = text(json, "header");
    config.udpOverTcp = json["udpOverTcp"].asBool();
    const long long minTunnels = std::max<long long>(1, number(json, "minTunnels", 1));
    const long long maxTunnels = std::min<long long>(64, std::max(minTunnels, number(json, "maxTunnels", minTunnels)));
    config.minTunnels = static_cast<int>(std::min<long long>(minTunnels, maxTunnels));
    config.maxTunnels = static_cast<int>(maxTunnels);

    if (config.host.empty() || port < 1 || port > 65535)
        return false;
    if (config.protocol != "tcp" && config.protocol != "tls")
        return false;
    config.port = static_cast<int>(port);
    return true;
}

JsonValue writeConfig(const VpnConfig& c)
{
    JsonValue json = JsonValue::object();
    json.set("id", c.id).set("name", c.name).set("host", c.host).set("port", c.port).set("country", c.country);
    json.set("protocol", c.protocol).set("sni", c.sni).set("header", c.header).set("udpOverTcp", c.udpOverTcp);
    json.set("minTunnels", c.minTunnels).set("maxTunnels", c.maxTunnels);
    return json;
}

VpnNotice readNotice(const JsonValue& json)
{
    VpnNotice notice;
    notice.id = number(json, "id");
    notice.title = text(json, "title");
    notice.body = text(json, "body");
    notice.format = json["format"].isString() ? text(json, "format") : "markdown";
    notice.direction = json["direction"].isString() ? text(json, "direction") : "auto";
    notice.maxViews = number(json, "maxViews");
    notice.endsAt = number(json, "endsAt");
    return notice;
}

JsonValue writeNotice(const VpnNotice& n)
{
    JsonValue json = JsonValue::object();
    json.set("id", n.id).set("title", n.title).set("body", n.body).set("format", n.format);
    json.set("direction", n.direction).set("maxViews", n.maxViews).set("endsAt", n.endsAt);
    return json;
}

} // namespace

// ---- helpers

bool decodeBase64(const std::string& input, std::string& bytes)
{
    bytes.clear();
    unsigned buffer = 0;
    int bits = 0;
    size_t padding = 0;
    for (const char c : input) {
        int value;
        if (c >= 'A' && c <= 'Z') value = c - 'A';
        else if (c >= 'a' && c <= 'z') value = c - 'a' + 26;
        else if (c >= '0' && c <= '9') value = c - '0' + 52;
        else if (c == '+') value = 62;
        else if (c == '/') value = 63;
        else if (c == '=') { padding++; continue; }
        else { bytes.clear(); return false; }            // (no whitespace, no URL alphabet: the server sends the standard one)
        if (padding) { bytes.clear(); return false; }    // data after '='
        buffer = (buffer << 6) | static_cast<unsigned>(value);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            bytes.push_back(static_cast<char>((buffer >> bits) & 0xFF));
        }
    }
    if (padding > 2 || (padding && (input.size() % 4) != 0) || bits == 6) {     // (6 spare bits: one character too many)
        bytes.clear();
        return false;
    }
    return true;
}

// ---- structures

const std::string& VpnProfile::displayName() const
{
    return nameForUsers.empty() ? name : nameForUsers;
}

const VpnProfile* VpnAccount::activeProfile() const
{
    for (const VpnProfile& profile : profiles)
        if (profile.status == "active")
            return &profile;
    return nullptr;
}

bool VpnConfig::fromJson(const JsonValue& json, VpnConfig& config)
{
    return readConfig(json, config);
}

bool VpnConfig::isTls() const
{
    return protocol == "tls";
}

const std::string& VpnConfig::tlsServerName() const
{
    return sni.empty() ? host : sni;
}

bool VpnConfig::headerBytes(std::string& bytes) const
{
    if (!decodeBase64(header, bytes) || bytes.size() > MaxHeaderBytes) {
        bytes.clear();
        return false;
    }
    return true;
}

std::string VpnConfig::countryFlag() const
{
    if (country.size() != 2)
        return std::string();
    std::string flag;
    for (const char c : country) {
        if (c < 'A' || c > 'Z')
            return std::string();
        flag += "\xF0\x9F\x87";                                          // U+1F1E6 + (letter - 'A') as UTF-8
        flag += static_cast<char>(0xA6 + (c - 'A'));
    }
    return flag;
}

// ---- VpnData

const VpnConfig* VpnData::findConfig(long long id) const
{
    for (const VpnConfig& config : configs)
        if (config.id == id)
            return &config;
    return nullptr;
}

bool VpnData::apply(const JsonValue& data, bool full, bool& changed, std::string& error)
{
    changed = false;
    if (!data.isObject()) {
        error = "the answer has no \"data\" object";
        return false;
    }

    account = readAccount(data["account"]);
    serverTime = number(data, "serverTime");
    changed = full || data["changed"].asBool();
    if (!changed)
        return true;

    etag = text(data, "etag");
    settings = readSettings(data["settings"]);
    configs.clear();
    const JsonValue& configList = data["configs"];
    for (size_t i = 0; i < configList.size(); i++) {
        VpnConfig config;
        if (readConfig(configList[i], config))
            configs.push_back(config);
    }
    notices.clear();
    const JsonValue& noticeList = data["notices"];
    for (size_t i = 0; i < noticeList.size(); i++)
        if (noticeList[i].isObject())
            notices.push_back(readNotice(noticeList[i]));
    return true;
}

JsonValue VpnData::toJson() const
{
    JsonValue configList = JsonValue::array();
    for (const VpnConfig& config : configs)
        configList.push(writeConfig(config));
    JsonValue noticeList = JsonValue::array();
    for (const VpnNotice& notice : notices)
        noticeList.push(writeNotice(notice));

    JsonValue settingsJson = JsonValue::object();
    settingsJson.set("dns", settings.dns).set("refreshIntervalSeconds", static_cast<long long>(settings.refreshIntervalSeconds));

    JsonValue json = JsonValue::object();
    json.set("etag", etag).set("serverTime", serverTime).set("changed", true).set("account", writeAccount(account));
    json.set("settings", settingsJson).set("configs", configList).set("notices", noticeList);
    return json;
}

void VpnData::clearContent()
{
    *this = VpnData();
}
