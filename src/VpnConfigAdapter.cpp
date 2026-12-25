#include "VpnConfigAdapter.h"

#include <algorithm>

bool makeClientConfig(const VpnConfig& server, const VpnSettings& settings, const ClientConfig& base, ClientConfig& result, std::string& error)
{
    std::string header;
    if (!server.headerBytes(header)) {
        error = "the header of the server is not valid Base64 (or longer than 4096 bytes)";
        return false;
    }

    result = base;
    result.cdnAddress = server.host;
    result.cdnPort = static_cast<uint16_t>(server.port);
    result.useTls = server.isTls();
    result.tlsServerName = server.isTls() ? server.tlsServerName() : std::string();
    result.useRawHandshake = true;
    result.rawHandshake = header;
    result.udpEnabled = server.udpOverTcp;
    const int maxTunnels = std::min(std::max(server.maxTunnels, DefaultClientConfig::MinTunnelCount), DefaultClientConfig::MaxTunnelCount);
    result.maxTunnelCount = maxTunnels;
    result.minTunnelCount = std::min(std::max(server.minTunnels, DefaultClientConfig::MinTunnelCount), maxTunnels);
    result.tunnelCount = maxTunnels;
    result.dnsServer = settings.dns;
    result.disconnectedRetrySeconds = settings.reconnectDelaySeconds;
    return true;
}
