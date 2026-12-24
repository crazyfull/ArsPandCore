#include "TunnelAuthentication.h"

#include "AuthPacket.h"
#include "DeviceId.h"

namespace TunnelAuthentication {

bool makeRequest(const std::string& username, const std::string& password, const std::string& deviceId, std::string& request)
{
    if (username.empty() || username.size() > MaxFieldLength || password.size() > MaxFieldLength)
        return false;
    if (!deviceId.empty() && deviceId.size() != DeviceId::Length)
        return false;

    std::string content;
    content += static_cast<char>(username.size());
    content += username;
    content += static_cast<char>(password.size());
    content += password;
    content += deviceId;

    request = AuthPacket::encodeRandom(content, 0, 96);
    return true;
}

Response parseResponse(const std::string& received, size_t& consumed)
{
    size_t start = 0;
    size_t length = 0;
    std::string content;
    if (AuthPacket::scan(received, start, length, content) == AuthPacket::Scan::Found && content.size() == 1) {
        consumed = start + length;
        switch (content[0]) {
        case 0: return Response::Accepted;
        case 2: return Response::Disconnected;
        case 3: return Response::UsedElsewhere;
        default: return Response::Refused;
        }
    }
    return received.size() > MaxBytesBeforeAnswer ? Response::NotFound : Response::Incomplete;
}

} // namespace TunnelAuthentication
