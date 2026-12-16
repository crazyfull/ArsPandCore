#include "TunnelAuthentication.h"

#include "AuthPacket.h"

namespace TunnelAuthentication {

bool makeRequest(const std::string& username, const std::string& password, std::string& request)
{
    if (username.empty() || username.size() > MaxFieldLength || password.size() > MaxFieldLength)
        return false;

    std::string content;
    content += static_cast<char>(username.size());
    content += username;
    content += static_cast<char>(password.size());
    content += password;

    request = AuthPacket::encodeRandom(content, 0, 96);
    return true;
}

Response parseResponse(const std::string& received, size_t& consumed)
{
    std::string content;
    switch (AuthPacket::parseAt(received, 0, consumed, content)) {
    case AuthPacket::Parse::Incomplete:
        return Response::Incomplete;
    case AuthPacket::Parse::Complete:
        return !content.empty() && content[0] == '\0' ? Response::Accepted : Response::Refused;
    case AuthPacket::Parse::Invalid:
        break;
    }
    return Response::Refused;
}

} // namespace TunnelAuthentication
