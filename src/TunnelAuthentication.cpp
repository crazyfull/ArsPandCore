#include "TunnelAuthentication.h"

namespace TunnelAuthentication {

bool makeRequest(const std::string& username, const std::string& password, std::string& request)
{
    if (username.empty() || username.size() > MaxFieldLength || password.size() > MaxFieldLength)
        return false;

    request.clear();
    request += '\x01';
    request += static_cast<char>(username.size());
    request += username;
    request += static_cast<char>(password.size());
    request += password;
    return true;
}

Response parseResponse(const std::string& received)
{
    if (received.size() < ResponseSize)
        return Response::Incomplete;
    return received[0] == '\x01' && received[1] == '\x00' ? Response::Accepted : Response::Refused;
}

} // namespace TunnelAuthentication
