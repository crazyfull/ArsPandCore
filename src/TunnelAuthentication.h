#ifndef TUNNELAUTHENTICATION_H
#define TUNNELAUTHENTICATION_H

#include <string>

// The authentication step of a tunnel connection (docs/ArsPandCore.md "Tunnel protocol", the same in ArsPandServer's docs/PROTOCOL.md):
// after the handshake (when there is one) and before the first mux frame the client sends the user name and password of the
// VPN account; the tunnel is used only when the server accepts them. The messages are those of the SOCKS5 user name / password
// sub-negotiation (RFC 1929):
//
//   client -> server   0x01 | ULEN | UNAME (1..255 bytes) | PLEN | PASSWD (0..255 bytes)
//   server -> client   0x01 | STATUS            0x00 = accepted, anything else = refused (the connection is closed)
namespace TunnelAuthentication {

constexpr size_t MaxFieldLength = 255;
constexpr size_t ResponseSize = 2;

// false when the user name is empty or one of them is longer than 255 bytes
bool makeRequest(const std::string& username, const std::string& password, std::string& request);

enum class Response {
    Incomplete,     // fewer than 2 bytes so far
    Accepted,
    Refused         // STATUS != 0, or a wrong version byte
};

Response parseResponse(const std::string& received);

} // namespace TunnelAuthentication

#endif // TUNNELAUTHENTICATION_H
