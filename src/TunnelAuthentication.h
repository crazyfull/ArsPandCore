#ifndef TUNNELAUTHENTICATION_H
#define TUNNELAUTHENTICATION_H

#include <cstddef>
#include <string>

// The authentication step of a tunnel connection (docs/ArsPandCore.md "Tunnel protocol", the same in ArsPandServer's docs/PROTOCOL.md):
// after the handshake (when there is one) and before the first mux frame the client sends the user name and password of the
// VPN account; the tunnel is used only when the server accepts them.
//
// Both messages are letter packets (LetterPacket.h): capital letters A..Z only, a different size and different letters every
// time. Their content is
//
//   client -> server   ULEN | UNAME (1..255 bytes) | PLEN | PASSWD (0..255 bytes)
//   server -> client   STATUS (1 byte)           0 = accepted, anything else = refused (the connection is closed)
namespace TunnelAuthentication {

constexpr size_t MaxFieldLength = 255;

// false when the user name is empty or one of them is longer than 255 bytes
bool makeRequest(const std::string& username, const std::string& password, std::string& request);

enum class Response {
    Incomplete,     // the answer packet is not complete yet
    Accepted,
    Refused         // STATUS != 0, or what arrived is not an answer packet
};

// `consumed` is the size of the answer packet when the result is Accepted
Response parseResponse(const std::string& received, size_t& consumed);

} // namespace TunnelAuthentication

#endif // TUNNELAUTHENTICATION_H
