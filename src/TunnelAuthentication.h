#ifndef TUNNELAUTHENTICATION_H
#define TUNNELAUTHENTICATION_H

#include <cstddef>
#include <string>

// The authentication step of a tunnel connection (docs/ArsPandCore.md "Tunnel protocol", the same in ArsPandServer's docs/PROTOCOL.md):
// after the handshake (when there is one) and before the first mux frame the client sends the user name and password of the
// VPN account; the tunnel is used only when the server accepts them.
//
// Both messages are auth packets (AuthPacket.h): bytes in 0..254, a different size and different bytes every time. Their content is
//
//   client -> server   ULEN | UNAME (1..255 bytes) | PLEN | PASSWD (0..255 bytes) | DEVICE_ID (8 bytes, DeviceId.h)
//                      (a login without DEVICE_ID, the form of the first versions, is still understood by the server)
//   server -> client   STATUS (1 byte)           0 = accepted, anything else = refused (the connection is closed)
namespace TunnelAuthentication {

constexpr size_t MaxFieldLength = 255;

// false when the user name is empty, one of them is longer than 255 bytes, or |deviceId| is neither empty nor 8 bytes
// (empty = no DEVICE_ID is sent: only for talking to a server of the first versions)
bool makeRequest(const std::string& username, const std::string& password, const std::string& deviceId, std::string& request);

enum class Response {
    Incomplete,     // the answer packet is not complete yet
    Accepted,
    Refused,        // an answer packet with any other STATUS != 0: try again later
    Disconnected,   // STATUS 2: disconnected by an administrator or the RADIUS server: stop trying
    UsedElsewhere,  // STATUS 3: the same, because another device of the account logged in: stop trying
    NotFound        // more than MaxBytesBeforeAnswer arrived without an answer packet
};

// The answer packet may follow the (rest of the) handshake answer of the server, which can be any bytes and is skipped.
constexpr size_t MaxBytesBeforeAnswer = 16384;

// Searches the answer packet in |received|. `consumed` is the number of bytes up to and including it when the result is Accepted
// (what follows already belongs to the mux protocol).
Response parseResponse(const std::string& received, size_t& consumed);

} // namespace TunnelAuthentication

#endif // TUNNELAUTHENTICATION_H
