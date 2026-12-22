#ifndef DEVICEID_H
#define DEVICEID_H

#include <cstddef>
#include <string>

// The Device-ID: 8 random bytes that tell ArsPandServer which tunnels belong to which running core (one device, one VPN connection of
// the user), because every tunnel logs in with the same user name and password. A core makes it once when it is created and
// sends the same value in the login of ALL its tunnels, also after a tunnel reconnected; a new core (every Connect, every launch of
// the app) makes a new one. It is not a hardware identifier and is not stored anywhere.
namespace DeviceId {

constexpr size_t Length = 8;

// Length random bytes from the operating system's random source; never all zero (zero means "no Device-ID" for the server).
std::string generate();

// 16 lower-case hex digits ("" when |id| has not Length bytes): for logs and for the panel of the server, which shows the same text.
std::string toHex(const std::string& id);

} // namespace DeviceId

#endif // DEVICEID_H
