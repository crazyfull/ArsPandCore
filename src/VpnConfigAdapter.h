#ifndef VPNCONFIGADAPTER_H
#define VPNCONFIGADAPTER_H

#include "ClientConfig.h"
#include "VpnData.h"

#include <string>

// Turns one server of the VPN API into the configuration of ClientApplication (section 7.6 of the API document):
//   host, port        -> where the tunnels connect (cdnAddress, cdnPort)
//   protocol "tls"    -> useTls, with the TLS server name = sni, or host when sni is empty (never an IP the app resolved)
//   protocol "tcp"    -> no TLS
//   header (Base64)   -> the handshake bytes, decoded and sent as they are (an empty header: no handshake)
//   udpOverTcp        -> udpEnabled
//   minTunnels        -> tunnelCount (1..16: the pool has a fixed size, so maxTunnels is not used yet)
// Everything else (listen address, timeouts, certificate verification, ...) is taken from |base|, which is
// returned changed. The DNS server of the settings is for the application's VPN layer, not for this library:
// give it to Android's VpnService / iOS's NEPacketTunnelNetworkSettings (VpnSettings::dns).
// Returns false with |error| when the header is not valid Base64 (or longer than 4096 bytes).
bool makeClientConfig(const VpnConfig& server, const ClientConfig& base, ClientConfig& result, std::string& error);

#endif // VPNCONFIGADAPTER_H
