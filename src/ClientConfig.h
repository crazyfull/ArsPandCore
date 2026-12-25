#ifndef CLIENTCONFIG_H
#define CLIENTCONFIG_H

#include "DefaultClientConfig.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// Run-time configuration of ArsPandCore. Every field starts with its static default.
struct ClientConfig {
    std::string listenAddress = DefaultClientConfig::ListenAddress;
    uint16_t listenPort = DefaultClientConfig::ListenPort;

    std::string cdnAddress = DefaultClientConfig::CdnAddress;
    uint16_t cdnPort = DefaultClientConfig::CdnPort;

    std::string handshakeHost = DefaultClientConfig::HandshakeHost;
    std::string handshakePath = DefaultClientConfig::HandshakePath;
    std::string webSocketKey = DefaultClientConfig::WebSocketKey;
    std::string expectedWebSocketAccept = DefaultClientConfig::ExpectedWebSocketAccept;
    std::vector<std::string> requestHeaders;    // extra "Name: value" lines of the upgrade request
    // The handshake of a server from the VPN API ("header" of a config): when |useRawHandshake| is set, |rawHandshake| is
    // sent as it is, as the first bytes of every tunnel connection, instead of the request built from the fields above.
    // The answer of the server is not checked at all (any bytes): the login tells whether it is the right server.
    // An empty |rawHandshake| means no handshake at all: the mux protocol starts right after TCP (and TLS).
    bool useRawHandshake = false;
    std::string rawHandshake;

    // The VPN account, sent to ArsPandServer after the handshake and before the first mux frame (TunnelAuthentication.h). The tunnel
    // is used only when the server accepts them; a refusal closes the connection. Empty |authUsername| = no authentication step
    // (only for talking to a server that does not ask for one). At most 255 bytes each.
    std::string authUsername;
    std::string authPassword;
    // The Device-ID sent in the login of every tunnel (DeviceId.h): 8 bytes. Empty = ClientApplication makes a random one when it is created
    // (the normal case: one per core, the same for all its tunnels). Set it only in tests.
    std::string deviceId;

    bool useTls = DefaultClientConfig::UseTls;
    bool tlsVerifyPeer = DefaultClientConfig::TlsVerifyPeer;
    std::string tlsServerName = DefaultClientConfig::TlsServerName;     // empty = handshakeHost
    std::string tlsCaFile = DefaultClientConfig::TlsCaFile;             // empty = system CAs

    int tunnelCount = DefaultClientConfig::TunnelCount;
    // Screen-aware tunnel count (a server of the VPN API has a minimum and a maximum): up to |maxTunnelCount| tunnels while the
    // screen is on, and only |minTunnelCount| while it is off (the extra ones are closed when they have no stream, and come back when
    // the screen turns on). 0 = not set: both are |tunnelCount|, the count never changes.
    int minTunnelCount = 0;
    int maxTunnelCount = 0;
    // DNS server (an IP address) used to resolve the host of the server, instead of the system resolver: the phone's own DNS may
    // lie about it. Empty = the system resolver. |dnsPort| is for tests; real DNS servers listen on 53.
    std::string dnsServer;
    uint16_t dnsPort = 53;
    uint32_t keepAliveSeconds = DefaultClientConfig::KeepAliveSeconds;
    uint32_t handshakeTimeoutSeconds = DefaultClientConfig::HandshakeTimeoutSeconds;
    uint32_t localGreetingTimeoutSeconds = DefaultClientConfig::LocalGreetingTimeoutSeconds;
    size_t maxStreamsPerTunnel = DefaultClientConfig::MaxStreamsPerTunnel;
    // TLS only: send the records with the customized record-layer version (TCPSocket::enableTLS bypassMode,
    // "SNI bypass"). Needs the patched BoringSSL (cmake/PatchBoringSSL.cmake); the server must be ArsPandServer
    // with TLS, which understands it. Off by default.
    bool sniTLSBypass = DefaultClientConfig::SniTlsBypass;
    bool udpEnabled = DefaultClientConfig::UdpEnabled;
    uint32_t udpIdleSeconds = DefaultClientConfig::UdpIdleSeconds;
    uint32_t udpIdleScreenOffSeconds = DefaultClientConfig::UdpIdleScreenOffSeconds;
    // the wait after the server disconnected the user (see TunnelPool::onTunnelGoAway)
    uint32_t disconnectedRetrySeconds = DefaultClientConfig::ReconnectDelayAfterDisconnectSeconds;
    uint32_t udpKeepAliveSeconds = DefaultClientConfig::UdpKeepAliveSeconds;
    size_t udpMaxStreams = DefaultClientConfig::UdpMaxStreams;
    bool verbose = false;
};

#endif // CLIENTCONFIG_H
