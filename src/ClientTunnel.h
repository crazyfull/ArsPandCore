#ifndef CLIENTTUNNEL_H
#define CLIENTTUNNEL_H

#include "ClientConfig.h"
#include "TunnelAuthentication.h"
#include "WebSocketClientHandshake.h"

#include "clsMultiplexedTunnel.h"

#include <string>

class TunnelPool;

// One mux tunnel connection to ArsPandServer (possibly through a CDN).
//
// After the TCP connection (and TLS, if enabled) is up:
//   1. the handshake request (the header of the server entry) is sent as the very first bytes; the answer of the server may be anything
//   2. the user name and password of the VPN account are sent (TunnelAuthentication.h); sent as an auth packet (bytes 0..254, different every time); an answer packet with content 00 accepts them
//   3. only now mux frames are sent and interpreted, and the tunnel is reported ready to its TunnelPool.
// A refused login closes the connection and tells the pool (it waits longer before it tries again).
class ClientTunnel : public netrector::MultiplexedTunnel {
public:
    ClientTunnel(TunnelPool& pool, const ClientConfig& config, const WebSocketClientHandshake& handshake);

    // Called after the handshake succeeded.
    void onConnected() override;
    void onConnectFailed() override;
    void onClose() override;

    // The login of this tunnel: the connection number of the pool when it was sent, and whether the number was part of it.
    uint32_t loginConnection() const { return m_loginConnection; }
    bool sentConnectionNumber() const { return m_sentConnectionNumber; }
    bool awaitingLogin() const { return m_state == State::AwaitingAuth; }

protected:
    void handleOnConnected() override;
    void handleOnData(const uint8_t* data, size_t length) override;
    void onGoAway(uint32_t code) override;

private:
    enum class State {
        Connecting,         // TCP (and TLS) not established yet
        AwaitingResponse,   // request sent, waiting for the first bytes of the answer
        AwaitingAuth,       // user name and password sent, waiting for the answer
        Established,        // authenticated, mux frames are processed
        Failed              // handshake or login refused, closing
    };

    void processHandshake(const uint8_t* data, size_t length);
    void completeHandshake(size_t consumed);
    void beginAuthentication(std::string pending);
    void processAuthentication(const uint8_t* data, size_t length);
    void establish(std::string pending);

    TunnelPool& m_pool;
    const ClientConfig& m_config;
    const WebSocketClientHandshake& m_handshake;
    State m_state = State::Connecting;
    std::string m_handshakeBuffer;
    std::string m_authBuffer;
    uint32_t m_loginConnection = 0;
    bool m_sentConnectionNumber = false;
};

#endif // CLIENTTUNNEL_H
