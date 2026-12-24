#include "ClientTunnel.h"

#include "TunnelPool.h"

#include "clsLog.h"

#include <cstring>

using namespace netrector;

ClientTunnel::ClientTunnel(TunnelPool& pool, const ClientConfig& config, const WebSocketClientHandshake& handshake)
    : MultiplexedTunnel(true)
    , m_pool(pool)
    , m_config(config)
    , m_handshake(handshake)
{
    setMaxStreams(config.maxStreamsPerTunnel);
    setKeepAlive(config.keepAliveSeconds);      // the timer starts once the handshake is complete
}

void ClientTunnel::handleOnConnected()
{
    // The handshake request must be the first thing on the wire, and the login comes before the mux frames, so the mux layer
    // (keep-alive pings) is not started here. MultiplexedTunnel::handleOnConnected() is called from establish().
    // With TLS this is called after the TLS handshake, so a timeout from here on means the server (or a
    // middlebox) does not answer the websocket-style handshake request, not that TLS was blocked.
    NR_LOG(LOG_INFO, "[client] connected to %s:%u%s%s, sending the handshake request", m_config.cdnAddress.c_str(), m_config.cdnPort,
           isTLS() ? ", TLS handshake done: " : "", isTLS() ? tlsVersion() : "");
    if (!m_handshake.required()) {              // an empty header from the VPN API: no handshake, the login comes first
        setIdleTimeout(m_config.handshakeTimeoutSeconds);
        completeHandshake(0);
        return;
    }
    const std::string request = m_handshake.makeRequest();       // (a raw header may ask for random parts: new for every connection)
    if (!send(request.data(), request.size())) {
        close(true);
        return;
    }

    m_state = State::AwaitingResponse;
    setIdleTimeout(m_config.handshakeTimeoutSeconds);
}

void ClientTunnel::handleOnData(const uint8_t* data, size_t length)
{
    switch (m_state) {
    case State::Established:
        MultiplexedTunnel::handleOnData(data, length);
        break;

    case State::AwaitingResponse:
        processHandshake(data, length);
        break;

    case State::AwaitingAuth:
        processAuthentication(data, length);
        break;

    case State::Connecting:
    case State::Failed:
        break;
    }
}

// The answer of the server to the handshake may be anything (see WebSocketClientHandshake.h): when a login follows, its first
// bytes start the login, and everything up to the answer packet of the login is skipped.
void ClientTunnel::processHandshake(const uint8_t* data, size_t length)
{
    if (!m_handshake.checksAnswer() && !m_config.authUsername.empty()) {
        beginAuthentication(std::string(reinterpret_cast<const char*>(data), length));
        return;
    }

    m_handshakeBuffer.append(reinterpret_cast<const char*>(data), length);

    size_t consumed = 0;
    switch (m_handshake.evaluate(m_handshakeBuffer, consumed)) {
    case HandshakeResult::Incomplete:
        break;

    case HandshakeResult::Accepted:
        completeHandshake(consumed);
        break;

    case HandshakeResult::Rejected:
        NR_LOG(LOG_WARN, "[client] handshake with %s:%u was refused", m_config.cdnAddress.c_str(), m_config.cdnPort);
        m_state = State::Failed;
        std::string().swap(m_handshakeBuffer);
        close(true);
        break;
    }
}

void ClientTunnel::completeHandshake(size_t consumed)
{
    // bytes that arrived in the same read as the response (the answer to the login, in practice nothing yet)
    std::string pending = m_handshakeBuffer.substr(consumed);
    std::string().swap(m_handshakeBuffer);
    beginAuthentication(std::move(pending));
}

// The user name and password go out right behind the handshake answer; the timer of the handshake keeps running until the
// server answered them as well.
void ClientTunnel::beginAuthentication(std::string pending)
{
    if (m_config.authUsername.empty()) {        // no account: the server is not asked
        establish(std::move(pending));
        return;
    }

    std::string request;
    if (!TunnelAuthentication::makeRequest(m_config.authUsername, m_config.authPassword, m_config.deviceId, request)) {
        NR_LOG(LOG_ERROR, "[client] the user name must be 1..255 bytes and the password at most 255 bytes");
        m_state = State::Failed;
        close(true);
        return;
    }
    if (!send(request.data(), request.size())) {
        close(true);
        return;
    }

    m_state = State::AwaitingAuth;
    m_authBuffer = std::move(pending);
    processAuthentication(nullptr, 0);
}

void ClientTunnel::processAuthentication(const uint8_t* data, size_t length)
{
    m_authBuffer.append(reinterpret_cast<const char*>(data), length);

    size_t consumed = 0;
    const TunnelAuthentication::Response response = TunnelAuthentication::parseResponse(m_authBuffer, consumed);
    switch (response) {
    case TunnelAuthentication::Response::Incomplete:
        break;

    case TunnelAuthentication::Response::Accepted: {
        std::string pending = m_authBuffer.substr(consumed);
        std::string().swap(m_authBuffer);
        establish(std::move(pending));
        break;
    }

    case TunnelAuthentication::Response::NotFound:
        NR_LOG(LOG_WARN, "[client] %s:%u answered, but no answer to the login is in the data", m_config.cdnAddress.c_str(), m_config.cdnPort);
        m_state = State::Failed;
        std::string().swap(m_authBuffer);
        close(true);
        break;

    case TunnelAuthentication::Response::Refused:
        NR_LOG(LOG_WARN, "[client] %s:%u refused the user name / password", m_config.cdnAddress.c_str(), m_config.cdnPort);
        m_state = State::Failed;
        std::string().swap(m_authBuffer);
        m_pool.onAuthRefused(*this);
        close(true);
        break;

    case TunnelAuthentication::Response::Disconnected:
    case TunnelAuthentication::Response::UsedElsewhere: {
        const bool elsewhere = response == TunnelAuthentication::Response::UsedElsewhere;
        NR_LOG(LOG_WARN, "[client] disconnected by the server%s: no more tries", elsewhere ? " (the account is in use on another device)" : "");
        m_state = State::Failed;
        std::string().swap(m_authBuffer);
        m_pool.onServerDisconnect(elsewhere ? 3 : 2);
        close(true);
        break;
    }
    }
}

void ClientTunnel::establish(std::string pending)
{
    m_state = State::Established;
    setIdleTimeout(0);

    MultiplexedTunnel::handleOnConnected();     // starts keep-alive, calls onConnected()

    // mux bytes that arrived in the same read as the answer to the login
    if (!pending.empty() && getStatus() == Connected)
        MultiplexedTunnel::handleOnData(reinterpret_cast<const uint8_t*>(pending.data()), pending.size());
}

void ClientTunnel::onConnected()
{
    NR_LOG(LOG_INFO, "[client] tunnel established with %s:%u%s%s", m_config.cdnAddress.c_str(), m_config.cdnPort,
           isTLS() ? " over " : "", isTLS() ? tlsVersion() : "");
    m_pool.onTunnelReady(*this);
}

void ClientTunnel::onConnectFailed()
{
    NR_LOG(LOG_WARN, "[client] cannot connect to %s:%u: %s",
           m_config.cdnAddress.c_str(), m_config.cdnPort, std::strerror(getErrorCode()));
}

void ClientTunnel::onClose()
{
    const char* stateName = m_state == State::Connecting ? "connecting"
                          : m_state == State::AwaitingResponse ? "waiting for the handshake response"
                          : m_state == State::AwaitingAuth ? "waiting for the answer to the login"
                          : m_state == State::Established ? "established" : "failed";
    NR_LOG(LOG_INFO, "[client] tunnel connection closed while %s (error %d: %s)",
           stateName, getErrorCode(), getErrorCode() ? std::strerror(getErrorCode()) : "none");

    // All streams were already closed by MultiplexedTunnel.
    m_pool.onTunnelClosed(*this);
}

void ClientTunnel::onGoAway(uint32_t /*code*/)
{
    m_pool.onTunnelGoAway(*this);
}
