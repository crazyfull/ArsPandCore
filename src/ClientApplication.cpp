#include "ClientApplication.h"

#include "DeviceId.h"
#include "LocalSocksConnection.h"
#include "TerminationSignal.h"
#include "TunnelPool.h"
#include "raiseFileDescriptorLimit.h"

#include "clsEventLoop.h"
#include "clsListener.h"
#include "clsLoopbackListener.h"
#include "clsLog.h"
#include "clsTLSContext.h"

#include <algorithm>

using namespace netrector;

namespace {

bool isLoopbackAddress(const std::string& address)
{
    return address == "127.0.0.1" || address == "::1" || address == "localhost";
}

} // namespace

ClientApplication::ClientApplication(const ClientConfig& config)
    : m_config(config)
    , m_handshake(m_config)
    , m_addresses(m_config.cdnAddress, m_config.dnsServer, m_config.dnsPort)
{
    if (m_config.deviceId.size() != DeviceId::Length)
        m_config.deviceId = DeviceId::generate();       // one for this core; every tunnel (and every reconnect of a tunnel) sends it
}

std::string ClientApplication::deviceIdHex() const
{
    return DeviceId::toHex(m_config.deviceId);
}

TCPSocket* ClientApplication::createLocalConnection(void* context)
{
    ClientApplication* application = static_cast<ClientApplication*>(context);
    return new LocalSocksConnection(application->m_config);
}

void ClientApplication::requestStop()
{
    m_stopRequested = true;
    m_addresses.cancel();               // a DNS lookup at start-up must not delay the stop
    std::lock_guard<std::mutex> lock(m_loopMutex);
    if (m_loop)
        m_loop->wake();
}

void ClientApplication::setScreenOff(bool screenOff)
{
    m_screenOff = screenOff;
    std::lock_guard<std::mutex> lock(m_loopMutex);
    if (m_loop)
        m_loop->wake();
}

int ClientApplication::run(bool handleSignals)
{
    if (handleSignals)
        installTerminationHandler();
    setLogLevel(m_config.verbose ? LOG_DEBUG : LOG_INFO);

    if (!m_config.authUsername.empty() && (m_config.authUsername.size() > 255 || m_config.authPassword.size() > 255)) {
        NR_LOG(LOG_ERROR, "[client] the user name and the password must be at most 255 bytes");
        return 6;
    }

    const int maxConnections = raiseFileDescriptorLimit();

    // Declared before the loop so that it outlives it: while the loop closes its sockets they call
    // back into the pool.
    std::unique_ptr<TunnelPool> pool;

    // TLS context shared by all tunnels; it must outlive every socket, so it is declared before the loop too.
    std::unique_ptr<TLSContext> tlsContext;
    if (m_config.useTls) {
        std::string error;
        tlsContext.reset(TLSContext::createClient(m_config.tlsVerifyPeer,
                                                  m_config.tlsCaFile.empty() ? nullptr : m_config.tlsCaFile.c_str(), &error));
        if (!tlsContext) {
            NR_LOG(LOG_ERROR, "[client] TLS is not available: %s", error.c_str());
            return 3;       // 1 = cannot listen, 3 = TLS requested but not available in this build
        }
        NR_LOG(LOG_INFO, "[client] TLS enabled, server certificate %s",
               m_config.tlsVerifyPeer ? "is verified" : "is NOT verified");
    }

    EventLoop loop;
    {
        std::lock_guard<std::mutex> lock(m_loopMutex);
        m_loop = &loop;
    }
    loop.setMaxConnections(static_cast<uint32_t>(maxConnections));

    // the tunnels of the screen-on and screen-off states (not set: both are tunnelCount)
    const int maxTunnels = m_config.maxTunnelCount > 0 ? m_config.maxTunnelCount : m_config.tunnelCount;
    const int minTunnels = m_config.minTunnelCount > 0 ? std::min(m_config.minTunnelCount, maxTunnels) : maxTunnels;
    m_addresses.resolveNow();       // with the DNS server of the VPN server, when there is one (blocks a few seconds at worst)
    pool = std::make_unique<TunnelPool>(loop, m_config, m_handshake, m_addresses, static_cast<size_t>(minTunnels),
                                        static_cast<size_t>(maxTunnels), tlsContext.get());
    loop.setUserData(pool.get());

    // A loopback address means "only this device": listen on IPv4 and IPv6 loopback together, so
    // a SOCKS5 client may connect to either (hev-socks5-tunnel on iOS prefers IPv6).
    const bool loopbackOnly = isLoopbackAddress(m_config.listenAddress);
    Listener listener;
    LoopbackListener loopbackListener;
    listener.setReactor(&loop);
    loopbackListener.setReactor(&loop);
    const bool listening = loopbackOnly
        ? loopbackListener.start(m_config.listenPort, &ClientApplication::createLocalConnection, this)
        : listener.start(m_config.listenPort, m_config.listenAddress.c_str(), &ClientApplication::createLocalConnection, this);
    if (!listening) {
        NR_LOG(LOG_ERROR, "[client] cannot listen on %s:%u", m_config.listenAddress.c_str(), m_config.listenPort);
        std::lock_guard<std::mutex> lock(m_loopMutex);
        m_loop = nullptr;
        return 1;
    }

    pool->setScreenOff(m_screenOff);        // (the screen may be off already)
    pool->start();
    if (m_config.udpEnabled)
        NR_LOG(LOG_INFO, "[client] UDP-over-TCP enabled (separate tunnel, idle close after %us, %us with the screen off)",
               m_config.udpIdleSeconds, m_config.udpIdleScreenOffSeconds);

    if (!m_config.authUsername.empty())
        NR_LOG(LOG_INFO, "[client] device id %s (sent in the login of every tunnel)", deviceIdHex().c_str());

    if (loopbackOnly) {
        NR_LOG(LOG_INFO, "[client] SOCKS5 on port %d (IPv4 loopback: %s, IPv6 loopback: %s), %d tunnel(s) to %s:%u",
               loopbackListener.port(), loopbackListener.ipv4Active() ? "yes" : "no",
               loopbackListener.ipv6Active() ? "yes" : "no", m_config.tunnelCount,
               m_config.cdnAddress.c_str(), m_config.cdnPort);
    } else {
        NR_LOG(LOG_INFO, "[client] SOCKS5 on %s:%u, %d tunnel(s) to %s:%u",
               m_config.listenAddress.c_str(), m_config.listenPort, m_config.tunnelCount,
               m_config.cdnAddress.c_str(), m_config.cdnPort);
    }

    // netRectorClient has no timers: the application drives the loop in short slices and runs its
    // own periodic work (tunnel reconnects) after each one.
    while (!m_stopRequested && !(handleSignals && isTerminationRequested())) {
        // sleep until the next reconnect is due, at most MaxLoopSliceMs
        int sliceMs = DefaultClientConfig::MaxLoopSliceMs;
        const uint64_t deadline = pool->nextDeadlineMs();
        if (deadline != 0) {
            const uint64_t now = loop.getCachedNowMs();
            const int untilDeadline = deadline > now ? static_cast<int>(std::min<uint64_t>(deadline - now, sliceMs)) : 0;
            sliceMs = std::max(untilDeadline, DefaultClientConfig::MinLoopSliceMs);
        }
        loop.runOnce(sliceMs);
        loop.updateCashedTime();
        pool->setScreenOff(m_screenOff);
        pool->tick(loop.getCachedNowMs());
        m_connectedTunnels = static_cast<int>(pool->connectedCount());
        m_authRefused = pool->authRefusedCount();
        m_serverDisconnects = pool->serverDisconnectCount();
        m_uploadedBytes = pool->uploadedBytes();
        m_downloadedBytes = pool->downloadedBytes();
        m_sessionNumber = pool->connectionNumber();
        m_sessionUploadedBytes = pool->sessionUploadedBytes();
        m_sessionDownloadedBytes = pool->sessionDownloadedBytes();
        m_udpTunnelUp = pool->udpTunnelUp() ? 1 : 0;
        const uint64_t retryAt = pool->nextDeadlineMs();
        const uint64_t now = loop.getCachedNowMs();
        m_nextRetryMs = retryAt == 0 ? -1 : static_cast<int>(retryAt > now ? std::min<uint64_t>(retryAt - now, 3600000) : 0);
    }

    NR_LOG(LOG_INFO, "[client] shutting down");

    m_uploadedBytes = pool->uploadedBytes();        // the last numbers stay readable after the stop
    m_downloadedBytes = pool->downloadedBytes();
    m_sessionUploadedBytes = pool->sessionUploadedBytes();
    m_sessionDownloadedBytes = pool->sessionDownloadedBytes();
    NR_LOG(LOG_INFO, "[client] session %u: uploaded %llu bytes, downloaded %llu bytes", pool->connectionNumber(),
           static_cast<unsigned long long>(m_sessionUploadedBytes), static_cast<unsigned long long>(m_sessionDownloadedBytes));
    NR_LOG(LOG_INFO, "[client] traffic of the applications: uploaded %llu bytes, downloaded %llu bytes", static_cast<unsigned long long>(m_uploadedBytes),
           static_cast<unsigned long long>(m_downloadedBytes));
    pool->stop();       // no reconnects while the sockets are closed
    m_connectedTunnels = 0;
    m_nextRetryMs = -1;
    m_udpTunnelUp = 0;
    listener.stop();
    loopbackListener.stop();
    {
        std::lock_guard<std::mutex> lock(m_loopMutex);
        m_loop = nullptr;       // after this requestStop() no longer touches the loop
    }
    loop.closeAll();
    return 0;
}
