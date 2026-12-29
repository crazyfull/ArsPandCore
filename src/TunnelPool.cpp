#include "TunnelPool.h"

#include "ClientTunnel.h"

#include "clsLog.h"

#include <algorithm>

using namespace netrector;

TunnelPool::TunnelPool(EventLoop& loop, const ClientConfig& config,
                       const WebSocketClientHandshake& handshake, ServerAddressBook& addresses,
                       size_t minTunnels, size_t maxTunnels, TLSContext* tlsContext)
    : m_loop(loop)
    , m_config(config)
    , m_handshake(handshake)
    , m_tlsContext(tlsContext)
    , m_addresses(addresses)
    , m_serverName(config.tlsServerName.empty() ? config.handshakeHost : config.tlsServerName)
    , m_minTunnels(std::min(std::max<size_t>(minTunnels, 1), std::max<size_t>(maxTunnels, 1)))
    , m_slots(std::max<size_t>(maxTunnels, 1))
{
    for (TunnelSlot& slot : m_slots)
        slot.reconnectDelayMs = DefaultClientConfig::ReconnectInitialDelayMs;
}

void TunnelPool::start()
{
    for (size_t index = 0; index < targetCount(); index++)
        connectSlot(index);
}

// Brings the tunnels in line with the screen: the ones above the target are closed when they have no stream (a busy
// one is left alone and closed on a later pass), the ones below it are connected again.
void TunnelPool::applyTarget()
{
    if (m_stopped)
        return;
    const size_t target = targetCount();
    for (size_t index = 0; index < m_slots.size(); index++) {
        TunnelSlot& slot = m_slots[index];
        if (index >= target) {
            slot.reconnectScheduled = false;
            if (slot.tunnel && slot.ready && slot.tunnel->streamCount() == 0) {
                NR_LOG(LOG_INFO, "[client] tunnel %zu is idle and not needed with the screen off: closing it", index);
                ClientTunnel* tunnel = slot.tunnel;
                slot.tunnel = nullptr;
                slot.ready = false;
                tunnel->shutdown();
                endSessionIfNoTunnels();
            }
        } else if (!slot.tunnel && !slot.reconnectScheduled) {
            slot.reconnectDelayMs = DefaultClientConfig::ReconnectInitialDelayMs;
            connectSlot(index);
        }
    }
}

void TunnelPool::stop()
{
    m_stopped = true;
    m_udpWaiters.clear();
}

size_t TunnelPool::connectedCount() const
{
    size_t count = 0;
    for (const TunnelSlot& slot : m_slots) {
        if (slot.tunnel && slot.ready)
            count++;
    }
    return count;
}

uint64_t TunnelPool::nextDeadlineMs() const
{
    uint64_t earliest = 0;
    for (const TunnelSlot& slot : m_slots) {
        if (slot.reconnectScheduled && (earliest == 0 || slot.reconnectAtMs < earliest))
            earliest = slot.reconnectAtMs;
    }
    return earliest;
}

void TunnelPool::tick(uint64_t nowMs)
{
    m_nowMs = nowMs;
    if (m_stopped)
        return;

    checkUdpIdle(nowMs);
    applyTarget();

    for (size_t index = 0; index < m_slots.size(); index++) {
        TunnelSlot& slot = m_slots[index];
        if (slot.reconnectScheduled && nowMs >= slot.reconnectAtMs) {
            slot.reconnectScheduled = false;
            connectSlot(index);
        }
    }
}

uint32_t TunnelPool::openStream(MultiplexedTunnel::OnStreamDataFn dataFunction,
                                MultiplexedTunnel::OnStreamCloseFn closeFunction,
                                void* argument, MultiplexedTunnel*& tunnel)
{
    const size_t count = m_slots.size();
    const size_t target = targetCount();

    // the tunnels of the target first; the ones above it only when nothing else is ready (they are on their way out)
    for (size_t attempt = 0; attempt < count * 2; attempt++) {
        const size_t index = (m_nextSlot + attempt) % count;
        TunnelSlot& slot = m_slots[index];
        if (!slot.ready || (attempt < count && index >= target))
            continue;

        const uint32_t streamId = slot.tunnel->openStream(dataFunction, closeFunction, argument);
        if (streamId != 0) {
            NR_LOG(LOG_DEBUG, "[client] stream %u assigned to tunnel %zu", streamId, index);
            m_nextSlot = (index + 1) % count;
            tunnel = slot.tunnel;
            return streamId;
        }
        // this tunnel is full or going away: try the next one
    }

    return 0;
}

void TunnelPool::onTunnelReady(ClientTunnel& tunnel)
{
    m_disconnected = false;
    m_sessionLive = true;
    if (tunnel.sentConnectionNumber())
        m_connectionNumberAccepted = true;

    if (&tunnel == m_udpTunnel) {
        m_udpReady = true;
        m_udpLastActivityMs = m_loop.getCachedNowMs();
        NR_LOG(LOG_INFO, "[client] UDP tunnel ready (%zu flow(s) waiting)", m_udpWaiters.size());
        std::vector<UdpTunnelWaiter*> waiters;
        waiters.swap(m_udpWaiters);
        for (UdpTunnelWaiter* waiter : waiters)
            waiter->onUdpTunnelReady();
        return;
    }

    size_t index = 0;
    TunnelSlot* slot = findSlot(tunnel, index);
    if (!slot)
        return;

    slot->ready = true;
    slot->reconnectDelayMs = DefaultClientConfig::ReconnectInitialDelayMs;
}

void TunnelPool::onTunnelClosed(ClientTunnel& tunnel)
{
    if (&tunnel == m_udpTunnel) {
        const bool wasReady = m_udpReady;
        m_udpTunnel = nullptr;
        m_udpReady = false;
        if (!wasReady)
            m_udpNextAttemptMs = m_loop.getCachedNowMs() + static_cast<uint64_t>(m_udpAuthRefused ? refusedRetryDelayMs()
                                                                                                   : DefaultClientConfig::UdpRetryDelayMs);
        m_udpAuthRefused = false;
        NR_LOG(LOG_INFO, "[client] UDP tunnel closed");
        failUdpWaiters();       // only flows that were still waiting
        endSessionIfNoTunnels();
        return;
    }

    size_t index = 0;
    TunnelSlot* slot = findSlot(tunnel, index);
    if (!slot)
        return;     // a tunnel that was already replaced after a GoAway

    NR_LOG(LOG_INFO, "[client] tunnel %zu lost", index);
    slot->tunnel = nullptr;
    slot->ready = false;
    scheduleReconnect(index);
    endSessionIfNoTunnels();
}

void TunnelPool::endSessionIfNoTunnels()
{
    if (m_stopped || !m_sessionLive || connectedCount() > 0 || (m_udpTunnel && m_udpReady))
        return;
    m_sessionLive = false;
    NR_LOG(LOG_INFO, "[client] all tunnels are down: session %u is over, uploaded %llu bytes, downloaded %llu bytes", m_connection,
           static_cast<unsigned long long>(sessionUploadedBytes()), static_cast<unsigned long long>(sessionDownloadedBytes()));
    m_connection++;
    m_sessionUploadedBase = m_uploadedBytes;
    m_sessionDownloadedBase = m_downloadedBytes;

    // a login that is on its way still has the old number: it starts again
    for (TunnelSlot& slot : m_slots) {
        ClientTunnel* closing = slot.tunnel;
        if (!closing || !closing->awaitingLogin())
            continue;
        slot.tunnel = nullptr;
        slot.reconnectScheduled = true;
        slot.reconnectAtMs = m_loop.getCachedNowMs();
        closing->close(true);
    }
    if (m_udpTunnel && m_udpTunnel->awaitingLogin())
        closeUdpTunnel("the session is over");
}

// Servers before 2.6.0 take a login with the connection number for no login at all. Until one was accepted, a refusal of it is
// answered by trying without the number; a wrong password is then refused again and counted.
bool TunnelPool::refusedForConnectionNumber(ClientTunnel& tunnel)
{
    if (!tunnel.sentConnectionNumber()) {
        m_legacyLogin = false;          // the password is what is wrong: the next try has the number again
        return false;
    }
    if (m_connectionNumberAccepted)
        return false;
    m_legacyLogin = true;
    return true;
}

void TunnelPool::onAuthRefused(ClientTunnel& tunnel)
{
    if (refusedForConnectionNumber(tunnel)) {
        size_t slot = 0;
        if (TunnelSlot* found = findSlot(tunnel, slot))
            found->reconnectDelayMs = 0;        // at once, without the number
        return;
    }
    m_authRefused++;
    if (&tunnel == m_udpTunnel) {
        m_udpAuthRefused = true;
        return;
    }

    size_t index = 0;
    if (TunnelSlot* slot = findSlot(tunnel, index))
        slot->reconnectDelayMs = refusedRetryDelayMs();
}

// After a disconnect the server may still refuse the login (e.g. the session is not free yet): the delay of the account
// stays in force until a tunnel is accepted again.
int TunnelPool::refusedRetryDelayMs() const
{
    return m_disconnected ? static_cast<int>(m_config.disconnectedRetrySeconds) * 1000 : DefaultClientConfig::AuthRefusedRetryDelayMs;
}

void TunnelPool::onTunnelGoAway(ClientTunnel& tunnel)
{
    size_t index = 0;
    if (&tunnel != m_udpTunnel && !findSlot(tunnel, index))
        return;

    m_disconnected = true;
    m_serverDisconnects++;          // (once: the other tunnels are taken out below, so their GoAway is ignored)
    const uint32_t seconds = m_config.disconnectedRetrySeconds;
    m_holdUntilMs = m_loop.getCachedNowMs() + static_cast<uint64_t>(seconds) * 1000;
    NR_LOG(LOG_WARN, "[client] disconnected by the server: connecting again in %u s", seconds);

    // All tunnels go, also the ones that are still connecting: a login from one of them would be a new session on the server.
    // The pointer is cleared first, so onTunnelClosed() does not schedule anything for it.
    for (TunnelSlot& slot : m_slots) {
        slot.reconnectScheduled = false;
        ClientTunnel* closing = slot.tunnel;
        slot.tunnel = nullptr;
        slot.ready = false;
        if (closing)
            closing->close(true);
    }
    ClientTunnel* udp = m_udpTunnel;
    m_udpTunnel = nullptr;
    m_udpReady = false;
    m_udpNextAttemptMs = m_holdUntilMs;
    if (udp)
        udp->close(true);
    failUdpWaiters();

    for (size_t i = 0; i < targetCount(); i++)
        scheduleAfterHold(i);
    endSessionIfNoTunnels();
}

void TunnelPool::scheduleAfterHold(size_t index)
{
    TunnelSlot& slot = m_slots[index];
    slot.reconnectScheduled = true;
    slot.reconnectAtMs = m_holdUntilMs;
    slot.reconnectDelayMs = DefaultClientConfig::ReconnectInitialDelayMs;
}

void TunnelPool::connectSlot(size_t index)
{
    TunnelSlot& slot = m_slots[index];
    if (m_stopped || slot.tunnel || index >= targetCount())
        return;
    if (m_loop.getCachedNowMs() < m_holdUntilMs) {      // (the screen was turned on meanwhile)
        scheduleAfterHold(index);
        return;
    }

    ClientTunnel* tunnel = new ClientTunnel(*this, m_config, m_handshake);
    tunnel->setReactor(&m_loop);

    // With TLS the handshake request is sent after the TLS handshake (ClientTunnel::handleOnConnected).
    if (m_tlsContext && !tunnel->enableTLS(m_tlsContext, m_config.sniTLSBypass, m_serverName.c_str())) {
        NR_LOG(LOG_ERROR, "[client] cannot enable TLS on tunnel %zu", index);
        delete tunnel;
        scheduleReconnect(index);
        return;
    }

    slot.tunnel = tunnel;
    slot.ready = false;

    const std::string address = m_addresses.next();
    NR_LOG(LOG_DEBUG, "[client] connecting tunnel %zu to %s:%u", index, address.c_str(), m_config.cdnPort);
    if (!tunnel->connectTo(address.c_str(), m_config.cdnPort)) {
        // false: no callback was or will be called, the object is still ours
        slot.tunnel = nullptr;
        delete tunnel;
        scheduleReconnect(index);
    }
    // true: the result arrives through the tunnel callbacks (possibly before connectTo returns)
}

void TunnelPool::scheduleReconnect(size_t index)
{
    TunnelSlot& slot = m_slots[index];
    if (m_stopped || slot.reconnectScheduled || slot.tunnel || index >= targetCount())
        return;

    m_addresses.noteFailure();      // (the address may have changed: look the name up again)
    slot.reconnectScheduled = true;
    const int delay = slot.reconnectDelayMs;
    NR_LOG(LOG_DEBUG, "[client] reconnecting tunnel %zu in %d ms", index, delay);

    slot.reconnectAtMs = (m_nowMs ? m_nowMs : m_loop.getCachedNowMs()) + static_cast<uint64_t>(delay);

    slot.reconnectDelayMs = std::min(delay + DefaultClientConfig::ReconnectDelayStepMs, DefaultClientConfig::ReconnectMaxDelayMs);
}

TunnelSlot* TunnelPool::findSlot(ClientTunnel& tunnel, size_t& index)
{
    for (size_t i = 0; i < m_slots.size(); i++) {
        if (m_slots[i].tunnel == &tunnel) {
            index = i;
            return &m_slots[i];
        }
    }
    return nullptr;
}

// ---- UDP tunnel ----

bool TunnelPool::requestUdpTunnel(UdpTunnelWaiter* waiter)
{
    if (!m_config.udpEnabled || m_stopped)
        return false;

    if (m_udpTunnel && m_udpReady) {
        waiter->onUdpTunnelReady();
        return true;
    }

    if (!m_udpTunnel) {
        if (m_loop.getCachedNowMs() < m_udpNextAttemptMs)
            return false;       // just failed: do not hammer the server
        m_udpWaiters.push_back(waiter);
        connectUdpTunnel();     // may fail at once and call failUdpWaiters()
        return true;
    }

    m_udpWaiters.push_back(waiter);     // connecting
    return true;
}

void TunnelPool::cancelUdpWait(UdpTunnelWaiter* waiter)
{
    m_udpWaiters.erase(std::remove(m_udpWaiters.begin(), m_udpWaiters.end(), waiter), m_udpWaiters.end());
}

void TunnelPool::connectUdpTunnel()
{
    ClientTunnel* tunnel = new ClientTunnel(*this, m_config, m_handshake);
    tunnel->setReactor(&m_loop);
    tunnel->setKeepAlive(m_config.udpKeepAliveSeconds);
    tunnel->setMaxStreams(m_config.udpMaxStreams);

    if (m_tlsContext && !tunnel->enableTLS(m_tlsContext, m_config.sniTLSBypass, m_serverName.c_str())) {
        NR_LOG(LOG_ERROR, "[client] cannot enable TLS on the UDP tunnel");
        delete tunnel;
        m_udpNextAttemptMs = m_loop.getCachedNowMs() + static_cast<uint64_t>(DefaultClientConfig::UdpRetryDelayMs);
        failUdpWaiters();
        return;
    }

    m_udpTunnel = tunnel;
    m_udpReady = false;
    m_udpLastActivityMs = m_loop.getCachedNowMs();

    const std::string address = m_addresses.next();
    NR_LOG(LOG_INFO, "[client] connecting the UDP tunnel to %s:%u", address.c_str(), m_config.cdnPort);
    if (!tunnel->connectTo(address.c_str(), m_config.cdnPort)) {
        m_udpTunnel = nullptr;
        delete tunnel;
        m_udpNextAttemptMs = m_loop.getCachedNowMs() + static_cast<uint64_t>(DefaultClientConfig::UdpRetryDelayMs);
        failUdpWaiters();
    }
}

void TunnelPool::failUdpWaiters()
{
    std::vector<UdpTunnelWaiter*> waiters;
    waiters.swap(m_udpWaiters);
    for (UdpTunnelWaiter* waiter : waiters)
        waiter->onUdpTunnelFailed();
}

uint32_t TunnelPool::openUdpStream(MultiplexedTunnel::OnStreamDataFn dataFunction,
                                   MultiplexedTunnel::OnStreamCloseFn closeFunction,
                                   void* argument, MultiplexedTunnel*& tunnel)
{
    if (!m_udpTunnel || !m_udpReady)
        return 0;

    const uint32_t streamId = m_udpTunnel->openStream(dataFunction, closeFunction, argument);
    if (streamId != 0) {
        tunnel = m_udpTunnel;
        m_udpLastActivityMs = m_loop.getCachedNowMs();
    }
    return streamId;
}

void TunnelPool::noteUdpActivity()
{
    m_udpLastActivityMs = m_loop.getCachedNowMs();
}

void TunnelPool::setScreenOff(bool screenOff)
{
    if (m_screenOff == screenOff)
        return;
    m_screenOff = screenOff;
    NR_LOG(LOG_INFO, "[client] screen %s: %zu tunnel(s) wanted", screenOff ? "off" : "on", targetCount());
    applyTarget();          // (the UDP idle limit changes too: checkUdpIdle() applies it on the next pass)
}

void TunnelPool::checkUdpIdle(uint64_t nowMs)
{
    if (!m_udpTunnel || !m_udpReady)
        return;

    const uint32_t limitSeconds = m_screenOff ? m_config.udpIdleScreenOffSeconds : m_config.udpIdleSeconds;
    if (limitSeconds == 0)
        return;

    if (nowMs >= m_udpLastActivityMs && nowMs - m_udpLastActivityMs >= static_cast<uint64_t>(limitSeconds) * 1000)
        closeUdpTunnel(m_screenOff ? "idle with the screen off" : "idle");
}

void TunnelPool::closeUdpTunnel(const char* reason)
{
    if (!m_udpTunnel)
        return;
    NR_LOG(LOG_INFO, "[client] closing the UDP tunnel (%s)", reason);

    // The tunnel closes its streams, which ends the UDP sessions of the apps; the next UDP flow
    // connects a new tunnel. onTunnelClosed() clears the pointer.
    ClientTunnel* tunnel = m_udpTunnel;
    m_udpLastActivityMs = m_loop.getCachedNowMs();      // no repeated attempt if the close is deferred
    tunnel->close(true);
}
