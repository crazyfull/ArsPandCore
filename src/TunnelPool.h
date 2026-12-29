#ifndef TUNNELPOOL_H
#define TUNNELPOOL_H

#include "ClientConfig.h"
#include "ServerAddressBook.h"
#include "TunnelSlot.h"
#include "WebSocketClientHandshake.h"

#include "clsEventLoop.h"
#include "clsMultiplexedTunnel.h"
#include "clsTLSContext.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <atomic>
#include <vector>

class ClientTunnel;

// A local SOCKS5 connection waiting for the UDP tunnel to come up (see TunnelPool::requestUdpTunnel).
class UdpTunnelWaiter {
public:
    virtual ~UdpTunnelWaiter() = default;
    virtual void onUdpTunnelReady() = 0;        // a UDP stream can be opened now
    virtual void onUdpTunnelFailed() = 0;       // connecting failed
};

// The mux tunnels of the application (all on one EventLoop thread).
//
// The pool keeps each tunnel connected (reconnect with a growing delay, driven by tick())
// and hands out streams round-robin. The number of tunnels follows the screen: up to |maxTunnels|
// while it is on, |minTunnels| while it is off (the extra tunnels are closed when they carry no stream).
class TunnelPool {
public:
    TunnelPool(netrector::EventLoop& loop, const ClientConfig& config,
               const WebSocketClientHandshake& handshake, ServerAddressBook& addresses,
               size_t minTunnels, size_t maxTunnels, netrector::TLSContext* tlsContext = nullptr);

    // Reactor thread: starts connecting all tunnels.
    void start();

    // Loop thread: no more reconnects (used when shutting down).
    void stop();

    // Loop thread: call regularly from the main loop. Starts the reconnects whose delay expired
    // (netRectorClient has no timers, so the pool keeps its own deadlines).
    void tick(uint64_t nowMs);

    // Loop thread: number of tunnels that finished the handshake and are connected right now.
    size_t connectedCount() const;

    // Loop thread: loop-clock time of the earliest pending reconnect, 0 when none is scheduled.
    uint64_t nextDeadlineMs() const;

    // Reactor thread: opens a stream on the next ready tunnel (round-robin). Returns the stream id
    // and the tunnel it belongs to, or 0 when no tunnel can take a new stream.
    uint32_t openStream(netrector::MultiplexedTunnel::OnStreamDataFn dataFunction,
                        netrector::MultiplexedTunnel::OnStreamCloseFn closeFunction,
                        void* argument, netrector::MultiplexedTunnel*& tunnel);

    // ---- UDP-over-TCP: one separate tunnel, connected on demand, closed when idle ----

    // Reactor thread: asks for the UDP tunnel. Returns false when UDP is disabled / the pool is
    // stopped / a connect attempt was made too recently. Otherwise `waiter` gets exactly one
    // onUdpTunnelReady() or onUdpTunnelFailed() (the callback may come before this returns).
    // Call cancelUdpWait() before the waiter is destroyed.
    bool requestUdpTunnel(UdpTunnelWaiter* waiter);
    void cancelUdpWait(UdpTunnelWaiter* waiter);

    // Reactor thread: opens a stream on the UDP tunnel (0 when it is not ready / full).
    uint32_t openUdpStream(netrector::MultiplexedTunnel::OnStreamDataFn dataFunction,
                           netrector::MultiplexedTunnel::OnStreamCloseFn closeFunction,
                           void* argument, netrector::MultiplexedTunnel*& tunnel);

    // Reactor thread: a datagram frame moved through a UDP stream (resets the idle timer).
    void noteUdpActivity();

    // Loop thread: the screen is off / on. Off uses the shorter idle time (UdpIdleScreenOffSeconds) and the
    // minimum number of tunnels; on, the maximum.
    void setScreenOff(bool screenOff);

    // Loop thread: how many tunnels the pool wants right now (min while the screen is off, else max).
    size_t targetCount() const { return m_screenOff ? m_minTunnels : m_slots.size(); }

    // Loop thread: true while the UDP tunnel is connected (or connecting).
    bool udpTunnelUp() const { return m_udpTunnel != nullptr; }

    // Notifications from ClientTunnel (reactor thread).
    void onTunnelReady(ClientTunnel& tunnel);
    void onTunnelClosed(ClientTunnel& tunnel);
    // The server sent GoAway (Normal): the user was disconnected by the panel or RADIUS. All tunnels are closed and none is
    // opened before ClientConfig::disconnectedRetrySeconds are over.
    void onTunnelGoAway(ClientTunnel& tunnel);
    // The server refused the user name / password of this tunnel: the next try waits DefaultClientConfig::AuthRefusedRetryDelayMs,
    // or ClientConfig::disconnectedRetrySeconds while the user is coming back after a disconnect.
    void onAuthRefused(ClientTunnel& tunnel);

    // Thread-safe: how many tunnel connections the server refused because of the user name / password since the start.
    uint32_t authRefusedCount() const { return m_authRefused; }

    // Loop thread: how many times the server disconnected the user (GoAway) since the start.
    uint32_t serverDisconnectCount() const { return m_serverDisconnects; }

    // Reactor thread: the traffic of the applications through the tunnels (SOCKS5 connections and UDP flows), counted in the
    // streams: |noteUploaded| = bytes sent into a stream, |noteDownloaded| = bytes received from one. Same thread reads them
    // (ClientApplication copies them into atomics after every loop slice).
    void noteUploaded(size_t bytes) { m_uploadedBytes += bytes; }
    void noteDownloaded(size_t bytes) { m_downloadedBytes += bytes; }
    uint64_t uploadedBytes() const { return m_uploadedBytes; }
    uint64_t downloadedBytes() const { return m_downloadedBytes; }

    // Loop thread: the session, the same rule as ArsPandServer's: it is over when no tunnel (UDP included) is logged in. The next
    // login carries a higher connection number, so the server ends what it still has of the old session, and the counters below
    // start from zero.
    uint32_t connectionNumber() const { return m_connection; }
    bool sendConnectionNumber() const { return !m_legacyLogin; }
    uint64_t sessionUploadedBytes() const { return m_uploadedBytes - m_sessionUploadedBase; }
    uint64_t sessionDownloadedBytes() const { return m_downloadedBytes - m_sessionDownloadedBase; }

private:
    void endSessionIfNoTunnels();
    bool refusedForConnectionNumber(ClientTunnel& tunnel);
    void connectUdpTunnel();
    void closeUdpTunnel(const char* reason);
    void failUdpWaiters();
    void checkUdpIdle(uint64_t nowMs);

    void applyTarget();
    void connectSlot(size_t index);
    void scheduleReconnect(size_t index);
    TunnelSlot* findSlot(ClientTunnel& tunnel, size_t& index);
    void scheduleAfterHold(size_t index);
    int refusedRetryDelayMs() const;

    netrector::EventLoop& m_loop;
    const ClientConfig& m_config;
    const WebSocketClientHandshake& m_handshake;
    netrector::TLSContext* m_tlsContext;    // nullptr = plain TCP
    ServerAddressBook& m_addresses;         // what the tunnels connect to
    std::string m_serverName;               // SNI
    size_t m_minTunnels;                    // while the screen is off
    std::vector<TunnelSlot> m_slots;        // one per tunnel of the maximum
    size_t m_nextSlot = 0;                  // round-robin cursor
    bool m_stopped = false;

    // UDP tunnel (separate from the slots above)
    ClientTunnel* m_udpTunnel = nullptr;    // owned by the event loop, cleared in onTunnelClosed()
    bool m_udpReady = false;
    std::vector<UdpTunnelWaiter*> m_udpWaiters;
    uint64_t m_udpLastActivityMs = 0;
    uint64_t m_udpNextAttemptMs = 0;
    bool m_udpAuthRefused = false;          // the UDP tunnel was just refused: its retry waits longer
    std::atomic<uint32_t> m_authRefused { 0 };
    uint32_t m_serverDisconnects = 0;
    uint64_t m_uploadedBytes = 0;           // reactor thread only
    uint64_t m_downloadedBytes = 0;
    uint32_t m_connection = 1;
    bool m_sessionLive = false;             // a tunnel was logged in since the number went up
    bool m_legacyLogin = false;             // the server does not know the connection number (before 2.6.0)
    bool m_connectionNumberAccepted = false;
    uint64_t m_sessionUploadedBase = 0;
    uint64_t m_sessionDownloadedBase = 0;
    bool m_screenOff = false;
    uint64_t m_nowMs = 0;
    uint64_t m_holdUntilMs = 0;             // no connection before this (the server disconnected the user)
    bool m_disconnected = false;            // disconnected by the server and not logged in again yet
};

#endif // TUNNELPOOL_H
