#ifndef CLIENTAPPLICATION_H
#define CLIENTAPPLICATION_H

#include "ClientConfig.h"
#include "ServerAddressBook.h"
#include "WebSocketClientHandshake.h"

#include "clsEventLoop.h"
#include "clsTCPSocket.h"

#include <atomic>
#include <memory>
#include <mutex>

// Owns the netRectorClient event loop, the local SOCKS5 listener and the tunnel pools of ArsPandCore.
class ClientApplication {
public:
    explicit ClientApplication(const ClientConfig& config);

    // Runs until requestStop() is called or, when handleSignals is true, until SIGINT / SIGTERM.
    // Returns the process exit code (0 = clean stop, 1 = cannot listen). Blocks the calling thread.
    int run(bool handleSignals = true);

    // Thread-safe: makes run() return. May be called before run() too (run() then returns at once).
    void requestStop();

    // Thread-safe: how many tunnels are connected right now (handshake done). Updated by the loop
    // after every pass, so it follows connects and drops within a moment.
    // Tunnel connections the server refused because of the user name / password (0 while all is well). An app that sees it
    // grow signs in again (the password may have changed) and recreates the core.
    unsigned authRefusedCount() const { return m_authRefused; }

    // Thread-safe: how many times the server disconnected the user (the panel or RADIUS) since run() started.
    unsigned serverDisconnectCount() const { return m_serverDisconnects; }

    // Thread-safe: how many bytes the applications sent into the tunnels / received from them since run() started (the payload
    // of the streams, i.e. the SOCKS5 requests, replies and data of every connection over all tunnels, UDP included; not the
    // handshake, the login, the mux headers or TLS). Updated after every loop slice.
    unsigned long long uploadedBytes() const {
        return m_uploadedBytes;
    }
    unsigned long long downloadedBytes() const {
        return m_downloadedBytes;
    }

    // Thread-safe: the current session (it is over when all tunnels are down, the same rule as the server's): its number, 1 for
    // the first one, and its traffic.
    unsigned sessionNumber() const { return m_sessionNumber; }
    unsigned long long sessionUploadedBytes() const { return m_sessionUploadedBytes; }
    unsigned long long sessionDownloadedBytes() const { return m_sessionDownloadedBytes; }

    // Thread-safe: milliseconds until the next reconnect try of a tunnel that is down, as of the last loop slice; -1 when no
    // try is waiting (all connected, or a try is running now).
    int nextRetryMs() const {
        return m_nextRetryMs;
    }

    // The Device-ID of this core (DeviceId.h), as 16 hex digits.
    std::string deviceIdHex() const;

    int connectedTunnelCount() const {
        return m_connectedTunnels;
    }

    // Thread-safe: tells the client that the screen is off / on. With UDP enabled the UDP tunnel is
    // closed after the shorter UdpIdleScreenOffSeconds without datagrams while the screen is off.
    void setScreenOff(bool screenOff);

    // Thread-safe: 1 while the UDP tunnel is connected (or connecting), else 0. Always 0 when UDP is off.
    int udpTunnelUp() const {
        return m_udpTunnelUp;
    }

private:
    // accept factory of the local SOCKS5 listener
    static netrector::TCPSocket* createLocalConnection(void* context);

    ClientConfig m_config;
    WebSocketClientHandshake m_handshake;
    ServerAddressBook m_addresses;
    std::atomic<bool> m_stopRequested { false };
    std::atomic<int> m_connectedTunnels { 0 };
    std::atomic<unsigned> m_authRefused { 0 };
    std::atomic<unsigned> m_serverDisconnects { 0 };
    std::atomic<int> m_udpTunnelUp { 0 };
    std::atomic<int> m_nextRetryMs { -1 };
    std::atomic<unsigned long long> m_uploadedBytes { 0 };
    std::atomic<unsigned long long> m_downloadedBytes { 0 };
    std::atomic<unsigned> m_sessionNumber { 1 };
    std::atomic<unsigned long long> m_sessionUploadedBytes { 0 };
    std::atomic<unsigned long long> m_sessionDownloadedBytes { 0 };
    std::atomic<bool> m_screenOff { false };
    std::mutex m_loopMutex;                     // guards m_loop
    netrector::EventLoop* m_loop = nullptr;     // set while run() is active, used to wake it
};

#endif // CLIENTAPPLICATION_H
