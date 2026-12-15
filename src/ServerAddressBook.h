#ifndef SERVERADDRESSBOOK_H
#define SERVERADDRESSBOOK_H

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

// The addresses a tunnel connects to. Without a DNS server the host name is handed to the system resolver as before.
// With one (ClientConfig::dnsServer) the host is resolved by DnsClient with that server: once before the tunnels start, and
// again in the background after connect failures, so a changed address is found. When the DNS server gives no address the
// host name is used (the system resolver) rather than no connection at all. The TLS server name and the handshake are
// not affected: they keep the names of the server entry, only the address that is connected to is the resolved one.
class ServerAddressBook
{
public:
    ServerAddressBook(const std::string& host, const std::string& dnsServer, uint16_t dnsPort);
    ~ServerAddressBook();                           // cancels and joins the background lookup
    ServerAddressBook(const ServerAddressBook&) = delete;
    ServerAddressBook& operator=(const ServerAddressBook&) = delete;

    bool usesDns() const { return !m_dnsServer.empty(); }
    void cancel() { m_cancel = true; }              // gives up a running lookup (and any later one): the application is stopping
    void resolveNow();                              // blocks (about 4 s at worst); call before the tunnels start
    std::string next();                             // the address for the next connection (round robin), or the host name
    void noteFailure();                             // a connect failed: look the name up again, at most every 30 s, in the background

private:
    void lookup();                                  // blocking; stores the result

    const std::string m_host;
    const std::string m_dnsServer;
    const uint16_t m_dnsPort;
    std::mutex m_mutex;
    std::vector<std::string> m_addresses;
    size_t m_cursor = 0;
    uint64_t m_lastLookupMs = 0;                    // steady clock, 0 = never; only touched by the loop thread and resolveNow()
    std::atomic<bool> m_busy { false };
    std::atomic<bool> m_cancel { false };
    std::thread m_thread;
};

#endif // SERVERADDRESSBOOK_H
