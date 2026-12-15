#ifndef DNSCLIENT_H
#define DNSCLIENT_H

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

// A small DNS client (UDP): resolves a host name with one given DNS server instead of the system resolver. ArsPandCore uses
// it for the host of the VPN server, with the DNS server that the MikroBase server hands out (settings.dns): the phone's own
// DNS may answer wrongly for that name.
struct DnsOptions
{
    std::string server;                         // IPv4 or IPv6 address of the DNS server
    uint16_t port = 53;
    unsigned timeoutMs = 2000;                  // per attempt
    unsigned attempts = 2;
    const std::atomic<bool>* cancel = nullptr;  // polled every 100 ms: set it to give up early
};

// Resolves |host| (A and AAAA, IPv4 addresses first). An IP literal is returned as it is. Blocks up to attempts * timeoutMs.
// false with |error| when there is no address. Thread-safe.
bool resolveViaDns(const std::string& host, const DnsOptions& options, std::vector<std::string>& addresses, std::string& error);

// The two halves, public for the tests. |type| is 1 (A) or 28 (AAAA).
bool buildDnsQuery(const std::string& host, uint16_t id, uint16_t type, std::string& packet);        // false: not a valid DNS name
// true: a well-formed answer for |id| with RCODE 0 (|addresses| may be empty: no record of that type); false with |error| otherwise.
bool parseDnsAnswer(const std::string& packet, uint16_t id, uint16_t type, std::vector<std::string>& addresses, std::string& error);

#endif // DNSCLIENT_H
