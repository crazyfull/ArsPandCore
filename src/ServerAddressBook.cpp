#include "ServerAddressBook.h"

#include "DnsClient.h"

#include "clsLog.h"

#include <chrono>

using namespace netrector;

namespace {

const uint64_t MinLookupIntervalMs = 30000;

uint64_t steadyMs()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count()) + 1;
}

} // namespace

ServerAddressBook::ServerAddressBook(const std::string& host, const std::string& dnsServer, uint16_t dnsPort)
    : m_host(host), m_dnsServer(dnsServer), m_dnsPort(dnsPort)
{
}

ServerAddressBook::~ServerAddressBook()
{
    m_cancel = true;
    if (m_thread.joinable())
        m_thread.join();
}

void ServerAddressBook::lookup()
{
    DnsOptions options;
    options.server = m_dnsServer;
    options.port = m_dnsPort;
    options.cancel = &m_cancel;

    std::vector<std::string> addresses;
    std::string error;
    if (resolveViaDns(m_host, options, addresses, error)) {
        NR_LOG(LOG_INFO, "[client] %s resolved by the DNS server %s: %s%s", m_host.c_str(), m_dnsServer.c_str(), addresses[0].c_str(),
               addresses.size() > 1 ? " ..." : "");
        std::lock_guard<std::mutex> lock(m_mutex);
        m_addresses = addresses;
        m_cursor = 0;
    } else {
        NR_LOG(LOG_WARN, "[client] cannot resolve %s with the DNS server %s: %s (the system resolver is used)", m_host.c_str(),
               m_dnsServer.c_str(), error.c_str());
    }
}

void ServerAddressBook::resolveNow()
{
    if (!usesDns())
        return;
    m_lastLookupMs = steadyMs();
    lookup();
}

std::string ServerAddressBook::next()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_addresses.empty())
        return m_host;
    const std::string& address = m_addresses[m_cursor % m_addresses.size()];
    m_cursor++;
    return address;
}

void ServerAddressBook::noteFailure()
{
    const uint64_t now = steadyMs();
    if (!usesDns() || m_busy.load() || (m_lastLookupMs != 0 && now - m_lastLookupMs < MinLookupIntervalMs))
        return;
    if (m_thread.joinable())
        m_thread.join();                            // the finished one
    m_lastLookupMs = now;
    m_busy = true;
    m_thread = std::thread([this]() {
        lookup();
        m_busy = false;
    });
}
