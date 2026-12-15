#include "DnsClient.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <random>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using SocketHandle = SOCKET;
static const SocketHandle InvalidSocket = INVALID_SOCKET;
static void closeSocket(SocketHandle s) { closesocket(s); }
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
using SocketHandle = int;
static const SocketHandle InvalidSocket = -1;
static void closeSocket(SocketHandle s) { close(s); }
#endif

namespace {

const uint16_t TypeA = 1;
const uint16_t TypeAAAA = 28;
const size_t MaxPacket = 1500;

#ifdef _WIN32
struct WinsockStarter
{
    WinsockStarter() { WSADATA data; WSAStartup(MAKEWORD(2, 2), &data); }      // (counted: another start by the event loop is fine)
};
void ensureSockets() { static WinsockStarter starter; }
#else
void ensureSockets() {}
#endif

bool isAddressLiteral(const std::string& host)
{
    unsigned char buffer[sizeof(in6_addr)];
    return inet_pton(AF_INET, host.c_str(), buffer) == 1 || inet_pton(AF_INET6, host.c_str(), buffer) == 1;
}

uint16_t readU16(const std::string& p, size_t at)
{
    return static_cast<uint16_t>((static_cast<unsigned char>(p[at]) << 8) | static_cast<unsigned char>(p[at + 1]));
}

// Moves |at| behind a (possibly compressed) name. false: malformed.
bool skipName(const std::string& p, size_t& at)
{
    for (int guard = 0; guard < 128; guard++) {
        if (at >= p.size())
            return false;
        const unsigned char length = static_cast<unsigned char>(p[at]);
        if (length == 0) {
            at++;
            return true;
        }
        if ((length & 0xC0) == 0xC0) {                  // a pointer ends the name
            at += 2;
            return at <= p.size();
        }
        if (length > 63)
            return false;
        at += 1u + length;
    }
    return false;
}

std::string text(int family, const void* address)
{
    char buffer[INET6_ADDRSTRLEN] = {};
    return inet_ntop(family, address, buffer, sizeof(buffer)) ? std::string(buffer) : std::string();
}

} // namespace

bool buildDnsQuery(const std::string& host, uint16_t id, uint16_t type, std::string& packet)
{
    std::string name = host;
    while (!name.empty() && name.back() == '.')
        name.pop_back();
    if (name.empty() || name.size() > 253)
        return false;

    packet.clear();
    packet.push_back(static_cast<char>(id >> 8));
    packet.push_back(static_cast<char>(id & 0xFF));
    packet.append("\x01\x00", 2);                       // recursion desired
    packet.append("\x00\x01\x00\x00\x00\x00\x00\x00", 8);  // one question

    size_t start = 0;
    while (start <= name.size()) {
        size_t dot = name.find('.', start);
        if (dot == std::string::npos)
            dot = name.size();
        const size_t length = dot - start;
        if (length == 0 || length > 63)
            return false;
        for (size_t i = start; i < dot; i++)
            if (static_cast<unsigned char>(name[i]) <= ' ' || static_cast<unsigned char>(name[i]) >= 0x7F)
                return false;                           // (internationalized names must be given as xn--...)
        packet.push_back(static_cast<char>(length));
        packet.append(name, start, length);
        start = dot + 1;
    }
    packet.push_back('\0');
    packet.push_back(static_cast<char>(type >> 8));
    packet.push_back(static_cast<char>(type & 0xFF));
    packet.append("\x00\x01", 2);                       // class IN
    return true;
}

bool parseDnsAnswer(const std::string& p, uint16_t id, uint16_t type, std::vector<std::string>& addresses, std::string& error)
{
    addresses.clear();
    if (p.size() < 12 || readU16(p, 0) != id) {
        error = "not an answer to this query";
        return false;
    }
    const uint16_t flags = readU16(p, 2);
    if (!(flags & 0x8000)) {
        error = "not a response";
        return false;
    }
    const unsigned rcode = flags & 0x0F;
    if (rcode != 0) {
        error = rcode == 3 ? "the name does not exist (NXDOMAIN)" : "DNS error " + std::to_string(rcode);
        return false;
    }

    size_t at = 12;
    for (unsigned i = readU16(p, 4); i > 0; i--) {                      // the question section
        if (!skipName(p, at) || at + 4 > p.size()) {
            error = "malformed answer";
            return false;
        }
        at += 4;
    }
    for (unsigned i = readU16(p, 6); i > 0; i--) {                      // the answers
        if (!skipName(p, at) || at + 10 > p.size()) {
            error = "malformed answer";
            return false;
        }
        const uint16_t recordType = readU16(p, at);
        const uint16_t length = readU16(p, at + 8);
        at += 10;
        if (at + length > p.size()) {
            error = "malformed answer";
            return false;
        }
        if (recordType == type && type == TypeA && length == 4)
            addresses.push_back(text(AF_INET, p.data() + at));
        else if (recordType == type && type == TypeAAAA && length == 16)
            addresses.push_back(text(AF_INET6, p.data() + at));
        at += length;                                                   // (CNAME and other records are skipped)
    }
    return true;
}

bool resolveViaDns(const std::string& host, const DnsOptions& options, std::vector<std::string>& addresses, std::string& error)
{
    addresses.clear();
    if (isAddressLiteral(host)) {
        addresses.push_back(host);
        return true;
    }
    ensureSockets();

    addrinfo hints = {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    addrinfo* server = nullptr;
    if (getaddrinfo(options.server.c_str(), std::to_string(options.port).c_str(), &hints, &server) != 0 || !server) {
        error = "the DNS server \"" + options.server + "\" is not an IP address";
        return false;
    }
    sockaddr_storage serverAddress;
    std::memcpy(&serverAddress, server->ai_addr, server->ai_addrlen);
    const socklen_t serverLength = static_cast<socklen_t>(server->ai_addrlen);
    const int family = server->ai_family;
    freeaddrinfo(server);

    std::random_device device;
    const uint16_t idA = static_cast<uint16_t>(device());
    const uint16_t idAAAA = static_cast<uint16_t>(idA + 1);
    std::string queryA, queryAAAA;
    if (!buildDnsQuery(host, idA, TypeA, queryA) || !buildDnsQuery(host, idAAAA, TypeAAAA, queryAAAA)) {
        error = "\"" + host + "\" is not a valid DNS name";
        return false;
    }

    const SocketHandle sock = socket(family, SOCK_DGRAM, 0);
    if (sock == InvalidSocket) {
        error = "cannot open a UDP socket";
        return false;
    }

    std::vector<std::string> v4, v6;
    bool gotA = false, gotAAAA = false;
    std::string lastError = "no answer from the DNS server " + options.server;
    using Clock = std::chrono::steady_clock;

    for (unsigned attempt = 0; attempt < std::max(1u, options.attempts) && !(gotA && gotAAAA); attempt++) {
        if (!gotA)
            sendto(sock, queryA.data(), static_cast<int>(queryA.size()), 0, reinterpret_cast<const sockaddr*>(&serverAddress), serverLength);
        if (!gotAAAA)
            sendto(sock, queryAAAA.data(), static_cast<int>(queryAAAA.size()), 0, reinterpret_cast<const sockaddr*>(&serverAddress), serverLength);

        const Clock::time_point deadline = Clock::now() + std::chrono::milliseconds(options.timeoutMs);
        Clock::time_point enough = Clock::time_point::max();            // an IPv4 answer is enough after a short wait for the AAAA
        while (!(gotA && gotAAAA) && Clock::now() < std::min(deadline, enough)) {
            if (options.cancel && options.cancel->load()) {
                closeSocket(sock);
                error = "cancelled";
                return false;
            }
            fd_set readable;
            FD_ZERO(&readable);
            FD_SET(sock, &readable);
            timeval slice = { 0, 100 * 1000 };
            if (select(static_cast<int>(sock) + 1, &readable, nullptr, nullptr, &slice) <= 0)
                continue;

            char buffer[MaxPacket];
            sockaddr_storage from;
            socklen_t fromLength = sizeof(from);
            const int received = recvfrom(sock, buffer, sizeof(buffer), 0, reinterpret_cast<sockaddr*>(&from), &fromLength);
            if (received <= 0)
                continue;
            const std::string packet(buffer, static_cast<size_t>(received));

            std::vector<std::string> found;
            std::string parseError;
            if (packet.size() >= 2 && readU16(packet, 0) == idA) {
                if (parseDnsAnswer(packet, idA, TypeA, found, parseError)) { v4 = found; gotA = true; }
                else { lastError = parseError; gotA = true; }
                if (!v4.empty())
                    enough = Clock::now() + std::chrono::milliseconds(300);
            } else if (packet.size() >= 2 && readU16(packet, 0) == idAAAA) {
                if (parseDnsAnswer(packet, idAAAA, TypeAAAA, found, parseError)) v6 = found;
                gotAAAA = true;
            }
        }
        if (!v4.empty() || !v6.empty())
            break;
        if (gotA && gotAAAA)
            break;                                                      // both answered: no record, retrying will not help
    }
    closeSocket(sock);

    addresses = v4;
    addresses.insert(addresses.end(), v6.begin(), v6.end());
    if (addresses.empty()) {
        error = lastError;
        return false;
    }
    return true;
}
