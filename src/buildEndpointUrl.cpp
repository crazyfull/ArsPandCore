#include "buildEndpointUrl.h"

#include <cctype>

namespace {

bool validPort(const std::string& text)
{
    if (text.empty() || text.size() > 5)
        return false;
    unsigned long port = 0;
    for (const char c : text) {
        if (!std::isdigit(static_cast<unsigned char>(c)))
            return false;
        port = port * 10 + static_cast<unsigned long>(c - '0');
    }
    return port >= 1 && port <= 65535;
}

} // namespace

bool buildEndpointUrl(const std::string& server, const std::string& endpoint, std::string& url, std::string& error)
{
    size_t first = 0;
    size_t last = server.size();
    while (first < last && std::isspace(static_cast<unsigned char>(server[first])))
        first++;
    while (last > first && std::isspace(static_cast<unsigned char>(server[last - 1])))
        last--;
    std::string text = server.substr(first, last - first);

    if (text.compare(0, 8, "https://") == 0) {
        text.erase(0, 8);
    } else if (text.find("://") != std::string::npos) {
        error = text.compare(0, 7, "http://") == 0 ? "the address must be https:// (the password must not travel in clear text)"
                                                      : "only https:// addresses are supported";
        return false;
    }

    // authority = host[:port], then an optional path prefix
    const size_t slash = text.find_first_of("/?#");
    const std::string authority = text.substr(0, slash);
    std::string path = slash == std::string::npos ? std::string() : text.substr(slash);
    if (path.find_first_of("?#") != std::string::npos) {
        error = "the address must not contain '?' or '#'";
        return false;
    }
    while (!path.empty() && path.back() == '/')
        path.pop_back();
    for (const char c : path) {
        if (static_cast<unsigned char>(c) <= ' ') {
            error = "the address must not contain spaces";
            return false;
        }
    }
    if (authority.empty()) {
        error = "the server address has no host";
        return false;
    }
    if (authority.find('@') != std::string::npos || authority.find(' ') != std::string::npos) {
        error = "the server address must not contain a user name or spaces";
        return false;
    }

    std::string host;
    std::string port;
    if (authority[0] == '[') {                                  // IPv6 literal
        const size_t close = authority.find(']');
        if (close == std::string::npos) {
            error = "missing ']' in the IPv6 address";
            return false;
        }
        host = authority.substr(0, close + 1);
        if (close + 1 < authority.size()) {
            if (authority[close + 1] != ':') {
                error = "unexpected text after the IPv6 address";
                return false;
            }
            port = authority.substr(close + 2);
        }
    } else {
        const size_t colon = authority.find(':');
        host = authority.substr(0, colon);
        if (colon != std::string::npos)
            port = authority.substr(colon + 1);
    }

    if (host.empty() || host == "[]") {
        error = "the server address has no host";
        return false;
    }
    if (authority[0] != '[' && host.find(':') != std::string::npos) {
        error = "too many ':' in the server address";
        return false;
    }
    if (!port.empty() && !validPort(port)) {
        error = "invalid port '" + port + "'";
        return false;
    }
    if (authority.back() == ':') {
        error = "empty port";
        return false;
    }

    url = "https://" + host + (port.empty() ? "" : ":" + port) + path + endpoint;
    return true;
}
