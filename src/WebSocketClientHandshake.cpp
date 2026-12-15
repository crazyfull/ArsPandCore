#include "WebSocketClientHandshake.h"

#include "findHeaderValue.h"

#include <algorithm>
#include <cctype>
#include <random>

namespace {

constexpr size_t MaxResponseSize = 8192;
constexpr std::string_view HeaderTerminator = "\r\n\r\n";
constexpr std::string_view SwitchingProtocolsStatus = "HTTP/1.1 101";

const size_t MaxRandomLength = 2048;

bool startsWithNoCase(const std::string& text, size_t at, const char* word)
{
    for (size_t i = 0; word[i]; i++) {
        if (at + i >= text.size() || std::tolower(static_cast<unsigned char>(text[at + i])) != word[i])
            return false;
    }
    return true;
}

// "10,160" or "10": fills the two numbers. false: not a (reasonable) marker.
bool readRange(const std::string& text, size_t from, size_t to, size_t& low, size_t& high)
{
    size_t values[2] = { 0, 0 };
    size_t count = 0;
    bool digits = false;
    for (size_t i = from; i < to; i++) {
        const char c = text[i];
        if (c >= '0' && c <= '9') {
            values[count] = values[count] * 10 + static_cast<size_t>(c - '0');
            digits = true;
            if (values[count] > MaxRandomLength)
                return false;
        } else if (c == ',' && digits && count == 0) {
            count = 1;
            digits = false;
        } else {
            return false;
        }
    }
    if (!digits)
        return false;
    low = values[0];
    high = count == 1 ? values[1] : values[0];
    if (high < low)
        std::swap(low, high);
    return true;
}

} // namespace

std::string WebSocketClientHandshake::makeRequest() const
{
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    if (m_request.find('[') == std::string::npos)
        return m_request;

    thread_local std::mt19937 generator { std::random_device {}() };
    std::string result;
    size_t at = 0;
    while (at < m_request.size()) {
        const size_t open = m_request.find('[', at);
        if (open == std::string::npos)
            break;
        result.append(m_request, at, open - at);
        const size_t close = m_request.find(']', open);
        size_t low = 0, high = 0;
        if (close != std::string::npos && startsWithNoCase(m_request, open + 1, "random=") && readRange(m_request, open + 8, close, low, high)) {
            const size_t length = std::uniform_int_distribution<size_t>(low, high)(generator);
            for (size_t i = 0; i < length; i++)
                result.push_back(alphabet[std::uniform_int_distribution<size_t>(0, sizeof(alphabet) - 2)(generator)]);
            at = close + 1;
        } else {
            result.push_back('[');                      // not a marker: sent as it is
            at = open + 1;
        }
    }
    result.append(m_request, at, std::string::npos);
    return result;
}

WebSocketClientHandshake::WebSocketClientHandshake(const ClientConfig& config) : m_expectedAccept(config.expectedWebSocketAccept)
{
    if (config.useRawHandshake) {
        m_request = config.rawHandshake;                // the bytes of the seller's header, untouched
        m_expectedAccept.clear();
        m_required = !m_request.empty();
        return;
    }
    m_request = "MUX " + config.handshakePath + " HTTP/1.1\r\n"
                "Host: " + config.handshakeHost + "\r\n"
                "upgrade: websocket\r\n"
                "Sec-WebSocket-Key: " + config.webSocketKey + "\r\n"
                "Sec-WebSocket-Version: 13\r\n";
    for (const std::string& header : config.requestHeaders)
        m_request += header + "\r\n";
    m_request += "\r\n";
}

HandshakeResult WebSocketClientHandshake::evaluate(std::string_view received, size_t& consumed) const
{
    const size_t end = received.find(HeaderTerminator);
    if (end == std::string_view::npos)
        return received.size() > MaxResponseSize ? HandshakeResult::Rejected : HandshakeResult::Incomplete;

    consumed = end + HeaderTerminator.size();
    const std::string_view response = received.substr(0, consumed);

    if (response.substr(0, SwitchingProtocolsStatus.size()) != SwitchingProtocolsStatus)
        return HandshakeResult::Rejected;

    if (!m_expectedAccept.empty()) {
        std::string_view value;
        if (!findHeaderValue(response, "Sec-WebSocket-Accept", value) || value != m_expectedAccept)
            return HandshakeResult::Rejected;
    }

    return HandshakeResult::Accepted;
}
