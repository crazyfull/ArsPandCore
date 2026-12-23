#ifndef WEBSOCKETCLIENTHANDSHAKE_H
#define WEBSOCKETCLIENTHANDSHAKE_H

#include "ClientConfig.h"
#include "HandshakeResult.h"

#include <cstddef>
#include <string>
#include <string_view>

// Client side of the handshake that precedes the login and the mux protocol.
//
// The request is the first thing sent on a new tunnel connection (after TCP, and after TLS if it is used). It is either the raw
// header of the server entry (any bytes) or the built-in websocket-style request of the command line tool.
//
// The ANSWER of the server is free as well: ArsPandServer sends whatever its tunnel is configured with (an HTTP response, a
// banner, binary data). Nothing in it is checked: the first bytes of the answer are the sign to send the login, and the answer
// to the login is searched for behind them (ClientTunnel). Only when a Sec-WebSocket-Accept value is expected
// (--ws-accept), or when there is no login to mark the end of the answer, an HTTP "101" response is required.
// Instances are immutable and shared by all tunnels (the request is built once from the configuration).
class WebSocketClientHandshake {
public:
    explicit WebSocketClientHandshake(const ClientConfig& config);

    // The request as configured (with the markers of a raw header still in it).
    const std::string& request() const {
        return m_request;
    }

    // The bytes to send on one new connection. A raw header may contain "[random=10,160]": a random string of 10 to 160
    // letters and digits, made new for every call (also "[random=N]" for exactly N). Everything else is sent as it is.
    std::string makeRequest() const;

    // false: nothing is sent and nothing is awaited, the mux frames start at once (an empty raw handshake).
    bool required() const {
        return m_required;
    }

    // true: the answer has to be an HTTP 101 response with the configured Sec-WebSocket-Accept (checked by evaluate()).
    bool checksAnswer() const {
        return !m_expectedAccept.empty();
    }

    // Parses the answer as an HTTP "101" response; used when checksAnswer() or when no login follows. On Accepted/Rejected `consumed` is the size of the
    // HTTP response (including the blank line); bytes after it already belong to the mux stream.
    HandshakeResult evaluate(std::string_view received, size_t& consumed) const;

private:
    std::string m_request;
    std::string m_expectedAccept;
    bool m_required = true;
};

#endif // WEBSOCKETCLIENTHANDSHAKE_H
