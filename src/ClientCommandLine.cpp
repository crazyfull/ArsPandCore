#include "ClientCommandLine.h"

#include "parseUnsigned.h"
#include "splitHostPort.h"

#include <cstdio>
#include <string>

CommandLineOutcome ClientCommandLine::parse(int argc, char** argv, ClientConfig& config, CliOptions& options)
{
    for (int i = 1; i < argc; i++) {
        const std::string option = argv[i];

        if (option == "-h" || option == "--help") {
            printUsage(argv[0]);
            return CommandLineOutcome::ShowedHelp;
        }

        if (option == "--tls") {
            config.useTls = true;
            continue;
        }

        if (option == "--bypass") {
            config.sniTLSBypass = true;
            continue;
        }

        if (option == "--udp") {
            config.udpEnabled = true;
            continue;
        }

        if (option == "--tls-verify") {
            config.useTls = true;
            config.tlsVerifyPeer = true;
            continue;
        }

        if (option == "-v" || option == "--verbose") {
            config.verbose = true;
            continue;
        }

        if (option == "--list") {
            options.listOnly = true;
            continue;
        }

        if (option == "--insecure") {
            options.apiVerifyTls = false;
            continue;
        }

        // all remaining options take one value
        if (i + 1 >= argc) {
            std::fprintf(stderr, "missing value for %s\n", option.c_str());
            return CommandLineOutcome::Invalid;
        }
        const char* value = argv[++i];
        uint64_t number = 0;

        if (option == "--listen") {
            if (!splitHostPort(value, config.listenAddress, config.listenPort)) {
                std::fprintf(stderr, "invalid --listen value: %s\n", value);
                return CommandLineOutcome::Invalid;
            }
        } else if (option == "--server") {
            options.server = value;
        } else if (option == "--user") {
            options.user = value;
        } else if (option == "--password") {
            options.password = value;
        } else if (option == "--seller") {
            options.seller = value;
        } else if (option == "--config") {
            options.config = value;
        } else if (option == "--ca") {
            options.apiCaFile = value;
        } else if (option == "--cdn") {
            options.manual = true;
            if (!splitHostPort(value, config.cdnAddress, config.cdnPort)) {
                std::fprintf(stderr, "invalid --cdn value: %s\n", value);
                return CommandLineOutcome::Invalid;
            }
        } else if (option == "--host") {
            config.handshakeHost = value;
        } else if (option == "--path") {
            config.handshakePath = value;
        } else if (option == "--ws-key") {
            config.webSocketKey = value;
        } else if (option == "--ws-accept") {
            config.expectedWebSocketAccept = value;
        } else if (option == "--sni") {
            config.tlsServerName = value;
        } else if (option == "--tls-ca") {
            config.useTls = true;
            config.tlsVerifyPeer = true;
            config.tlsCaFile = value;
        } else if (option == "--header") {
            config.requestHeaders.emplace_back(value);
        } else if (option == "--tunnels" || option == "--keepalive" || option == "--handshake-timeout"
                   || option == "--max-streams" || option == "--udp-idle" || option == "--udp-idle-screen-off"
                   || option == "--udp-keepalive" || option == "--udp-max-streams") {
            if (!parseUnsigned(value, number)) {
                std::fprintf(stderr, "invalid value for %s: %s\n", option.c_str(), value);
                return CommandLineOutcome::Invalid;
            }
            if (option == "--tunnels") {
                if (number < static_cast<uint64_t>(DefaultClientConfig::MinTunnelCount)
                    || number > static_cast<uint64_t>(DefaultClientConfig::MaxTunnelCount)) {
                    std::fprintf(stderr, "--tunnels must be between %d and %d\n",
                                 DefaultClientConfig::MinTunnelCount, DefaultClientConfig::MaxTunnelCount);
                    return CommandLineOutcome::Invalid;
                }
                config.tunnelCount = static_cast<int>(number);
            } else if (option == "--keepalive") {
                config.keepAliveSeconds = static_cast<uint32_t>(number);
            } else if (option == "--handshake-timeout") {
                config.handshakeTimeoutSeconds = static_cast<uint32_t>(number);
            } else if (option == "--udp-idle") {
                config.udpIdleSeconds = static_cast<uint32_t>(number);
            } else if (option == "--udp-idle-screen-off") {
                config.udpIdleScreenOffSeconds = static_cast<uint32_t>(number);
            } else if (option == "--udp-keepalive") {
                config.udpKeepAliveSeconds = static_cast<uint32_t>(number);
            } else if (option == "--udp-max-streams") {
                config.udpMaxStreams = static_cast<size_t>(number);
            } else {
                config.maxStreamsPerTunnel = static_cast<size_t>(number);
            }
        } else {
            std::fprintf(stderr, "unknown option: %s\n", option.c_str());
            printUsage(argv[0]);
            return CommandLineOutcome::Invalid;
        }
    }

    if (options.manual && !options.server.empty()) {
        std::fprintf(stderr, "--server and --cdn exclude each other: the server entry gives the tunnel address\n");
        return CommandLineOutcome::Invalid;
    }
    if (!options.manual && options.server.empty()) {
        std::fprintf(stderr, "no server given: use --server https://HOST[:PORT] --user NAME [--password PASS]\n\n");
        printUsage(argv[0]);
        return CommandLineOutcome::Invalid;
    }
    if (options.user.size() > 255 || options.password.size() > 255) {
        std::fprintf(stderr, "--user and --password: at most 255 bytes each\n");
        return CommandLineOutcome::Invalid;
    }
    if (!options.manual && options.user.empty()) {
        std::fprintf(stderr, "--user is required with --server\n");
        return CommandLineOutcome::Invalid;
    }
    return CommandLineOutcome::Run;
}

void ClientCommandLine::printUsage(const char* program)
{
    std::fprintf(stderr,
        "usage: %s --server https://HOST[:PORT] --user NAME [--password PASS] [--config NAME|ID] [options]\n"
        "\n"
        "Signs in to the VPN server, lists the servers of the account, connects to the one you pick and accepts\n"
        "SOCKS5 connections that it carries over mux tunnels.\n"
        "\n"
        "account:\n"
        "  --server URL              address of the VPN server: https://host[:port] (port 443 when omitted)\n"
        "  --user NAME               user name\n"
        "  --password PASS           password; without it the ARSPAND_PASSWORD environment variable is used, else it is asked for\n"
        "                            (a password on the command line is visible to other users of the machine)\n"
        "  --config NAME|ID          the server entry to connect to; without it the list is shown and you choose\n"
        "  --list                    only sign in and show the account and its servers\n"
        "  --seller NAME             the seller, when the server asks for one\n"
        "  --ca FILE                 CA bundle for the HTTPS connection to --server (default: the system certificates)\n"
        "  --insecure                do not verify the certificate of --server (tests only: the password travels there)\n"
        "\n"
        "local:\n"
        "  --listen IP:PORT          local SOCKS5 listener (default %s:%u)\n"
        "  --udp                     carry UDP too (the server entry may switch it on as well)\n"
        "  --tls-verify              verify the certificate of the tunnel server (TLS entries)\n"
        "  --tls-ca FILE             verify against this CA bundle (implies --tls-verify)\n"
        "  --bypass                  TLS record-layer SNI bypass (needs the patched BoringSSL; default off)\n"
        "  --keepalive SEC           mux ping interval, 0 = off (default %u)\n"
        "  --handshake-timeout SEC   time allowed for connect + handshake (default %u)\n"
        "  --max-streams N           concurrent streams per tunnel (default %zu)\n"
        "  --udp-idle SEC            close the UDP tunnel after SEC without datagrams, 0 = never (default %u)\n"
        "  --udp-idle-screen-off SEC same, while the screen is off (default %u)\n"
        "  --udp-keepalive SEC       mux ping interval of the UDP tunnel, 0 = off (default %u)\n"
        "  --udp-max-streams N       concurrent UDP flows (default %zu)\n"
        "  -v, --verbose             debug logging\n"
        "  -h, --help                this text\n"
        "\n"
        "manual mode (no account; for tests and servers): everything the server entry would give is set by hand\n"
        "  --user NAME  --password P the login the tunnels send to ArsPandServer (none = no login step)\n"
        "  --cdn IP:PORT             address the tunnels connect to (needs the options below instead of an account)\n"
        "  --host NAME  --path PATH  Host header and path of the upgrade request (default %s, %s)\n"
        "  --ws-key KEY              Sec-WebSocket-Key (default %s)\n"
        "  --ws-accept VALUE         expected Sec-WebSocket-Accept, empty = do not check (default %s)\n"
        "  --tls                     wrap the tunnels in TLS (HTTPS)\n"
        "  --sni NAME                TLS server name, default: the --host value\n"
        "  --header LINE             extra request header (repeatable)\n"
        "  --tunnels N               number of mux tunnels, %d-%d (default %d)\n",
        program,
        DefaultClientConfig::ListenAddress, DefaultClientConfig::ListenPort,
        DefaultClientConfig::KeepAliveSeconds, DefaultClientConfig::HandshakeTimeoutSeconds,
        DefaultClientConfig::MaxStreamsPerTunnel,
        DefaultClientConfig::UdpIdleSeconds, DefaultClientConfig::UdpIdleScreenOffSeconds,
        DefaultClientConfig::UdpKeepAliveSeconds, DefaultClientConfig::UdpMaxStreams,
        DefaultClientConfig::HandshakeHost, DefaultClientConfig::HandshakePath,
        DefaultClientConfig::WebSocketKey, DefaultClientConfig::ExpectedWebSocketAccept,
        DefaultClientConfig::MinTunnelCount, DefaultClientConfig::MaxTunnelCount, DefaultClientConfig::TunnelCount);
}
