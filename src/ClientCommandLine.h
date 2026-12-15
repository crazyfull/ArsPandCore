#ifndef CLIENTCOMMANDLINE_H
#define CLIENTCOMMANDLINE_H

#include "ClientConfig.h"
#include "CommandLineOutcome.h"

#include <string>

// What the command line says besides the tunnel options (those fill a ClientConfig).
struct CliOptions {
    // account mode: sign in to the VPN server, pick one of its servers (configs) and connect to it
    std::string server;             // https://host[:port] (or host[:port])
    std::string user;
    std::string password;           // --password, else the ARSPAND_PASSWORD environment variable, else asked for
    std::string seller;             // only when the server answers "seller_required"
    std::string config;             // name or id of the server entry; empty = ask (or the only one)
    std::string apiCaFile;          // CA bundle for the HTTPS connection to |server| (default: the system roots)
    bool apiVerifyTls = true;       // --insecure switches the certificate check of |server| off (tests only)
    bool listOnly = false;          // sign in, print the account and its servers, exit
    // manual mode (no account): --cdn gives the tunnel address directly
    bool manual = false;
};

// Command line of ArsPandCore; the tunnel options override the static defaults.
class ClientCommandLine {
public:
    static CommandLineOutcome parse(int argc, char** argv, ClientConfig& config, CliOptions& options);
    static void printUsage(const char* program);
};

#endif // CLIENTCOMMANDLINE_H
