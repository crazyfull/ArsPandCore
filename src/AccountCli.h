#ifndef ACCOUNTCLI_H
#define ACCOUNTCLI_H

#include "ClientCommandLine.h"
#include "ClientConfig.h"

// The account mode of the command line program: sign in to the VPN server (options.server / user / password), print the
// account and the servers it offers, choose one (options.config, or ask) and run the tunnels of that server entry.
// |base| carries the local options (listener, timeouts, ...). Returns the process exit code:
//   0 clean stop, 1 cannot listen, 2 bad choice / usage, 3 TLS not available, 4 sign-in refused, 5 no connection to the server
int runAccountMode(const CliOptions& options, const ClientConfig& base);

#endif // ACCOUNTCLI_H
