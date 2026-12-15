#ifndef ARSPAND_NO_ACCOUNT
#include "AccountCli.h"
#endif
#include "ClientApplication.h"
#include "ClientCommandLine.h"
#include "ClientConfig.h"

int main(int argc, char** argv)
{
    ClientConfig config;
    CliOptions options;

    switch (ClientCommandLine::parse(argc, argv, config, options)) {
    case CommandLineOutcome::ShowedHelp:
        return 0;
    case CommandLineOutcome::Invalid:
        return 2;
    case CommandLineOutcome::Run:
        break;
    }

#ifndef ARSPAND_NO_ACCOUNT
    if (!options.manual)
        return runAccountMode(options, config);
#endif
    config.authUsername = options.user;             // manual mode: --user / --password are the login of the tunnel (none = no login step)
    config.authPassword = options.password;
    ClientApplication application(config);
    return application.run();
}
