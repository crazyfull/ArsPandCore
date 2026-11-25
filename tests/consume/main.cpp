// Links against the single merged archive only: ArsPandCore + netRectorClient + RizWEB + BoringSSL.
#include "ClientApplication.h"
#include "ClientConfig.h"

#include <cstdio>

int main()
{
    ClientConfig config;
    ClientApplication application(config);
    std::puts("ArsPandCore bundle links");
    return 0;
}
