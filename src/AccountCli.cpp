#include "AccountCli.h"

#include "AuthClient.h"
#include "ClientApplication.h"
#include "SystemCaBundle.h"
#include "VpnConfigAdapter.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <string>

#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

namespace {

bool isInteractive()
{
#ifdef _WIN32
    return _isatty(_fileno(stdin)) && _isatty(_fileno(stdout));
#else
    return isatty(STDIN_FILENO) && isatty(STDOUT_FILENO);
#endif
}

// one line from the terminal; with |hidden| the typed characters are not shown
bool readLine(const char* prompt, bool hidden, std::string& line)
{
    std::fputs(prompt, stdout);
    std::fflush(stdout);
#ifdef _WIN32
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    const bool changed = hidden && GetConsoleMode(input, &mode) && SetConsoleMode(input, mode & ~ENABLE_ECHO_INPUT);
#else
    termios saved {};
    const bool changed = hidden && tcgetattr(STDIN_FILENO, &saved) == 0;
    if (changed) {
        termios silent = saved;
        silent.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        tcsetattr(STDIN_FILENO, TCSANOW, &silent);
    }
#endif
    const bool got = static_cast<bool>(std::getline(std::cin, line));
    if (changed) {
#ifdef _WIN32
        SetConsoleMode(input, mode);
#else
        tcsetattr(STDIN_FILENO, TCSANOW, &saved);
#endif
        std::fputs("\n", stdout);
    }
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n'))
        line.pop_back();
    return got;
}

std::string lower(std::string text)
{
    std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return text;
}

std::string formatBytes(long long bytes)
{
    const char* units[] = { "B", "KB", "MB", "GB", "TB" };
    double value = static_cast<double>(bytes);
    int unit = 0;
    while (value >= 1024.0 && unit < 4) {
        value /= 1024.0;
        unit++;
    }
    char text[48];
    std::snprintf(text, sizeof text, unit == 0 ? "%.0f %s" : "%.2f %s", value, units[unit]);
    return text;
}

std::string formatDuration(long long seconds)
{
    char text[64];
    if (seconds >= 86400)
        std::snprintf(text, sizeof text, "%lld days %lld h", seconds / 86400, (seconds % 86400) / 3600);
    else if (seconds >= 3600)
        std::snprintf(text, sizeof text, "%lld h %lld min", seconds / 3600, (seconds % 3600) / 60);
    else
        std::snprintf(text, sizeof text, "%lld min", seconds / 60);
    return text;
}

void printAccount(const VpnAccount& account)
{
    std::printf("\nAccount: %s%s\n", account.username.c_str(), account.enable ? "" : "  (DISABLED)");
    for (const VpnProfile& profile : account.profiles) {
        if (profile.status != "active" && profile.status != "waiting")
            continue;       // the expired ones are history
        std::printf("  %s [%s]", profile.displayName().c_str(), profile.status.c_str());
        if (profile.status == "active") {
            std::printf("  time left: %s", profile.remainingSeconds < 0 ? "unlimited" : formatDuration(profile.remainingSeconds).c_str());
            std::printf(", traffic left: %s", profile.totalLimit == 0 && profile.downloadLimit == 0 && profile.uploadLimit == 0
                        ? "unlimited" : formatBytes(profile.totalRemaining).c_str());
        }
        if (!profile.rateLimit.empty())
            std::printf(", speed: %s", profile.rateLimit.c_str());
        std::printf("\n");
    }
    std::fflush(stdout);
}

void printConfigs(const std::vector<VpnConfig>& configs)
{
    std::printf("\nServers:\n");
    for (const VpnConfig& config : configs) {
        std::printf("  [%lld] %-16s %-2s  %-3s  %s:%d", config.id, config.name.c_str(), config.country.c_str(), config.protocol.c_str(),
                    config.host.c_str(), config.port);
        std::printf("   tunnels %d-%d%s\n", config.minTunnels, config.maxTunnels, config.udpOverTcp ? "  udp" : "");
    }
    std::fflush(stdout);
}

const VpnConfig* findConfig(const std::vector<VpnConfig>& configs, const std::string& selector)
{
    for (const VpnConfig& config : configs)
        if (lower(config.name) == lower(selector))
            return &config;
    char* end = nullptr;
    const long long id = std::strtoll(selector.c_str(), &end, 10);
    if (end != selector.c_str() && *end == '\0')
        for (const VpnConfig& config : configs)
            if (config.id == id)
                return &config;
    return nullptr;
}

// what decides how the tunnels are made: when the server changes it the running tunnels are out of date
bool sameEntry(const VpnConfig& a, const VpnConfig& b)
{
    return a.host == b.host && a.port == b.port && a.protocol == b.protocol && a.sni == b.sni && a.header == b.header
        && a.udpOverTcp == b.udpOverTcp && a.minTunnels == b.minTunnels && a.maxTunnels == b.maxTunnels;
}

int exitCodeFor(AuthStatus status)
{
    switch (status) {
    case AuthStatus::InvalidCredentials:
    case AuthStatus::AccountDisabled:
    case AuthStatus::SellerRequired:
    case AuthStatus::TooManyAttempts:
        return 4;
    default:
        return 5;
    }
}

} // namespace

int runAccountMode(const CliOptions& options, const ClientConfig& base)
{
    std::string error;
    if (!AuthClient::checkServer(options.server, error)) {
        std::fprintf(stderr, "invalid --server: %s\n", error.c_str());
        return 2;
    }

    std::string password = options.password;
    if (password.empty()) {
        if (const char* fromEnvironment = std::getenv("ARSPAND_PASSWORD"))
            password = fromEnvironment;
    }
    if (password.empty()) {
        if (!isInteractive() || !readLine("Password: ", true, password) || password.empty()) {
            std::fprintf(stderr, "no password: use --password, the ARSPAND_PASSWORD variable, or run in a terminal\n");
            return 2;
        }
    }

    AuthClient auth(options.server, options.user, password);
    if (!options.seller.empty())
        auth.setSeller(options.seller);
    auth.setVerifyTls(options.apiVerifyTls);
    if (options.apiVerifyTls) {
        const std::string bundle = options.apiCaFile.empty() ? systemCaBundleFile() : options.apiCaFile;
        if (!bundle.empty())
            auth.setCaFile(bundle);
    }

    std::printf("Signing in to %s as %s ...\n", options.server.c_str(), options.user.c_str());
    std::fflush(stdout);
    AuthResult result = auth.sync();
    if (result.status == AuthStatus::SellerRequired && options.seller.empty() && isInteractive()) {
        std::string seller;
        std::printf("%s\n", result.error.c_str());
        if (readLine("Seller: ", false, seller) && !seller.empty()) {
            auth.setSeller(seller);
            result = auth.sync();
        }
    }
    if (!result.ok()) {
        std::fprintf(stderr, "sign-in failed: %s\n", result.error.empty() ? "no answer from the server" : result.error.c_str());
        releaseSystemCaBundle();
        return exitCodeFor(result.status);
    }

    const VpnData data = auth.data();
    printAccount(data.account);
    for (const VpnNotice& notice : auth.noticesToShow()) {
        std::printf("\n%s%s%s\n", notice.title.c_str(), notice.title.empty() ? "" : "\n", notice.body.c_str());
        auth.markNoticesShown({ notice.id });
    }
    std::fflush(stdout);
    if (data.configs.empty()) {
        std::fprintf(stderr, "\nthe server offers no connection for this account\n");
        releaseSystemCaBundle();
        return 2;
    }
    printConfigs(data.configs);
    if (options.listOnly) {
        auth.flushNoticesSeen();
        releaseSystemCaBundle();
        return 0;
    }

    // ---- the choice
    const VpnConfig* chosen = nullptr;
    if (!options.config.empty()) {
        chosen = findConfig(data.configs, options.config);
        if (!chosen) {
            std::fprintf(stderr, "\nno server named or numbered \"%s\" in the list above\n", options.config.c_str());
            releaseSystemCaBundle();
            return 2;
        }
    } else if (data.configs.size() == 1) {
        chosen = &data.configs.front();
    } else if (isInteractive()) {
        while (!chosen) {
            std::string answer;
            if (!readLine("\nConnect to (id or name, Enter = first): ", false, answer)) {
                releaseSystemCaBundle();
                return 2;
            }
            chosen = answer.empty() ? &data.configs.front() : findConfig(data.configs, answer);
            if (!chosen)
                std::printf("not in the list\n");
        }
    } else {
        std::fprintf(stderr, "\nseveral servers: choose one with --config NAME|ID\n");
        releaseSystemCaBundle();
        return 2;
    }
    const VpnConfig selected = *chosen;
    std::printf("\nConnecting to %s (%s:%d, %s) ...\n", selected.name.c_str(), selected.host.c_str(), selected.port, selected.protocol.c_str());
    std::fflush(stdout);

    ClientConfig config;
    if (!makeClientConfig(selected, data.settings, base, config, error)) {
        std::fprintf(stderr, "this server entry cannot be used: %s\n", error.c_str());
        releaseSystemCaBundle();
        return 2;
    }
    config.udpEnabled = config.udpEnabled || base.udpEnabled;           // --udp adds to what the entry says
    config.authUsername = options.user;                                 // the tunnels log in to the server with the same account
    config.authPassword = password;
    if (config.useTls && config.tlsVerifyPeer && config.tlsCaFile.empty())
        config.tlsCaFile = systemCaBundleFile();

    ClientApplication application(config);
    std::atomic<ClientApplication*> running { &application };

    // The timer keeps the data fresh. What changed while running is reported; a refused password ends the run.
    auth.setCallback([&](const AuthResult& answer) {
        ClientApplication* app = running.load();
        if (answer.status == AuthStatus::InvalidCredentials || answer.status == AuthStatus::AccountDisabled) {
            std::fprintf(stderr, "\nthe server refused the account: %s\n", answer.error.c_str());
            if (app)
                app->requestStop();
        } else if (answer.ok() && answer.dataChanged) {
            const VpnData fresh = auth.data();
            const VpnConfig* current = fresh.findConfig(selected.id);
            if (!current)
                std::fprintf(stderr, "\nthe server removed \"%s\" from the account; restart to choose another\n", selected.name.c_str());
            else if (!sameEntry(*current, selected))
                std::fprintf(stderr, "\nthe server changed \"%s\"; restart to apply it\n", selected.name.c_str());
        }
    });
    auth.start();

    const int code = application.run();
    running = nullptr;
    auth.stop();
    auth.flushNoticesSeen();
    releaseSystemCaBundle();
    return code;
}
