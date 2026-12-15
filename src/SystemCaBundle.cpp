#include "SystemCaBundle.h"

#include <cstdio>
#include <mutex>

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#else
#include <sys/stat.h>
#endif

namespace {

std::mutex g_mutex;
std::string g_file;
bool g_temporary = false;

#ifdef _WIN32
// The "ROOT" store of the current user and of the machine, as PEM.
std::string exportRootStore()
{
    std::string pem;
    const DWORD locations[] = { CERT_SYSTEM_STORE_CURRENT_USER, CERT_SYSTEM_STORE_LOCAL_MACHINE };
    for (DWORD location : locations) {
        HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_A, 0, 0,
                                         location | CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG, "ROOT");
        if (!store)
            continue;
        const CERT_CONTEXT* certificate = nullptr;
        while ((certificate = CertEnumCertificatesInStore(store, certificate)) != nullptr) {
            DWORD length = 0;
            if (!CryptBinaryToStringA(certificate->pbCertEncoded, certificate->cbCertEncoded,
                                      CRYPT_STRING_BASE64HEADER | CRYPT_STRING_NOCR, nullptr, &length) || length == 0)
                continue;
            std::string text(length, '\0');
            if (!CryptBinaryToStringA(certificate->pbCertEncoded, certificate->cbCertEncoded,
                                      CRYPT_STRING_BASE64HEADER | CRYPT_STRING_NOCR, &text[0], &length))
                continue;
            text.resize(length);
            pem += text;
            if (pem.empty() || pem.back() != '\n')
                pem += '\n';
        }
        CertCloseStore(store, 0);
    }
    return pem;
}

std::string makeBundle(bool& temporary)
{
    const std::string pem = exportRootStore();
    if (pem.empty())
        return std::string();
    char directory[MAX_PATH + 1] = {};
    char name[MAX_PATH + 1] = {};
    if (!GetTempPathA(MAX_PATH, directory) || !GetTempFileNameA(directory, "arp", 0, name))
        return std::string();
    FILE* file = std::fopen(name, "wb");
    if (!file)
        return std::string();
    const bool written = std::fwrite(pem.data(), 1, pem.size(), file) == pem.size();
    std::fclose(file);
    if (!written) {
        std::remove(name);
        return std::string();
    }
    temporary = true;
    return name;
}
#else
std::string makeBundle(bool& temporary)
{
    temporary = false;
    const char* candidates[] = {
        "/etc/ssl/certs/ca-certificates.crt",       // Debian, Ubuntu, Alpine
        "/etc/pki/tls/certs/ca-bundle.crt",         // Fedora, RHEL
        "/etc/ssl/ca-bundle.pem",                   // openSUSE
        "/etc/ssl/cert.pem",                        // macOS, Alpine, BSD
        "/usr/local/etc/openssl/cert.pem",
    };
    for (const char* path : candidates) {
        struct stat info;
        if (stat(path, &info) == 0 && S_ISREG(info.st_mode) && info.st_size > 0)
            return path;
    }
    return std::string();
}
#endif

} // namespace

std::string systemCaBundleFile()
{
    std::lock_guard<std::mutex> lock(g_mutex);
    if (g_file.empty())
        g_file = makeBundle(g_temporary);
    return g_file;
}

void releaseSystemCaBundle()
{
    std::lock_guard<std::mutex> lock(g_mutex);
    if (g_temporary && !g_file.empty())
        std::remove(g_file.c_str());
    g_file.clear();
    g_temporary = false;
}
