#ifndef SYSTEMCABUNDLE_H
#define SYSTEMCABUNDLE_H

#include <string>

// A PEM file with the trusted root certificates of the system, for TLSContext / AuthClient::setCaFile (BoringSSL does not
// read the operating system's certificate store by itself).
//   Windows:  the "ROOT" certificate store is exported to a temporary file (removed again by releaseSystemCaBundle())
//   macOS / Linux: the first bundle that exists among the usual places
// Returns "" when there is none (the caller then uses BoringSSL's default paths).
std::string systemCaBundleFile();

// Removes the temporary file made by systemCaBundleFile() (Windows); harmless elsewhere.
void releaseSystemCaBundle();

#endif // SYSTEMCABUNDLE_H
