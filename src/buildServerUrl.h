#ifndef BUILDSERVERURL_H
#define BUILDSERVERURL_H

#include <string>

// Turns the server setting into the URL of the request.
//   "example.com"              -> https://example.com        (port 443)
//   "example.com:8443"         -> https://example.com:8443
//   "[2001:db8::1]:8443"       -> https://[2001:db8::1]:8443
//   "https://example.com/auth" -> as written (a path is kept)
//   "http://..."               -> only when written explicitly (tests, trusted networks)
// Returns false with |error| when the text is not a usable address.
bool buildServerUrl(const std::string& server, std::string& url, std::string& error);

#endif // BUILDSERVERURL_H
