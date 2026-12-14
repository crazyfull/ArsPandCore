#ifndef BUILDENDPOINTURL_H
#define BUILDENDPOINTURL_H

#include <string>

// Turns what the user typed into the URL of one API call: the text is trimmed, trailing '/' are removed, and
// |endpoint| ("/api/client/v1/sync") is appended. Host, port and any path prefix the user typed are kept.
//   "vpn.shop-a.com"                    + "/api/client/v1/sync" -> https://vpn.shop-a.com/api/client/v1/sync
//   "https://shop.example.com:8443/account/" -> https://shop.example.com:8443/account/api/client/v1/sync
//   "[2001:db8::1]:8443"                -> https://[2001:db8::1]:8443/...
// Only https is accepted (http:// is refused: the password must not travel in clear text). With an empty |endpoint| it
// only checks the address. The host is never resolved or rewritten here: the name decides which seller answers.
// Returns false with |error| when the text is not a usable address.
bool buildEndpointUrl(const std::string& server, const std::string& endpoint, std::string& url, std::string& error);

#endif // BUILDENDPOINTURL_H
