#ifndef BUILDAUTHREQUEST_H
#define BUILDAUTHREQUEST_H

#include "AuthSettings.h"

#include "Client/clsHTTPFetchTypes.h"

#include <string>

// The HTTP request of one authentication: POST <server>, JSON body with the user name and password.
// False with |error| when the server address is not usable. (Internal: needs RizWEB's headers.)
bool buildAuthRequest(const AuthSettings& settings, rizweb::HTTPFetchRequest& request, std::string& error);

#endif // BUILDAUTHREQUEST_H
