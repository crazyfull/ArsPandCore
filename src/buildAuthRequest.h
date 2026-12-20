#ifndef BUILDAUTHREQUEST_H
#define BUILDAUTHREQUEST_H

#include "AuthSettings.h"

#include "Client/clsHTTPFetcher.h"

#include <string>
#include <vector>

// POST <server>/api/client/v1/sync with {"username","password"[,"etag"][,"seller"]}. |etag| "" = the first time.
bool buildSyncRequest(const AuthSettings& settings, const std::string& etag, rizweb::HTTPFetchRequest& request, std::string& error);

// POST <server>/api/client/v1/notices/seen with {"username","password","ids":[...][,"seller"]}.
bool buildSeenRequest(const AuthSettings& settings, const std::vector<long long>& ids, rizweb::HTTPFetchRequest& request, std::string& error);

// POST <server>/api/client/v1/sessions with {"username","password","limit","before"[,"seller"]}: the connection history, newest first.
bool buildSessionsRequest(const AuthSettings& settings, unsigned limit, long long before, rizweb::HTTPFetchRequest& request, std::string& error);

// POST <server>/api/client/v1/password with {"username","password","newPassword"[,"seller"]}.
bool buildPasswordRequest(const AuthSettings& settings, const std::string& newPassword, rizweb::HTTPFetchRequest& request, std::string& error);

#endif // BUILDAUTHREQUEST_H
