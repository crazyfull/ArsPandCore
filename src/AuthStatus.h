#ifndef AUTHSTATUS_H
#define AUTHSTATUS_H

// Outcome of one authentication request.
enum class AuthStatus
{
    Authenticated,      // the server answered and said the user name and password are valid
    Rejected,           // the server answered and said they are not valid
    Failed              // no usable answer: no connection, timeout, HTTP error, or an answer that is not the expected JSON
};

#endif // AUTHSTATUS_H
