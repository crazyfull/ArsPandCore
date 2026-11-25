# Adds the record-protocol-version API that netRectorClient needs (TCPSocket::enableTLS bypass mode)
# to a BoringSSL source tree. It has to happen BEFORE BoringSSL is built. Safe to repeat.
# Same change as netRectorClient/scripts/patch_boringssl.sh, written in CMake so it also works
# on Windows and inside Qt Creator (no bash / python needed):
#
#   include/openssl/ssl.h    OPENSSL_EXPORT int SSL_set_record_protocol_version(SSL *ssl, uint16_t version);
#                            #define TLS_CL_VERSION 0x0306
#   ssl/ssl_versions.cc      int SSL_set_record_protocol_version(SSL *ssl, uint16_t version) { ... }
#
# Use:  include(PatchBoringSSL)  arspand_patch_boringssl(<boringssl source dir>)
#       cmake -DBORINGSSL_SRC=<dir> -P cmake/PatchBoringSSL.cmake

function(arspand_patch_boringssl src)
    set(header "${src}/include/openssl/ssl.h")
    set(impl "${src}/ssl/ssl_versions.cc")
    if(NOT EXISTS "${header}" OR NOT EXISTS "${impl}")
        message(FATAL_ERROR "ArsPandCore: '${src}' is not a BoringSSL source tree")
    endif()

    file(READ "${header}" header_text)
    if(NOT header_text MATCHES "SSL_set_record_protocol_version")
        set(anchor "OPENSSL_EXPORT uint16_t SSL_get_min_proto_version(const SSL *ssl);\n")
        string(FIND "${header_text}" "${anchor}" anchor_at)
        if(anchor_at EQUAL -1)
            message(FATAL_ERROR "ArsPandCore: cannot patch BoringSSL: anchor not found in include/openssl/ssl.h "
                                "(a BoringSSL version this patch does not know; use the pinned one)")
        endif()
        string(REPLACE "${anchor}"
            "${anchor}\n// netRector: sets the record layer protocol version of |ssl| (see TCPSocket::enableTLS bypassMode).\nOPENSSL_EXPORT int SSL_set_record_protocol_version(SSL *ssl, uint16_t version);\n#define TLS_CL_VERSION 0x0306\n"
            header_text "${header_text}")
        file(WRITE "${header}" "${header_text}")
    endif()

    file(READ "${impl}" impl_text)
    if(NOT impl_text MATCHES "\nint SSL_set_record_protocol_version")
        if(impl_text MATCHES "FromOpaque\\(")
            # recent BoringSSL: SSL is opaque, the internals are reached through FromOpaque()
            file(APPEND "${impl}" "\nint SSL_set_record_protocol_version(SSL *ssl, uint16_t version) {\n  auto *impl = FromOpaque(ssl);\n  if (!impl->config) {\n    return 0;\n  }\n  impl->s3->version = version;\n  return 1;\n}\n")
        else()
            file(APPEND "${impl}" "\nint SSL_set_record_protocol_version(SSL *ssl, uint16_t version) {\n  if (!ssl->config) {\n    return 0;\n  }\n  ssl->s3->version = version;\n  return 1;\n}\n")
        endif()
    endif()
    message(STATUS "ArsPandCore: BoringSSL patched (${src})")
endfunction()

if(CMAKE_SCRIPT_MODE_FILE AND BORINGSSL_SRC)
    arspand_patch_boringssl("${BORINGSSL_SRC}")
endif()
