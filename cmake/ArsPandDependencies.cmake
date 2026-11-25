# ArsPandCore depends on
#   - BoringSSL  (PATCHED: cmake/PatchBoringSSL.cmake; the patch has to be there before it is built)
#   - netRectorClient
#   - RizWEB
# Each one is taken, in this order, from
#   1. the option below      -DARSPAND_<NAME>_DIR=<checkout>
#   2. a sibling directory   <ArsPandCore>/../<name>   (the usual layout of a developer PC)
#   3. GitHub                (shallow fetch into ARSPAND_DEPS_DIR, default <ArsPandCore>/.deps)
# and built together with ArsPandCore (same compiler, architecture, toolchain file and build type,
# so a Qt Creator kit for Android / iOS / desktop just works).
#
# A BoringSSL that is already built (it MUST be patched) can be used instead of its sources:
#   -DARSPAND_BORINGSSL_INCLUDE_DIR=<dir with openssl/ssl.h>  -DARSPAND_BORINGSSL_LIB_DIR=<dir with libssl.a, libcrypto.a>

include("${CMAKE_CURRENT_LIST_DIR}/GitCheckout.cmake")
include("${CMAKE_CURRENT_LIST_DIR}/PatchBoringSSL.cmake")

set(ARSPAND_DEPS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/.deps" CACHE PATH "Where dependencies fetched from GitHub are stored (shared by all build directories)")

set(ARSPAND_NETRECTORCLIENT_DIR "" CACHE PATH "netRectorClient checkout (default: ../netRectorClient, else fetched)")
set(ARSPAND_NETRECTORCLIENT_REF "master" CACHE STRING "netRectorClient branch / tag / commit fetched from GitHub")
set(ARSPAND_RIZWEB_DIR "" CACHE PATH "RizWEB checkout (default: ../RizWEB, else fetched)")
set(ARSPAND_RIZWEB_REF "master" CACHE STRING "RizWEB branch / tag / commit fetched from GitHub")
set(ARSPAND_BORINGSSL_DIR "" CACHE PATH "BoringSSL source checkout (default: ../boringssl, else the pinned commit is fetched); it gets patched")
# the commit netRectorClient/scripts/fetch-boringssl.sh pins: known to build for Linux, Android and iOS
set(ARSPAND_BORINGSSL_REF "583980e24fddd61ebf6c82a7ce33caceb4e353ea" CACHE STRING "BoringSSL commit fetched from GitHub")
set(ARSPAND_BORINGSSL_INCLUDE_DIR "" CACHE PATH "Prebuilt, patched BoringSSL: directory containing openssl/ssl.h")
set(ARSPAND_BORINGSSL_LIB_DIR "" CACHE PATH "Prebuilt, patched BoringSSL: directory containing libssl.a and libcrypto.a (ssl.lib, crypto.lib)")

# arspand_locate(<out var> <name> <explicit dir> <url> <ref>)
function(arspand_locate out name explicit url ref)
    if(explicit)
        set(dir "${explicit}")
    elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../${name}/CMakeLists.txt")
        get_filename_component(dir "${CMAKE_CURRENT_SOURCE_DIR}/../${name}" ABSOLUTE)
    else()
        set(dir "${ARSPAND_DEPS_DIR}/${name}")
        arspand_git_checkout("${dir}" "${url}" "${ref}")
    endif()
    if(NOT EXISTS "${dir}/CMakeLists.txt")
        message(FATAL_ERROR "ArsPandCore: ${name}: no CMakeLists.txt in '${dir}'")
    endif()
    message(STATUS "ArsPandCore: ${name}: ${dir}")
    set(${out} "${dir}" PARENT_SCOPE)
endfunction()

# ---------------------------------------------------------------------------- BoringSSL
# ARSPAND_TLS_LIBS: what goes into the bundle (targets or files)
set(ARSPAND_TLS_LIBS "")
if(ARSPAND_BORINGSSL_INCLUDE_DIR AND ARSPAND_BORINGSSL_LIB_DIR)
    # prebuilt: netRectorClient finds it itself; it checks that it is patched
    set(BORINGSSL_INCLUDE_DIR "${ARSPAND_BORINGSSL_INCLUDE_DIR}" CACHE PATH "" FORCE)
    set(BORINGSSL_LIB_DIR "${ARSPAND_BORINGSSL_LIB_DIR}" CACHE PATH "" FORCE)
    find_library(ARSPAND_BSSL_SSL NAMES ssl libssl PATHS "${ARSPAND_BORINGSSL_LIB_DIR}" NO_DEFAULT_PATH REQUIRED)
    find_library(ARSPAND_BSSL_CRYPTO NAMES crypto libcrypto PATHS "${ARSPAND_BORINGSSL_LIB_DIR}" NO_DEFAULT_PATH REQUIRED)
    set(ARSPAND_TLS_LIBS "${ARSPAND_BSSL_SSL}" "${ARSPAND_BSSL_CRYPTO}")
else()
    arspand_locate(ARSPAND_BORINGSSL_SOURCE boringssl "${ARSPAND_BORINGSSL_DIR}"
        "https://github.com/google/boringssl.git" "${ARSPAND_BORINGSSL_REF}")
    arspand_patch_boringssl("${ARSPAND_BORINGSSL_SOURCE}")

    set(BUILD_TESTING OFF)
    set(BUILD_SHARED_LIBS OFF)
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
    # only the two libraries are needed: not the bssl tool, not decrepit
    add_subdirectory("${ARSPAND_BORINGSSL_SOURCE}" "${CMAKE_BINARY_DIR}/boringssl" EXCLUDE_FROM_ALL)

    # netRectorClient looks for BoringSSL with find_path / find_library. BoringSSL is built together
    # with this project, so there is no library file yet: hand it the include directory and the
    # target names (ssl, crypto) instead, which target_link_libraries() resolves.
    set(BSSL_INCLUDE_DIR "${ARSPAND_BORINGSSL_SOURCE}/include" CACHE PATH "" FORCE)
    set(BSSL_SSL_LIB ssl CACHE STRING "" FORCE)
    set(BSSL_CRYPTO_LIB crypto CACHE STRING "" FORCE)
    set(ARSPAND_TLS_LIBS ssl crypto)
endif()

# ---------------------------------------------------------------------------- netRectorClient
arspand_locate(ARSPAND_NETRECTORCLIENT_SOURCE netRectorClient "${ARSPAND_NETRECTORCLIENT_DIR}"
    "https://github.com/crazyfull/netRectorClient.git" "${ARSPAND_NETRECTORCLIENT_REF}")
set(NETRECTOR_ENABLE_TLS ON CACHE BOOL "" FORCE)
set(NETRECTOR_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(NETRECTOR_BUILD_TESTS OFF CACHE BOOL "" FORCE)
add_subdirectory("${ARSPAND_NETRECTORCLIENT_SOURCE}" "${CMAKE_BINARY_DIR}/netRectorClient" EXCLUDE_FROM_ALL)

# netRectorClient falls back to "no TLS" (only a warning) when it does not find BoringSSL: not acceptable here
get_target_property(_nrc_defs netRectorClient INTERFACE_COMPILE_DEFINITIONS)
if(NOT _nrc_defs MATCHES "NETRECTOR_HAS_TLS")
    message(FATAL_ERROR "ArsPandCore: netRectorClient was built WITHOUT TLS: it did not accept the patched BoringSSL. "
                        "See the messages above (patched BoringSSL needed: SSL_set_record_protocol_version / TLS_CL_VERSION).")
endif()

# netRectorClient treats the patch as optional (stock BoringSSL: record-version customization skipped).
# For ArsPandCore it is mandatory.
get_target_property(_nrc_defs netRectorClient INTERFACE_COMPILE_DEFINITIONS)
if(NOT _nrc_defs MATCHES "NETRECTOR_BSSL_RECORD_VERSION")
    message(FATAL_ERROR "ArsPandCore: the BoringSSL in use is not patched (SSL_set_record_protocol_version / TLS_CL_VERSION "
                        "missing). Patch the sources BEFORE building them: cmake -DBORINGSSL_SRC=<dir> -P cmake/PatchBoringSSL.cmake")
endif()

# ---------------------------------------------------------------------------- RizWEB
if(ARSPAND_USE_RIZWEB)
    arspand_locate(ARSPAND_RIZWEB_SOURCE RizWEB "${ARSPAND_RIZWEB_DIR}"
        "https://github.com/crazyfull/RizWEB.git" "${ARSPAND_RIZWEB_REF}")
    # RizWEB reuses the existing netRectorClient target (same library, same BoringSSL, one copy)
    set(RIZWEB_FORCE_CLIENT_BACKEND ON CACHE BOOL "" FORCE)
    set(RIZWEB_ENABLE_TLS ON CACHE BOOL "" FORCE)
    set(RIZWEB_BUILD_APP OFF CACHE BOOL "" FORCE)
    set(RIZWEB_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(RIZWEB_BUILD_SHARED OFF CACHE BOOL "" FORCE)
    set(RIZWEB_INSTALL_DEPENDENCIES OFF CACHE BOOL "" FORCE)
    if(NOT ARSPAND_RIZWEB_ZLIB)
        set(CMAKE_DISABLE_FIND_PACKAGE_ZLIB ON)     # the bundle must not need a system zlib
    endif()
    add_subdirectory("${ARSPAND_RIZWEB_SOURCE}" "${CMAKE_BINARY_DIR}/RizWEB" EXCLUDE_FROM_ALL)
    unset(CMAKE_DISABLE_FIND_PACKAGE_ZLIB)
endif()
