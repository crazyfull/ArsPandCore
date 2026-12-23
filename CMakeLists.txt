cmake_minimum_required(VERSION 3.22)     # BoringSSL (built together with this project) needs 3.22

project(ArsPandCore VERSION 1.3.0 LANGUAGES C CXX)

# ArsPandCore: the core of the VPN apps (iOS, Android, desktop): a STATIC library.
#   ArsPandCore                the library (all of src/ except main.cpp)
#   ArsPandCoreBundle          libArsPandCore_full.a: the library + netRectorClient + RizWEB + BoringSSL in ONE file
#   ArsPandCoreCli             command line program around the library (src/main.cpp), for tests and servers
#
# Build (Qt Creator: just open this file and pick a kit; or from a shell):
#   cmake -S . -B build && cmake --build build -j
# Dependencies (netRectorClient, RizWEB, patched BoringSSL): see cmake/ArsPandDependencies.cmake

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_STANDARD 11)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)     # the library ends up inside shared objects (Android, Qt plugins)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# MSVC: one runtime for everything (static, /MT), like the other platforms' static libraries.
# Set ARSPAND_MSVC_STATIC_RUNTIME=OFF when the application uses the DLL runtime (Qt's default kit does).
option(ARSPAND_MSVC_STATIC_RUNTIME "MSVC: link the static runtime (/MT)" OFF)
if(MSVC AND ARSPAND_MSVC_STATIC_RUNTIME)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

if(ANDROID OR IOS)
    set(_arspand_cli_default OFF)
else()
    set(_arspand_cli_default ON)
endif()
option(ARSPAND_BUILD_CLI "Build the command line program ArsPandCoreCli" ${_arspand_cli_default})
option(ARSPAND_STATIC_CLI "Link the command line program fully static (Linux)" OFF)
option(ARSPAND_BUNDLE "Also produce one merged archive with all dependencies" ON)
option(ARSPAND_USE_RIZWEB "Link RizWEB (part of the core's dependencies)" ON)
option(ARSPAND_RIZWEB_ZLIB "Let RizWEB use zlib when found (then the application must link zlib too)" OFF)
option(ARSPAND_BUILD_TESTS "Build the tests (ctest)" OFF)
option(ARSPAND_INSTALL "Generate the install rules" ON)

# BoringSSL always compiles with -ggdb, which makes a Release build several times bigger (a 4 MB program
# became 30 MB). Release / MinSizeRel carry no debug info; use RelWithDebInfo or Debug when it is needed.
if(NOT MSVC)
    foreach(_config RELEASE MINSIZEREL)
        foreach(_lang C CXX)
            string(APPEND CMAKE_${_lang}_FLAGS_${_config} " -g0")
        endforeach()
    endforeach()
endif()

include(cmake/ArsPandDependencies.cmake)
include(cmake/ArsPandBundle.cmake)

# ---------------------------------------------------------------------------- library
set(ARSPAND_LIBRARY_SOURCES
    src/ClientApplication.cpp
    src/ClientCommandLine.cpp
    src/ClientTunnel.cpp
    src/LocalSocksConnection.cpp
    src/TunnelPool.cpp
    src/WebSocketClientHandshake.cpp
    src/Socks5GreetingParser.cpp
    src/Socks5Reply.cpp
    src/findHeaderValue.cpp
    src/parseUnsigned.cpp
    src/splitHostPort.cpp
    src/raiseFileDescriptorLimit.cpp
    src/TerminationSignal.cpp
    src/JsonValue.cpp
    src/AuthResult.cpp
    src/buildEndpointUrl.cpp
    src/TunnelAuthentication.cpp
    src/DeviceId.cpp
    src/AuthPacket.cpp
    src/VpnData.cpp
    src/VpnConfigAdapter.cpp
    src/DnsClient.cpp
    src/ServerAddressBook.cpp
)
if(ARSPAND_USE_RIZWEB)
    list(APPEND ARSPAND_LIBRARY_SOURCES src/AuthClient.cpp src/buildAuthRequest.cpp src/ArsPandCoreApi.cpp)     # the HTTP client is RizWEB's
endif()
file(GLOB ARSPAND_HEADERS CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/*.h")

add_library(ArsPandCore STATIC ${ARSPAND_LIBRARY_SOURCES} ${ARSPAND_HEADERS})
add_library(ArsPandCore::ArsPandCore ALIAS ArsPandCore)
target_compile_definitions(ArsPandCore PRIVATE ARSPAND_CORE_VERSION_STRING="${PROJECT_VERSION}")   # reported by arspand_core_version() and sent to the API
target_include_directories(ArsPandCore PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>
    $<INSTALL_INTERFACE:include/ArsPandCore>)
target_link_libraries(ArsPandCore PUBLIC netRectorClient)
if(ARSPAND_USE_RIZWEB)
    target_link_libraries(ArsPandCore PUBLIC RizWEB)
endif()
if(MSVC)
    target_compile_options(ArsPandCore PRIVATE /W3 /utf-8)
    target_compile_definitions(ArsPandCore PUBLIC NOMINMAX _CRT_SECURE_NO_WARNINGS)
else()
    target_compile_options(ArsPandCore PRIVATE -Wall -Wextra)
endif()

# ---------------------------------------------------------------------------- command line program
if(ARSPAND_BUILD_CLI)
    add_executable(ArsPandCoreCli src/main.cpp src/SystemCaBundle.cpp)
    target_link_libraries(ArsPandCoreCli PRIVATE ArsPandCore)
    if(ARSPAND_USE_RIZWEB)
        target_sources(ArsPandCoreCli PRIVATE src/AccountCli.cpp)       # sign in, choose a server entry, connect
    else()
        target_compile_definitions(ArsPandCoreCli PRIVATE ARSPAND_NO_ACCOUNT)
    endif()
    if(WIN32)
        target_link_libraries(ArsPandCoreCli PRIVATE crypt32)           # the system root certificates (SystemCaBundle.cpp)
    endif()
    if(ARSPAND_STATIC_CLI AND UNIX AND NOT APPLE AND NOT ANDROID)
        target_link_options(ArsPandCoreCli PRIVATE -static -static-libgcc -static-libstdc++)
    endif()
endif()

# ---------------------------------------------------------------------------- tests
if(ARSPAND_BUILD_TESTS)
    enable_testing()
    add_executable(ArsPandCoreTests tests/ArsPandCoreTests.cpp)
    target_link_libraries(ArsPandCoreTests PRIVATE ArsPandCore)
    add_test(NAME unit COMMAND ArsPandCoreTests)
    if(ARSPAND_USE_RIZWEB)
        find_package(Python3 COMPONENTS Interpreter)
        if(Python3_FOUND)
            add_test(NAME auth_client_https
                COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/authServerTest.py" "$<TARGET_FILE:ArsPandCoreTests>"
                        $<$<TARGET_EXISTS:ArsPandCoreCli>:$<TARGET_FILE:ArsPandCoreCli>>)
        endif()
    endif()
endif()

# ---------------------------------------------------------------------------- one archive for the apps
if(ARSPAND_BUNDLE)
    set(_bundle_libs ArsPandCore netRectorClient)
    if(ARSPAND_USE_RIZWEB)
        list(APPEND _bundle_libs RizWEB)
    endif()
    arspand_add_bundle(ArsPandCoreBundle ArsPandCore_full ${_bundle_libs} ${ARSPAND_TLS_LIBS})
endif()

# ---------------------------------------------------------------------------- install
# A self-contained prefix an application can use (find_package(ArsPandCore), or just lib + include):
#   lib/libArsPandCore_full.a   lib/libArsPandCore.a   lib/cmake/ArsPandCore/
#   include/ArsPandCore  include/netRectorClient  include/RizWEB  include/boringssl   bin/ArsPandCoreCli
if(ARSPAND_INSTALL)
    include(GNUInstallDirs)
    include(CMakePackageConfigHelpers)

    install(TARGETS ArsPandCore ARCHIVE DESTINATION lib)
    install(FILES ${ARSPAND_HEADERS} DESTINATION include/ArsPandCore)
    install(DIRECTORY "${ARSPAND_NETRECTORCLIENT_SOURCE}/src/" DESTINATION include/netRectorClient FILES_MATCHING PATTERN "*.h")
    if(ARSPAND_BORINGSSL_INCLUDE_DIR AND ARSPAND_BORINGSSL_LIB_DIR)
        install(DIRECTORY "${ARSPAND_BORINGSSL_INCLUDE_DIR}/" DESTINATION include/boringssl)
    else()
        install(DIRECTORY "${ARSPAND_BORINGSSL_SOURCE}/include/" DESTINATION include/boringssl)
    endif()

    set(ARSPAND_CONFIG_EXTRA_INCLUDES ";\${_arspand_prefix}/include/boringssl")
    set(ARSPAND_CONFIG_EXTRA_DEFINITIONS "")
    set(ARSPAND_CONFIG_SYSTEM_LIBS "")
    if(ARSPAND_USE_RIZWEB)
        install(DIRECTORY "${ARSPAND_RIZWEB_SOURCE}/src/" DESTINATION include/RizWEB FILES_MATCHING PATTERN "*.h")
        string(APPEND ARSPAND_CONFIG_EXTRA_INCLUDES ";\${_arspand_prefix}/include/RizWEB")
        string(APPEND ARSPAND_CONFIG_EXTRA_DEFINITIONS ";RIZWEB_USE_NETRECTOR_CLIENT;RIZWEB_HAS_TLS=1")
    endif()
    if(WIN32)
        string(APPEND ARSPAND_CONFIG_SYSTEM_LIBS ";ws2_32;mswsock")
        string(APPEND ARSPAND_CONFIG_EXTRA_DEFINITIONS ";NOMINMAX;_CRT_SECURE_NO_WARNINGS")
    elseif(ANDROID)
        string(APPEND ARSPAND_CONFIG_SYSTEM_LIBS ";log")
    endif()
    if(ARSPAND_BUNDLE)
        install(FILES "${ARSPAND_BUNDLE_FILE}" DESTINATION lib)
        configure_package_config_file(cmake/ArsPandCoreConfig.cmake.in
            "${CMAKE_BINARY_DIR}/ArsPandCoreConfig.cmake" INSTALL_DESTINATION lib/cmake/ArsPandCore)
        install(FILES "${CMAKE_BINARY_DIR}/ArsPandCoreConfig.cmake" DESTINATION lib/cmake/ArsPandCore)
    endif()
    if(ARSPAND_BUILD_CLI)
        install(TARGETS ArsPandCoreCli RUNTIME DESTINATION bin)
    endif()
endif()

message(STATUS "ArsPandCore ${PROJECT_VERSION}: ${CMAKE_SYSTEM_NAME} ${CMAKE_SYSTEM_PROCESSOR}, ${CMAKE_BUILD_TYPE}"
               "${CMAKE_CONFIGURATION_TYPES}, cli=${ARSPAND_BUILD_CLI}, bundle=${ARSPAND_BUNDLE}")
