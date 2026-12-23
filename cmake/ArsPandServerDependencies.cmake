# ArsPandServer depends on
#   - BoringSSL  (TLS of the tunnel listener; the stock library is enough, the server needs no patch)
#   - netRector  (epoll reactor, TCP / UDP / TLS sockets, the mux tunnel)
#   - libEZRadius (RADIUS client: authentication, accounting, CoA / Disconnect; built static, MS-CHAP / EAP / RadSec not needed)
#   - RizWEB     (the HTTP / WebSocket server of the web panel, on the reactors of netRector)
#
# Each one is taken, in this order, from
#   1. the option below      -DARSPANDSERVER_<NAME>_DIR=<checkout>
#   2. a sibling directory   <ArsPandServer>/../<name>
#   3. GitHub                (shallow fetch into ARSPANDSERVER_DEPS_DIR, default <ArsPandServer>/.deps)
# and built together with ArsPandServer (same compiler, architecture, toolchain file and build type).
#
# A BoringSSL that is already built can be used instead of its sources:
#   -DARSPANDSERVER_BORINGSSL_INCLUDE_DIR=<dir with openssl/ssl.h>  -DARSPANDSERVER_BORINGSSL_LIB_DIR=<dir with libssl.a, libcrypto.a>

include("${CMAKE_CURRENT_LIST_DIR}/GitCheckout.cmake")

set(ARSPANDSERVER_DEPS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/.deps" CACHE PATH "Where dependencies fetched from GitHub are stored")
set(ARSPANDSERVER_NETRECTOR_DIR "" CACHE PATH "netRector checkout (default: ../netRector, else fetched)")
set(ARSPANDSERVER_NETRECTOR_REF "master" CACHE STRING "netRector branch / tag / commit fetched from GitHub")
set(ARSPANDSERVER_LIBEZRADIUS_DIR "" CACHE PATH "libEZRadius checkout (default: ../libEZRadius, else fetched)")
set(ARSPANDSERVER_LIBEZRADIUS_REF "master" CACHE STRING "libEZRadius branch / tag / commit fetched from GitHub")
set(ARSPANDSERVER_RIZWEB_DIR "" CACHE PATH "RizWEB checkout (default: ../RizWEB, else fetched)")
set(ARSPANDSERVER_RIZWEB_REF "master" CACHE STRING "RizWEB branch / tag / commit fetched from GitHub")
set(ARSPANDSERVER_BORINGSSL_DIR "" CACHE PATH "BoringSSL source checkout (default: ../boringssl, else the pinned commit is fetched)")
# the commit netRectorClient/scripts/fetch-boringssl.sh pins: known to build for Linux x86_64 and arm64
set(ARSPANDSERVER_BORINGSSL_REF "583980e24fddd61ebf6c82a7ce33caceb4e353ea" CACHE STRING "BoringSSL commit fetched from GitHub")
set(ARSPANDSERVER_BORINGSSL_INCLUDE_DIR "" CACHE PATH "Prebuilt BoringSSL: directory containing openssl/ssl.h")
set(ARSPANDSERVER_BORINGSSL_LIB_DIR "" CACHE PATH "Prebuilt BoringSSL: directory containing libssl.a and libcrypto.a")

# arspandserver_locate(<out var> <name> <explicit dir> <url> <ref>)
function(arspandserver_locate out name explicit url ref)
    if(explicit)
        set(dir "${explicit}")
    elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../${name}/CMakeLists.txt")
        get_filename_component(dir "${CMAKE_CURRENT_SOURCE_DIR}/../${name}" ABSOLUTE)
    else()
        set(dir "${ARSPANDSERVER_DEPS_DIR}/${name}")
        arspand_git_checkout("${dir}" "${url}" "${ref}")
    endif()
    if(NOT EXISTS "${dir}/CMakeLists.txt")
        message(FATAL_ERROR "ArsPandServer: ${name}: no CMakeLists.txt in '${dir}'")
    endif()
    message(STATUS "ArsPandServer: ${name}: ${dir}")
    set(${out} "${dir}" PARENT_SCOPE)
endfunction()

# ---------------------------------------------------------------------------- BoringSSL
if(ARSPANDSERVER_BORINGSSL_INCLUDE_DIR AND ARSPANDSERVER_BORINGSSL_LIB_DIR)
    set(BORINGSSL_INCLUDE_DIR "${ARSPANDSERVER_BORINGSSL_INCLUDE_DIR}" CACHE PATH "" FORCE)
    set(BORINGSSL_LIB_DIR "${ARSPANDSERVER_BORINGSSL_LIB_DIR}" CACHE PATH "" FORCE)
else()
    arspandserver_locate(ARSPANDSERVER_BORINGSSL_SOURCE boringssl "${ARSPANDSERVER_BORINGSSL_DIR}"
        "https://github.com/google/boringssl.git" "${ARSPANDSERVER_BORINGSSL_REF}")
    set(BUILD_TESTING OFF)
    set(BUILD_SHARED_LIBS OFF)
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
    add_subdirectory("${ARSPANDSERVER_BORINGSSL_SOURCE}" "${CMAKE_BINARY_DIR}/boringssl" EXCLUDE_FROM_ALL)
    # netRector looks for BoringSSL with find_library(), which does nothing when the variable is already
    # set: hand it the include directory and the TARGET names (ssl, crypto), which target_link_libraries() resolves.
    set(BORINGSSL_INCLUDE_DIR "${ARSPANDSERVER_BORINGSSL_SOURCE}/include" CACHE PATH "" FORCE)
    set(BORINGSSL_SSL ssl CACHE STRING "" FORCE)
    set(BORINGSSL_CRYPTO crypto CACHE STRING "" FORCE)
endif()

# ---------------------------------------------------------------------------- netRector
arspandserver_locate(ARSPANDSERVER_NETRECTOR_SOURCE netRector "${ARSPANDSERVER_NETRECTOR_DIR}"
    "https://github.com/crazyfull/netRector.git" "${ARSPANDSERVER_NETRECTOR_REF}")
set(NETRECTOR_ENABLE_TLS ON CACHE BOOL "" FORCE)
set(NETRECTOR_BUILD_EXAMPLE OFF CACHE BOOL "" FORCE)
add_subdirectory("${ARSPANDSERVER_NETRECTOR_SOURCE}" "${CMAKE_BINARY_DIR}/netRector" EXCLUDE_FROM_ALL)

# netRector falls back to "no TLS" (only a warning) when it does not find BoringSSL: not acceptable here
get_target_property(_nr_defs netRector INTERFACE_COMPILE_DEFINITIONS)
if(NOT _nr_defs MATCHES "NETRECTOR_HAS_TLS")
    message(FATAL_ERROR "ArsPandServer: netRector was built WITHOUT TLS (BoringSSL not accepted); see the messages above")
endif()

# ---------------------------------------------------------------------------- libEZRadius
# It finds the netRector target that exists already. The password of the RADIUS request (PAP) and the Message-Authenticator
# need only MD5, which the library has itself: the BoringSSL based features (MS-CHAP, EAP-TLS, RadSec) stay off.
arspandserver_locate(ARSPANDSERVER_LIBEZRADIUS_SOURCE libEZRadius "${ARSPANDSERVER_LIBEZRADIUS_DIR}"
    "https://github.com/crazyfull/libEZRadius.git" "${ARSPANDSERVER_LIBEZRADIUS_REF}")
set(EZRADIUS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(EZRADIUS_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(EZRADIUS_ENABLE_CRYPTO OFF CACHE BOOL "" FORCE)
add_subdirectory("${ARSPANDSERVER_LIBEZRADIUS_SOURCE}" "${CMAKE_BINARY_DIR}/libEZRadius" EXCLUDE_FROM_ALL)

# ---------------------------------------------------------------------------- RizWEB
# It reuses the netRector target (add_subdirectory), so the panel and the tunnels share one set of reactors.
arspandserver_locate(ARSPANDSERVER_RIZWEB_SOURCE RizWEB "${ARSPANDSERVER_RIZWEB_DIR}"
    "https://github.com/crazyfull/RizWEB.git" "${ARSPANDSERVER_RIZWEB_REF}")
# zlib (gzip of the UI files) is optional. When cross-compiling, find_package() would pick up the host's library.
if(CMAKE_CROSSCOMPILING)
    set(CMAKE_DISABLE_FIND_PACKAGE_ZLIB TRUE)
endif()
set(RIZWEB_BUILD_APP OFF CACHE BOOL "" FORCE)
set(RIZWEB_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(RIZWEB_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
add_subdirectory("${ARSPANDSERVER_RIZWEB_SOURCE}" "${CMAKE_BINARY_DIR}/RizWEB" EXCLUDE_FROM_ALL)
