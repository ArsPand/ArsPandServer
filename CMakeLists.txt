cmake_minimum_required(VERSION 3.16)

project(ArsPandServer LANGUAGES C CXX)

# ArsPandServer: the exit side of the ArsPand VPN tunnels (Linux only, built on netRector).
#   ArsPandServer              the executable (fully static by default)
#
# Dependencies (cmake/ArsPandServerDependencies.cmake): BoringSSL and netRector, each taken from
#   1. the option           -DARSPANDSERVER_<NAME>_DIR=<checkout>
#   2. a sibling directory  <ArsPandServer>/../<name>
#   3. GitHub               (shallow fetch into .deps/)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "ArsPandServer supports Linux only (netRector is built on epoll)")
endif()

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(ARSPANDSERVER_STATIC "Link the executable fully static" ON)
option(ARSPANDSERVER_BUILD_TESTS "Build the tests (ctest)" OFF)

# BoringSSL always compiles with -ggdb: a Release build would carry debug info several times the size of the code
foreach(_config RELEASE MINSIZEREL)
    foreach(_lang C CXX)
        string(APPEND CMAKE_${_lang}_FLAGS_${_config} " -g0")
    endforeach()
endforeach()

include(cmake/ArsPandServerDependencies.cmake)

add_executable(ArsPandServer
    src/main.cpp
    src/Authentication.cpp
    src/AuthPacket.cpp
    src/Authenticator.cpp
    src/SessionManager.cpp
    src/RadiusService.cpp
    src/ConfigOptions.cpp
    src/panel/PanelService.cpp
    src/panel/PasswordHash.cpp
    src/ServerApplication.cpp
    src/ServerCommandLine.cpp
    src/ServerStats.cpp
    src/ServerTunnel.cpp
    src/TargetConnection.cpp
    src/UdpRelay.cpp
    src/DestinationPolicy.cpp
    src/WebSocketServerHandshake.cpp
    src/Socks5RequestParser.cpp
    src/Socks5Reply.cpp
    src/findHeaderValue.cpp
    src/parseUnsigned.cpp
    src/splitHostPort.cpp
    src/raiseFileDescriptorLimit.cpp
    src/blockControlSignals.cpp
)
target_include_directories(ArsPandServer PRIVATE src src/panel)
target_link_libraries(ArsPandServer PRIVATE RizWEB EZRadius netRector)
target_compile_options(ArsPandServer PRIVATE -Wall -Wextra)
if(ARSPANDSERVER_STATIC)
    target_link_options(ArsPandServer PRIVATE -static -static-libgcc -static-libstdc++)
endif()

# the UI of the web panel is served from the "panel" directory next to the executable
add_custom_command(TARGET ArsPandServer POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory "${CMAKE_CURRENT_SOURCE_DIR}/panel" "$<TARGET_FILE_DIR:ArsPandServer>/panel")

install(TARGETS ArsPandServer RUNTIME DESTINATION bin)
install(DIRECTORY panel DESTINATION bin)

if(ARSPANDSERVER_BUILD_TESTS)
    enable_testing()
    add_executable(sessionManagerTest tests/sessionManagerTest.cpp src/SessionManager.cpp src/Authentication.cpp src/AuthPacket.cpp)
    target_include_directories(sessionManagerTest PRIVATE src)
    target_link_libraries(sessionManagerTest PRIVATE netRector)
    add_test(NAME sessionManager COMMAND sessionManagerTest)
    add_executable(radiusTest tests/radiusTest.cpp src/RadiusService.cpp src/SessionManager.cpp src/Authentication.cpp src/AuthPacket.cpp)
    target_include_directories(radiusTest PRIVATE src)
    target_link_libraries(radiusTest PRIVATE EZRadius netRector)
    add_test(NAME radius COMMAND radiusTest)
    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_FOUND AND NOT CMAKE_CROSSCOMPILING)
        add_test(NAME server COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/serverTest.py" "$<TARGET_FILE:ArsPandServer>")
        add_test(NAME panel COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/panelTest.py" "$<TARGET_FILE:ArsPandServer>")
    endif()
endif()
