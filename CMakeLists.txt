#File name: CMakeLists.txt
#Author: Kyle McColgan
#Date: 22 December 2026
#Description: This file contains the build system config for hostRecon.

cmake_minimum_required(VERSION 3.16)
project(hostRecon
VERSION 1.0.0
DESCRIPTION "A lightweight C++ network discovery tool built with libpcap"
LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(CTest)
find_package(PkgConfig REQUIRED) #Use pkg-config to find the pcap library.
pkg_check_modules(PCAP REQUIRED IMPORTED_TARGET libpcap)

add_library(hostReconLib src/hostReconLib.cpp) #Add the library that contains the core implementation.

add_library(hostRecon::Lib ALIAS hostReconLib)

#Include directories.
target_include_directories(hostReconLib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(hostReconLib PUBLIC PkgConfig::PCAP)
target_compile_options(hostReconLib PRIVATE -Wall -Wextra -Wpedantic)

#Create the main executable for the network scanner.
add_executable(networkScanner src/networkScanner.cpp)
target_link_libraries(networkScanner PRIVATE hostRecon::Lib)
target_compile_options(networkScanner PRIVATE -Wall -Wextra -Wpedantic)

if(BUILD_TESTING)
add_executable(test_network_scanner tests/test_network_scanner.cpp)
target_link_libraries(test_network_scanner PRIVATE hostRecon::Lib)
target_compile_options(test_network_scanner PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME test_network_scanner COMMAND test_network_scanner)

endif()
