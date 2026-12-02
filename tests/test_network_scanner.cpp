//****************************************************************************************
//
//    Filename:    test_network_scanner.cpp
//    Author:      Kyle McColgan
//    Date:        1 December 2026
//    Description: CLI networking utility for LAN-based host enumeration tests.
//
//****************************************************************************************

#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest/doctest.h"
#include "hostReconLib.h"
#include <stdexcept>

#include <arpa/inet.h>
#include <netinet/ether.h>
#include <netinet/ip.h>

#include <array>
#include <cstdint>
#include <cstring>  // for strcmp
#include <string>
#include <vector>

//****************************************************************************************

namespace
{
    //Parse a known-valid IPv4 address for test assertions.
    in_addr makeAddress(const char * address)
    {
        in_addr result{};

        if (inet_pton(AF_INET, address, &result) != 1)
        {
            throw std::runtime_error("Invalid IPv4 address in test fixture!");
        }

        return result;
    }

    //Construct a minimal Ethernet/IPv4 packet for extraction tests.
    std::vector<u_char> makeIPv4Packet(const char * sourceAddress, const char * destinationAddress)
    {
        ethhdr ethernet{};
        ethernet.h_proto = htons(ETH_P_IP);

        ip ipHeader{};
        ipHeader.ip_v = 4;
        ipHeader.ip_hl = 5;
        ipHeader.ip_len = htons(static_cast<std::uint16_t>(sizeof(ipHeader)));
        ipHeader.ip_ttl = 64;
        ipHeader.ip_p = IPPROTO_ICMP;
        ipHeader.ip_src = makeAddress(sourceAddress);
        ipHeader.ip_dst = makeAddress(destinationAddress);

        std::vector<u_char> packet(sizeof(ethernet) + sizeof(ipHeader));
        std::memcpy(packet.data(), &ethernet, sizeof(ethernet));
        std::memcpy(packet.data() + sizeof(ethernet), &ipHeader, sizeof(ipHeader));

        return packet;
    }
}

//****************************************************************************************

//Test case for IPv4 Address Validation.
TEST_CASE("IPv4 Address Validation")
{
    SUBCASE("Accepts valid IPv4 addresses")
    {
        CHECK(isValidIPAddress("192.168.1.1"));
        CHECK(isValidIPAddress("255.255.255.255"));
        CHECK(isValidIPAddress("0.0.0.0"));
        CHECK(isValidIPAddress("127.0.0.1"));
    }
    SUBCASE("Rejects invalid IPv4 addresses")
    {
        CHECK_FALSE(isValidIPAddress("256.100.100.100"));
        CHECK_FALSE(isValidIPAddress("192.168.1"));
        CHECK_FALSE(isValidIPAddress("192.168.1.100.1"));
        CHECK_FALSE(isValidIPAddress("abc.def.ghi.jkl"));
        CHECK_FALSE(isValidIPAddress("192.168.1.1. "));
        CHECK_FALSE(isValidIPAddress("192.168.1.1/24"));
        CHECK_FALSE(isValidIPAddress(""));
        CHECK_FALSE(isValidIPAddress(nullptr));
    }
}

//Test case for IPv4 Subnet Calculations.
TEST_CASE("IPv4 network derivation")
{
    IPv4Network network{};
    std::string error;
    SUBCASE("Derives a /24 network")
    {
        const in_addr address = makeAddress("192.168.1.42");
        const in_addr netmask = makeAddress("255.255.255.0");
        REQUIRE(deriveIPv4Network(address, netmask, network, error));
        CHECK(network.initialized);
        CHECK(network.prefixLength == 24);
        CHECK(network.hostCount == 254);
        CHECK(network.networkAddress.s_addr == makeAddress("192.168.1.0").s_addr);
        CHECK(network.broadcastAddress.s_addr == makeAddress("192.168.1.255").s_addr);
        CHECK(error.empty());
    }
    SUBCASE("Derives the maximum supported /20 network")
    {
        const in_addr address = makeAddress("10.20.30.40");
        const in_addr netmask = makeAddress("255.255.240.0");
        REQUIRE(deriveIPv4Network(address, netmask, network, error));
        CHECK(network.prefixLength == 20);
        CHECK(network.hostCount == MAX_HOSTS);
        CHECK(network.networkAddress.s_addr == makeAddress("10.20.16.0").s_addr);
        CHECK(network.broadcastAddress.s_addr == makeAddress("10.20.31.255").s_addr);
    }
    SUBCASE("Derives a /30 network")
    {
        const in_addr address = makeAddress("192.168.1.2");
        const in_addr netmask = makeAddress("255.255.255.252");
        REQUIRE(deriveIPv4Network(address, netmask, network, error));
        CHECK(network.prefixLength == 30);
        CHECK(network.hostCount == 2);
        CHECK(network.networkAddress.s_addr == makeAddress("192.168.1.0").s_addr);
        CHECK(network.broadcastAddress.s_addr == makeAddress("192.168.1.3").s_addr);
    }
    SUBCASE("Rejects a non-contiguous netmask")
    {
        const in_addr address = makeAddress("192.168.1.42");
        const in_addr netmask = makeAddress("255.0.255.0");
        CHECK_FALSE(deriveIPv4Network(address, netmask, network, error));
        CHECK_FALSE(network.initialized);
        CHECK_FALSE(error.empty());
    }
    SUBCASE("Rejects a netmask outside the supported prefix range")
    {
        const in_addr address = makeAddress("192.168.1.42");
        const in_addr netmask = makeAddress("255.255.0.0");
        CHECK_FALSE(deriveIPv4Network(address, netmask, network, error));
        CHECK_FALSE(network.initialized);
        CHECK_FALSE(error.empty());
    }
}

//Test case for CIDR parsing
TEST_CASE("IPv4 CIDR parsing")
{
    IPv4Network network{};
    std::string error;
    SUBCASE("Parses a valid CIDR range")
    {
        REQUIRE(parseIPv4Cidr("192.168.1.42/24", network, error));
        CHECK(network.initialized);
        CHECK(network.prefixLength == 24);
        CHECK(network.hostCount == 254);
        CHECK(network.networkAddress.s_addr == makeAddress("192.168.1.0").s_addr);
        CHECK(network.broadcastAddress.s_addr == makeAddress("192.168.1.255").s_addr);
        CHECK(error.empty());
    }
    SUBCASE("Accepts the supported prefix boundaries")
    {
        REQUIRE(parseIPv4Cidr("10.0.0.1/20", network, error));
        CHECK(network.prefixLength == 20);
        CHECK(network.hostCount == MAX_HOSTS);
        REQUIRE(parseIPv4Cidr("192.168.1.1/30", network, error));
        CHECK(network.prefixLength == 30);
        CHECK(network.hostCount == 2);
    }
    SUBCASE("Rejects unsupported prefixes")
    {
        const std::array<const char *, 4> invalidRanges{
            "192.168.1.0/19",
            "192.168.1.0/31",
            "192.168.1.0/32",
            "192.168.1.0/33"
        };
        for (const char * cidr : invalidRanges)
        {
            CHECK_FALSE(parseIPv4Cidr(cidr, network, error));
            CHECK_FALSE(network.initialized);
            CHECK_FALSE(error.empty());
        }
    }
    SUBCASE("Rejects malformed CIDR input")
    {
        const std::array<const char *, 7> invalidRanges{
            nullptr,
            "",
            "192.168.1.0",
            "/24",
            "192.168.1.0/",
            "192.168.1.0/24/25",
            "192.168.1.0/abc"
        };
        for (const char * cidr : invalidRanges)
        {
            CHECK_FALSE(parseIPv4Cidr(cidr, network, error));
            CHECK_FALSE(network.initialized);
            CHECK_FALSE(error.empty());
        }
    }
    SUBCASE("Rejects invalid IPv4 addresses")
    {
        CHECK_FALSE(parseIPv4Cidr("256.168.1.1/24", network, error));
        CHECK_FALSE(network.initialized);
        CHECK_FALSE(error.empty());
    }
    SUBCASE("Rejects trailing characters in the prefix")
    {
        CHECK_FALSE(parseIPv4Cidr("192.168.1.0/24abc", network, error));
        CHECK_FALSE(network.initialized);
    }
}

// Test case for Internet Checksum Calculation
TEST_CASE("Internet checksum calculation")
{
    SUBCASE("Calculates a known checksum for an even-length buffer")
    {
        constexpr std::array<std::uint8_t, 8> data{
            0x00, 0x01,
            0xF2, 0x03,
            0xF4, 0xF5,
            0xF6, 0xF7
        };
        CHECK(computeChecksum(data.data(), data.size()) == 0x220D);
    }
    SUBCASE("Rejects an odd-length buffer")
    {
        constexpr std::array<std::uint8_t, 3> data{
            0x01, 0x02, 0x03
        };
        CHECK(computeChecksum(data.data(), data.size()) == 0xFBFD);
    }
    SUBCASE("Handles a zero-filled buffer")
    {
        constexpr std::array<std::uint8_t, 4> data{};
        CHECK(computeChecksum(data.data(), data.size()) == 0xFFFF);
    }
    SUBCASE("Handles null and empty input")
    {
        CHECK(computeChecksum(nullptr, 0) == 0);
        constexpr std::array<std::uint8_t, 2> data{0x01, 0x02};
        CHECK(computeChecksum(data.data(), 0) == 0);
        CHECK(computeChecksum(nullptr, data.size()) == 0);
    }
}

// Test case for Ethernet/IPv4 packet extraction.
TEST_CASE("IPv4 packet device information extraction")
{
    char source[IPV4_ADDRESS_LENGTH]{};
    char destination[IPV4_ADDRESS_LENGTH]{};

    SUBCASE("Extracts source and destination addresses")
    {
        const std::vector<u_char> packet = makeIPv4Packet("192.168.1.10", "192.168.1.20");
        REQUIRE(extractDeviceInfo(packet.data(), packet.size(), source, destination));
        CHECK(std::strcmp(source, "192.168.1.10") == 0);
        CHECK(std::strcmp(destination, "192.168.1.20") == 0);
    }
    SUBCASE("Rejects a null packet")
    {
        CHECK_FALSE(extractDeviceInfo(nullptr, 0, source, destination));
        CHECK(source[0] == '\0');
        CHECK(destination[0] == '\0');
    }
    SUBCASE("Rejects a truncated Ethernet/IPv4 packet")
    {
        const std::vector<u_char> packet = makeIPv4Packet("192.168.1.10", "192.168.1.20");
        CHECK_FALSE(extractDeviceInfo(packet.data(), ETHERNET_HEADER_LENGTH + 10, source, destination));
    }
    SUBCASE("Rejects a non-IPv4 Ethernet frame")
    {
        const std::vector<u_char> packet = makeIPv4Packet("192.168.1.10", "192.168.1.20");
        ethhdr ethernet{};
        std::memcpy(&ethernet, packet.data(), sizeof(ethernet));
        ethernet.h_proto = htons(ETH_P_ARP);
        std::memcpy(&packet[0], &ethernet, sizeof(ethernet));
        CHECK_FALSE(extractDeviceInfo(packet.data(), packet.size(), source, destination));
    }
    SUBCASE("Rejects an invalid IPv4 version")
    {
        const std::vector<u_char> packet = makeIPv4Packet("192.168.1.10", "192.168.1.20");
        packet[ETHERNET_HEADER_LENGTH] = 0x65;
        CHECK_FALSE(extractDeviceInfo(packet.data(), packet.size(), source, destination));
    }
    SUBCASE("Rejects an invalid IPv4 header length")
    {
        const std::vector<u_char> packet = makeIPv4Packet("192.168.1.10", "192.168.1.20");
        packet[ETHERNET_HEADER_LENGTH] = 0x44;
        CHECK_FALSE(extractDeviceInfo(packet.data(), packet.size(), source, destination));
    }
    SUBCASE("Rejects an IPv4 packet whose declared length exceeds the capture")
    {
        const std::vector<u_char> packet = makeIPv4Packet("192.168.1.10", "192.168.1.20");
        ip ipHeader{};
        std::memcpy(&ipHeader, packet.data() + ETHERNET_HEADER_LENGTH, sizeof(ipHeader));
        ipHeader.ip_len = htons(60);
        std::memcpy(packet.data() + ETHERNET_HEADER_LENGTH, &ipHeader, sizeof(ipHeader));
        CHECK_FALSE(extractDeviceInfo(packet.data(), packet.size(), source, destination));
    }
}



//****************************************************************************************
