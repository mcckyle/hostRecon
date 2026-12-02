//****************************************************************************************
//
//    Filename:    hostReconLib.h
//    Author:      Kyle D. McColgan (Saint Louis, MO)
//    Date:        4 November 2026
//    Description: This file contains the function declarations for the network scanner.
//
//****************************************************************************************

#ifndef HOST_RECON_LIB_H
#define HOST_RECON_LIB_H

#include <pcap/pcap.h>
#include <netinet/in.h>

#include <array>
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

//****************************************************************************************

//Network and scanner limits.
inline constexpr std::size_t MAX_HOSTS = 4094;
inline constexpr std::size_t IPV4_ADDRESS_LENGTH = 16;
inline constexpr std::size_t MAC_ADDRESS_LENGTH = 6;
inline constexpr std::size_t ETHERNET_HEADER_LENGTH = 14;
inline constexpr char NETWORK_INTERFACE[] = "enp34s0";

//****************************************************************************************

//Network interface information.
struct NetworkInterfaceInfo
{
    in_addr ipv4Address{};
    in_addr netmask{};
    std::array<std::uint8_t, MAC_ADDRESS_LENGTH> macAddress{};
    bool initialized = false;
};

//IPv4 network information.
struct IPv4Network
{
    in_addr networkAddress{};
    in_addr broadcastAddress{};
    std::uint32_t prefixLength = 0;
    std::uint32_t hostCount = 0;
    bool initialized = false;
};

//Shared libpcap capture and transmission state.
struct CaptureContext
{
    pcap_t * captureSession = nullptr;
    pcap_t * sendSession = nullptr;
    NetworkInterfaceInfo interfaceInfo{};
    in_addr destination{};
    bool result = false;

    CaptureContext() = default;
    CaptureContext(pcap_t * capture, pcap_t * send) noexcept
        : captureSession(capture), sendSession(send) {}
};

//****************************************************************************************

//Network discovery and IPv4 subnet calculations.
bool discoverNetworkInterface(const char * interfaceName, NetworkInterfaceInfo & info, std::string & error);
bool deriveIPv4Network(const in_addr & address, const in_addr & netmask, IPv4Network & network, std::string & error);
bool parseIPv4Cidr(const char * cidr, IPv4Network & network, std::string & error);

//Input and packet utilities.
bool isValidIPAddress(const char * address) noexcept;
std::uint16_t computeChecksum(const void * data, std::size_t length) noexcept;

//Network scanning.
bool pingSweep(const std::string & destination, CaptureContext & context);
std::vector<std::string> getHosts(const IPv4Network & network, CaptureContext & context);

//libpcap callbacks.
void callBack(u_char * user, const pcap_pkthdr * header, const u_char * packet);
void arpCallBack(u_char * user, const pcap_pkthdr * header, const u_char * packet);

//ARP and packet utilities.
bool resolveMAC(const char * targetIP, CaptureContext & context, std::array<std::uint8_t, MAC_ADDRESS_LENGTH> & outMac, int timeout_ms = 2000);
bool extractDeviceInfo(const u_char * packet, std::size_t packetLength, char (&source)[IPV4_ADDRESS_LENGTH], char(&destination)[IPV4_ADDRESS_LENGTH]) noexcept;

//****************************************************************************************

#endif  // HOST_RECON_LIB_H
