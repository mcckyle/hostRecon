//****************************************************************************************
//
//    Filename:    hostReconLib.cpp
//    Author:      Kyle D. McColgan (Saint Louis, MO)
//    Date:        9 November 2026
//    Description: CLI networking utility for LAN-based host enumeration.
//
//****************************************************************************************

#include "hostReconLib.h"

#include <arpa/inet.h>
#include <netinet/ether.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>

#include <net/if.h>
#include <net/if_arp.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <poll.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <memory>
#include <thread>
#include <system_error>

namespace
{
    constexpr std::size_t IPV4_MIN_HEADER_LENGTH = 20;
    constexpr std::size_t ICMP_HEADER_LENGTH = 8;
    constexpr int INTER_HOST_DELAY_MS = 50;
    constexpr int ARP_ATTEMPTS = 2;

    constexpr std::uint16_t ARP_HARDWARE_ETHERNET = 1;
    constexpr std::uint16_t ARP_PROTOCOL_IPV4 = ETH_P_IP;
    constexpr std::uint16_t ARP_REQUEST = 1;
    constexpr std::uint16_t ARP_REPLY = 2;

    constexpr std::uint16_t ICMP_IDENTIFIER = 1234;
    constexpr std::uint16_t ICMP_SEQUENCE = 1;

    constexpr std::uint32_t MIN_SCAN_PREFIX = 20;
    constexpr std::uint32_t MAX_SCAN_PREFIX = 30;

    //Automatically close file descriptors.
    class UniqueFileDescriptor
    {
      public:
          explicit UniqueFileDescriptor(int descriptor) noexcept
            : descriptor_(descriptor)
          {

          }

          ~UniqueFileDescriptor()
          {
              if (descriptor_ != -1)
              {
                  close(descriptor_);
              }
          }

          UniqueFileDescriptor(const UniqueFileDescriptor &) = delete;
          UniqueFileDescriptor & operator = (const UniqueFileDescriptor &) = delete;

          int get() const noexcept
          {
              return descriptor_;
          }

    private:
        int descriptor_;
    };

    //Construct a validated IPv4 network.
    bool buildIPv4Network(std::uint32_t address, std::uint32_t prefixLength, IPv4Network & network, std::string & error)
    {
        network = {};
        error.clear();

        if ((prefixLength < MIN_SCAN_PREFIX) || (prefixLength > MAX_SCAN_PREFIX))
        {
            error = "The scan prefix must be between /20 and /30!";
            return false;
        }

        const std::uint32_t mask = 0xFFFFFFFFu << (32 - prefixLength);
        const std::uint32_t networkAddress = address & mask;
        const std::uint32_t broadcastAddress = networkAddress | ~mask;
        const std::uint32_t hostCount = broadcastAddress - networkAddress - 1;

        if (hostCount > MAX_HOSTS)
        {
            error = "The requested network exceeds the scan limit!";
            return false;
        }

        network.networkAddress.s_addr = htonl(networkAddress);
        network.broadcastAddress.s_addr = htonl(broadcastAddress);
        network.prefixLength = prefixLength;
        network.hostCount = hostCount;
        network.initialized = true;

        return true;
    }

    bool hasPacketBytes(const pcap_pkthdr * header, std::size_t requiredLength) noexcept
    {
        return (header) && ((header->caplen) >= requiredLength);
    }

    //Validate an Ethernet frame and extract its header.
    bool extractEthernetHeader(const u_char * packet, const pcap_pkthdr * header, ethhdr & ethernet) noexcept
    {
        if ((!packet) || (!hasPacketBytes(header, sizeof(ethernet))))
        {
            return false;
        }

        std::memcpy(&ethernet, packet, sizeof(ethernet));

        return true;
    }

    //Automatically restore the original libpcap blocking mode.
    class PcapBlockingModeGuard
    {
      public:
          explicit PcapBlockingModeGuard(pcap_t * session) noexcept
            : session_(session)
          {

          }

          ~PcapBlockingModeGuard()
          {
              if (session_)
              {
                char errorBuffer[PCAP_ERRBUF_SIZE]{};
                pcap_setnonblock(session_, 0, errorBuffer);
              }
          }

          PcapBlockingModeGuard(const PcapBlockingModeGuard &) = delete;
          PcapBlockingModeGuard & operator = (const PcapBlockingModeGuard &) = delete;

      private:
          pcap_t * session_;
    };
}

//****************************************************************************************

bool discoverNetworkInterface(const char * interfaceName, NetworkInterfaceInfo & info, std::string & error)
{
    info = {};
    error.clear();

    if ((!interfaceName) || (interfaceName[0] == '\0'))
    {
        error = "A network interface name is required.";
        return false;
    }

    if (std::strlen(interfaceName) >= IFNAMSIZ)
    {
        error = "The network interface name is too long.";
        return false;
    }

    UniqueFileDescriptor socketFd(socket(AF_INET, SOCK_DGRAM, 0));

    if (socketFd.get() == -1)
    {
        error = std::string("Could not open an interface socket: ")
              + std::strerror(errno);
        return false;
    }

    ifreq request{};

    std::memcpy(request.ifr_name, interfaceName, std::strlen(interfaceName) + 1);

    NetworkInterfaceInfo discovered{};

    //Retrieve the IPv4 address.
    if (ioctl(socketFd.get(), SIOCGIFADDR, &request) == -1)
    {
        error = std::string("Could not retrieve the IPv4 address for ")
              + interfaceName + ": " + std::strerror(errno);
        return false;
    }

    sockaddr_in address{};
    std::memcpy(&address, &request.ifr_addr, sizeof(address));

    if (address.sin_family != AF_INET)
    {
        error = std::string("Interface ") + interfaceName
              + " does not have an IPv4 address.";
        return false;
    }

    discovered.ipv4Address = address.sin_addr;

    //Retrieve the IPv4 netmask.
    if (ioctl(socketFd.get(), SIOCGIFNETMASK, &request) == -1)
    {
        error = std::string("Could not retrieve the IPv4 netmask for ")
              + interfaceName + ": " + std::strerror(errno);
        return false;
    }

    sockaddr_in netmask{};
    std::memcpy(&netmask, &request.ifr_netmask, sizeof(netmask));

    if (netmask.sin_family != AF_INET)
    {
        error = std::string("Interface ") + interfaceName
              + " does not have a valid IPv4 netmask.";
        return false;
    }

    discovered.netmask = netmask.sin_addr;

    //Retrieve the hardware address.
    if (ioctl(socketFd.get(), SIOCGIFHWADDR, &request) == -1)
    {
        error = std::string("Could not retrieve the hardware address for ")
              + interfaceName + ": " + std::strerror(errno);
        return false;
    }

    if (request.ifr_hwaddr.sa_family != ARPHRD_ETHER)
    {
        error = std::string("Interface ") + interfaceName
              + " does not use Ethernet hardware addressing.";
        return false;
    }

    std::memcpy(discovered.macAddress.data(), request.ifr_hwaddr.sa_data, MAC_ADDRESS_LENGTH);
    discovered.initialized = true;
    info = discovered;

    return true;
}

//****************************************************************************************

bool deriveIPv4Network(const in_addr & address, const in_addr & netmask, IPv4Network & network, std::string & error)
{
    const std::uint32_t addressHostOrder = ntohl(address.s_addr);
    const std::uint32_t maskHostOrder = ntohl(netmask.s_addr);

    network = {};
    error.clear();

    //A valid IPv4 netmask consists of contiguous leading one bits.
    bool encounteredZero = false;
    std::uint32_t prefixLength = 0;

    //Verify that the netmask contains contiguous leading one bits.
    for (int bit = 31; bit >= 0; --bit)
    {
        const bool isSet = (maskHostOrder & (1u << bit)) != 0;

        if (isSet)
        {
            if (encounteredZero)
            {
                error = "The interface has a non-contiguous IPv4 netmask!";
                return false;
            }

            ++prefixLength;
        }
        else
        {
            encounteredZero = true;
        }
    }

    return buildIPv4Network(addressHostOrder, prefixLength, network, error);
}

//****************************************************************************************

bool parseIPv4Cidr(const char * cidr, IPv4Network & network, std::string & error)
{
    network = {};
    error.clear();

    if ((!cidr) || (cidr[0] == '\0'))
    {
        error = "A CIDR range is required!";
        return false;
    }

    const char * separator = std::strchr(cidr, '/');

    if ((!separator) || (separator == cidr) || (separator[1] == '\0') || (std::strchr(separator + 1, '/') != nullptr))
    {
        error = "Use CIDR notation, for example 192.168.1.0/24.";
        return false;
    }

    const std::string addressText(cidr, static_cast<std::size_t>(separator - cidr));
    const char * prefixText = separator + 1;
    const char * prefixEnd = prefixText + std::strlen(prefixText);
    std::uint32_t prefixLength = 0;

    const auto [end, status] = std::from_chars(prefixText, prefixEnd, prefixLength);

    if ((status != std::errc{}) || (end != prefixEnd) || (prefixLength < MIN_SCAN_PREFIX) || (prefixLength > MAX_SCAN_PREFIX))
    {
        error = "The CIDR prefix must be between /20 and /30!";
        return false;
    }

    in_addr address{};

    if (inet_pton(AF_INET, addressText.c_str(), &address) != 1)
    {
        error = "The CIDR address is not a valid IPv4 address!";
        return false;
    }

    return buildIPv4Network(ntohl(address.s_addr), prefixLength, network, error);
}

//****************************************************************************************

/**
 * @brief Validates if a given string is a valid IPv4 address.
 *
 * This function checks whether the input string (`address`) conforms to the standard
 * IPv4 address format, consisting of four octets (each between 0 and 255) separated by periods.
 * It performs basic checks for the correct number of octets and ensures each octet is within the valid range.
 *
 * @param address A pointer to the null-terminated string representing the IP address to be validated.
 *
 * @return `true` if the `address` is a valid IPv4 address, otherwise `false`.
 *
 * @pre  `address` must point to a valid, null-terminated string.
 * @post The function returns `true` if the string is a valid IPv4 address, or `false` otherwise.
 *
 * @note This function performs a basic validation of the IPv4 format but does not
 *       handle edge cases like addresses with leading zeros or malformed segments.
 */

bool isValidIPAddress(const char * address) noexcept
{
    if ((!address) || (address[0] == '\0'))
    {
        return false;
    }

    in_addr parsedAddress{};
    return inet_pton(AF_INET, address, &parsedAddress) == 1;
}

//****************************************************************************************

/**
 * @brief Computes the checksum of a given data buffer.
 *
 * This function calculates a 16-bit checksum for a block of data, typically
 * used for validating data integrity in networking protocols such as IP, TCP, or UDP.
 * The checksum is computed by summing 16-bit words and returning the one's complement
 * of the result.
 *
 * @param data   A pointer to the data buffer for which the checksum will be calculated.
 * @param length The length of the data buffer in bytes.
 *
 * @return The 16-bit computed checksum as an unsigned short.
 *
 * @pre  The `data` pointer must point to a valid memory location with at least `length` bytes.
 *       The `length` parameter must be non-negative.
 * @post The function returns the computed checksum based on the provided data buffer.
 */

std::uint16_t computeChecksum(const void * data, std::size_t length) noexcept
{
    if ((!data) || (length == 0))
    {
        return 0;
    }

    const auto * bytes = static_cast<const std::uint8_t *>(data);

    std::uint32_t sum = 0;
    while (length >= 2)
    {
        sum += (static_cast<std::uint32_t>(bytes[0]) << 8) | static_cast<std::uint32_t>(bytes[1]);
        bytes += 2;
        length -= 2;
    }

    if (length == 1)
    {
        sum += static_cast<std::uint32_t>(bytes[0]) << 8;
    }

    while (sum >> 16)
    {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }

    return static_cast<std::uint16_t>(~sum);
}

//****************************************************************************************

/**
 * @brief Sends an ICMP ping to a specified destination and captures responses.
 *
 * This function performs an ICMP ping sweep on the given destination IP address.
 * It sends a ping request and listens for responses, using the provided
 * `CaptureContext` to store relevant state and results. The function is
 * typically called in a loop to handle retries or multiple hosts.
 *
 * @param destination A reference to a character array (16 bytes) containing the
 *                    null-terminated destination IP address in dotted-decimal format.
 * @param context     A reference to a `CaptureContext` object that manages the
 *                    capture session, stores results, and maintains the scanning state.
 *
 * @return `true` if the ping request was sent successfully, otherwise `false`.
 *
 * @pre  The `destination` parameter must contain a valid null-terminated IPv4
 *       address. The `context` must be properly initialized and associated
 *       with an active `pcap_dispatch` session.
 * @post The `context.result` will be updated to reflect whether a response was
 *       received for the ping request.
 *
 * @note This function is typically called within a loop to handle multiple attempts
 *       or multiple destinations. In the calling function, the `context.result`
 *       should be checked to determine if the destination is active.
 *
 * @note ***Disclaimer***: Using broadcast MAC for local network ping sweeping. Some devices may
 *       ignore broadcast ICMP, but this works reliably on flat LANs. In the future,
 *       we may consider implementing real per-host ARP resolution to support any network.
 *
 * @see `getHosts()` for an example of how this function is used in a scanning loop.
 */

bool pingSweep(const std::string & destination, CaptureContext & context)
{
    in_addr targetAddress{};

    if ((!context.sendSession) || (!context.captureSession) || (!context.interfaceInfo.initialized))
    {
        return false;
    }

    //Initialize the destination IP in the context struct.
    if (inet_pton(AF_INET, destination.c_str(), &targetAddress) != 1)
    {
        return false;
    }

    context.destination = targetAddress;
    context.result = false;

    //Resolve the destination's Ethernet address.
    std::array<std::uint8_t, MAC_ADDRESS_LENGTH> targetMac{};
    std::cout << "[INFO] Resolving MAC for: " << destination << "...\n";

    if (!resolveMAC(destination.c_str(), context, targetMac))
    {
        std::cout << "[WARN] Could not resolve "
                  << destination
                  << ". Skipping host.\n";

        return false;
    }

    std::cout << "[OK] MAC " << destination << ": ";
    for (std::size_t i = 0; i < targetMac.size(); ++i)
    {
        std::printf("%02X%s", targetMac[i], i + 1 < targetMac.size() ? ":" : "");
    }
    std::cout << '\n';

    //Prepare the Ethernet header.
    ethhdr ethernet{};
    std::memcpy(ethernet.h_dest, targetMac.data(), targetMac.size()); // Use the resolved MAC address here.
    std::memcpy(ethernet.h_source, context.interfaceInfo.macAddress.data(), context.interfaceInfo.macAddress.size());
    ethernet.h_proto = htons(ETH_P_IP); // Protocol type for IP.

    //Prepare the IPv4 header.
    ip ipHeader{};
    ipHeader.ip_hl = 5; // Header length.
    ipHeader.ip_v = 4; // IP version.
    ipHeader.ip_tos = 0; // Type of service.
    ipHeader.ip_len = htons(sizeof(ip) + sizeof(icmphdr)); // Total length.
    ipHeader.ip_id = htons(54321); // Identification.
    ipHeader.ip_off = 0; // Fragment Offset.
    ipHeader.ip_ttl = 64; // Time to live.
    ipHeader.ip_p = IPPROTO_ICMP; // Protocol (ICMP).

    ipHeader.ip_src = context.interfaceInfo.ipv4Address;
    ipHeader.ip_dst = targetAddress;

    ipHeader.ip_sum = 0; // Checksum
    ipHeader.ip_sum = htons(computeChecksum(&ipHeader, sizeof(ipHeader))); // Calculate checksum.

    //Prepare the ICMP Echo request.
    icmphdr icmpHeader{};
    icmpHeader.type = ICMP_ECHO; // ICMP Echo request type.
    icmpHeader.code = 0; // Code.
    icmpHeader.un.echo.id = htons(ICMP_IDENTIFIER); // Identifier.
    icmpHeader.un.echo.sequence = htons(ICMP_SEQUENCE); // Sequence number.
    icmpHeader.checksum = 0; // Checksum.
    icmpHeader.checksum = htons(computeChecksum(&icmpHeader, sizeof(icmpHeader))); // Calculate checksum.

    //Construct the complete Ethernet frame.
    constexpr std::size_t packetLength = sizeof(ethernet) + sizeof(ipHeader) + sizeof(icmpHeader);
    std::array<std::uint8_t, packetLength> packet{};
    std::memcpy(packet.data(), &ethernet, sizeof(ethernet));
    std::memcpy(packet.data() + sizeof(ethernet), &ipHeader, sizeof(ipHeader));
    std::memcpy(packet.data() + sizeof(ethernet) + sizeof(ipHeader), &icmpHeader, sizeof(icmpHeader));

    //Transmit the ICMP request.
    std::cout << "[INFO] Pinging " << destination << "...\n";
    const int sent = pcap_inject(context.sendSession, packet.data(), packet.size());
    if ((sent < 0) || (static_cast<std::size_t>(sent) != packet.size()))
    {
        std::cerr << "[ERROR] ICMP injection failed: "
                  << pcap_geterr(context.sendSession)
                  << '\n';
        return false;
    }

    //Wait for a matching ICMP Echo reply.
    const int captured = pcap_dispatch(context.captureSession, 50, callBack, reinterpret_cast<u_char *>(&context));
    if (captured == -1)
    {
        std::cerr << "[ERROR] ICMP capture failed: "
                  << pcap_geterr(context.captureSession) << '\n';
        return false;
    }

    //Check the result after capturing packets.
    if (context.result)
    {
        std::cout << "[OK] " << destination << " is active!\n";
        return true;
    }

    std::cout << "[INFO] " << destination << " did not respond.\n";

    return false;
}

//****************************************************************************************

/**
 * @brief Scans for active hosts on the network and populates a host list.
 *
 * This function iterates through a series of potential hosts, sending ICMP ping requests
 * and listening for responses. Active hosts are added to the provided host list up to the
 * specified maximum limit. The function uses the provided `CaptureContext` to manage the
 * capture session and results during the scan.
 *
 * @param hostList   A pointer to a 2D character array where each row (16 bytes) stores
 *                   a null-terminated IPv4 address of an active host. The array should
 *                   have sufficient space for storing up to `numHosts` hosts.
 * @param numHosts   An integer reference representing the current number of hosts in the
 *                   list. This value is updated to reflect the total number of active
 *                   hosts detected.
 * @param context    A reference to a `CaptureContext` object that manages the capture
 *                   session, stores results, and maintains the scanning state.
 *
 * @pre  `hostList` must have sufficient capacity for storing the desired number of hosts
 *       (up to `MAX_HOSTS`). The `context` must be properly initialized with an active
 *       pcap session.
 * @post The `hostList` is updated with the IP addresses of active hosts detected during
 *       the scan, and `numHosts` is incremented accordingly.
 *
 * @note This function leverages `pingSweep` to send ICMP requests and evaluate responses.
 *       If the `hostList` becomes full, no additional hosts will be added, and an error
 *       message is printed.
 *
 * @see `pingSweep` for more details on the pinging mechanism.
 */

std::vector<std::string> getHosts(const IPv4Network & network, CaptureContext & context)
{
    std::vector<std::string> hosts;

    if ((!network.initialized) || (!context.interfaceInfo.initialized))
    {
        return hosts;
    }

    hosts.reserve(std::min<std::size_t>(network.hostCount, MAX_HOSTS));

    const std::uint32_t firstHost = ntohl(network.networkAddress.s_addr) + 1;
    const std::uint32_t broadcast = ntohl(network.broadcastAddress.s_addr);
    const std::uint32_t localAddress = ntohl(context.interfaceInfo.ipv4Address.s_addr);

    for (std::uint32_t host = firstHost; ((host < broadcast) && (hosts.size() < MAX_HOSTS)); ++host)
    {
        //Never probe the selected interface's own address.
        if (host == localAddress)
        {
            continue;
        }

        in_addr candidate{};
        candidate.s_addr = htonl(host);
        char destination[INET_ADDRSTRLEN]{};

        if (!inet_ntop(AF_INET, &candidate, destination, sizeof(destination)))
        {
            continue;
        }

        if (pingSweep(destination, context))
        {
            hosts.emplace_back(destination);
        }

        //Avoid overwhelming the local network...
        std::this_thread::sleep_for(std::chrono::milliseconds(INTER_HOST_DELAY_MS));
    }

    return hosts;
}

//****************************************************************************************

/**
 * @brief Processes packets captured by `pcap_dispatch` during a network scan.
 *
 * This function is a callback invoked by `pcap_dispatch` for each captured packet.
 * It processes the packet's metadata and raw data, performing any necessary analysis
 * or validation. The callback is provided with a user-defined context for managing
 * state or passing additional data.
 *
 * @param user       A user-defined data pointer passed by `pcap_dispatch`. In this
 *                   implementation, it is a pointer to a `context` object that contains
 *                   relevant state information for the network scan.
 * @param header     A pointer to the packet header structure (`pcap_pkthdr`)
 *                   containing metadata about the captured packet, such as its
 *                   length, captured length, and timestamp.
 * @param packet  A pointer to the raw packet data captured by `pcap_dispatch`.
 *                   This includes the packet's payload and headers (e.g., Ethernet, IP, etc.).
 *
 * @pre  The `user`, `pkthdr`, and `capPacket` pointers must all be valid. The `user`
 *       parameter must point to a properly initialized `context` object. The `packet`
 *       buffer must contain at least `pkthdr->caplen` bytes.
 * @post The captured packet is processed as defined by the implementation. Any
 *       resulting data or state changes should be managed through the `context` object
 *       or other defined structures.
 *
 * @note This function is called repeatedly by `pcap_dispatch` until either the
 *       specified packet limit is reached or an error occurs.
 */

void callBack(u_char * user, const pcap_pkthdr * header, const u_char * packet)
{
    if ((!user) || (!packet))
    {
        return;
    }

    auto * context = reinterpret_cast<CaptureContext *>(user);
    ethhdr ethernet{};

    if (!extractEthernetHeader(packet, header, ethernet))
    {
        return;
    }

    if (ntohs(ethernet.h_proto) != ETH_P_IP)
    {
        return;
    }

    constexpr std::size_t ipOffset = ETHERNET_HEADER_LENGTH;

    if (!hasPacketBytes(header, ipOffset + IPV4_MIN_HEADER_LENGTH))
    {
        return;
    }

    //Read the IPv4 header without assuming packet alignment.
    const std::uint8_t versionAndLength = packet[ipOffset];
    const std::uint8_t version = versionAndLength >> 4;
    const std::size_t ipHeaderLength = static_cast<std::size_t>(versionAndLength & 0x0Fu) * 4;

    if ((version != 4) || (ipHeaderLength < IPV4_MIN_HEADER_LENGTH) || (!hasPacketBytes(header, ipOffset + ipHeaderLength)))
    {
        return;
    }

    ip ipHeader{};
    std::memcpy(&ipHeader, packet + ipOffset, sizeof(ipHeader));

    const std::uint16_t totalLength = ntohs(ipHeader.ip_len);

    if ((totalLength < ipHeaderLength + ICMP_HEADER_LENGTH) || (!hasPacketBytes(header, ipOffset + totalLength)))
    {
        return;
    }

    if ((ipHeader.ip_p != IPPROTO_ICMP) || ((ntohs(ipHeader.ip_off)) & (IP_MF | IP_OFFMASK)) != 0)
    {
        return;
    }

    //Match the expected destination and source addresses.
    if ((ipHeader.ip_src.s_addr != context->destination.s_addr) || (ipHeader.ip_dst.s_addr != context->interfaceInfo.ipv4Address.s_addr))
    {
        return;
    }

    icmphdr icmpHeader{};
    std::memcpy(&icmpHeader, packet + ipOffset + ipHeaderLength, sizeof(icmpHeader));

    if ((icmpHeader.type != ICMP_ECHOREPLY) || (icmpHeader.code != 0) || (icmpHeader.un.echo.id != htons(ICMP_IDENTIFIER)) || (icmpHeader.un.echo.sequence != htons(ICMP_SEQUENCE)))
    {
        return;
    }

    char source[INET_ADDRSTRLEN]{};

    if (!inet_ntop(AF_INET, &ipHeader.ip_src, source, sizeof(source)))
    {
        return;
    }

    //Uncomment line below for debugging purposes:
    //cout << "Captured packet from: " << sourceStr << " to " << destStr << endl;

    std::cout << "[INFO] ICMP reply received from " << source << '\n';
    context->result = true;

    if (context->captureSession)
    {
        pcap_breakloop(context->captureSession);
    }
}

//****************************************************************************************

#pragma pack(push, 1)
struct ArpHeader
{
    std::uint16_t hardwareType; //Hardware type (1 = Ethernet).
    std::uint16_t protocolType; //Protocol type (0x0800 = IPv4).

    std::uint8_t hardwareLength; //Hardware size (6).
    std::uint8_t protocolLength; //Protocol size (4).

    std::uint16_t operation; //Opcode (1 = request, 2 = reply).

    std::array<std::uint8_t, MAC_ADDRESS_LENGTH> senderHardwareAddress; //Sender hardware address.
    std::array<std::uint8_t, 4> senderProtocolAddress; //Sender protocol address.
    std::array<std::uint8_t, MAC_ADDRESS_LENGTH> targetHardwareAddress; //Target hardware address.
    std::array<std::uint8_t, 4> targetProtocolAddress; //Target protocol address.
};
#pragma pack(pop)
static_assert(sizeof(ArpHeader) == 28, "Unexpected ARP header size!");

struct ArpResolveContext
{
    in_addr_t targetAddress = 0; //Network-order 32-bit.
    in_addr_t localAddress = 0;
    std::array<std::uint8_t, MAC_ADDRESS_LENGTH> * outMac = nullptr; //Pointer to 6-byte output buffer.
    bool found = false;
};

/**
 * @brief Callback function invoked by libpcap for each captured packet.
 *
 * This function inspects incoming packets, filters for ARP replies,
 * and checks whether the sender protocol address (SPA) matches the
 * current target host being resolved. If a match is found, it copies
 * the sender hardware address (SHA) into the CaptureContext result field
 * and marks the resolution as complete.
 *
 * @param user       A pointer to a CaptureContext structure containing
 *                   session data and the expected target address.
 * @param header     The pcap_pkthdr structure containing packet metadata.
 * @param packet     The raw packet data captured by libpcap.
 *
 * @pre  The CaptureContext pointer (user) must be non-null and initalized.
 * @pre The pcap capture session must have an active filter for ARP or ICMP.
 *
 * @post If an ARP reply matches the target IP, the target's MAC address
 *       is stored in context->result, and context->resolved is set to true.
 *
 * @note This function ignores all non-ARP packets and mismatched ARP replies.
 * @note Uses memcpy() to safely extract the sender protocol address (SPA).
 */

void arpCallBack(u_char * user, const pcap_pkthdr * header, const u_char * packet)
{
    if ((!user) || (!packet))
    {
        return;
    }

    auto * context = reinterpret_cast<ArpResolveContext *>(user);
    ethhdr ethernet{};

    if (!extractEthernetHeader(packet, header, ethernet))
    {
        return;
    }

    //Check ethertype == ARP.
    if (ntohs(ethernet.h_proto) != ETH_P_ARP)
    {
        return;
    }

    constexpr std::size_t arpOffset = ETHERNET_HEADER_LENGTH;
    if (!hasPacketBytes(header, arpOffset + sizeof(ArpHeader)))
    {
        return;
    }

    ArpHeader arp{};
    std::memcpy(&arp, packet + arpOffset, sizeof(arp));

    //Check it's an ARP reply.
    if ((ntohs(arp.hardwareType) != ARP_HARDWARE_ETHERNET) || (ntohs(arp.protocolType) != ARP_PROTOCOL_IPV4) || (arp.hardwareLength != MAC_ADDRESS_LENGTH) || (arp.protocolLength != 4) || (ntohs(arp.operation) != ARP_REPLY))
    {
        return;
    }

    //The sender protocol address (SPA) identifies the host
    //that owns the returned hardware address (SHA).
    in_addr_t senderAddress = 0;
    in_addr_t targetAddress = 0;
    std::memcpy(&senderAddress, arp.senderProtocolAddress.data(), sizeof(senderAddress));
    std::memcpy(&targetAddress, arp.targetProtocolAddress.data(), sizeof(targetAddress));

    if ((senderAddress != context->targetAddress) || (targetAddress != context->localAddress) || ((!context->outMac)))
    {
        return;
    }

    //Found it: copy sender hardware address (sha) to out_mac.
    *context->outMac = arp.senderHardwareAddress;
    context->found = true;
}

/**
 * @brief Resolves the MAC address of a given IPv4 host using ARP requests.
 *
 * This function sends an ARP request targeting the specified IPv4 address
 * and waits for a reply within a given timeout. It captures incoming ARP
 * responses via pcap and uses arpCallBack() to process them. On success,
 * the target host's MAC address is written into the provided buffer.
 *
 * @param targetIP   The IPv4 address (in network byte order) to resolve.
 * @param context    A reference to a CaptureContext structure containing both
 *                   the send and capture sessions and the target IP address.
 * @param outMac    Output buffer (6 bytes) to receive the resolved MAC address.
 * @param timeout_ms
 *
 * @return true if the MAC address was successfully resolved; false otherwise.
 *
 * @pre context.captureSession and context.sendSession must both be valid
 *      pcap_t * handles opened on the same network interface.
 * @pre targetIP must be within the same subnet as the capture interface.
 *
 * @post On success, targetMAC contains the hardware address corresponding
 *       to targetIP, and context.result is updated with the same value.
 *
 * @note This function performs direct ARP resolution and does not rely on
 *       the system ARP cache. It uses pcap_inject() for sending raw packets.
 * @note Timeouts or missing responses will result in a false return value.
 */

bool resolveMAC(const char * targetIP, CaptureContext & context, std::array<std::uint8_t, MAC_ADDRESS_LENGTH> & outMac, int timeout_ms)
{
    outMac = {};

    if ((!targetIP) || (!context.sendSession) || (!context.captureSession) || (!context.interfaceInfo.initialized) || (timeout_ms <= 0))
    {
        return false;
    }

    in_addr targetAddress{};

    //Prepare addresses.
    if (inet_pton(AF_INET, targetIP, &targetAddress) != 1)
    {
        return false;
    }

    if (targetAddress.s_addr == context.interfaceInfo.ipv4Address.s_addr)
    {
        return false;
    }

    //Prepare the Ethernet header.
    ethhdr ethernet{};
    std::memset(ethernet.h_dest, 0xFF, MAC_ADDRESS_LENGTH);
    std::memcpy(ethernet.h_source, context.interfaceInfo.macAddress.data(), MAC_ADDRESS_LENGTH);
    ethernet.h_proto = htons(ETH_P_ARP);

    //Prepare the ARP request.
    ArpHeader arp{};
    arp.hardwareType = htons(ARP_HARDWARE_ETHERNET);
    arp.protocolType = htons(ARP_PROTOCOL_IPV4);
    arp.hardwareLength = MAC_ADDRESS_LENGTH;
    arp.protocolLength = 4;
    arp.operation = htons(ARP_REQUEST);
    std::copy(context.interfaceInfo.macAddress.begin(), context.interfaceInfo.macAddress.end(), arp.senderHardwareAddress.begin());
    std::memcpy(arp.senderProtocolAddress.data(), &context.interfaceInfo.ipv4Address.s_addr, sizeof(context.interfaceInfo.ipv4Address.s_addr));
    std::memcpy(arp.targetProtocolAddress.data(), &targetAddress.s_addr, sizeof(targetAddress.s_addr));

    //Construct the complete Ethernet frame.
    constexpr std::size_t packetLength = sizeof(ethernet) + sizeof(arp);
    std::array<std::uint8_t, packetLength> packet{};
    std::memcpy(packet.data(), &ethernet, sizeof(ethernet));
    std::memcpy(packet.data() + sizeof(ethernet), &arp, sizeof(arp));

    ArpResolveContext resolveContext{};
    resolveContext.targetAddress = targetAddress.s_addr;
    resolveContext.localAddress = context.interfaceInfo.ipv4Address.s_addr;
    resolveContext.outMac = &outMac;

    //A selectable descriptor allows us to enforce the requested timeout.
    const int captureFd = pcap_get_selectable_fd(context.captureSession);

    if (captureFd == -1)
    {
        std::cerr << "[ERROR] The capture session does not expose a selectable descriptor.\n";
        return false;
    }

    char errorBuffer[PCAP_ERRBUF_SIZE]{};

    if (pcap_setnonblock(context.captureSession, 1, errorBuffer) == -1)
    {
        std::cerr << "[ERROR] Could not enable non-blocking capture: "
                  << errorBuffer << '\n';
        return false;
    }

    PcapBlockingModeGuard blockingMode(context.captureSession);

    const auto startTime = std::chrono::steady_clock::now();
    const auto deadline = startTime + std::chrono::milliseconds(timeout_ms);
    const auto retryTime = startTime + std::chrono::milliseconds(timeout_ms / ARP_ATTEMPTS);

    bool requestSent = false;
    bool retrySent = false;

    while (!resolveContext.found)
    {
        const auto now = std::chrono::steady_clock::now();

        if (now >= deadline)
        {
            break;
        }

        if ((!requestSent) || (!retrySent && now >= retryTime))
        {
            const int sent = pcap_inject(context.sendSession, packet.data(), packet.size());
            if ((sent < 0) || (static_cast<std::size_t>(sent) != packet.size()))
            {
                std::cerr << "[ERROR] ARP injection failed: "
                          << pcap_geterr(context.sendSession)
                          << '\n';
                return false;
            }

            if (!requestSent)
            {
                requestSent = true;
            }
            else
            {
                retrySent = true;
            }
        }

        const auto currentTime = std::chrono::steady_clock::now();
        const auto nextWakeTime = retrySent ? deadline : retryTime;

        const auto wakeTime = std::min(deadline, nextWakeTime);
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(wakeTime - currentTime).count();

        const int waitTime = static_cast<int>(std::max<std::int64_t>(1, remaining));

        pollfd descriptor{};
        descriptor.fd = captureFd;
        descriptor.events = POLLIN;
        const int pollResult = poll(&descriptor, 1, waitTime);

        if (pollResult == -1)
        {
            if (errno == EINTR)
            {
                continue;
            }

            std::cerr << "[ERROR] ARP polling failed: "
                      << std::strerror(errno)
                      << '\n';
            return false;
        }

        if (pollResult == 0)
        {
            continue;
        }

        if ((descriptor.revents) & ((POLLERR | POLLNVAL)))
        {
            std::cerr << "[ERROR] ARP capture descriptor reported an error.\n";
            return false;
        }

        if ((descriptor.revents) & ((POLLIN | POLLHUP)))
        {
            const int captured = pcap_dispatch(context.captureSession, -1, arpCallBack, reinterpret_cast<u_char*>(&resolveContext));

            if (captured == -1)
            {
                std::cerr << "[ERROR] ARP capture failed: "
                          << pcap_geterr(context.captureSession)
                          << '\n';
                return false;
            }
        }
    }

    return resolveContext.found;
}

//****************************************************************************************

/**
 * @brief Extracts the source and destination IP addresses from a packet.
 *
 * This function extracts the source and destination IP addresses from an IPv4 packet.
 * The packet is assumed to be an Ethernet frame, and the IP header is parsed to retrieve
 * the source and destination IPs. These IPs are then copied into the provided `source` and
 * `destination` character arrays.
 *
 * @param packet A pointer to the raw packet data.
 * @param source A reference to a character array where the source IP will be stored (in dotted decimal format).
 * @param destination A reference to a character array where the destination IP will be stored (in dotted decimal format).
 *
 * @pre The `packet` should be a valid pointer to a raw packet containing an IPv4 header.
 * @post The source and destination IP addresses are copied into the `source` and `destination` arrays.
 *
 * @note The function assumes the packet is an Ethernet frame containing an IPv4 header.
 */

bool extractDeviceInfo(const u_char * packet, std::size_t packetLength, char (&source)[IPV4_ADDRESS_LENGTH], char(&destination)[IPV4_ADDRESS_LENGTH]) noexcept
{
    constexpr std::size_t ipOffset = ETHERNET_HEADER_LENGTH;
    source[0] = '\0';
    destination[0] = '\0';

    //Extract device information from the packet...(IPs, MACs)
    if ((!packet) || (packetLength < ipOffset + IPV4_MIN_HEADER_LENGTH))
    {
        return false;
    }

    ethhdr ethernet{};
    std::memcpy(&ethernet, packet, sizeof(ethernet));
    if (ntohs(ethernet.h_proto) != ETH_P_IP)
    {
        return false;
    }

    const std::uint8_t versionAndLength = packet[ipOffset];
    const std::uint8_t version = versionAndLength >> 4;
    const std::size_t headerLength = static_cast<std::size_t>(versionAndLength & 0x0Fu) * 4;

    if ((version !=4) || (headerLength < IPV4_MIN_HEADER_LENGTH) || (packetLength < ipOffset + headerLength))
    {
        return false;
    }

    ip ipHeader{};
    std::memcpy(&ipHeader, packet + ipOffset, sizeof(ipHeader));
    const std::size_t totalLength = ntohs(ipHeader.ip_len);
    if ((totalLength < headerLength) || (packetLength < ipOffset + totalLength))
    {
        return false;
    }

    if ((!inet_ntop(AF_INET, &ipHeader.ip_src, source, IPV4_ADDRESS_LENGTH)) || (!inet_ntop(AF_INET, &ipHeader.ip_dst, destination, IPV4_ADDRESS_LENGTH)))
    {
        source[0] = '\0';
        destination[0] = '\0';
        return false;
    }

    return true;
}

//****************************************************************************************
