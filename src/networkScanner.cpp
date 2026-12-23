//****************************************************************************************
//
//    Filename:    networkScanner.cpp
//    Author:      Kyle D. McColgan (Saint Louis, MO)
//    Date:        22 December 2026
//    Description: A simple C++17 libpcap-based host scanner.
//
//****************************************************************************************

#include "hostReconLib.h"
#include <arpa/inet.h>
#include <string>
#include <vector>
#include <cstdio>
#include <iostream>

//****************************************************************************************

int main(int argc, char * argv[])
{
    constexpr int TIMEOUT_MS = 2000; //Timeout value in milliseconds.

    char sendError[PCAP_ERRBUF_SIZE]{};
    char captureError[PCAP_ERRBUF_SIZE]{};

    pcap_t * sendSession = nullptr;
    pcap_t * captureSession = nullptr;

    NetworkInterfaceInfo interfaceInfo{};
    std::string interfaceError;

    std::cout << "hostRecon\n"
              << "libpcap-based local network scanner\n"
              << "-----------------------------------------\n";

    if (argc > 2)
    {
        std::cerr << "Usage: " << argv[0]
                  << " [IPv4-CIDR]\n"
                  << "Example: " << argv[0]
                  << " 192.168.1.0/24\n";
        return 1;
    }

    //Discover network interfaces.
    std::cout << "[INFO] Discovering " << NETWORK_INTERFACE << "...\n";

    if (!discoverNetworkInterface(NETWORK_INTERFACE, interfaceInfo, interfaceError))
    {
        std::cerr << "[ERROR] Interface discovery failed: "
                  << interfaceError << '\n';
        return 1;
    }

    char localAddress[INET_ADDRSTRLEN]{};

    if (!inet_ntop(AF_INET, &interfaceInfo.ipv4Address, localAddress, sizeof(localAddress)))
    {
        std::cerr << "[ERROR] Could not format the interface IPv4 address.\n";
        return 1;
    }

    std::cout << "[OK] Interface: " << NETWORK_INTERFACE << '\n'
              << "[INFO] Local IPv4: " << localAddress << '\n'
              << "[INFO] Local MAC: ";

    for (std::size_t i = 0; i < MAC_ADDRESS_LENGTH; ++i)
    {
        std::printf("%02X%s", static_cast<unsigned int>(interfaceInfo.macAddress[i]), i + 1 < MAC_ADDRESS_LENGTH ? ":" : "");
    }
    std::cout << '\n';

    //Calculate the scan range from the interface or an explicit CIDR.
    IPv4Network scanNetwork{};
    std::string networkError;

    const bool networkReady = (argc == 2)
      ? parseIPv4Cidr(argv[1], scanNetwork, networkError)
      : deriveIPv4Network(interfaceInfo.ipv4Address, interfaceInfo.netmask, scanNetwork, networkError);

    if (!networkReady)
    {
        std::cerr << "[ERROR] Could not determine the scan range: "
                  << networkError << '\n';
        return 1;
    }

    //Determine the interface's directly connected IPv4 network.
    IPv4Network interfaceNetwork{};
    if (!deriveIPv4Network(interfaceInfo.ipv4Address, interfaceInfo.netmask, interfaceNetwork, networkError))
    {
        std::cerr << "[ERROR] Could not determine the interface network: "
                  << networkError << '\n';
        return 1;
    }
    const std::uint32_t interfaceNetworkStart = ntohl(interfaceNetwork.networkAddress.s_addr);
    const std::uint32_t interfaceNetworkEnd = ntohl(interfaceNetwork.broadcastAddress.s_addr);
    const std::uint32_t scanNetworkStart = ntohl(scanNetwork.networkAddress.s_addr);
    const std::uint32_t scanNetworkEnd = ntohl(scanNetwork.broadcastAddress.s_addr);

    if ((scanNetworkStart < interfaceNetworkStart) || (scanNetworkEnd > interfaceNetworkEnd))
    {
        std::cerr << "[ERROR] The requested CIDR must be contained within "
                  << "the selected interface's directly connected network.\n";
        return 1;
    }

    in_addr firstHost{};
    firstHost.s_addr = htonl(scanNetworkStart + 1);

    in_addr lastHost{};
    lastHost.s_addr = htonl(scanNetworkEnd - 1);

    char networkText[INET_ADDRSTRLEN]{};
    char firstHostText[INET_ADDRSTRLEN]{};
    char lastHostText[INET_ADDRSTRLEN]{};

    if (!inet_ntop(
            AF_INET,
            &scanNetwork.networkAddress,
            networkText,
            sizeof(networkText))
        || !inet_ntop(
            AF_INET,
            &firstHost,
            firstHostText,
            sizeof(firstHostText))
        || !inet_ntop(
            AF_INET,
            &lastHost,
            lastHostText,
            sizeof(lastHostText)))
    {
        std::cerr << "[ERROR] Could not format the scan range.\n";
        return 1;
    }

    std::cout << "[OK] Scan network: "
              << networkText << '/'
              << scanNetwork.prefixLength << '\n'
              << "[INFO] Host range: "
              << firstHostText << " - " << lastHostText << '\n'
              << "[INFO] Usable host addresses: "
              << scanNetwork.hostCount << '\n';

    //Initialize the network session handlers...
    std::cout << "[INFO] Opening " << NETWORK_INTERFACE << "...\n";
    sendSession = pcap_open_live(NETWORK_INTERFACE, BUFSIZ, 1, TIMEOUT_MS, sendError);
    captureSession = pcap_open_live(NETWORK_INTERFACE, BUFSIZ, 1, TIMEOUT_MS, captureError);
    if ((!sendSession) || (!captureSession))
    {
        std::cerr << "[ERROR] Failed to initialize libpcap.\n";

        if (!sendSession)
        {
            std::cerr << "       Send session: "
                      << sendError
                      << '\n';
        }

        if (!captureSession)
        {
            std::cerr << "       Capture session: "
                      << captureError
                      << '\n';
        }

        if (sendSession)
        {
            pcap_close(sendSession);
        }

        if (captureSession)
        {
            pcap_close(captureSession);
        }

        return 1;
    }

    if (pcap_datalink(captureSession) != DLT_EN10MB)
    {
        std::cerr << "[ERROR] "
                  << NETWORK_INTERFACE
                  << " does not use Ethernet framing.\n";

        pcap_close(sendSession);
        pcap_close(captureSession);

        return 1;
    }

    if (pcap_setdirection(captureSession, PCAP_D_INOUT) != 0)
    {
        std::cerr << "[WARN] Could not explicitly set capture direction: "
                  << pcap_geterr(captureSession)
                  << '\n';
    }

    std::cout << "[OK] Network sessions initialized!\n";
    std::cout << "[INFO] Applying capture filter...\n";

    //Set the packet filter...
    bpf_program filter{};
    constexpr char FILTER_EXPRESSION[] = "arp or icmp";

    if (pcap_compile(captureSession, &filter, FILTER_EXPRESSION, 1, PCAP_NETMASK_UNKNOWN) == -1)
    {
        std::cerr << "[ERROR] Failed to compile capture filter: "
                  << pcap_geterr(captureSession) << '\n';

        pcap_close(sendSession);
        pcap_close(captureSession);

        return 1;
    }

    if (pcap_setfilter(captureSession, &filter) == -1)
    {
        std::cerr << "[ERROR] Failed to apply capture filter: "
                  << pcap_geterr(captureSession) << '\n';

        pcap_freecode(&filter);
        pcap_close(sendSession);
        pcap_close(captureSession);

        return 1;
    }

    std::cout << "[OK] Capture filter: "
              << FILTER_EXPRESSION << '\n';

    //Begin scan.
    CaptureContext context(captureSession, sendSession);
    context.interfaceInfo = interfaceInfo;
    std::cout << "\n[INFO] Starting network scan...\n\n";

    const std::vector<std::string> hosts = getHosts(scanNetwork, context);

    std::cout << "\nScan complete!\n"
              << "\nActive hosts ("
              << hosts.size()
              << ")\n"
              << "---------------------------------\n";

    if (hosts.empty())
    {
        std::cout << "No responsive hosts found.\n";
    }
    else
    {
        for (std::size_t i = 0; i < hosts.size(); ++i)
        {
            std::cout << "  " << (i + 1)
                      << ". " << hosts[i] << '\n';
        }
    }

    std::cout << "---------------------------------\n";

    //Cleanup.
    std::cout << "\n[INFO] Cleaning up...\n";
    pcap_freecode(&filter);
    pcap_close(captureSession);
    pcap_close(sendSession);

    std::cout << "[OK] Done.\n";

    return 0;
}

//****************************************************************************************
// std::cout << " _               _   ____                          \n";
// std::cout << "| |__   ___  ___| |_|  _ \\ ___  ___ ____   _____  \n";
// std::cout << "| '_ \\/ _ \\/ __| __| |_) / _ \\/ __/ _ \\| '_ \\ \n";
// std::cout << "| | | | (_) \\__ \\ |_|  _ <  __/ (_| (_) |  | | | \n";
// std::cout << "|_| |_|\\___/|___/\\__|_| \\_\\___|\\____/\\_|_| |_| \n";
// Sample output below...
/*
 * hostRecon
 * libpcap-based local network scanner
 * -----------------------------------------
 * [INFO] Discovering enp34s0...
 * [OK] Interface: enp34s0
 * [INFO] Local IPv4: 192.168.1.110
 * [INFO] Local MAC: 00:D8:61:AB:11:03
 * [OK] Scan network: 192.168.1.0/24
 * [INFO] Host range: 192.168.1.1 - 192.168.1.254
 * [INFO] Usable host addresses: 254
 * [INFO] Opening enp34s0...
 * [OK] Network sessions initialized!
 * [INFO] Applying capture filter...
 * [OK] Capture filter: arp or icmp
 *
 * [INFO] Starting network scan...
 *
 * [INFO] Resolving MAC for: 192.168.1.1...
 * [WARN] Could not resolve 192.168.1.1. Skipping host.
 *
 * ...
 *
 *
 * [INFO] Resolving MAC for: 192.168.1.252...
 * [WARN] Could not resolve 192.168.1.252. Skipping host.
 * [INFO] Resolving MAC for: 192.168.1.253...
 * [OK] MAC 192.168.1.253: A0:72:2C:67:88:94
 * [INFO] Pinging 192.168.1.253...
 * [INFO] ICMP reply received from 192.168.1.253
 * [OK] 192.168.1.253 is active!
 * [INFO] Resolving MAC for: 192.168.1.254...
 * [OK] MAC 192.168.1.254: BC:9A:8E:20:22:F1
 * [INFO] Pinging 192.168.1.254...
 * [INFO] ICMP reply received from 192.168.1.254
 * [OK] 192.168.1.254 is active!
 *
 *
 * Scan complete!
 *
 * Active hosts (17)
 * ---------------------------------
 *  1. 192.168.1.66
 *  2. 192.168.1.78
 *  3. 192.168.1.100
 *  4. 192.168.1.101
 *  5. 192.168.1.107
 *  6. 192.168.1.109
 *  7. 192.168.1.127
 *  8. 192.168.1.197
 *  9. 192.168.1.205
 *  10. 192.168.1.209
 *  11. 192.168.1.224
 *  12. 192.168.1.246
 *  13. 192.168.1.248
 *  14. 192.168.1.249
 *  15. 192.168.1.250
 *  16. 192.168.1.253
 *  17. 192.168.1.254
 * ---------------------------------
 *
 * [INFO] Cleaning up...
 * [OK] Done.
 *
*/
