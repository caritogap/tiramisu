// Packet -> flow key parsing shared by our tools (onlineefdt, flowfeatures, oracleremoval, oraclewindows, ...).
// Same flow definition and key encoding as generatetestfilestower.cpp:
//   - full PcapPlusPlus parse; only IPv4 packets whose TCP or UDP layer was decoded are kept (others return false and
//     are skipped by the caller). Skipped: EVERY IP fragment, first fragments included (PcapPlusPlus decodes no L4
//     layer when MF is set or the fragment offset is non-zero, even though a first fragment carries the ports), and
//     packets whose TCP header (with options) or UDP header is not fully captured. Checked against an independent
//     parser (tests/fig2_verify, 2026-12-11): identical packet and flow counts on all 12 CAIDA traces;
//   - ports = the raw header fields tcp/udp_header->portSrc / portDst (network byte order, no ntohs);
//   - IPs = IPv4Address::toInt() (network byte order as stored in memory).
// The packet's hash (packet::hash) is therefore computed on exactly the same chunks as in generatetestfilestower.cpp.
// For anything printed for people or joined with older files (flow-ID hex strings, port numbers), convert back with
// ip_host() / port_host(): they give the usual values (a.b.c.d -> 0xaabbccdd, port 443 -> 443).
#include <cstdint>
#include <functional>
#include <arpa/inet.h>
#include "packet.hpp"
#include "pcapplusplus/Packet.h"
#include "pcapplusplus/RawPacket.h"
#include "pcapplusplus/IPv4Layer.h"
#include "pcapplusplus/TcpLayer.h"
#include "pcapplusplus/UdpLayer.h"

#ifndef FLOW_PARSE_H
#define FLOW_PARSE_H

// tcp_flags (optional): set to the TCP flags byte (FIN 1, SYN 2, RST 4, ...) of a TCP packet, 0 for UDP.
// ip_len / ttl (optional): set to the IPv4 total length field (bytes on the wire) and the TTL.
inline bool parse_flow(pcpp::RawPacket &raw, packet &out, const std::function<uint32_t (uint32_t *, uint32_t, uint32_t)> &h,
                       uint8_t *tcp_flags = nullptr, uint16_t *ip_len = nullptr, uint8_t *ttl = nullptr)
{
    pcpp::Packet parsed(&raw);
    if (!parsed.isPacketOfType(pcpp::IPv4))
        return false;
    auto *ip_layer = parsed.getLayerOfType<pcpp::IPv4Layer>();
    if (ip_layer == nullptr)
        return false;
    pcpp::IPv4Address src_ip = ip_layer->getSrcIPv4Address();
    pcpp::IPv4Address dst_ip = ip_layer->getDstIPv4Address();
    pcpp::iphdr *header = ip_layer->getIPv4Header();
    int src_port = 0, dst_port = 0;
    if (header->protocol == pcpp::PACKETPP_IPPROTO_TCP) {
        auto *layer = parsed.getLayerOfType<pcpp::TcpLayer>();
        if (layer == nullptr)
            return false;
        pcpp::tcphdr *tcp_header = layer->getTcpHeader();
        src_port = tcp_header->portSrc;
        dst_port = tcp_header->portDst;
        if (tcp_flags) *tcp_flags = ((uint8_t *) tcp_header)[13];
    } else if (header->protocol == pcpp::PACKETPP_IPPROTO_UDP) {
        auto *layer = parsed.getLayerOfType<pcpp::UdpLayer>();
        if (layer == nullptr)
            return false;
        pcpp::udphdr *udp_header = layer->getUdpHeader();
        src_port = udp_header->portSrc;
        dst_port = udp_header->portDst;
        if (tcp_flags) *tcp_flags = 0;
    } else {
        return false;
    }
    out = packet(src_port, dst_port, src_ip.toInt(), dst_ip.toInt(), static_cast<int>(header->protocol), h);
    if (ip_len) *ip_len = ntohs(header->totalLength);
    if (ttl) *ttl = header->timeToLive;
    return true;
}

// Usual (host-order) values of the key fields, for printing: ip_host(p.srcIp) = 0xaabbccdd for a.b.c.d,
// port_host(p.srcPort) = the port number.
inline uint32_t ip_host(uint32_t v) { return ntohl(v); }
inline int port_host(int v) { return ntohs((uint16_t) v); }

#endif
