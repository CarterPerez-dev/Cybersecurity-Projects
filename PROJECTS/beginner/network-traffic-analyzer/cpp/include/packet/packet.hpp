/*
packet.hpp

Packet struct and the enums for IP versions and protocols

Every frame that can be read becomes one Packet for the statistics. The
constructor looks at the payload to name the application protocol, but it
does not keep the payload: those bytes belong to libpcap and are only valid
until the callback for the frame returns.

Key exports:
  Packet - Addresses, ports, protocols and lengths of one frame
  TransportProtocol, ApplicationProtocol - UNKNOWN stands for all the others

Connects to:
  packet.cpp - implements get_application_protocol()
  pcapCapture.cpp - builds the packets
  protocolStats.hpp - Stats counts them and keeps the newest ones
*/

#ifndef PACKET_HPP
#define PACKET_HPP
#include <cstdint>
#include <span>
#include <string>
#include <utility>
enum IPVersion {
	v4,
	v6,
};

enum class TransportProtocol {
	TCP = 1,
	UDP = 2,
	ICMP = 3,
	ICMP6 = 4,
	IGMP = 5,
	UNKNOWN = -1,
};

enum class ApplicationProtocol {
	HTTP,
	HTTPS,
	DNS,
	FTP,
	SSH,
	SMTP,
	QUIC,
	NTP,
	UNKNOWN,
};

struct Packet {
	IPVersion ip_version;
	TransportProtocol transport_protocol;
	ApplicationProtocol application_protocol;
	std::string src;
	std::string dst;
	uint16_t src_port;
	uint16_t dst_port;

	uint32_t total_len;
	uint32_t payload_len;

	Packet(IPVersion version, TransportProtocol protocol, std::string src, std::string dst, uint16_t src_port,
		   uint16_t dst_port, uint32_t total_len, uint32_t payload_len, std::span<const uint8_t> payload)
		: ip_version(version), transport_protocol(protocol), src(std::move(src)), dst(std::move(dst)),
		  src_port(src_port), dst_port(dst_port), total_len(total_len), payload_len(payload_len) {
		application_protocol = get_application_protocol(payload);
	}

  private:
	ApplicationProtocol get_application_protocol(std::span<const uint8_t> payload) const;
};
#endif
