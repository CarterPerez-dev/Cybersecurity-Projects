/*
IP.hpp

Parsers for IPv4 and IPv6 packets and their common base class

The constructors run in a libpcap callback, so a damaged packet does not throw.
is_valid() is false only if the fixed header (20 or 40 bytes) is cut short, the
version wrong, or the IPv4 header length below 20 or above that of the packet.
IPv4 options are not checked.
get_payload_len() comes from the headers, get_payload() from what was captured.
wire_len is the number of bytes on the wire from the IP header on. It must not
be smaller than data, or the payload length of an IPv6 packet can wrap around.

Key exports:
  IPv4, IPv6 - Parse one packet that starts with its IP header
  IP_class - Addresses, ports, transport protocol and payload
  ip_version() - Version number in the first byte of a packet

Connects to:
  IP.cpp - implements the parsers
  packet.hpp - TransportProtocol
  pcapCapture.cpp - picks the parser by EtherType
*/

#ifndef IP_HPP
#define IP_HPP
#include "packet.hpp"
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

constexpr unsigned IP_VERSION_6 = 6;

constexpr unsigned ip_version(uint8_t first_byte) { return first_byte >> 4U; }

class IP_class {
  public:
	bool is_valid() const { return valid; }

	const std::string &get_source() const { return src; }
	const std::string &get_dest() const { return dst; }
	uint16_t get_src_port() const { return src_port; }
	uint16_t get_dest_port() const { return dest_port; }
	TransportProtocol get_protocol() const { return protocol; }

	uint32_t get_payload_len() const { return payload_len; }
	std::span<const uint8_t> get_payload() const { return payload; }

  protected:
	struct Segment {
		uint8_t protocol;
		bool later_fragment;
		std::size_t length;
		std::span<const uint8_t> captured;
	};

	IP_class() = default;
	void parse_transport(const Segment &segment);

	bool valid = false;
	std::string src;
	std::string dst;

  private:
	void handle_tcp(const Segment &segment);
	void handle_udp(Segment segment);
	void set_payload(const Segment &segment, std::size_t header_len);

	TransportProtocol protocol = TransportProtocol::UNKNOWN;
	uint16_t src_port = 0;
	uint16_t dest_port = 0;
	uint32_t payload_len = 0;
	std::span<const uint8_t> payload;
};

class IPv4 : public IP_class {
  public:
	IPv4(std::span<const uint8_t> data, std::size_t wire_len);
};

class IPv6 : public IP_class {
  public:
	IPv6(std::span<const uint8_t> data, std::size_t wire_len);
};

#endif
