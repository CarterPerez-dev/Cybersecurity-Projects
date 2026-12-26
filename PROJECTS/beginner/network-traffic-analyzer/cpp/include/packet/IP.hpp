#ifndef IP_HPP
#define IP_HPP
#include "packet.hpp"
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

constexpr unsigned IP_VERSION_6 = 6;

/* every IP packet starts with its version, in the upper half of the first byte */
constexpr unsigned ip_version(uint8_t first_byte) { return first_byte >> 4U; }

/**
 * What IPv4 and IPv6 packets have in common: addresses, transport protocol, ports and payload.
 *
 * Every length field in a packet is chosen by its sender, and a capture can hold less of a
 * packet than there was on the wire. No byte is read before the span of captured bytes was
 * checked to contain it, and no length counts beyond wire_len, which comes from the capture
 * and is at least the size of that span.
 */
class IP_class {
  public:
	/* false if the IP header is incomplete or contradicts itself, the other values are empty then */
	bool is_valid() const { return valid; }

	const std::string &get_source() const { return src; }
	const std::string &get_dest() const { return dst; }
	uint16_t get_src_port() const { return src_port; }
	uint16_t get_dest_port() const { return dest_port; }
	TransportProtocol get_protocol() const { return protocol; }

	/* payload length according to the headers, and the part of the payload that was captured */
	uint32_t get_payload_len() const { return payload_len; }
	std::span<const uint8_t> get_payload() const { return payload; }

  protected:
	/* what an IP packet carries: its declared length and the captured part of it */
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

/*** ip4 ***/
class IPv4 : public IP_class {
  public:
	IPv4(std::span<const uint8_t> data, std::size_t wire_len);
};

/*** ipv6 ***/
class IPv6 : public IP_class {
  public:
	IPv6(std::span<const uint8_t> data, std::size_t wire_len);
};

#endif // IP_HPP
