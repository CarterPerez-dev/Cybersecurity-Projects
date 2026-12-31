/*
IP.cpp

Parses IPv4 and IPv6 headers and the TCP, UDP or ICMP header behind them

The sender can write anything into the length fields, so nothing is read
beyond the captured bytes. A packet that claims to be longer than it was on the
wire counts with the length it had there, in IPv4 and IPv6. An IPv4 header that
is longer than its own packet makes the packet unreadable.
An IP length of 0 is normal for a large packet that the network card has not
split yet, and the length on the wire takes its place. IPv6 extension headers
are skipped. A later fragment has no transport header, so all of it is
payload. read_header() copies each header, because a packet can start at an
address that is not aligned for the struct.

Connects to:
  IP.hpp - declares the classes
  pcapCapture.cpp - creates one of them for every IP packet
*/

#include "../../include/packet/IP.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cstring>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <optional>

namespace {
constexpr std::size_t IPV6_EXTENSION_UNIT = 8;

template <typename Header> std::optional<Header> read_header(std::span<const uint8_t> data) {
	if (data.size() < sizeof(Header)) {
		return std::nullopt;
	}
	Header header{};
	std::memcpy(&header, data.data(), sizeof(Header));
	return header;
}

std::span<const uint8_t> limit(std::span<const uint8_t> data, std::size_t length) {
	return data.first(std::min(length, data.size()));
}

std::span<const uint8_t> skip(std::span<const uint8_t> data, std::size_t length) {
	return data.subspan(std::min(length, data.size()));
}

template <typename Address> std::string to_text(int family, const Address &address) {
	std::array<char, INET6_ADDRSTRLEN> text{};
	inet_ntop(family, &address, text.data(), text.size());
	return text.data();
}

TransportProtocol to_transport_protocol(uint8_t number) {
	switch (number) {
	case IPPROTO_TCP:
		return TransportProtocol::TCP;
	case IPPROTO_UDP:
		return TransportProtocol::UDP;
	case IPPROTO_ICMP:
		return TransportProtocol::ICMP;
	case IPPROTO_ICMPV6:
		return TransportProtocol::ICMP6;
	case IPPROTO_IGMP:
		return TransportProtocol::IGMP;
	default:
		return TransportProtocol::UNKNOWN;
	}
}

bool is_ipv6_extension(uint8_t number) {
	return number == IPPROTO_HOPOPTS || number == IPPROTO_ROUTING || number == IPPROTO_DSTOPTS ||
		   number == IPPROTO_FRAGMENT;
}
} // namespace

void IP_class::parse_transport(const Segment &segment) {
	protocol = to_transport_protocol(segment.protocol);

	if (segment.later_fragment) {
		payload_len = static_cast<uint32_t>(segment.length);
		return;
	}

	switch (protocol) {
	case TransportProtocol::TCP:
		handle_tcp(segment);
		break;
	case TransportProtocol::UDP:
		handle_udp(segment);
		break;
	case TransportProtocol::ICMP:
		set_payload(segment, sizeof(icmphdr));
		break;
	case TransportProtocol::ICMP6:
		set_payload(segment, sizeof(icmp6_hdr));
		break;
	default:
		break;
	}
}

void IP_class::handle_tcp(const Segment &segment) {
	const auto header = read_header<tcphdr>(segment.captured);
	if (!header) {
		return;
	}
	src_port = ntohs(header->source);
	dest_port = ntohs(header->dest);
	set_payload(segment, std::max(static_cast<std::size_t>(header->doff) * 4U, sizeof(tcphdr)));
}

void IP_class::handle_udp(Segment segment) {
	const auto header = read_header<udphdr>(segment.captured);
	if (!header) {
		return;
	}
	src_port = ntohs(header->source);
	dest_port = ntohs(header->dest);

	segment.length = std::min<std::size_t>(segment.length, ntohs(header->len));
	set_payload(segment, sizeof(udphdr));
}

void IP_class::set_payload(const Segment &segment, std::size_t header_len) {
	if (header_len > segment.length) {
		return;
	}
	payload_len = static_cast<uint32_t>(segment.length - header_len);
	payload = limit(skip(segment.captured, header_len), payload_len);
}

IPv4::IPv4(std::span<const uint8_t> data, std::size_t wire_len) {
	const auto header = read_header<ip>(data);
	if (!header || header->ip_v != IPVERSION) {
		return;
	}
	const std::size_t header_len = static_cast<std::size_t>(header->ip_hl) * 4U;
	const std::size_t total_len =
		header->ip_len == 0 ? wire_len : std::min<std::size_t>(ntohs(header->ip_len), wire_len);
	if (header_len < sizeof(ip) || header_len > total_len) {
		return;
	}
	valid = true;
	src = to_text(AF_INET, header->ip_src);
	dst = to_text(AF_INET, header->ip_dst);

	parse_transport({
		.protocol = header->ip_p,
		.later_fragment = (ntohs(header->ip_off) & IP_OFFMASK) != 0,
		.length = total_len - header_len,
		.captured = skip(limit(data, total_len), header_len),
	});
}

IPv6::IPv6(std::span<const uint8_t> data, std::size_t wire_len) {
	const auto header = read_header<ip6_hdr>(data);
	if (!header || ip_version(header->ip6_vfc) != IP_VERSION_6) {
		return;
	}
	valid = true;
	src = to_text(AF_INET6, header->ip6_src);
	dst = to_text(AF_INET6, header->ip6_dst);

	const std::size_t rest = wire_len - sizeof(ip6_hdr);
	const std::size_t length = header->ip6_plen == 0 ? rest : std::min<std::size_t>(ntohs(header->ip6_plen), rest);
	Segment segment{
		.protocol = header->ip6_nxt,
		.later_fragment = false,
		.length = length,
		.captured = limit(skip(data, sizeof(ip6_hdr)), length),
	};

	while (is_ipv6_extension(segment.protocol) && !segment.later_fragment) {
		const auto extension = read_header<ip6_ext>(segment.captured);
		if (!extension) {
			return;
		}
		std::size_t extension_len = (static_cast<std::size_t>(extension->ip6e_len) + 1U) * IPV6_EXTENSION_UNIT;
		if (segment.protocol == IPPROTO_FRAGMENT) {
			const auto fragment = read_header<ip6_frag>(segment.captured);
			if (!fragment) {
				return;
			}
			extension_len = sizeof(ip6_frag);
			segment.later_fragment = (fragment->ip6f_offlg & IP6F_OFF_MASK) != 0;
		}
		if (extension_len > segment.length) {
			return;
		}
		segment.protocol = extension->ip6e_nxt;
		segment.length -= extension_len;
		segment.captured = skip(segment.captured, extension_len);
	}
	parse_transport(segment);
}
