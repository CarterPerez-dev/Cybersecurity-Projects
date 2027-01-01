/*
©AngelaMos | 2026
frames.hpp

Builders for the captures that the tests analyze

Builds frames byte by byte, from 10.0.0.1 to 10.0.0.2 or from 2001:db8::1 to 2001:db8::2, and writes
them to pcap files.

Key exports:
  ethernet(), sll(), sll2(), vlan() - Put a link-layer header or a VLAN tag in front
  ipv4(), ipv6(), between() - IP packets, between() changes the IPv4 hosts
  tcp(), udp() - Segments from port 50000 to a port of choice
  write_pcap() - Writes Frames with their time and their length on the wire

Connects to:
  test_analyzer.cpp - builds its captures with them
*/

#ifndef FRAMES_HPP
#define FRAMES_HPP

#include <cmath>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <pcap/pcap.h>
#include <stdexcept>
#include <string>
#include <vector>

using Bytes = std::vector<uint8_t>;

inline Bytes operator+(Bytes left, const Bytes &right) {
	left.insert(left.end(), right.begin(), right.end());
	return left;
}

inline Bytes be16(std::size_t value) { return {static_cast<uint8_t>(value >> 8U), static_cast<uint8_t>(value)}; }

inline Bytes ethernet(uint16_t ether_type, const Bytes &packet) {
	return Bytes{2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1} + be16(ether_type) + packet;
}

inline Bytes sll(uint16_t ether_type, const Bytes &packet) {
	return Bytes{0, 0, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0} + be16(ether_type) + packet;
}

inline Bytes sll2(uint16_t ether_type, const Bytes &packet) {
	return be16(ether_type) + Bytes{0, 0, 0, 0, 0, 2, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0} + packet;
}

inline Bytes vlan(uint16_t number, uint16_t ether_type, const Bytes &packet) {
	return be16(number) + be16(ether_type) + packet;
}

inline Bytes ipv4(uint8_t protocol, const Bytes &payload, uint16_t flags_and_offset = 0) {
	return Bytes{0x45, 0} + be16(20 + payload.size()) + Bytes{0, 1} + be16(flags_and_offset) +
		   Bytes{64, protocol, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2} + payload;
}

inline Bytes between(uint8_t source_host, uint8_t destination_host, Bytes ipv4_packet) {
	ipv4_packet.at(15) = source_host;
	ipv4_packet.at(19) = destination_host;
	return ipv4_packet;
}

inline Bytes ipv6_address(uint8_t host) { return {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, host}; }

inline Bytes ipv6(uint8_t next_header, const Bytes &payload) {
	return Bytes{0x60, 0, 0, 0} + be16(payload.size()) + Bytes{next_header, 64} + ipv6_address(1) + ipv6_address(2) +
		   payload;
}

inline Bytes tcp(uint16_t port, const Bytes &payload = {}) {
	return be16(50000) + be16(port) + Bytes{0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 0x20, 0, 0, 0, 0, 0} + payload;
}

inline Bytes udp(uint16_t port, const Bytes &payload = {}) {
	return be16(50000) + be16(port) + be16(8 + payload.size()) + Bytes{0, 0} + payload;
}

struct Frame {
	Bytes bytes;
	double seconds = 0.0;
	std::optional<uint32_t> wire_length = std::nullopt;
};

inline void write_pcap(const std::filesystem::path &path, const std::vector<Frame> &frames,
					   int link_type = DLT_EN10MB) {
	constexpr int snap_length = 262144;
	constexpr double capture_start = 1700000000.0;
	const std::unique_ptr<pcap_t, decltype(&pcap_close)> format(pcap_open_dead(link_type, snap_length), &pcap_close);
	const std::unique_ptr<pcap_dumper_t, decltype(&pcap_dump_close)> file(pcap_dump_open(format.get(), path.c_str()),
																		  &pcap_dump_close);
	if (file == nullptr) {
		throw std::runtime_error(pcap_geterr(format.get()));
	}
	for (const Frame &frame : frames) {
		const auto microseconds = std::llround((capture_start + frame.seconds) * 1e6);
		pcap_pkthdr header{};
		header.ts.tv_sec = static_cast<time_t>(microseconds / 1000000);
		header.ts.tv_usec = static_cast<suseconds_t>(microseconds % 1000000);
		header.caplen = static_cast<bpf_u_int32>(frame.bytes.size());
		header.len = frame.wire_length.value_or(header.caplen);
		pcap_dump(reinterpret_cast<u_char *>(file.get()), &header, frame.bytes.data());
	}
}

#endif
