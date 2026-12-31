/*
packet.cpp

Names the application protocol of a packet

A TCP payload that starts with GET, POST, HEAD, PUT or HTTP is HTTP on any
port, and one that starts like a TLS handshake is HTTPS on any port but 53.
What the payload does not show is taken from the port numbers, mostly from
the lower one, because that is usually the well-known port of the server.

Connects to:
  packet.hpp - the constructor of Packet calls get_application_protocol()
*/

#include "../../include/packet/packet.hpp"
#include <cstring>

ApplicationProtocol Packet::get_application_protocol(std::span<const uint8_t> payload) const {
	if (payload.size() >= 4) {
		if (transport_protocol == TransportProtocol::TCP) {
			if (memcmp(payload.data(), "GET ", 4) == 0 || memcmp(payload.data(), "POST", 4) == 0 ||
				memcmp(payload.data(), "HEAD", 4) == 0 || memcmp(payload.data(), "PUT ", 4) == 0 ||
				memcmp(payload.data(), "HTTP", 4) == 0) {
				return ApplicationProtocol::HTTP;
			}
		}

		if ((src_port == 53 || dst_port == 53) && payload_len >= 12) {
			return ApplicationProtocol::DNS;
		}

		if (transport_protocol == TransportProtocol::TCP) {
			if (payload[0] == 0x16 && payload[1] == 0x03) {
				return ApplicationProtocol::HTTPS;
			}
		}
	}

	const uint16_t port = (src_port < dst_port) ? src_port : dst_port;

	if (transport_protocol == TransportProtocol::TCP) {
		switch (port) {
		case 21:
			return ApplicationProtocol::FTP;
		case 22:
			return ApplicationProtocol::SSH;
		case 25:
			return ApplicationProtocol::SMTP;
		case 53:
			return ApplicationProtocol::DNS;
		case 80:
			return ApplicationProtocol::HTTP;
		case 443:
			return ApplicationProtocol::HTTPS;
		default:
			return ApplicationProtocol::UNKNOWN;
		}
	}

	if (transport_protocol == TransportProtocol::UDP) {
		switch (port) {
		case 53:
			return ApplicationProtocol::DNS;
		case 443:
			return ApplicationProtocol::QUIC;
		case 123:
			return ApplicationProtocol::NTP;
		default:
			return ApplicationProtocol::UNKNOWN;
		}
	}

	return ApplicationProtocol::UNKNOWN;
}
