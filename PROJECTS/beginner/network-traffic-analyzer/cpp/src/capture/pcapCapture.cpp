#include "../../include/capture/pcapCapture.hpp"
#include "../../include/stats/protocolStats.hpp"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <netinet/in.h>
#include <netinet/ip6.h>
#include <span>
#include <stdexcept>
#include <sys/socket.h>

namespace {
constexpr const char *LOOPBACK = "lo";
constexpr std::size_t VLAN_TAG_LEN = 4;

bool is_vlan_tag(uint16_t ether_type) {
	return ether_type == ETH_P_8021Q || ether_type == ETH_P_8021AD || ether_type == ETH_P_QINQ1;
}

uint16_t read_u16(const u_char *data) {
	uint16_t value = 0;
	std::memcpy(&value, data, sizeof(value));
	return ntohs(value);
}

double to_seconds(const timeval &time) {
	return static_cast<double>(time.tv_sec) + static_cast<double>(time.tv_usec) / 1e6;
}
} // namespace

/* get a list of all available network interfaces */
void PcapCapture::initialize() {
	pcap_if_t *found = nullptr;
	if (pcap_findalldevs(&found, errbuf) == PCAP_ERROR) {
		throw std::runtime_error(std::string("Couldn't list network interfaces: ") + errbuf);
	}
	interfaces.reset(found);
}

/* libpcap lists the interface that is most likely to see traffic first */
std::string PcapCapture::default_interface() const {
	if (interfaces == nullptr) {
		throw std::runtime_error("No network interface found, choose one with -i");
	}
	return interfaces->name;
}

void PcapCapture::datalink_type(int type) {
	switch (type) {

	case DLT_EN10MB: {
		offset = 14;
		get_ether_type = [](const u_char *p) { return read_u16(p + 12); };
		break;
	}

	case DLT_LINUX_SLL: {
		offset = 16;
		get_ether_type = [](const u_char *p) { return read_u16(p + 14); };
		break;
	}

	case DLT_LINUX_SLL2: {
		offset = 20;
		get_ether_type = [](const u_char *p) { return read_u16(p); };
		break;
	}

	/* tunnel interfaces such as tun0 and wg0 have no link layer, the packet starts with its IP version */
	case DLT_RAW: {
		offset = 0;
		get_ether_type = [](const u_char *p) {
			const bool is_ipv6 = (p[0] & IPV6_VERSION_MASK) == IPV6_VERSION;
			return static_cast<uint16_t>(is_ipv6 ? ETHERTYPE_IPV6 : ETHERTYPE_IP);
		};
		break;
	}
	default: {
		const char *name = pcap_datalink_val_to_name(type);
		throw std::runtime_error("Unsupported link type " +
								 (name == nullptr ? std::to_string(type) : std::string(name)));
	}
	}
}

void PcapCapture::apply_filter(bpf_u_int32 netmask) {
	if (filter_exp.empty()) {
		return;
	}

	/* compile the filter expression */
	bpf_program program{};
	if (pcap_compile(handle.get(), &program, filter_exp.c_str(), 0, netmask) == PCAP_ERROR) {
		throw std::runtime_error("Couldn't parse filter " + filter_exp + ": " + pcap_geterr(handle.get()));
	}

	/* apply the compiled filter */
	const int result = pcap_setfilter(handle.get(), &program);
	pcap_freecode(&program);
	if (result == PCAP_ERROR) {
		throw std::runtime_error("Couldn't install filter " + filter_exp + ": " + pcap_geterr(handle.get()));
	}
}

/**
 * Start live packet capture.
 *
 * Steps:
 *  1. Resolve network mask
 *  2. Open device in promiscuous mode
 *  3. Compile and apply BPF filter (if provided)
 *  4. Start pcap_loop in a separate thread
 */
void PcapCapture::start() {
	/* only filters for IPv4 broadcasts use the netmask, and not every interface has one */
	bpf_u_int32 net = 0;
	bpf_u_int32 mask = 0;
	if (pcap_lookupnet(interface.c_str(), &net, &mask, errbuf) == PCAP_ERROR) {
		mask = PCAP_NETMASK_UNKNOWN;
	}

	/* open capture device */
	handle.reset(pcap_open_live(interface.c_str(), SNAP_LEN, 1, BUFFER_TIMEOUT_MS, errbuf));
	if (handle == nullptr) {
		throw std::runtime_error("Couldn't open device " + interface + ": " + errbuf);
	}

	/* a loopback packet leaves and arrives on the same interface, and the kernel offers both copies. libpcap
	   skips the first, but without this option every packet that finds the buffer full is dropped twice */
	if (interface == LOOPBACK) {
		const int enabled = 1;
		setsockopt(pcap_fileno(handle.get()), SOL_PACKET, PACKET_IGNORE_OUTGOING, &enabled, sizeof(enabled));
	}

	datalink_type(pcap_datalink(handle.get()));
	apply_filter(mask);
	update_dropped();

	/* start a separate thread */
	running = true;
	thread = std::thread([this]() { run_loop(); });
}

void PcapCapture::run_loop() {
	if (pcap_loop(handle.get(), num_packets, &PcapCapture::callback, reinterpret_cast<u_char *>(this)) == PCAP_ERROR) {
		error = pcap_geterr(handle.get());
	}
	if (!offline) {
		update_dropped();
	}
	running = false;
}

/**
 * Get the number of packets that found the capture buffer full.
 *
 * libpcap handles are not thread-safe, so only the capture thread may ask while it is running.
 */
void PcapCapture::update_dropped() {
	pcap_stat counters{};
	if (pcap_stats(handle.get(), &counters) == 0) {
		stats->set_dropped(counters.ps_drop);
	}
}

PcapCapture::~PcapCapture() { stop(); }
void PcapCapture::stop() {
	running = false;
	if (thread.joinable()) {
		pcap_breakloop(handle.get());
		thread.join();
	}
}

/* print all available interfaces */
void PcapCapture::print_interfaces() {
	int i = 0;
	for (const pcap_if_t *dev = interfaces.get(); dev != nullptr; dev = dev->next) {
		printf("%d. %s  ", ++i, dev->name);
		if (dev->description != nullptr) {
			printf("(%s)\n", dev->description);
		} else {
			printf("\n");
		}
	}
}
/**
 * @brief Static wrapper required by libpcap C API.
 *
 * Since libpcap expects a C-style function pointer,
 * we forward the call to the current class instance.
 *
 * @param user   Pointer to PcapCapture instance
 * @param header Packet metadata
 * @param packet Raw packet bytes
 */
void PcapCapture::callback(u_char *user, const struct pcap_pkthdr *header, const u_char *packet) {
	auto *const self = reinterpret_cast<PcapCapture *>(user);
	if (!self->isRunning()) {
		return;
	}
	self->got_packet(header, packet);
}

/**
 * @brief Parses a single captured packet.
 *
 * Responsibilities:
 *  - Parse Ethernet header
 *  - Detect IP version (IPv4 / IPv6)
 *  - Extract transport & application protocols
 *  - Construct Packet abstraction
 *  - Forward packet to Stats engine
 *
 * Only IPv4 and IPv6 are currently processed, with or without VLAN tags in front.
 * Other Ethernet types and packets without a readable IP header are counted as skipped.
 */
void PcapCapture::got_packet(const struct pcap_pkthdr *header, const u_char *packet) {
	if (offline) {
		stats->add_arrival(to_seconds(header->ts));
	} else if (header->ts.tv_sec != last_dropped_update) {
		last_dropped_update = header->ts.tv_sec;
		update_dropped();
	}

	/* get_ether_type() may read the whole link layer header, and the first byte behind it for DLT_RAW */
	const std::span<const uint8_t> frame(packet, header->caplen);
	if (frame.size() <= offset) {
		stats->add_skipped();
		return;
	}

	uint16_t ether_type = get_ether_type(packet);
	std::size_t link_len = offset;
	while (is_vlan_tag(ether_type) && frame.size() > link_len + VLAN_TAG_LEN) {
		ether_type = read_u16(packet + link_len + 2);
		link_len += VLAN_TAG_LEN;
	}

	const std::span<const uint8_t> captured = frame.subspan(link_len);
	const std::size_t wire_len = std::max(header->len, header->caplen) - link_len;
	if (ether_type == ETHERTYPE_IP) {
		record(IPv4(captured, wire_len), v4, header->len);
	} else if (ether_type == ETHERTYPE_IPV6) {
		record(IPv6(captured, wire_len), v6, header->len);
	} else {
		stats->add_skipped();
	}
}

void PcapCapture::record(const IP_class &ip, IPVersion version, uint32_t total_len) {
	if (!ip.is_valid()) {
		stats->add_skipped();
		return;
	}
	const Packet packetView(version, ip.get_protocol(), ip.get_source(), ip.get_dest(), ip.get_src_port(),
							ip.get_dest_port(), total_len, ip.get_payload_len(), ip.get_payload());
	stats->add_packet(packetView);
	stats->push(packetView);
}

void PcapCapture::set_capabilities(const std::string &interface, int num_packets, const std::string &filter_exp,
								   const int packets_limit, Stats *stats) {
	this->interface = interface;
	this->num_packets = num_packets;
	this->filter_exp = filter_exp;
	this->stats = stats;
	this->stats->set_packets_limit(packets_limit);
}
/**
 * @brief Processes packets from an offline .pcap file.
 *
 * Differences from live mode:
 *  - Runs synchronously
 *  - No additional thread is created
 *  - Blocks until entire file is processed
 *  - Bandwidth follows the timestamps in the file
 *
 * A file that ends in the middle of a packet keeps the packets before it, get_error() has the reason.
 *
 * Used for post-capture analysis and exporting results.
 */
void PcapCapture::start_offline(const std::string &fpath) {
	handle.reset(pcap_open_offline(fpath.c_str(), errbuf));
	if (handle == nullptr) {
		throw std::runtime_error("Couldn't open file " + fpath + ": " + errbuf);
	}
	datalink_type(pcap_datalink(handle.get()));
	apply_filter(PCAP_NETMASK_UNKNOWN);

	offline = true;
	running = true;
	run_loop();
	stats->sample_arrivals();
}
