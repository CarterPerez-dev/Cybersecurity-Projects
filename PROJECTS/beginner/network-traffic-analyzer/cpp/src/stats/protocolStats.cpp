#include "../../include/stats/protocolStats.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <cmath>
#include <filesystem>
#include <format>
#include <fstream>
#include <iomanip>
#include <iterator>
#include <stdexcept>
#include <system_error>

namespace {
constexpr double SAMPLE_INTERVAL = 1.0;

/* as text 10.0.0.10 comes before 10.0.0.9, so addresses are compared by their bytes, IPv4 before IPv6 */
using AddressKey = std::pair<bool, std::array<uint8_t, sizeof(in6_addr)>>;

AddressKey address_key(const std::string &address) {
	const bool is_ipv6 = address.find(':') != std::string::npos;
	AddressKey key{is_ipv6, {}};
	inet_pton(is_ipv6 ? AF_INET6 : AF_INET, address.c_str(), key.second.data());
	return key;
}

[[noreturn]] void fail_export(const std::string &filename) {
	throw std::runtime_error("Couldn't write " + filename + ": " + std::generic_category().message(errno));
}

std::ofstream open_export(const std::string &filename, std::ios::openmode mode = std::ios::trunc) {
	std::ofstream file(filename, mode);
	if (!file) {
		fail_export(filename);
	}
	file << std::fixed << std::setprecision(3);
	return file;
}

void close_export(std::ofstream &file, const std::string &filename) {
	file.close();
	if (!file) {
		fail_export(filename);
	}
}
} // namespace

void check_export_path(const std::string &filename) {
	namespace fs = std::filesystem;
	std::error_code error;

	/* opening a named pipe waits for its reader, who takes the closing for the end of the results */
	if (fs::is_fifo(filename, error)) {
		return;
	}
	const bool is_new = !fs::exists(filename, error);
	open_export(filename, std::ios::app).close();
	if (is_new) {
		fs::remove(fs::canonical(filename, error), error);
	}
}

Stats::Stats() : last_tick(std::chrono::steady_clock::now()) {}
/**
 * @brief Aggregates a newly captured packet.
 *
 * Updates:
 *  - Total packet/byte counters
 *  - Transport protocol stats
 *  - Application protocol stats
 *  - IP-level statistics
 *  - Communication pairs
 *
 * Must be called only from capture thread.
 * Protected by mutex.
 */
void Stats::add_packet(const Packet &packet) {
	std::lock_guard<std::mutex> lock(mtx);

	++snapshot.total_p;
	snapshot.total_b += packet.total_len;
	if (!arrivals.empty()) {
		arrivals.back().bytes = packet.total_len;
	}

	auto &t = transport_map[packet.transport_protocol];
	t.packets++;
	t.bytes += packet.total_len;

	auto &a = application_map[packet.application_protocol];
	a.packets++;
	a.bytes += packet.payload_len;

	ip_map[packet.src].packets_sent++;
	ip_map[packet.src].bytes_sent += packet.total_len;

	ip_map[packet.dst].packets_received++;
	ip_map[packet.dst].bytes_received += packet.total_len;

	auto key = std::make_pair(packet.src, packet.dst);
	pairs[key].packets++;
	pairs[key].bytes += packet.total_len;
}

void Stats::add_skipped() {
	std::lock_guard<std::mutex> lock(mtx);
	++snapshot.skipped;
}

void Stats::set_dropped(uint64_t packets) {
	std::lock_guard<std::mutex> lock(mtx);
	snapshot.dropped = packets;
}

double Stats::percent_of_total(uint64_t bytes) const {
	return snapshot.total_b == 0 ? 0.0 : static_cast<double>(bytes) * 100.0 / static_cast<double>(snapshot.total_b);
}

const char *transport_to_str(TransportProtocol p) {
	switch (p) {
	case TransportProtocol::TCP:
		return "TCP";
	case TransportProtocol::UDP:
		return "UDP";
	case TransportProtocol::ICMP:
		return "ICMP";
	case TransportProtocol::ICMP6:
		return "ICMP6";
	case TransportProtocol::IGMP:
		return "IGMP";
	default:
		return "UNKNOWN";
	}
}

const char *app_to_str(ApplicationProtocol p) {
	switch (p) {
	case ApplicationProtocol::HTTP:
		return "HTTP";
	case ApplicationProtocol::HTTPS:
		return "HTTPS";
	case ApplicationProtocol::DNS:
		return "DNS";
	case ApplicationProtocol::FTP:
		return "FTP";
	case ApplicationProtocol::SSH:
		return "SSH";
	case ApplicationProtocol::SMTP:
		return "SMTP";
	case ApplicationProtocol::QUIC:
		return "QUIC";
	case ApplicationProtocol::NTP:
		return "NTP";
	default:
		return "UNKNOWN";
	}
}

/**
 * @brief Rebuilds transport protocol snapshot table.
 *
 * Sorts protocols by packet count (descending).
 * Calculates percentage relative to total traffic.
 *
 * Called periodically by UI update thread.
 */

void Stats::update_transport_stats() {
	std::lock_guard<std::mutex> lock(mtx);
	snapshot.transport_rows.clear();
	snapshot.transport_rows.push_back({"Proto", "Packets", "Bytes (MB)", "%"});

	std::vector<std::pair<TransportProtocol, protocolStats>> tps(transport_map.begin(), transport_map.end());
	std::sort(tps.begin(), tps.end(), [](const auto &a, const auto &b) { return a.second.packets > b.second.packets; });

	for (const auto &[proto, stats] : tps) {
		snapshot.transport_rows.push_back({transport_to_str(proto), std::to_string(stats.packets),
										   std::format("{:.2f}", static_cast<double>(stats.bytes) / BYTES_PER_MB),
										   std::format("{:.2f}", percent_of_total(stats.bytes))});
	}
}

/**
 * @brief Rebuilds application protocol snapshot.
 *
 * Sorted by packet count.
 * Percent calculated relative to total bytes.
 */
void Stats::update_application_stats() {
	std::lock_guard<std::mutex> lock(mtx);
	std::vector<std::pair<ApplicationProtocol, protocolStats>> apps(application_map.begin(), application_map.end());

	std::sort(apps.begin(), apps.end(),
			  [](const auto &a, const auto &b) { return a.second.packets > b.second.packets; });

	snapshot.app_rows.clear();
	snapshot.app_rows.push_back({"Proto", "Packets", "Bytes (MB)", "%"});

	for (const auto &[proto, s] : apps) {
		snapshot.app_rows.push_back({app_to_str(proto), std::to_string(s.packets),
									 std::format("{:.2f}", static_cast<double>(s.bytes) / BYTES_PER_MB),
									 std::format("{:.2f}", percent_of_total(s.bytes))});
	}
}

/**
 * @brief Generates snapshot for top IP addresses.
 *
 * @param limit Maximum number of IPs to display.
 *
 * Sorted by --sort and --order. Hosts with equal traffic are in the order of their addresses,
 * otherwise they would change places from one refresh to the next.
 */
void Stats::update_ip_stats(size_t limit) {
	std::lock_guard<std::mutex> lock(mtx);
	snapshot.rows.clear();

	snapshot.rows.push_back({"IP Address", "Packets TX", "Packets RX", "Bytes"});
	std::vector<std::pair<std::string, IPStats>> ips(ip_map.begin(), ip_map.end());

	const auto comes_first = [this](const auto &a, const auto &b) {
		const auto &low = sort_order == SortOrder::Ascending ? a : b;
		const auto &high = sort_order == SortOrder::Ascending ? b : a;
		if (sort_field == SortField::Address) {
			return address_key(low.first) < address_key(high.first);
		}
		const bool by_packets = sort_field == SortField::Packets;
		const uint64_t low_traffic = by_packets ? low.second.packets() : low.second.bytes();
		const uint64_t high_traffic = by_packets ? high.second.packets() : high.second.bytes();
		return low_traffic == high_traffic ? address_key(a.first) < address_key(b.first) : low_traffic < high_traffic;
	};
	const auto end = std::next(ips.begin(), static_cast<std::ptrdiff_t>(std::min(limit, ips.size())));
	std::partial_sort(ips.begin(), end, ips.end(), comes_first);

	for (auto row = ips.begin(); row != end; ++row) {
		const auto &[ip, s] = *row;
		snapshot.rows.push_back({ip, "TX: " + std::to_string(s.packets_sent),
								 "RX: " + std::to_string(s.packets_received), std::to_string(s.bytes())});
	}
}

/**
 * @brief Builds snapshot of top communication pairs.
 *
 * @param limit Maximum number of pairs to include.
 *
 * Sorted by total bytes transferred.
 */

void Stats::update_pairs(size_t limit) {
	std::lock_guard<std::mutex> lock(mtx);
	std::vector<std::pair<std::pair<std::string, std::string>, protocolStats>> vec(pairs.begin(), pairs.end());
	std::sort(vec.begin(), vec.end(), [](const auto &a, const auto &b) { return a.second.bytes > b.second.bytes; });

	snapshot.pairs_rows.clear();
	snapshot.pairs_rows.push_back({"Source", "Destination", "bytes received", "%"});
	size_t count = 0;
	for (const auto &[pair, s] : vec) {

		if (count++ >= limit)
			break;
		snapshot.pairs_rows.push_back({
			pair.first,
			pair.second,
			std::to_string(s.bytes),
			std::format("{:.2f}", percent_of_total(s.bytes)),

		});
	}
}

void Stats::update_packets() {
	std::lock_guard lock(mtx);
	snapshot.packets_rows.clear();
	snapshot.packets_rows.push_back({"IPVersion", "Transport protocol", "Source", "Destination", "App protocol"});

	for (auto &packet : packets) {
		snapshot.packets_rows.push_back({
			packet.ip_version == IPVersion::v4 ? "IPv4" : "IPv6",
			transport_to_str(packet.transport_protocol),
			packet.src,
			packet.dst,
			app_to_str(packet.application_protocol),

		});
	}
}

/**
 * @brief Samples the bandwidth of a live capture (bytes/sec).
 *
 * Uses:
 *   - Bytes since the last sample
 *   - Time elapsed on the steady clock
 *
 * Called regularly by the UI update thread, takes a sample once a second.
 */
void Stats::update_bandwidth() {
	std::lock_guard<std::mutex> lock(mtx);
	using namespace std::chrono;

	const auto now = steady_clock::now();
	const double elapsed = duration<double>(now - last_tick).count();
	if (elapsed < SAMPLE_INTERVAL) {
		return;
	}
	const auto new_bytes = static_cast<double>(snapshot.total_b - last_b);
	last_b = snapshot.total_b;
	last_tick = now;
	record_bandwidth({
		.timestamp = duration<double>(system_clock::now().time_since_epoch()).count(),
		.bytes_per_sec = new_bytes / elapsed,
	});
}

void Stats::add_arrival(double time) {
	std::lock_guard<std::mutex> lock(mtx);
	arrivals.push_back({.time = time, .bytes = 0});
}

/**
 * @brief Samples the bandwidth of a capture file, called after its last packet.
 *
 * A file is read much faster than it was captured, so the clock says nothing here. The seconds
 * are counted from the earliest packet, which can be anywhere in the file: a merged file is not
 * always in the order of time. The silence between two packets becomes a single sample of zero,
 * however long it was: timestamps come from the file and can be years apart.
 */
void Stats::sample_arrivals() {
	std::lock_guard<std::mutex> lock(mtx);
	if (arrivals.empty()) {
		return;
	}
	std::vector<Arrival> sorted = std::exchange(arrivals, {});
	std::ranges::sort(sorted, {}, &Arrival::time);

	double interval_end = sorted.front().time + SAMPLE_INTERVAL;
	double interval_bytes = 0.0;
	for (const Arrival &arrival : sorted) {
		if (arrival.time >= interval_end) {
			record_bandwidth({.timestamp = interval_end, .bytes_per_sec = interval_bytes / SAMPLE_INTERVAL});
			interval_bytes = 0.0;

			const double silence = std::floor((arrival.time - interval_end) / SAMPLE_INTERVAL) * SAMPLE_INTERVAL;
			if (silence > 0.0) {
				interval_end += silence;
				record_bandwidth({.timestamp = interval_end, .bytes_per_sec = 0.0});
			}
			interval_end += SAMPLE_INTERVAL;
		}
		interval_bytes += arrival.bytes;
	}
	record_bandwidth({.timestamp = interval_end, .bytes_per_sec = interval_bytes / SAMPLE_INTERVAL});

	/* the file ends inside the last second, so that one only says how much traffic there was at least. This can
	   be the maximum, but it must not look like a drop */
	auto &history = snapshot.bandwidth_history;
	if (history.size() > 1) {
		const BandwidthPoint &last_whole_second = history[history.size() - 2];
		snapshot.bandwidth = last_whole_second.bytes_per_sec;
		history.back().smoothed = std::max(history.back().smoothed, last_whole_second.smoothed);
	}
}

/* exponential smoothing reduces the noise in the graph, the first sample has no past to be averaged with */
void Stats::record_bandwidth(BandwidthPoint measured) {
	snapshot.bandwidth = measured.bytes_per_sec;
	snapshot.max_bandwidth = std::max(snapshot.max_bandwidth, snapshot.bandwidth);

	const double alpha = 0.2;
	auto &history = snapshot.bandwidth_history;
	const double past = history.empty() ? measured.bytes_per_sec : history.back().smoothed;
	measured.smoothed = alpha * measured.bytes_per_sec + (1.0 - alpha) * past;
	history.push_back(measured);
}

/**
 * @brief Exports current statistics to CSV file.
 *
 * Includes:
 *  - Summary
 *  - Transport protocols
 *  - Application protocols
 *  - IP statistics
 *  - Bandwidth history
 */

void Stats::export_csv(const std::string &filename) {
	std::lock_guard<std::mutex> lock(mtx);
	std::ofstream file = open_export(filename);

	file << "summary\n";
	file << "total_packets,total_bytes,bandwidth,skipped_packets,dropped_packets\n";
	file << snapshot.total_p << "," << snapshot.total_b << "," << snapshot.bandwidth << "," << snapshot.skipped << ","
		 << (snapshot.dropped ? std::to_string(*snapshot.dropped) : "") << "\n\n";

	// ===== Transport protocols =====
	file << "transport_protocols\n";
	file << "protocol,packets,bytes,percent\n";

	for (const auto &[proto, s] : transport_map) {
		file << transport_to_str(proto) << "," << s.packets << "," << s.bytes << "," << percent_of_total(s.bytes)
			 << "\n";
	}
	file << "\n";

	// ===== Application protocols =====
	file << "application_protocols\n";
	file << "protocol,packets,payload_bytes\n";

	for (const auto &[proto, s] : application_map) {
		file << app_to_str(proto) << "," << s.packets << "," << s.bytes << "\n";
	}
	file << "\n";

	// ===== IP stats =====
	file << "ip_stats\n";
	file << "ip,packets_sent,packets_received,bytes_sent,bytes_received\n";

	for (const auto &[ip, s] : ip_map) {
		file << ip << "," << s.packets_sent << "," << s.packets_received << "," << s.bytes_sent << ","
			 << s.bytes_received << "\n";
	}
	file << "\n";

	// ===== Bandwidth =====
	file << "bandwidth_history\n";
	file << "time,bandwidth\n";

	for (const auto &p : snapshot.bandwidth_history) {
		file << p.timestamp << "," << p.bytes_per_sec << "\n";
	}

	close_export(file, filename);
}
/**
 * @brief Exports statistics to JSON format.
 *
 * Designed for:
 *  - External processing
 *  - Visualization tools
 *  - Data pipelines
 */
void Stats::export_json(const std::string &filename) {
	std::lock_guard<std::mutex> lock(mtx);
	std::ofstream file = open_export(filename);

	file << "{\n";

	// ===== Summary =====
	file << "  \"summary\": {\n";
	file << "    \"total_packets\": " << snapshot.total_p << ",\n";
	file << "    \"total_bytes\": " << snapshot.total_b << ",\n";
	file << "    \"skipped_packets\": " << snapshot.skipped << ",\n";
	if (snapshot.dropped) {
		file << "    \"dropped_packets\": " << *snapshot.dropped << ",\n";
	}
	file << "    \"bandwidth\": " << snapshot.bandwidth << "\n";
	file << "  },\n";

	// ===== Transport =====
	file << "  \"transport\": [\n";
	bool first = true;
	for (const auto &[proto, s] : transport_map) {
		if (!first)
			file << ",\n";
		first = false;

		file << "    {\n";
		file << "      \"protocol\": \"" << transport_to_str(proto) << "\",\n";
		file << "      \"packets\": " << s.packets << ",\n";
		file << "      \"bytes\": " << s.bytes << ",\n";
		file << "      \"percent\": " << percent_of_total(s.bytes) << "\n";
		file << "    }";
	}
	file << "\n  ],\n";

	// ===== Application =====
	file << "  \"application\": [\n";
	first = true;
	for (const auto &[proto, s] : application_map) {
		if (!first)
			file << ",\n";
		first = false;

		file << "    {\n";
		file << "      \"protocol\": \"" << app_to_str(proto) << "\",\n";
		file << "      \"packets\": " << s.packets << ",\n";
		file << "      \"payload_bytes\": " << s.bytes << "\n";
		file << "    }";
	}
	file << "\n  ],\n";

	// ===== IP stats =====
	file << "  \"top_ips\": [\n";
	first = true;
	for (const auto &[ip, s] : ip_map) {
		if (!first)
			file << ",\n";
		first = false;

		file << "    {\n";
		file << "      \"ip\": \"" << ip << "\",\n";
		file << "      \"packets_sent\": " << s.packets_sent << ",\n";
		file << "      \"packets_received\": " << s.packets_received << ",\n";
		file << "      \"bytes_sent\": " << s.bytes_sent << ",\n";
		file << "      \"bytes_received\": " << s.bytes_received << "\n";
		file << "    }";
	}
	file << "\n  ],\n";

	file << "  \"communication_pairs\": [\n";
	first = true;

	for (const auto &[pair, s] : pairs) {
		if (!first)
			file << ",\n";
		first = false;

		file << "    {\n";
		file << "      \"src\": \"" << pair.first << "\",\n";
		file << "      \"dst\": \"" << pair.second << "\",\n";
		file << "      \"packets\": " << s.packets << ",\n";
		file << "      \"bytes\": " << s.bytes << "\n";
		file << "    }";
	}
	file << "\n  ],\n";

	// ===== Bandwidth =====
	file << "  \"bandwidth_history\": [\n";
	first = true;
	for (const auto &p : snapshot.bandwidth_history) {
		if (!first)
			file << ",\n";
		first = false;

		file << "    {\n";
		file << "      \"time\": " << p.timestamp << ",\n";
		file << "      \"bytes_per_second\": " << p.bytes_per_sec << "\n";
		file << "    }";
	}
	file << "\n  ]\n";

	file << "}\n";
	close_export(file, filename);
}
