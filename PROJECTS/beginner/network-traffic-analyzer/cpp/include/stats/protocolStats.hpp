/*
protocolStats.hpp

Declares Stats, which counts packets and prepares the tables for the screen

In a live capture, one thread adds packets while another one rebuilds the
tables and takes a copy with get_snapshot(). A mutex keeps them apart, but not
in set_packets_limit() and set_ip_order(), so call those two before the
capture starts. finish_bandwidth() is only for live captures, after the last
packet. add_arrival() is only for pcap files. It comes before the add_packet()
of the same frame, and sample_arrivals() after the last one.

Key exports:
  Stats - Counters per protocol, host and pair, the bandwidth and the exports
  StatsSnapshot - Copy of the totals, the table rows and the bandwidth
  SortField, SortOrder - How the top IP addresses are sorted
  check_export_path() - Throws if a file cannot be written, and changes nothing

Connects to:
  packet.hpp - Packet and the protocol enums
  pcapCapture.cpp - adds packets and counts skipped and dropped ones
  main.cpp, view.cpp - take the snapshots and draw them
*/

#ifndef PROTOCOLSTATS_HPP
#define PROTOCOLSTATS_HPP

#include "../packet/packet.hpp"
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

constexpr double BYTES_PER_KB = 1024.0;
constexpr double BYTES_PER_MB = BYTES_PER_KB * 1024.0;

enum class SortField { Bytes, Packets, Address };
enum class SortOrder { Ascending, Descending };

struct protocolStats {
	uint64_t packets = 0;
	uint64_t bytes = 0;
};

struct IPStats {
	uint64_t bytes_sent = 0;
	uint64_t bytes_received = 0;

	uint64_t packets_sent = 0;
	uint64_t packets_received = 0;

	uint64_t bytes() const { return bytes_sent + bytes_received; }
	uint64_t packets() const { return packets_sent + packets_received; }
};

struct BandwidthPoint {
	double timestamp;
	double bytes_per_sec;
	double smoothed = 0.0;
};

struct StatsSnapshot {
	std::vector<std::vector<std::string>> transport_rows;
	std::vector<std::vector<std::string>> app_rows;
	std::vector<std::vector<std::string>> rows;
	std::vector<std::vector<std::string>> pairs_rows;
	std::vector<std::vector<std::string>> packets_rows;

	uint64_t total_p = 0, total_b = 0;
	uint64_t skipped = 0;
	std::optional<uint64_t> dropped;
	std::vector<BandwidthPoint> bandwidth_history;
	double bandwidth = 0;
	double max_bandwidth = 0;
};

class Stats {
  private:
	std::mutex mtx;

	uint64_t last_b = 0;
	std::chrono::steady_clock::time_point last_tick;
	struct Arrival {
		double time;
		uint32_t bytes;
	};
	std::vector<Arrival> arrivals;
	void record_bandwidth(BandwidthPoint measured);
	void record_last_second(BandwidthPoint measured);

	double percent_of_total(uint64_t bytes) const;

	std::unordered_map<TransportProtocol, protocolStats> transport_map;
	std::unordered_map<ApplicationProtocol, protocolStats> application_map;
	std::unordered_map<std::string, IPStats> ip_map;

	std::map<std::pair<std::string, std::string>, protocolStats> pairs;

	std::deque<Packet> packets;
	int limit_packets = 10;

	SortField sort_field = SortField::Bytes;
	SortOrder sort_order = SortOrder::Descending;

	StatsSnapshot snapshot;

  public:
	void push(const Packet &p) {
		std::lock_guard<std::mutex> lock(mtx);
		packets.push_front(p);
		if (packets.size() > static_cast<std::size_t>(limit_packets)) {
			packets.pop_back();
		}
	}

	StatsSnapshot get_snapshot() {
		std::lock_guard<std::mutex> lock(mtx);
		return snapshot;
	}
	void update_bandwidth();
	void finish_bandwidth();
	void add_arrival(double time);
	void sample_arrivals();

	void set_packets_limit(int limit) { limit_packets = limit; }
	void set_ip_order(SortField field, SortOrder order) {
		sort_field = field;
		sort_order = order;
	}

	void add_packet(const Packet &packet);
	void add_skipped();
	void set_dropped(uint64_t packets);

	void update_transport_stats();
	void update_application_stats();
	void update_ip_stats(size_t limit);
	void update_pairs(size_t limit = 10);
	void update_packets();

	void export_csv(const std::string &filename);
	void export_json(const std::string &filename);

	Stats();
};

void check_export_path(const std::string &filename);

#endif
