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
	/* seconds since 1970, on the clock of the capture */
	double timestamp;
	double bytes_per_sec;
	/* what the graph shows, the exports hold the measured value */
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
	// packets that arrived faster than they were read, unknown for a pcap file
	std::optional<uint64_t> dropped;
	// bandwidth
	std::vector<BandwidthPoint> bandwidth_history;
	double bandwidth = 0;
	double max_bandwidth = 0;
};

/**
 * @brief Thread-safe statistics engine.
 *
 * Responsible for:
 *  - Aggregating packet statistics
 *  - Maintaining protocol distributions
 *  - Tracking IP traffic
 *  - Calculating bandwidth
 *  - Providing snapshot for UI rendering
 *
 * All write operations are protected by mutex.
 */
class Stats {
  private:
	std::mutex mtx;

	/* live captures are sampled by the clock, capture files by the timestamps of their packets */
	uint64_t last_b = 0;
	std::chrono::steady_clock::time_point last_tick;
	struct Arrival {
		double time;
		uint32_t bytes;
	};
	std::vector<Arrival> arrivals;
	void record_bandwidth(BandwidthPoint measured);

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
	/* for capture files only, add_packet() assigns its bytes to the arrival that was added last */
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

/* throws if a file cannot be written, and neither changes it nor leaves a new one behind */
void check_export_path(const std::string &filename);

#endif // PROTOCOLSTATS_HPP
