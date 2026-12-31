/*
pcapCapture.hpp

Declares PcapCapture, which reads frames from an interface or a pcap file

Call set_capabilities() first. start() then captures in a thread of its own
until the packet count is reached or stop() is called, start_offline() comes
back when the file has been read. libpcap holds live packets back for up to
BUFFER_TIMEOUT_MS, and stop() loses those that are still waiting. get_error()
says why a capture ended early. It has no lock, so call it only after stop()
or start_offline(). default_interface() is the first one that initialize()
found, because libpcap lists those that are up and connected first.

Connects to:
  pcapCapture.cpp - implements the class
  IP.hpp - record() takes an IPv4 or an IPv6
  protocolStats.hpp - Stats receives everything that is found
  main.cpp - sets it up, starts it and stops it
*/

#ifndef PCAPCAPTURE_HPP
#define PCAPCAPTURE_HPP

#include <atomic>
#include <cstdint>
#include <ctime>
#include <functional>
#include <memory>
#include <pcap/pcap.h>
#include <string>
#include <thread>
#define SNAP_LEN 1518

#include "../../include/stats/protocolStats.hpp"
#include "../packet/IP.hpp"
#include "../packet/packet.hpp"

constexpr int BUFFER_TIMEOUT_MS = 100;

class PcapCapture {
  private:
	char errbuf[PCAP_ERRBUF_SIZE] = {};

	std::string filter_exp;
	std::unique_ptr<pcap_t, decltype(&pcap_close)> handle{nullptr, &pcap_close};
	void datalink_type(int type);
	void apply_filter(bpf_u_int32 netmask);
	uint16_t offset = 0;
	std::function<uint16_t(const u_char *)> get_ether_type;

	int num_packets = 0;

	std::unique_ptr<pcap_if_t, decltype(&pcap_freealldevs)> interfaces{nullptr, &pcap_freealldevs};

	std::string interface;
	static void callback(u_char *user, const struct pcap_pkthdr *header, const u_char *packet);
	void got_packet(const struct pcap_pkthdr *header, const u_char *packet);
	void record(const IP_class &ip, IPVersion version, uint32_t total_len);

	std::thread thread;
	std::atomic<bool> running{false};
	bool offline = false;
	std::string error;
	void run_loop();
	Stats *stats = nullptr;

	time_t last_dropped_update = 0;
	void update_dropped();

  public:
	PcapCapture() = default;
	~PcapCapture();

	PcapCapture(const PcapCapture &) = delete;
	PcapCapture &operator=(const PcapCapture &) = delete;
	PcapCapture(PcapCapture &&) = delete;
	PcapCapture &operator=(PcapCapture &&) = delete;
	void print_interfaces();
	std::string default_interface() const;

	bool isRunning() { return running; }
	void setRunning(bool running) { this->running = running; }
	const std::string &get_error() const { return error; }

	void set_capabilities(const std::string &interface, int num_packets, const std::string &filter_exp,
						  int packets_limit, Stats *stats);
	void initialize();

	void start();
	void start_offline(const std::string &fpath);
	void stop();
};

#endif
