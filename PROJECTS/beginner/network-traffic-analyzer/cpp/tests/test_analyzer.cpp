/*
©AngelaMos | 2026
test_analyzer.cpp

End-to-end tests of the finished program

Runs the analyzer the way a user does, on generated captures and in a terminal of its own.
The live_capture tests need a raw socket on the loopback interface and are skipped without one.
whole_and_damaged holds pairs, because libpcap reads all frames into the same
buffer: a parser that reads too far finds the rest of the whole frame behind
the damaged one and counts it. count_per_frame() divides, because the screen is
drawn once or twice, depending on when the key to quit arrives. An export into
a named pipe waits for its reader, which gives a test time to send signals.

Tests:
  capture_files, damaged_packets, bandwidth - what is read from pcap files
  tables, terminal_sizes - order of the rows, and scrolling in small terminals
  mistakes, exports, live_capture - exit codes, files, time limit and signals

Connects to:
  frames.hpp, session.hpp - build the captures and run the program on them
  CMakeLists.txt - passes the path of the program
*/

#define BOOST_TEST_MODULE network_traffic_analyzer

#include "frames.hpp"
#include "session.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <boost/algorithm/string/join.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <net/ethernet.h>
#include <netinet/in.h>
#include <regex>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <utility>
#include <vector>

#include <boost/test/included/unit_test.hpp>

namespace fs = std::filesystem;
namespace utf = boost::unit_test;
using namespace std::chrono_literals;
using Options = std::vector<std::string>;

static constexpr const char *END_OF_FRAME = "Esc to exit";

static std::string program() { return utf::framework::master_test_suite().argv[1]; }

struct Report {
	Report(const Session &session, const fs::path &json, const fs::path &csv)
		: exit_code(session.exit_code), screen(session.screen), opened_screen(session.shows_interface()),
		  exported(fs::exists(json) && fs::exists(csv)) {
		if (!exported) {
			return;
		}
		boost::property_tree::read_json(json.string(), tree);
		packets = tree.get<uint64_t>("summary.total_packets");
		bytes = tree.get<uint64_t>("summary.total_bytes");
		skipped = tree.get<uint64_t>("summary.skipped_packets", 0);
		last_bandwidth = tree.get<double>("summary.bandwidth");

		std::ifstream file(csv);
		std::string section;
		for (std::string line; std::getline(file, line);) {
			std::istringstream cells(line);
			std::vector<std::string> row;
			for (std::string cell; std::getline(cells, cell, ',');) {
				row.push_back(cell);
			}
			if (row.empty() || std::isdigit(static_cast<unsigned char>(line.back())) == 0) {
				section = line;
			} else if (section == "protocol,packets,payload_bytes") {
				application_rows.push_back(line);
				payload_bytes += std::stoull(row.at(2));
			} else if (section == "time,bandwidth") {
				bandwidth_times.push_back(row.at(0));
				bandwidth_rates.push_back(std::stod(row.at(1)));
			}
		}
	}

	int shown(const std::string &protocol) const {
		std::smatch match;
		return std::regex_search(screen, match, std::regex("\\b" + protocol + " +(\\d+) ")) ? std::stoi(match[1]) : 0;
	}

	std::vector<std::string> top_addresses() const {
		std::vector<std::string> addresses;
		const std::regex row("([0-9a-f.:]+) +TX: ");
		for (std::sregex_iterator match(screen.begin(), screen.end(), row), end; match != end; ++match) {
			if (std::ranges::find(addresses, (*match)[1].str()) != addresses.end()) {
				break;
			}
			addresses.push_back((*match)[1]);
		}
		return addresses;
	}

	int exit_code;
	std::string screen;
	bool opened_screen;
	bool exported;
	boost::property_tree::ptree tree;
	uint64_t packets = 0;
	uint64_t bytes = 0;
	uint64_t skipped = 0;
	uint64_t payload_bytes = 0;
	double last_bandwidth = 0.0;
	std::vector<std::string> application_rows;
	std::vector<std::string> bandwidth_times;
	std::vector<double> bandwidth_rates;
};

struct Workspace {
	Workspace() {
		std::string pattern = (fs::temp_directory_path() / "analyzer-XXXXXX").string();
		directory = mkdtemp(pattern.data());
		capture = directory / "traffic.pcap";
	}
	~Workspace() { fs::remove_all(directory); }
	Workspace(const Workspace &) = delete;
	Workspace &operator=(const Workspace &) = delete;

	Report run(Options options) const {
		const fs::path json = directory / "out.json";
		const fs::path csv = directory / "out.csv";
		fs::remove(json);
		fs::remove(csv);
		options.insert(options.end(), {"--json", json, "--csv", csv});
		Session session(program(), options);
		session.press("q");
		session.finish();
		return {session, json, csv};
	}

	Report analyze(const std::vector<Frame> &frames, Options options = {}, int link_type = DLT_EN10MB) const {
		write_pcap(capture, frames, link_type);
		options.insert(options.end(), {"--offline", capture});
		return run(options);
	}

	fs::path directory;
	fs::path capture;
};

static boost::test_tools::assertion_result can_capture(utf::test_unit_id) {
	const int raw_socket = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if (raw_socket == -1) {
		boost::test_tools::assertion_result skipped(false);
		skipped.message() << "opening a raw socket needs root or CAP_NET_RAW";
		return skipped;
	}
	close(raw_socket);
	return true;
}

struct Loopback : Workspace {
	static constexpr uint16_t PORT = 48291;

	explicit Loopback(TerminalSize size = LARGE_TERMINAL)
		: session(program(),
				  {"-i", "lo", "-f", "port:" + std::to_string(PORT), "--time", "3", "--json", directory / "out.json"},
				  size) {
		address.sin_family = AF_INET;
		address.sin_port = htons(PORT);
		address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	}
	~Loopback() { close(sender); }

	void send(int datagrams) const {
		for (int i = 0; i < datagrams; ++i) {
			BOOST_TEST_REQUIRE(
				sendto(sender, "x", 1, 0, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) == 1);
		}
	}

	boost::property_tree::ptree read_export() {
		session.finish();
		boost::property_tree::ptree tree;
		boost::property_tree::read_json((directory / "out.json").string(), tree);
		return tree;
	}

	boost::property_tree::ptree quit_and_read_export() {
		session.press("q");
		return read_export();
	}

	int quit_and_count_packets() { return quit_and_read_export().get<int>("summary.total_packets"); }

	Session session;
	int sender = socket(AF_INET, SOCK_DGRAM, 0);
	sockaddr_in address{};
};

struct LoopbackInSmallTerminal : Loopback {
	LoopbackInSmallTerminal() : Loopback({80, 24}) {}
};

static const Frame HTTPS{ethernet(ETHERTYPE_IP, ipv4(IPPROTO_TCP, tcp(443, Bytes(100, 'x'))))};
static const Frame NTP{ethernet(ETHERTYPE_IP, ipv4(IPPROTO_UDP, udp(123, Bytes(48, 'x'))))};
static const Frame PING{ethernet(ETHERTYPE_IP, ipv4(IPPROTO_ICMP, Bytes(64, 'x')))};

static Frame cut_to(Frame frame, std::size_t length) {
	frame.wire_length = static_cast<uint32_t>(frame.bytes.size());
	frame.bytes.resize(length);
	return frame;
}

BOOST_FIXTURE_TEST_SUITE(capture_files, Workspace);

BOOST_AUTO_TEST_CASE(every_link_type_is_read) {
	const Bytes packet = ipv4(IPPROTO_TCP, tcp(443));
	const std::map<int, Bytes> frames{
		{DLT_EN10MB, ethernet(ETHERTYPE_IP, packet)},
		{DLT_LINUX_SLL, sll(ETHERTYPE_IP, packet)},
		{DLT_LINUX_SLL2, sll2(ETHERTYPE_IP, packet)},
		{DLT_RAW, packet},
	};
	for (const auto &[link_type, frame] : frames) {
		BOOST_TEST_CONTEXT(pcap_datalink_val_to_name(link_type)) {
			const Report report = analyze(std::vector<Frame>(50, {frame}), {}, link_type);
			BOOST_TEST(report.exit_code == 0);
			BOOST_TEST(report.packets == 50);
			BOOST_TEST(report.shown("HTTPS") == 50);
		}
	}
}

BOOST_AUTO_TEST_CASE(raw_captures_hold_both_ip_versions) {
	const Report report = analyze({{ipv4(IPPROTO_TCP, tcp(443))}, {ipv6(IPPROTO_UDP, udp(53))}}, {}, DLT_RAW);

	BOOST_TEST(report.shown("TCP") == 1);
	BOOST_TEST(report.shown("UDP") == 1);
}

BOOST_AUTO_TEST_CASE(vlan_tags_in_front_of_a_packet_are_skipped) {
	const Bytes tagged = vlan(10, ETHERTYPE_IP, ipv4(IPPROTO_TCP, tcp(443)));
	const std::vector<std::pair<int, Bytes>> frames{
		{DLT_EN10MB, ethernet(ETH_P_8021Q, tagged)},
		{DLT_EN10MB, ethernet(ETH_P_8021AD, vlan(20, ETH_P_8021Q, tagged))},
		{DLT_LINUX_SLL, sll(ETH_P_8021Q, tagged)},
		{DLT_LINUX_SLL2, sll2(ETH_P_8021Q, tagged)},
	};
	for (const auto &[link_type, frame] : frames) {
		BOOST_TEST_CONTEXT(pcap_datalink_val_to_name(link_type) << " frame of " << frame.size() << " bytes") {
			const Report report = analyze(std::vector<Frame>(20, {frame}), {}, link_type);
			BOOST_TEST(report.packets == 20);
			BOOST_TEST(report.skipped == 0);
			BOOST_TEST(report.shown("HTTPS") == 20);
		}
	}
}

BOOST_AUTO_TEST_CASE(vlan_traffic_can_be_filtered) {
	const auto tagged = [](uint8_t protocol, const Bytes &segment) {
		return Frame{ethernet(ETH_P_8021Q, vlan(10, ETHERTYPE_IP, ipv4(protocol, segment)))};
	};
	const std::vector<Frame> frames{HTTPS, tagged(IPPROTO_TCP, tcp(443)), tagged(IPPROTO_UDP, udp(53))};

	BOOST_TEST(analyze(frames, {"-f", "vlan"}).packets == 2);
	BOOST_TEST(analyze(frames, {"-f", "proto:tcp", "-f", "vlan"}).packets == 1);
}

BOOST_AUTO_TEST_CASE(filters_select_packets) {
	const auto to_host = [](uint8_t host, uint8_t protocol, const Bytes &segment) {
		return Frame{ethernet(ETHERTYPE_IP, between(1, host, ipv4(protocol, segment)))};
	};
	const Frame https = to_host(2, IPPROTO_TCP, tcp(443));
	const Frame dns = to_host(53, IPPROTO_UDP, udp(53));
	const Frame ping = to_host(2, IPPROTO_ICMP, Bytes(64, 'x'));

	const std::vector<std::pair<std::vector<std::string>, uint64_t>> selections{
		{{}, 6},
		{{"proto:tcp"}, 3},
		{{"protocol:tcp"}, 3},
		{{"proto:udp"}, 2},
		{{"proto:icmp"}, 1},
		{{"proto:dns"}, 2},
		{{"proto:https"}, 3},
		{{"src:10.0.0.1"}, 6},
		{{"dst:10.0.0.53"}, 2},
		{{"dest:10.0.0.53"}, 2},
		{{"port:53"}, 2},
		{{"ip:v4"}, 6},
		{{"ip:v6"}, 0},
		{{"tcp"}, 3},
		{{"port 53"}, 2},
		{{"tcp port 443"}, 3},
		{{"ether host 02:00:00:00:00:01"}, 6},
		{{"tcp[0:2] = 50000"}, 3},
		{{"proto:icmp", "proto:udp"}, 3},
		{{"proto:icmp", "dst:10.0.0.53"}, 0},
		{{"proto:icmp", "src:10.0.0.9", "src:10.0.0.1"}, 1},
		{{"proto:udp", "port 443 or port 53"}, 2},
		{{"tcp", "port 443 or port 53"}, 3},
	};
	for (const auto &[filters, expected] : selections) {
		Options options;
		std::string description = "filters:";
		for (const std::string &filter : filters) {
			options.insert(options.end(), {"-f", filter});
			description += " '" + filter + "'";
		}
		BOOST_TEST_CONTEXT(description) {
			const Report report = analyze({https, https, https, dns, dns, ping}, options);
			BOOST_TEST(report.exit_code == 0);
			BOOST_TEST(report.packets == expected);
		}
	}
}

BOOST_AUTO_TEST_CASE(exports_name_every_application_protocol) {
	const Report report = analyze({HTTPS, HTTPS, NTP, PING});

	const std::vector<std::string> expected{"HTTPS,2,200", "NTP,1,48", "UNKNOWN,1,56"};
	std::vector<std::string> rows = report.application_rows;
	std::ranges::sort(rows);
	BOOST_TEST(rows == expected, boost::test_tools::per_element());

	std::vector<std::string> objects;
	for (const auto &[_, protocol] : report.tree.get_child("application")) {
		objects.push_back(protocol.get<std::string>("protocol") + "," + protocol.get<std::string>("packets") + "," +
						  protocol.get<std::string>("payload_bytes"));
	}
	std::ranges::sort(objects);
	BOOST_TEST(objects == expected, boost::test_tools::per_element());
}

BOOST_AUTO_TEST_CASE(files_do_not_say_how_much_is_missing) {
	const Report report = analyze({HTTPS});

	BOOST_TEST(!report.tree.get_child_optional("summary.dropped_packets"));
	BOOST_TEST(report.screen.find("dropped") == std::string::npos);
}

BOOST_AUTO_TEST_CASE(byte_counters_go_past_four_gigabytes) {
	Frame large = HTTPS;
	large.wire_length = 1500000000;

	const Report report = analyze({large, large, large});

	BOOST_TEST(report.bytes == 4500000000);
	BOOST_TEST(report.shown("TCP") == 3);
}

BOOST_AUTO_TEST_CASE(cut_file_keeps_its_results_and_fails) {
	write_pcap(capture, {HTTPS, HTTPS, HTTPS});
	fs::resize_file(capture, fs::file_size(capture) - 10);

	const Report report = run({"--offline", capture});

	BOOST_TEST(report.exit_code == EXIT_FAILURE);
	BOOST_TEST(report.packets == 2);
	BOOST_TEST(report.screen.find("truncated") != std::string::npos);
}

BOOST_AUTO_TEST_SUITE_END();

BOOST_FIXTURE_TEST_SUITE(bandwidth, Workspace);

static const Frame THOUSAND_BYTES{ethernet(ETHERTYPE_IP, ipv4(IPPROTO_TCP, tcp(443, Bytes(946, 'x'))))};

static std::vector<Frame> steady_traffic(std::size_t seconds = 60) {
	std::vector<Frame> frames(seconds * 10, THOUSAND_BYTES);
	for (std::size_t i = 0; i < frames.size(); ++i) {
		frames[i].seconds = static_cast<double>(i) / 10.0;
	}
	return frames;
}

static int count_in(const std::string &screen, const std::string &part) {
	int count = 0;
	for (std::size_t at = screen.find(part); at != std::string::npos; at = screen.find(part, at + part.size())) {
		++count;
	}
	return count;
}

static int count_per_frame(const std::string &screen, const std::string &part) {
	return count_in(screen, part) / std::max(1, count_in(screen, END_OF_FRAME));
}

BOOST_AUTO_TEST_CASE(is_measured_in_capture_time) {
	const Report report = analyze(steady_traffic());

	BOOST_TEST(report.last_bandwidth == 10000.0, boost::test_tools::tolerance(0.01));
	BOOST_TEST(report.screen.find("Bandwidth: 9.77 KB/s") != std::string::npos);
	BOOST_TEST(report.bandwidth_times.size() == 60);
	BOOST_TEST_REQUIRE(!report.bandwidth_times.empty());
	BOOST_TEST(report.bandwidth_times.front() == "1700000001.000");
	BOOST_TEST(report.bandwidth_times.back() == "1700000060.000");
}

BOOST_AUTO_TEST_CASE(exports_hold_the_measured_values) {
	const Report steady = analyze(steady_traffic());
	BOOST_TEST(steady.bandwidth_rates == std::vector<double>(60, 10000.0), boost::test_tools::per_element());

	std::vector<double> times;
	std::vector<double> rates;
	for (const auto &[_, sample] : steady.tree.get_child("bandwidth_history")) {
		times.push_back(sample.get<double>("time"));
		rates.push_back(sample.get<double>("bytes_per_second"));
	}
	BOOST_TEST(rates == steady.bandwidth_rates, boost::test_tools::per_element());
	BOOST_TEST_REQUIRE(times.size() == 60);
	BOOST_TEST(times.front() == 1700000001.0);
}

static const std::string FULL_GRAPH_ROW = boost::algorithm::join(std::vector<std::string>(60, "█"), "");

BOOST_AUTO_TEST_CASE(graph_of_steady_traffic_is_flat) {
	BOOST_TEST(count_per_frame(analyze(steady_traffic(10)).screen, FULL_GRAPH_ROW) >= 19);
}

BOOST_AUTO_TEST_CASE(graph_fades_out_after_a_burst) {
	std::vector<Frame> frames(100, THOUSAND_BYTES);
	for (int second = 1; second < 10; ++second) {
		frames.push_back(THOUSAND_BYTES);
		frames.back().seconds = second;
	}

	const Report report = analyze(frames);

	const int filled = count_per_frame(report.screen, "█");
	BOOST_TEST(filled > 400);
	BOOST_TEST(filled < 700);
	BOOST_TEST_REQUIRE(report.bandwidth_rates.size() == 10);
	BOOST_TEST(report.bandwidth_rates.at(1) == 1000.0);
}

BOOST_AUTO_TEST_CASE(peak_is_not_averaged_over_the_silence_after_it) {
	std::vector<Frame> frames(100, THOUSAND_BYTES);
	Frame late = THOUSAND_BYTES;
	late.seconds = 1000.0;
	frames.push_back(late);

	const Report report = analyze(frames);

	BOOST_TEST(report.screen.find("max: 97.66 KB/s") != std::string::npos);
	const std::vector<double> expected{100000.0, 0.0, 1000.0};
	BOOST_TEST(report.bandwidth_rates == expected, boost::test_tools::per_element());
}

BOOST_AUTO_TEST_CASE(packets_out_of_order_do_not_make_a_peak) {
	std::vector<Frame> frames = steady_traffic();
	std::ranges::rotate(frames, frames.begin() + 303);

	const Report report = analyze(frames);

	BOOST_TEST(report.screen.find("max: 9.77 KB/s") != std::string::npos);
	BOOST_TEST(report.bandwidth_rates == std::vector<double>(60, 10000.0), boost::test_tools::per_element());
}

BOOST_AUTO_TEST_CASE(last_second_does_not_look_quiet_because_the_file_ends_in_it) {
	std::vector<Frame> frames = steady_traffic(11);
	frames.resize(102);

	const Report report = analyze(frames);

	BOOST_TEST(report.last_bandwidth == 10000.0);
	BOOST_TEST(report.screen.find("Bandwidth: 9.77 KB/s") != std::string::npos);
	BOOST_TEST(count_per_frame(report.screen, FULL_GRAPH_ROW) >= 19);
}

BOOST_AUTO_TEST_CASE(file_that_ends_in_its_first_second_shows_that_one) {
	BOOST_TEST(analyze({THOUSAND_BYTES, THOUSAND_BYTES}).last_bandwidth == 2000.0);
}

BOOST_AUTO_TEST_CASE(last_second_can_be_the_peak) {
	std::vector<Frame> frames = steady_traffic(3);
	Frame late = THOUSAND_BYTES;
	late.seconds = 3.1;
	frames.insert(frames.end(), 100, late);

	const Report report = analyze(frames);

	BOOST_TEST(report.screen.find("Bandwidth: 9.77 KB/s, max: 97.66 KB/s") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(tables_name_what_they_count) {
	const Report report = analyze({HTTPS});

	const std::size_t header = report.screen.find("Proto");
	BOOST_TEST_REQUIRE(header != std::string::npos);
	const std::string line = report.screen.substr(header, report.screen.find('\n', header) - header);
	const std::regex transport_then_application("Bytes \\(MB\\).*%.*Proto.*Payload \\(MB\\).*% of all bytes");
	BOOST_TEST(std::regex_search(line, transport_then_application));
}

BOOST_AUTO_TEST_SUITE_END();

BOOST_FIXTURE_TEST_SUITE(damaged_packets, Workspace);

BOOST_AUTO_TEST_CASE(only_captured_bytes_are_read) {
	const std::size_t up_to_ip = 14 + 20;

	const Report report = analyze({HTTPS, cut_to(NTP, up_to_ip), HTTPS, cut_to(HTTPS, up_to_ip)});

	BOOST_TEST(report.packets == 4);
	BOOST_TEST(report.bytes == 2 * HTTPS.bytes.size() + NTP.bytes.size() + HTTPS.bytes.size());
	BOOST_TEST(report.shown("UDP") == 1);
	BOOST_TEST(report.shown("HTTPS") == 2);
	BOOST_TEST(report.shown("NTP") == 0);
}

BOOST_AUTO_TEST_CASE(payload_is_only_inspected_as_far_as_it_was_captured) {
	const Frame request{ethernet(ETHERTYPE_IP, ipv4(IPPROTO_TCP, tcp(8080, {'G', 'E', 'T', ' ', '/'})))};

	const Report report = analyze({request, cut_to(request, request.bytes.size() - 3)});

	BOOST_TEST(report.packets == 2);
	BOOST_TEST(report.shown("HTTP") == 1);
}

BOOST_AUTO_TEST_CASE(padding_of_a_short_frame_is_not_payload) {
	const Bytes acknowledgement = ethernet(ETHERTYPE_IP, ipv4(IPPROTO_TCP, tcp(8080)));

	const Report report = analyze({{acknowledgement + Bytes{'G', 'E', 'T', ' ', '/', ' '}}});

	BOOST_TEST(report.shown("TCP") == 1);
	BOOST_TEST(report.shown("HTTP") == 0);
	BOOST_TEST(report.payload_bytes == 0);
}

BOOST_AUTO_TEST_CASE(unreadable_frames_are_skipped_and_counted) {
	Frame short_header = HTTPS;
	short_header.bytes[14] = 0x44;
	Frame wrong_version = HTTPS;
	wrong_version.bytes[14] = 0x65;
	Frame packet_shorter_than_its_header = HTTPS;
	packet_shorter_than_its_header.bytes[14 + 3] = 10;
	Frame options_past_the_end = HTTPS;
	options_past_the_end.bytes[14] = 0x4f;
	options_past_the_end.bytes[14 + 3] = 20;
	Frame options_that_were_never_sent{ethernet(ETHERTYPE_IP, ipv4(IPPROTO_TCP, {}))};
	options_that_were_never_sent.bytes[14] = 0x4f;
	options_that_were_never_sent.bytes[14 + 3] = 0;
	const Frame dual_stack{ethernet(ETHERTYPE_IPV6, ipv6(IPPROTO_TCP, tcp(443)))};
	const Frame tagged{ethernet(ETH_P_8021Q, vlan(10, ETHERTYPE_IP, ipv4(IPPROTO_TCP, tcp(443))))};
	Bytes nothing_but_tags;
	for (int i = 0; i < 10; ++i) {
		nothing_but_tags = nothing_but_tags + vlan(10, ETH_P_8021Q, {});
	}
	const std::vector<std::pair<Frame, Frame>> whole_and_damaged{
		{HTTPS, short_header},
		{HTTPS, wrong_version},
		{HTTPS, packet_shorter_than_its_header},
		{HTTPS, options_past_the_end},
		{HTTPS, options_that_were_never_sent},
		{HTTPS, cut_to(HTTPS, 10)},
		{HTTPS, cut_to(HTTPS, 14)},
		{HTTPS, cut_to(HTTPS, 14 + 19)},
		{dual_stack, cut_to(dual_stack, 14 + 39)},
		{HTTPS, {ethernet(ETHERTYPE_ARP, Bytes(46, 0))}},
		{HTTPS, {ethernet(ETH_P_8021Q, vlan(10, ETHERTYPE_ARP, Bytes(46, 0)))}},
		{tagged, cut_to(tagged, 14 + 3)},
		{tagged, cut_to(tagged, 14 + 4)},
		{HTTPS, {ethernet(ETH_P_8021Q, nothing_but_tags)}},
	};
	std::vector<Frame> frames;
	for (const auto &[whole, damaged] : whole_and_damaged) {
		frames.insert(frames.end(), {whole, damaged});
	}

	const Report report = analyze(frames);

	BOOST_TEST(report.exit_code == 0);
	BOOST_TEST(report.packets == whole_and_damaged.size());
	BOOST_TEST(report.skipped == whole_and_damaged.size());
	const std::string shown = "(" + std::to_string(whole_and_damaged.size()) + " skipped)";
	BOOST_TEST(report.screen.find(shown) != std::string::npos);
}

BOOST_AUTO_TEST_CASE(packet_that_ends_with_its_header_is_counted) {
	const Report report = analyze({{ethernet(ETHERTYPE_IP, ipv4(IPPROTO_TCP, {}))}});

	BOOST_TEST(report.packets == 1);
	BOOST_TEST(report.skipped == 0);
}

BOOST_AUTO_TEST_CASE(packet_is_readable_although_its_options_were_not_captured) {
	Frame with_options = HTTPS;
	with_options.bytes[14] = 0x46;

	const Report report = analyze({cut_to(with_options, 14 + 20)});

	BOOST_TEST(report.packets == 1);
	BOOST_TEST(report.skipped == 0);
	BOOST_TEST(report.shown("TCP") == 1);
}

BOOST_AUTO_TEST_CASE(ipv6_extension_headers_end_with_the_packet) {
	const Bytes options{IPPROTO_UDP, 0, 0, 0, 0, 0, 0, 0};
	const Bytes options_past_the_end{IPPROTO_UDP, 255, 0, 0, 0, 0, 0, 0};
	const std::vector<Frame> frames{
		{ethernet(ETHERTYPE_IPV6, ipv6(IPPROTO_HOPOPTS, options + udp(53)))},
		{ethernet(ETHERTYPE_IPV6, ipv6(IPPROTO_HOPOPTS, options_past_the_end + udp(53)))},
		{ethernet(ETHERTYPE_IPV6, ipv6(IPPROTO_HOPOPTS, {}))},
	};

	const Report report = analyze(frames);

	BOOST_TEST(report.exit_code == 0);
	BOOST_TEST(report.packets == 3);
	BOOST_TEST(report.shown("UDP") == 1);
	BOOST_TEST(report.shown("DNS") == 1);
}

BOOST_AUTO_TEST_CASE(fragments_count_their_own_payload) {
	constexpr uint16_t more_fragments = 0x2000;
	const Bytes datagram = udp(9999, Bytes(4000, 0xff));
	const auto part = [&datagram](std::size_t from, std::size_t to) {
		return Bytes(datagram.begin() + static_cast<std::ptrdiff_t>(from),
					 datagram.begin() + static_cast<std::ptrdiff_t>(std::min(to, datagram.size())));
	};
	const auto ipv6_fragment = [](uint16_t offset, const Bytes &payload) {
		return ipv6(IPPROTO_FRAGMENT, Bytes{IPPROTO_UDP, 0} + be16(offset) + Bytes(4, 0) + payload);
	};
	const std::vector<Frame> frames{
		{ethernet(ETHERTYPE_IP, ipv4(IPPROTO_UDP, part(0, 1480), more_fragments))},
		{ethernet(ETHERTYPE_IP, ipv4(IPPROTO_UDP, part(1480, 2960), more_fragments | (1480 / 8)))},
		{ethernet(ETHERTYPE_IP, ipv4(IPPROTO_UDP, part(2960, 4440), 2960 / 8))},
		{ethernet(ETHERTYPE_IPV6, ipv6_fragment(1, part(0, 1448)))},
		{ethernet(ETHERTYPE_IPV6, ipv6_fragment(1448, part(1448, 4440)))},
	};

	const Report report = analyze(frames);

	BOOST_TEST(report.shown("UDP") == 5);
	BOOST_TEST(report.payload_bytes == 2 * 4000);
}

BOOST_AUTO_TEST_CASE(payload_of_a_later_fragment_is_not_read_as_headers) {
	const Bytes looks_like_options{IPPROTO_UDP, 0, 0, 0, 0, 0, 0, 0};
	const Bytes fragment = Bytes{IPPROTO_DSTOPTS, 0} + be16(1448) + Bytes(4, 0) + looks_like_options + udp(53);

	const Report report = analyze({{ethernet(ETHERTYPE_IPV6, ipv6(IPPROTO_FRAGMENT, fragment))}});

	BOOST_TEST(report.packets == 1);
	BOOST_TEST(report.shown("UDP") == 0);
}

BOOST_AUTO_TEST_CASE(length_fields_cannot_claim_more_payload_than_the_packet_has) {
	Frame udp_without_length{ethernet(ETHERTYPE_IP, ipv4(IPPROTO_UDP, udp(9999)))};
	udp_without_length.bytes[14 + 20 + 5] = 0;
	Frame udp_too_long{ethernet(ETHERTYPE_IP, ipv4(IPPROTO_UDP, udp(9999, Bytes(10, 'x'))))};
	udp_too_long.bytes[14 + 20 + 4] = 0xff;
	Frame udp_shorter_than_ip = udp_too_long;
	udp_shorter_than_ip.bytes[14 + 20 + 4] = 0;
	udp_shorter_than_ip.bytes[14 + 20 + 5] = 8 + 4;
	Frame ip_shorter_than_its_headers = HTTPS;
	ip_shorter_than_its_headers.bytes[14 + 3] = 30;

	const Report report = analyze({udp_without_length, udp_too_long, udp_shorter_than_ip, ip_shorter_than_its_headers});

	BOOST_TEST(report.packets == 4);
	BOOST_TEST(report.payload_bytes == 10 + 4);
	BOOST_TEST(report.shown("HTTPS") == 0);
}

BOOST_AUTO_TEST_CASE(packets_cannot_claim_more_payload_than_was_on_the_wire) {
	Frame long_ipv4{ethernet(ETHERTYPE_IP, ipv4(IPPROTO_UDP, udp(9999, Bytes(10, 'x'))))};
	long_ipv4.bytes[14 + 2] = 0xff;
	long_ipv4.bytes[14 + 20 + 4] = 0xff;
	Frame long_ipv6{ethernet(ETHERTYPE_IPV6, ipv6(IPPROTO_UDP, udp(9999, Bytes(10, 'x'))))};
	long_ipv6.bytes[14 + 4] = 0xff;
	long_ipv6.bytes[14 + 40 + 4] = 0xff;

	for (const Frame &frame : {long_ipv4, long_ipv6}) {
		const Report report = analyze({frame});
		BOOST_TEST(report.packets == 1);
		BOOST_TEST(report.payload_bytes == 10);
	}
	BOOST_TEST(analyze({cut_to(HTTPS, 14 + 20 + 20)}).payload_bytes == 100);
}

BOOST_AUTO_TEST_CASE(offloaded_packets_without_a_length_keep_their_payload) {
	Frame offloaded = HTTPS;
	offloaded.bytes[14 + 2] = 0;
	offloaded.bytes[14 + 3] = 0;

	BOOST_TEST(analyze({offloaded}).payload_bytes == 100);
	BOOST_TEST(analyze({cut_to(offloaded, 14 + 20 + 20)}).payload_bytes == 100);
}

BOOST_AUTO_TEST_SUITE_END();

BOOST_FIXTURE_TEST_SUITE(mistakes, Workspace);

BOOST_AUTO_TEST_CASE(end_with_a_message_instead_of_a_crash) {
	write_pcap(capture, {HTTPS});
	const fs::path wireless = directory / "wireless.pcap";
	write_pcap(wireless, {HTTPS}, DLT_IEEE802_11_RADIO);
	const std::vector<std::pair<Options, std::string>> mistakes{
		{{"--nope"}, "--nope"},
		{{"-c", "many"}, "--count"},
		{{"-c", "-5"}, "('-5') for option '--count'"},
		{{"-t", "-5"}, "('-5') for option '--time'"},
		{{"-n", "-5"}, "('-5') for option '--limit'"},
		{{"--sort", "nonsense"}, "('nonsense') for option '--sort'"},
		{{"--order", "sideways"}, "('sideways') for option '--order'"},
		{{"-i", "nosuchif0"}, "nosuchif0"},
		{{"-f", "ip:v9", "--offline", capture}, "v9"},
		{{"-f", "bogus:1", "--offline", capture}, "filter key 'bogus'"},
		{{"-f", "port 80 or (", "--offline", capture}, "port 80 or ("},
		{{"-f", "protocol:nonsense", "--offline", capture}, "nonsense"},
		{{"-f", "proto:", "--offline", capture}, "'proto:'"},
		{{"-f", "ip: ", "--offline", capture}, "'ip: '"},
		{{"--offline", capture, "udp"}, "'udp'"},
		{{"--offline", capture, "-i", "lo"}, "--interface is for a live capture"},
		{{"--offline", capture, "-t", "5"}, "--time is for a live capture"},
		{{capture}, capture},
		{{"--offline", wireless}, "IEEE802_11_RADIO"},
		{{"--offline", directory / "missing.pcap"}, "missing.pcap"},
		{{"--offline", program()}, program()},
	};
	for (const auto &[options, named] : mistakes) {
		BOOST_TEST_CONTEXT(options.front() << ' ' << (options.size() > 1 ? options[1] : "")) {
			const Report report = run(options);
			BOOST_TEST(report.exit_code == EXIT_FAILURE);
			const std::size_t message = report.screen.find("Error: ");
			BOOST_TEST_REQUIRE(message != std::string::npos);
			BOOST_TEST(report.screen.find(named, message) != std::string::npos);
			BOOST_TEST(!report.opened_screen);
			BOOST_TEST(!report.exported);
		}
	}
}

BOOST_AUTO_TEST_CASE(running_without_options_does_not_crash) {
	const int exit_code = run({}).exit_code;

	BOOST_TEST((exit_code == EXIT_SUCCESS || exit_code == EXIT_FAILURE));
}

BOOST_AUTO_TEST_CASE(short_options_work) {
	const Report report = analyze({HTTPS, HTTPS, HTTPS}, {"-n", "1", "-s", "ip", "-c", "2"});

	BOOST_TEST(report.exit_code == 0);
	BOOST_TEST(report.packets == 2);
}

BOOST_AUTO_TEST_SUITE_END();

struct Export : Workspace {
	Export() { write_pcap(capture, {HTTPS, HTTPS}); }

	fs::path create_pipe() const {
		const fs::path pipe = directory / "results";
		BOOST_TEST_REQUIRE(mkfifo(pipe.c_str(), S_IRUSR | S_IWUSR) == 0);
		return pipe;
	}

	static int count_packets(Session &reader) {
		reader.finish();
		std::istringstream json(reader.screen);
		boost::property_tree::ptree tree;
		boost::property_tree::read_json(json, tree);
		return tree.get<int>("summary.total_packets");
	}
};

BOOST_FIXTURE_TEST_SUITE(exports, Export);

BOOST_AUTO_TEST_CASE(exports_cannot_replace_the_offline_capture) {
	const fs::path alias = directory / "report.csv";
	fs::create_hard_link(capture, alias);
	const auto size = fs::file_size(capture);
	for (const auto &target : {capture, alias}) {
		write_pcap(capture, {HTTPS, HTTPS});
		Session session(program(), {"--offline", capture, "--csv", target});
		session.press("q");
		session.finish();
		BOOST_TEST(session.exit_code == EXIT_FAILURE);
		BOOST_TEST(!session.shows_interface());
		BOOST_TEST(fs::file_size(capture) == size);
	}
}

BOOST_AUTO_TEST_CASE(wrong_path_is_reported_before_the_screen_opens) {
	const std::string unwritable = directory / "missing" / "out.json";
	for (const std::string option : {"--json", "--csv"}) {
		Session session(program(), {"--offline", capture, option, unwritable});
		session.press("q");
		session.finish();
		BOOST_TEST(session.exit_code == EXIT_FAILURE);
		BOOST_TEST(session.screen.find(unwritable) != std::string::npos);
		BOOST_TEST(!session.shows_interface());
	}
}

BOOST_AUTO_TEST_CASE(wrong_path_leaves_no_empty_file_behind) {
	const fs::path csv = directory / "out.csv";
	const fs::path link = directory / "link.csv";
	fs::create_symlink(csv, link);

	for (const fs::path &path : {csv, link}) {
		Session session(program(), {"--offline", capture, "--csv", path, "--json", directory / "missing" / "out.json"});
		session.finish();
		BOOST_TEST(session.exit_code == EXIT_FAILURE);
	}

	BOOST_TEST(!fs::exists(csv));
	BOOST_TEST(fs::is_symlink(link));
}

BOOST_AUTO_TEST_CASE(full_disk_is_reported) {
	for (const std::string option : {"--json", "--csv"}) {
		BOOST_TEST_CONTEXT(option) {
			Session session(program(), {"--offline", capture, option, "/dev/full"});
			session.press("q");
			session.finish();
			BOOST_TEST(session.exit_code == EXIT_FAILURE);
			BOOST_TEST(session.screen.find("Couldn't write /dev/full") != std::string::npos);
		}
	}
}

BOOST_AUTO_TEST_CASE(export_that_fails_does_not_cost_the_other_one) {
	const fs::path good = directory / "good";
	for (const auto &[failing, working] :
		 std::map<std::string, std::string>{{"--csv", "--json"}, {"--json", "--csv"}}) {
		BOOST_TEST_CONTEXT(failing) {
			fs::remove(good);
			Session session(program(), {"--offline", capture, failing, "/dev/full", working, good});
			session.press("q");
			session.finish();
			BOOST_TEST(session.exit_code == EXIT_FAILURE);
			BOOST_TEST(session.screen.find("Couldn't write /dev/full") != std::string::npos);
			std::ostringstream exported;
			exported << std::ifstream(good).rdbuf();
			BOOST_TEST(exported.str().find("bandwidth_history") != std::string::npos);
		}
	}
}

BOOST_AUTO_TEST_CASE(reader_that_leaves_early_does_not_cost_the_other_export) {
	constexpr std::size_t MORE_HOSTS_THAN_A_PIPE_HOLDS = 5000;
	std::vector<Frame> frames;
	for (std::size_t host = 0; host < MORE_HOSTS_THAN_A_PIPE_HOLDS; ++host) {
		Bytes packet = ipv4(IPPROTO_UDP, udp(53));
		const Bytes last_half_of_the_source = be16(host);
		std::copy(last_half_of_the_source.begin(), last_half_of_the_source.end(), packet.begin() + 14);
		frames.push_back({ethernet(ETHERTYPE_IP, packet)});
	}
	write_pcap(capture, frames);
	const fs::path pipe = create_pipe();
	const fs::path good = directory / "good.json";
	Session reader("/usr/bin/head", {"-c", "1", pipe});

	Session session(program(), {"--offline", capture, "--csv", pipe, "--json", good});
	session.press("q");
	session.finish();

	BOOST_TEST(session.exit_code == EXIT_FAILURE);
	BOOST_TEST(session.screen.find("Error: Couldn't write " + pipe.string()) != std::string::npos);
	boost::property_tree::ptree tree;
	boost::property_tree::read_json(good.string(), tree);
	BOOST_TEST(tree.get<std::size_t>("summary.total_packets") == frames.size());
}

BOOST_AUTO_TEST_CASE(everything_that_went_wrong_is_named) {
	fs::resize_file(capture, fs::file_size(capture) - 1);
	const fs::path second = directory / "second";
	fs::create_symlink("/dev/full", second);

	Session session(program(), {"--offline", capture, "--csv", "/dev/full", "--json", second});
	session.press("q");
	session.finish();

	BOOST_TEST(session.exit_code == EXIT_FAILURE);
	for (const std::string &error :
		 Options{"Error: Couldn't write /dev/full", "Error: Couldn't write " + second.string(),
				 "Error: " + capture.string() + ": truncated"}) {
		BOOST_TEST(session.screen.find(error) != std::string::npos);
	}
}

BOOST_AUTO_TEST_CASE(reader_of_a_named_pipe_gets_the_results) {
	const fs::path pipe = create_pipe();
	Session reader("/bin/cat", {pipe});

	Session session(program(), {"--offline", capture, "--json", pipe});
	session.press("q");
	session.finish();

	BOOST_TEST(session.exit_code == EXIT_SUCCESS);
	BOOST_TEST(count_packets(reader) == 2);
}

BOOST_AUTO_TEST_CASE(signals_after_the_screen_has_closed_are_ignored) {
	const fs::path pipe = create_pipe();
	Session session(program(), {"--offline", capture, "--json", pipe});
	BOOST_TEST_REQUIRE(session.shows(END_OF_FRAME));

	session.send_signal(SIGINT);
	BOOST_TEST_REQUIRE(session.closes_interface());
	session.send_signal(SIGINT);
	session.send_signal(SIGTERM);

	Session reader("/bin/cat", {pipe});
	BOOST_TEST(count_packets(reader) == 2);
	session.finish();
	BOOST_TEST(session.exit_code == EXIT_SUCCESS);
}

BOOST_AUTO_TEST_SUITE_END();

BOOST_FIXTURE_TEST_SUITE(tables, Workspace);

static Frame from_host(uint8_t host, std::size_t payload) {
	return {ethernet(ETHERTYPE_IP, between(host, 1, ipv4(IPPROTO_UDP, udp(9999, Bytes(payload, 'x')))))};
}

BOOST_AUTO_TEST_CASE(packets_are_listed_newest_first_up_to_the_limit) {
	std::vector<Frame> frames;
	for (uint8_t host = 101; host <= 130; ++host) {
		frames.push_back(from_host(host, host <= 120 ? 1000 : 10));
	}
	for (const std::size_t limit : {0, 1, 5, 10}) {
		BOOST_TEST_CONTEXT("--limit " << limit) {
			const Report report = analyze(frames, {"--limit", std::to_string(limit)});
			std::vector<std::size_t> positions;
			for (int host = 130; host > 120; --host) {
				const std::size_t position = report.screen.find("10.0.0." + std::to_string(host));
				if (position != std::string::npos) {
					positions.push_back(position);
				}
			}
			BOOST_TEST(positions.size() == limit);
			BOOST_TEST(std::ranges::is_sorted(positions));
		}
	}
}

BOOST_AUTO_TEST_CASE(top_addresses_are_sorted_as_asked) {
	std::vector<Frame> frames(3, from_host(9, 10));
	frames.push_back(from_host(10, 1000));
	frames.insert(frames.end(), 2, from_host(200, 100));

	const std::string all = "10.0.0.1";
	const std::string few = "10.0.0.10";
	const std::string many = "10.0.0.9";
	const std::string some = "10.0.0.200";
	const std::vector<std::pair<Options, std::vector<std::string>>> orders{
		{{}, {all, few, some, many}},
		{{"--sort", "bytes", "--order", "asc"}, {many, some, few, all}},
		{{"--sort", "packets"}, {all, many, some, few}},
		{{"--sort", "packets", "--order", "asc"}, {few, some, many, all}},
		{{"--sort", "ip", "--order", "asc"}, {all, many, few, some}},
		{{"--sort", "ip"}, {some, few, many, all}},
	};
	for (const auto &[options, expected] : orders) {
		BOOST_TEST_CONTEXT(boost::algorithm::join(options, " ")) {
			BOOST_TEST(analyze(frames, options).top_addresses() == expected, boost::test_tools::per_element());
		}
	}
}

BOOST_AUTO_TEST_CASE(hosts_with_equal_traffic_are_in_order_of_their_addresses) {
	std::vector<Frame> frames;
	for (uint8_t host = 12; host > 1; --host) {
		frames.push_back(from_host(host, 10));
	}
	const std::vector<std::string> expected{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5",
											"10.0.0.6", "10.0.0.7", "10.0.0.8", "10.0.0.9", "10.0.0.10"};

	BOOST_TEST(analyze(frames).top_addresses() == expected, boost::test_tools::per_element());
}

BOOST_AUTO_TEST_SUITE_END();

static constexpr const char *DOWN = "\x1b[B";
static constexpr const char *UP = "\x1b[A";
static constexpr const char *RIGHT = "\x1b[C";
static constexpr const char *LEFT = "\x1b[D";
static constexpr const char *PAGE_DOWN = "\x1b[6~";
static constexpr const char *PAGE_UP = "\x1b[5~";
static constexpr const char *CTRL_C = "\x03";

struct Screen : Workspace {
	void open(const std::vector<Frame> &frames, TerminalSize size) {
		write_pcap(capture, frames);
		open(size);
	}

	void open(TerminalSize size) {
		session = std::make_unique<Session>(program(), Options{"--offline", capture}, size);
		BOOST_TEST_REQUIRE(session->shows(END_OF_FRAME));
	}

	void press(const std::string &key) const {
		session->screen.clear();
		session->press(key);
		BOOST_TEST_REQUIRE(session->shows(END_OF_FRAME));
	}

	void resize(TerminalSize size) const {
		session->screen.clear();
		session->resize(size);
		BOOST_TEST_REQUIRE(session->shows(END_OF_FRAME));
	}

	bool visible(const std::string &text) const { return session->screen.find(text) != std::string::npos; }

	bool reachable(const std::string &text, const std::string &key, int presses = 20) const {
		while (!visible(text) && presses-- > 0) {
			press(key);
		}
		return visible(text);
	}

	std::unique_ptr<Session> session;
};

BOOST_FIXTURE_TEST_SUITE(terminal_sizes, Screen);

BOOST_AUTO_TEST_CASE(every_value_is_shown_in_full) {
	Frame large{ethernet(ETHERTYPE_IP, between(201, 202, ipv4(IPPROTO_TCP, tcp(443))))};
	large.wire_length = 1500000000;
	const std::vector<std::string> values{
		"Total packets: 3 (0 skipped)",
		"Total bytes  : 4291.53 MB",
		"TCP   3",
		"HTTPS 3",
		"4291.53",
		"100.00",
		"10.0.0.201",
		"4500000000",
		"bytes received",
		"TX: 3",
		"RX: 3",
		"max:",
		"App protocol",
	};
	for (const TerminalSize size :
		 {TerminalSize{80, 24}, TerminalSize{120, 40}, TerminalSize{160, 50}, LARGE_TERMINAL}) {
		for (const std::string &value : values) {
			BOOST_TEST_CONTEXT(value << " in " << size.columns << "x" << size.rows) {
				open({large, large, large}, size);
				BOOST_TEST(reachable(value, PAGE_DOWN));
			}
		}
	}
}

BOOST_AUTO_TEST_CASE(statistics_are_visible_without_a_key) {
	open({HTTPS, HTTPS, NTP}, {80, 24});

	BOOST_TEST(visible("TCP   2"));
	BOOST_TEST(visible("HTTPS 2"));
}

BOOST_AUTO_TEST_CASE(all_ten_top_addresses_are_visible) {
	std::vector<Frame> frames;
	for (uint8_t host = 11; host <= 30; ++host) {
		frames.push_back({ethernet(ETHERTYPE_IP, between(host, 1, ipv4(IPPROTO_UDP, udp(9999))))});
	}
	open(frames, LARGE_TERMINAL);
	session->press("q");
	session->finish();

	BOOST_TEST(Report(*session, {}, {}).top_addresses().size() == 10);
}

BOOST_AUTO_TEST_CASE(arrow_keys_scroll_by_one_line) {
	const std::string first_title = "Transport protocols";
	open({HTTPS}, {80, 24});

	press(UP);
	BOOST_TEST(visible(first_title));
	press(DOWN);
	BOOST_TEST(visible(first_title));
	press(DOWN);
	BOOST_TEST(!visible(first_title));
	press(UP);
	BOOST_TEST(visible(first_title));
}

BOOST_AUTO_TEST_CASE(scrolling_stops_at_both_ends) {
	open({HTTPS}, {80, 24});

	for (int i = 0; i < 20; ++i) {
		press(PAGE_DOWN);
	}
	BOOST_TEST(visible("App protocol"));
	press(PAGE_UP);
	BOOST_TEST(!visible("App protocol"));
	BOOST_TEST(reachable("Transport protocols", PAGE_UP));
}

BOOST_AUTO_TEST_CASE(tables_wider_than_the_terminal_scroll_sideways) {
	Bytes packet = ipv6(IPPROTO_TCP, tcp(443));
	std::fill_n(packet.begin() + 8, 16, 0xab);
	std::fill_n(packet.begin() + 24, 16, 0xcd);
	const std::string source = "abab:abab:abab:abab:abab:abab:abab:abab";
	const std::string destination = "cdcd:cdcd:cdcd:cdcd:cdcd:cdcd:cdcd:cdcd";
	open({{ethernet(ETHERTYPE_IPV6, packet)}}, {80, 24});

	BOOST_TEST(reachable(source + " cdcd", DOWN));
	BOOST_TEST(!visible(destination));
	BOOST_TEST(reachable(destination, RIGHT));
	BOOST_TEST(reachable("100.00", RIGHT));
	BOOST_TEST(!visible(source));
	BOOST_TEST(reachable(source, LEFT));
}

BOOST_AUTO_TEST_CASE(panels_are_rearranged_when_the_terminal_is_resized) {
	open({HTTPS}, {80, 24});
	press(PAGE_DOWN);
	BOOST_TEST(!visible("Transport protocols"));
	BOOST_TEST(!visible("App protocol"));

	resize(LARGE_TERMINAL);
	BOOST_TEST(visible("Transport protocols"));
	BOOST_TEST(visible("App protocol"));

	resize({80, 24});
	BOOST_TEST(visible("Transport protocols"));
	BOOST_TEST(!visible("App protocol"));
}

BOOST_AUTO_TEST_CASE(reason_for_an_early_end_wraps_on_a_small_terminal) {
	write_pcap(capture, {HTTPS, HTTPS});
	fs::resize_file(capture, fs::file_size(capture) - 10);

	open({80, 24});

	BOOST_TEST(visible("Capture ended early (0s): truncated dump file"));
	BOOST_TEST(visible("only got 144."));
}

BOOST_AUTO_TEST_SUITE_END();

static double sampled_bytes(const boost::property_tree::ptree &exported) {
	double sum = 0.0;
	for (const auto &[_, sample] : exported.get_child("bandwidth_history")) {
		sum += sample.get<double>("bytes_per_second");
	}
	return sum;
}

BOOST_AUTO_TEST_SUITE(live_capture, *utf::precondition(can_capture));

BOOST_FIXTURE_TEST_CASE(time_limit_ends_the_capture_itself, Loopback) {
	BOOST_TEST_REQUIRE(session.shows("time: 0s"));
	send(10);
	BOOST_TEST_REQUIRE(session.shows("Capture finished (3s)"));
	send(500);
	std::this_thread::sleep_for(1500ms);

	BOOST_TEST(quit_and_count_packets() == 10);
}

BOOST_FIXTURE_TEST_CASE(packets_shortly_before_the_time_limit_count, Loopback) {
	BOOST_TEST_REQUIRE(session.shows("time: 2s"));
	std::this_thread::sleep_for(500ms);
	send(10);
	BOOST_TEST_REQUIRE(session.shows("Capture finished (3s)"));
	BOOST_TEST(std::regex_search(session.screen, std::regex("max: 0\\.[1-9]")));

	const boost::property_tree::ptree exported = quit_and_read_export();
	BOOST_TEST(exported.get<int>("summary.total_packets") == 10);
	const auto total = exported.get<double>("summary.total_bytes");
	BOOST_TEST(sampled_bytes(exported) > 0.8 * total);
	BOOST_TEST(sampled_bytes(exported) < 1.01 * total);
}

BOOST_FIXTURE_TEST_CASE(traffic_after_the_last_whole_second_is_sampled, Loopback) {
	BOOST_TEST_REQUIRE(session.shows("time: 1s"));
	std::this_thread::sleep_for(300ms);
	send(100);
	BOOST_TEST_REQUIRE(session.shows("Total packets: 100"));

	const boost::property_tree::ptree exported = quit_and_read_export();
	const auto total = exported.get<double>("summary.total_bytes");
	BOOST_TEST(sampled_bytes(exported) > 0.8 * total);
	BOOST_TEST(sampled_bytes(exported) < 1.01 * total);
	BOOST_TEST(exported.get<double>("summary.bandwidth") == 0.0, "the bandwidth is that of the whole second before");
}

BOOST_FIXTURE_TEST_CASE(second_ctrl_c_does_not_cost_the_export, Loopback) {
	BOOST_TEST_REQUIRE(session.shows("time: 0s"));
	send(10);
	BOOST_TEST_REQUIRE(session.shows("Total packets: 10"));

	session.press(CTRL_C);
	std::this_thread::sleep_for(100ms);
	session.send_signal(SIGINT);

	BOOST_TEST(read_export().get<int>("summary.total_packets") == 10);
	BOOST_TEST(session.exit_code == EXIT_SUCCESS);
}

BOOST_FIXTURE_TEST_CASE(packets_that_find_no_room_are_counted, Loopback) {
	constexpr int flood = 20000;
	BOOST_TEST_REQUIRE(session.shows("time: 0s"));
	BOOST_TEST(session.screen.find("0 dropped") != std::string::npos);
	session.send_signal(SIGSTOP);
	send(flood);
	session.send_signal(SIGCONT);
	BOOST_TEST_REQUIRE(session.shows("Capture finished (3s)"));

	const std::string while_running = session.screen.substr(0, session.screen.rfind("time: "));
	BOOST_TEST(std::regex_search(while_running, std::regex(", [1-9][0-9]* dropped")));

	const boost::property_tree::ptree exported = quit_and_read_export();
	const int received = exported.get<int>("summary.total_packets");
	const int dropped = exported.get<int>("summary.dropped_packets");
	BOOST_TEST(received < flood);
	BOOST_TEST(received + dropped == flood);
	BOOST_TEST(session.screen.find(", " + std::to_string(dropped) + " dropped)") != std::string::npos);
}

BOOST_FIXTURE_TEST_CASE(bandwidth_is_sampled_once_a_second_with_the_date, Loopback) {
	const auto started = static_cast<double>(std::time(nullptr));
	BOOST_TEST_REQUIRE(session.shows("Capture finished (3s)"));

	const boost::property_tree::ptree exported = quit_and_read_export();
	std::vector<double> times;
	for (const auto &[_, sample] : exported.get_child("bandwidth_history")) {
		times.push_back(sample.get<double>("time"));
	}

	BOOST_TEST_REQUIRE(times.size() >= 2);
	BOOST_TEST(times.front() > started);
	BOOST_TEST(times.back() < started + 30.0);
	for (std::size_t i = 1; i < times.size(); ++i) {
		BOOST_TEST(times[i] - times[i - 1] >= 0.9);
		BOOST_TEST(times[i] - times[i - 1] < 2.0);
	}
}

BOOST_FIXTURE_TEST_CASE(refreshing_the_screen_keeps_the_scroll_position, LoopbackInSmallTerminal) {
	BOOST_TEST_REQUIRE(session.shows("time: 0s"));
	BOOST_TEST(session.screen.find("Transport protocols") != std::string::npos);
	session.press(PAGE_DOWN);
	BOOST_TEST_REQUIRE(session.shows("time: 1s"));

	session.screen.clear();

	BOOST_TEST_REQUIRE(session.shows("time: 2s"));
	BOOST_TEST(session.screen.find("Bandwidth: ") != std::string::npos);
	BOOST_TEST(session.screen.find("Transport protocols") == std::string::npos);
}

BOOST_FIXTURE_TEST_CASE(waiting_for_traffic_costs_little, Loopback) {
	BOOST_TEST_REQUIRE(session.shows("Capture finished (3s)"));

	BOOST_TEST(quit_and_count_packets() == 0);
	BOOST_TEST(session.exit_code == 0);
	BOOST_TEST(session.cpu_seconds < 0.5);
	BOOST_TEST(session.screen.size() < 2000000);
}

BOOST_AUTO_TEST_SUITE_END();
