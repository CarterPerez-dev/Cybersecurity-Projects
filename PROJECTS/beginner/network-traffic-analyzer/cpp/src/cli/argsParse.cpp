/*
argsParse.cpp

Defines the command line options, their defaults and the help text

Values that make no sense are refused right here. not_negative() checks the
numbers, and the two operator>> read --sort and --order for Boost and know
only the words that the help names. Boost skips a word without an option in
front of it, so the constructor looks for such a word itself and throws. It
does the same for an interface or a time limit next to a file.

Connects to:
  argsParse.hpp - declares argsParser
  protocolStats.hpp - SortField and SortOrder, the types of --sort and --order
*/

#include "../../include/cli/argsParse.hpp"
#include "../../include/stats/protocolStats.hpp"
#include <algorithm>
#include <climits>
#include <iostream>
#include <string>
#include <vector>

static std::istream &operator>>(std::istream &in, SortField &field) {
	std::string name;
	in >> name;
	if (name == "bytes") {
		field = SortField::Bytes;
	} else if (name == "packets") {
		field = SortField::Packets;
	} else if (name == "ip") {
		field = SortField::Address;
	} else {
		in.setstate(std::ios::failbit);
	}
	return in;
}

static std::istream &operator>>(std::istream &in, SortOrder &order) {
	std::string name;
	in >> name;
	if (name == "asc") {
		order = SortOrder::Ascending;
	} else if (name == "desc") {
		order = SortOrder::Descending;
	} else {
		in.setstate(std::ios::failbit);
	}
	return in;
}

static po::validation_error invalid_value(const std::string &option, int value) {
	po::validation_error error(po::validation_error::invalid_option_value, option, "",
							   po::command_line_style::allow_long);
	error.set_substitute("value", std::to_string(value));
	return error;
}

static po::typed_value<int> *not_negative(const std::string &option, int default_value) {
	return po::value<int>()->default_value(default_value)->notifier([option](int value) {
		if (value < 0) {
			throw invalid_value(option, value);
		}
	});
}

argsParser::argsParser(int argc, char **argv) {
	auto option = desc.add_options();
	option("help,h", "Display this help message and exit");
	option("interfaces", "Display all possible interfaces");
	option("interface,i", po::value<std::string>(),
		   "Network interface to capture packets from (e.g. eth0, wlan0, any), "
		   "without it the first one that --interfaces displays");
	option("count,c", not_negative("count", 0), "Number of packets to capture (0 = unlimited)");
	option("time,t", not_negative("time", INT_MAX), "End a live capture after this many seconds");
	option("offline,r", po::value<std::string>(), "Read packets from an offline pcap file");
	option("filter,f", po::value<std::vector<std::string>>()->composing(),
		   "Traffic filter (can be used multiple times)\n"
		   "  proto:<name>   tcp | udp | icmp | dns\n"
		   "                 http | https | ssh | ftp\n"
		   "                 smtp\n"
		   "  src:<ip>       Source IP address\n"
		   "  dst:<ip>       Destination IP address\n"
		   "  port:<number>  Source or destination port\n"
		   "  ip:<version>   v4 | v6\n"
		   "Anything else is a BPF expression, for example \"tcp port 80\"");
	option("sort,s", po::value<SortField>()->default_value(SortField::Bytes, "bytes"),
		   "Sort the top IP addresses by: bytes | packets | ip");
	option("order,o", po::value<SortOrder>()->default_value(SortOrder::Descending, "desc"), "Sort order: asc | desc");
	option("limit,n", not_negative("limit", 43), "Number of packets to list, newest first");
	option("csv", po::value<std::string>(), "Export analysis results to CSV file");
	option("json", po::value<std::string>(), "Export analysis results to JSON file");

	const po::parsed_options parsed = po::parse_command_line(argc, argv, desc);
	const auto word =
		std::ranges::find_if(parsed.options, [](const po::option &found) { return found.position_key != -1; });
	if (word != parsed.options.end()) {
		throw po::error("unexpected argument '" + word->value.front() +
						"', is an option like -f, -i, or --offline missing in front of it?");
	}
	po::store(parsed, vm);
	po::notify(vm);
	for (const std::string live_option : {"interface", "time"}) {
		if (vm.contains("offline") && vm.contains(live_option) && !vm[live_option].defaulted()) {
			throw po::error("--" + live_option +
							" is for a live capture and has no effect on a file, leave it out or --offline");
		}
	}
}

void argsParser::print_help() const {
	std::cout << "Network Traffic Analyzer\n"
				 "========================\n\n"
				 "Usage:\n"
				 "  ./network-traffic-analyzer [options]\n\n"
				 "Description:\n"
				 "  Captures and analyzes network traffic from live interfaces or\n"
				 "  offline pcap files. Provides protocol statistics, top talkers,\n"
				 "  and bandwidth usage information.\n\n";

	std::cout << desc << "\n";

	std::cout << "Examples:\n"
				 "  ./network-traffic-analyzer -i wlan0 --count 100 --time 10\n"
				 "  ./network-traffic-analyzer -i any --filter port:53\n"
				 "  ./network-traffic-analyzer -i eth0 --filter \"udp and not port 53\"\n"
				 "  ./network-traffic-analyzer --offline traffic.pcap --json result.json\n\n";

	std::cout << "To end the program, press 'q' or Esc to exit.\n";
}
