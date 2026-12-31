/*
filter.cpp

Turns the values of -f into one BPF expression

A single lowercase word in front of the first colon is a key. Anything else
is a BPF expression, such as "host 2001:db8::1". Unknown keys and empty
values throw, because a filter that is ignored would let all traffic through.
Values of the same key are alternatives, everything else has to match as
well. The names in SERVICES stand for ports, any other protocol name is
handed to BPF as it is.

Connects to:
  filter.hpp - filter and filter_type
  main.cpp - calls parse() for every -f, then get_bpf_filter()
*/

#include "../../include/cli/filter.hpp"
#include <algorithm>
#include <array>
#include <map>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace {
constexpr std::array<std::pair<std::string_view, filter_type>, 7> KEYS{{
	{"proto", PROTOCOL},
	{"protocol", PROTOCOL},
	{"port", PORT},
	{"ip", IP_TYPE},
	{"src", IP_SRC},
	{"dst", IP_DEST},
	{"dest", IP_DEST},
}};

constexpr std::array<std::pair<std::string_view, std::string_view>, 6> SERVICES{{
	{"dns", "port 53"},
	{"http", "port 80"},
	{"https", "port 443"},
	{"ssh", "port 22"},
	{"ftp", "port 21"},
	{"smtp", "port 25"},
}};

template <typename Table> auto look_up(const Table &table, std::string_view name) {
	return std::ranges::find(table, name, &Table::value_type::first);
}

bool is_word(std::string_view text) {
	return std::ranges::all_of(text, [](char c) { return c >= 'a' && c <= 'z'; });
}

std::string to_bpf(const filter &f) {
	switch (f.type) {
	case PROTOCOL: {
		const auto *const service = look_up(SERVICES, f.val);
		return service == SERVICES.end() ? f.val : std::string(service->second);
	}
	case PORT:
		return "port " + f.val;
	case IP_SRC:
		return "src host " + f.val;
	case IP_DEST:
		return "dst host " + f.val;
	case IP_TYPE:
		if (f.val == "v4" || f.val == "4" || f.val == "ipv4") {
			return "ip";
		}
		if (f.val == "v6" || f.val == "6" || f.val == "ipv6") {
			return "ip6";
		}
		throw std::invalid_argument("Unknown IP type: '" + f.val + "'");
	default:
		return f.val;
	}
}

std::string join(const std::vector<std::string> &parts, const std::string &word) {
	if (parts.size() == 1) {
		return parts.front();
	}
	std::string result;
	for (const std::string &part : parts) {
		if (!result.empty()) {
			result += " " + word + " ";
		}
		result += "(" + part + ")";
	}
	return result;
}
} // namespace

filter parse(const std::string &str) {
	const auto pos = str.find(':');
	const std::string key = str.substr(0, pos);
	if (pos == std::string::npos || !is_word(key)) {
		return {.type = BPF, .val = str};
	}

	const auto *const known = look_up(KEYS, key);
	if (known == KEYS.end()) {
		throw std::invalid_argument("Unknown filter key '" + key + "' in '" + str +
									"', use proto, port, ip, src, dst, or a BPF expression");
	}
	const std::string value = str.substr(pos + 1);
	if (value.find_first_not_of(' ') == std::string::npos) {
		throw std::invalid_argument("Nothing follows the colon in filter '" + str + "'");
	}
	return {.type = known->second, .val = value};
}

std::string get_bpf_filter(const std::vector<filter> &f) {
	std::map<filter_type, std::vector<std::string>> alternatives;
	std::vector<std::string> conditions;
	for (const filter &x : f) {
		if (x.type == BPF) {
			conditions.push_back(x.val);
		} else {
			alternatives[x.type].push_back(to_bpf(x));
		}
	}
	for (const auto &[_, parts] : alternatives) {
		conditions.push_back(join(parts, "or"));
	}
	return join(conditions, "and");
}
