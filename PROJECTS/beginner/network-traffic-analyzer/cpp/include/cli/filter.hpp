/*
filter.hpp

Declares the filters that a user sets with -f

Every -f becomes one filter. Its type says which key stood in front of the
colon, such as proto, port or src, and val is what follows it. BPF marks a
value that has no key and already is a BPF expression.

Key exports:
  parse() - Splits one -f, throws if the key is unknown or has no value
  get_bpf_filter() - Combines all filters into one BPF expression

Connects to:
  filter.cpp - implements both functions
  main.cpp - passes the finished expression on to PcapCapture
*/

#ifndef FILTER_HPP
#define FILTER_HPP
#include <string>
#include <vector>

enum filter_type { PROTOCOL, PORT, IP_TYPE, IP_SRC, IP_DEST, BPF };

struct filter {
	filter_type type;
	std::string val;
};

filter parse(const std::string &str);
std::string get_bpf_filter(const std::vector<filter> &f);

#endif
