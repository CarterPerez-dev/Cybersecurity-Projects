/*
©AngelaMos | 2026
common.v

Shared parsing primitives and format auto-detection

Provides the low-level converters that both iptables.v and nftables.v
call: network addresses with optional CIDR or netmask and negation,
single ports and port lists, protocol names and numbers, actions, tables,
chain types, rate limits, ICMP types, and conntrack state flags. A value
that cannot be read is always an error, never a default. Both parsers
turn their own syntax into a Condition and hand it to store_condition,
which either puts it into MatchCriteria or reports that it does not fit,
so the caller can keep the original text instead. What only repeats a
default of both tools is stored like its absence: unless_open,
log_level_arg and reject_reason_arg take care of that. An address also
sets MatchCriteria.ip_version, which is all that is left of 0.0.0.0/0.
detect_format looks for the first line that only one of the formats can
have to choose between the iptables and nftables parsers, because a
config file for nft often starts with "flush ruleset" or a definition.
Protocol and port parsing accept names ("tcp", "ssh") and numbers ("6",
"22") so either style works in rule files.

Key exports:
  parse_network_addr - Parses "!10.0.0.0/8" into a NetworkAddr with negation and CIDR
  parse_port_spec    - Parses "!1024:65535" into a PortSpec with range and negation
  parse_port_list    - Splits "80,443,8080" into a []PortSpec
  parse_protocol     - Converts name or IANA number to Protocol enum
  parse_action       - Converts target string to Action enum
  parse_table        - Converts table name to Table enum
  parse_chain_type   - Maps chain name to ChainType, defaults to .custom
  parse_conn_states  - Splits "ESTABLISHED,RELATED" into a ConnState bitflag set
  detect_format      - Auto-detects whether input is iptables or nftables

Connects to:
  config/config.v     - reads port_max, service_names, limit_units, ICMP type names, defaults
  models/models.v     - imports all enum and struct types
  parser/iptables.v   - calls store_condition, strip_counters, parse_rate, parse_number, parse_action,
                         parse_table, parse_chain_type, target argument helpers
  parser/nftables.v   - calls store_condition, parse_rate, parse_number, parse_action, parse_table,
                         parse_chain_type, target argument helpers
  main.v              - calls detect_format for auto-detection
*/

module parser

import math.bits
import strconv
import src.config
import src.models {
	Action,
	ChainType,
	ConnState,
	IpVersion,
	MatchCriteria,
	NetworkAddr,
	PortSpec,
	Protocol,
	RuleSource,
	Table,
}

enum Field {
	ip_version
	protocol
	source
	destination
	src_ports
	dst_ports
	in_iface
	out_iface
	states
	icmp_types
}

struct Condition {
	field   Field
	values  []string
	negated bool
}

fn store_condition(mut c MatchCriteria, cond Condition) bool {
	value := if cond.values.len == 1 { cond.values[0] } else { '' }
	sign := if cond.negated { '!' } else { '' }
	match cond.field {
		.ip_version {
			version := parse_ip_version(value) or { return false }
			if cond.negated || c.ip_version !in [.any, version] {
				return false
			}
			c.ip_version = version
		}
		.protocol {
			protocol := parse_protocol(value) or { return false }
			if cond.negated || c.protocol !in [Protocol.all, protocol] {
				return false
			}
			c.protocol = protocol
		}
		.source {
			if c.source != none {
				return false
			}
			network := parse_network_addr(sign + value) or { return false }
			c.source = unless_open(network)
			c.ip_version = network.ip_version()
		}
		.destination {
			if c.destination != none {
				return false
			}
			network := parse_network_addr(sign + value) or { return false }
			c.destination = unless_open(network)
			c.ip_version = network.ip_version()
		}
		.src_ports {
			if c.src_ports.len > 0 {
				return false
			}
			c.src_ports = parse_port_list(cond.values.map(sign + it).join(',')) or { return false }
		}
		.dst_ports {
			if c.dst_ports.len > 0 {
				return false
			}
			c.dst_ports = parse_port_list(cond.values.map(sign + it).join(',')) or { return false }
		}
		.in_iface {
			if c.in_iface != none || !is_iface_name(value) {
				return false
			}
			c.in_iface = value
			c.in_iface_negated = cond.negated
		}
		.out_iface {
			if c.out_iface != none || !is_iface_name(value) {
				return false
			}
			c.out_iface = value
			c.out_iface_negated = cond.negated
		}
		.states {
			if cond.negated || !c.states.is_empty() {
				return false
			}
			c.states = parse_conn_states(cond.values.join(',')) or { return false }
		}
		.icmp_types {
			if cond.negated || c.icmp_types.len > 0 {
				return false
			}
			c.icmp_types = parse_icmp_types(cond.values, c.protocol) or { return false }
		}
	}
	return true
}

fn is_iface_name(s string) bool {
	return s !in ['', '+'] && !s.starts_with('$') && !s.starts_with('@')
}

fn parse_number(s string, max int) !int {
	value := strconv.atoi(s)!
	if value < 0 || value > max {
		return error('number out of range: ${s}')
	}
	return value
}

fn parse_ip_version(s string) !IpVersion {
	return match s {
		'ipv4' { .ipv4 }
		'ipv6' { .ipv6 }
		else { error('unknown IP version: ${s}') }
	}
}

pub fn parse_network_addr(s string) !NetworkAddr {
	mut input := s.trim_space()
	mut negated := false
	if input.starts_with('!') {
		negated = true
		input = input[1..].trim_space()
	}
	parts := input.split('/')
	address := parts[0]
	if address.contains(':') {
		if !address.contains_only('0123456789abcdefABCDEF:.') {
			return error('invalid IPv6 address: ${s}')
		}
	} else {
		models.ip_to_u32(address)!
	}
	host_prefix := models.host_prefix(address)
	return NetworkAddr{
		address: address
		cidr:    match parts.len {
			1 { host_prefix }
			2 { parse_prefix_length(parts[1], host_prefix)! }
			else { return error('invalid CIDR notation: ${s}') }
		}
		negated: negated
	}
}

fn parse_prefix_length(s string, max int) !int {
	if max != config.cidr_max_v4 || !s.contains('.') {
		return parse_number(s, max)!
	}
	host_bits := ~models.ip_to_u32(s)!
	if host_bits & (host_bits + 1) != 0 {
		return error('netmask is not a prefix: ${s}')
	}
	return bits.leading_zeros_32(host_bits)
}

fn unless_open(network NetworkAddr) ?NetworkAddr {
	if network.is_any() {
		return none
	}
	return network
}

fn parse_port(s string) !int {
	return config.service_names[s] or { parse_number(s, config.port_max)! }
}

pub fn parse_port_spec(s string) !PortSpec {
	mut input := s.trim_space()
	mut negated := false
	if input.starts_with('!') {
		negated = true
		input = input[1..].trim_space()
	}
	separator := if input.contains(':') { ':' } else { '-' }
	if input in config.service_names || !input.contains(separator) {
		return PortSpec{
			start:   parse_port(input)!
			negated: negated
		}
	}
	bounds := input.split(separator)
	if bounds.len != 2 {
		return error('invalid port range: ${s}')
	}
	low := if bounds[0] == '' && separator == ':' { '0' } else { bounds[0] }
	high := if bounds[1] == '' && separator == ':' { config.port_max.str() } else { bounds[1] }
	start := parse_port(low)!
	end := parse_port(high)!
	if start > end {
		return error('port range is reversed: ${s}')
	}
	return PortSpec{
		start:   start
		end:     end
		negated: negated
	}
}

pub fn parse_port_list(s string) ![]PortSpec {
	mut result := []PortSpec{}
	parts := s.split(',')
	for part in parts {
		trimmed := part.trim_space()
		if trimmed.len == 0 {
			continue
		}
		result << parse_port_spec(trimmed)!
	}
	if result.len == 0 {
		return error('empty port list')
	}
	return result
}

pub fn parse_protocol(s string) !Protocol {
	return match s.to_lower().trim_space() {
		'tcp', '6' { .tcp }
		'udp', '17' { .udp }
		'icmp', '1' { .icmp }
		'icmpv6', 'ipv6-icmp', '58' { .icmpv6 }
		'all', '0' { .all }
		'sctp', '132' { .sctp }
		'gre', '47' { .gre }
		else { error('unknown protocol: ${s}') }
	}
}

pub fn parse_action(s string) !Action {
	return match s.to_upper().trim_space() {
		'ACCEPT' { .accept }
		'DROP' { .drop }
		'REJECT' { .reject }
		'LOG' { .log }
		'MASQUERADE' { .masquerade }
		'SNAT' { .snat }
		'DNAT' { .dnat }
		'RETURN' { .return_action }
		'JUMP' { .jump }
		'QUEUE', 'NFQUEUE' { .queue }
		'REDIRECT' { .redirect }
		else { error('unknown action: ${s}') }
	}
}

pub fn parse_table(s string) !Table {
	return match s.to_lower().trim_space() {
		'filter' { .filter }
		'nat' { .nat }
		'mangle' { .mangle }
		'raw' { .raw }
		'security' { .security }
		else { error('unknown table: ${s}') }
	}
}

pub fn parse_chain_type(s string) ChainType {
	return match s.to_upper().trim_space() {
		'INPUT' { .input }
		'OUTPUT' { .output }
		'FORWARD' { .forward }
		'PREROUTING' { .prerouting }
		'POSTROUTING' { .postrouting }
		else { .custom }
	}
}

pub fn parse_conn_states(s string) !ConnState {
	mut result := models.no_conn_states()
	parts := s.to_upper().split(',')
	for part in parts {
		match part.trim_space() {
			'NEW' { result.set(.new_conn) }
			'ESTABLISHED' { result.set(.established) }
			'RELATED' { result.set(.related) }
			'INVALID' { result.set(.invalid) }
			'UNTRACKED' { result.set(.untracked) }
			else { return error('unknown connection state: ${part}') }
		}
	}
	return result
}

fn parse_icmp_types(values []string, protocol Protocol) ![]string {
	if values == ['any'] {
		return []string{}
	}
	names := if protocol == .icmpv6 { config.icmpv6_type_names } else { config.icmp_type_names }
	mut types := []string{}
	for value in values {
		if value in names.values() {
			types << value
		} else {
			parse_number(value, config.icmp_type_max)!
			types << names[value] or { value }
		}
	}
	return types
}

fn parse_rate(s string) !string {
	count := s.all_before('/')
	unit := s.all_after('/').to_lower()
	parse_number(count, max_int)!
	for name in config.limit_units {
		if unit.len > 0 && name.starts_with(unit) {
			return '${count}/${name}'
		}
	}
	return error('unknown rate: ${s}')
}

fn log_level_arg(level string) string {
	return if level == config.default_log_level { '' } else { 'level ${level}' }
}

fn reject_reason_arg(reason string) string {
	return if reason.ends_with(config.default_reject_reason) { '' } else { 'with ${reason}' }
}

fn strip_counters(line string) string {
	if !line.starts_with('[') {
		return line
	}
	counters, rule := line[1..].split_once(']') or { return line }
	packets, bytes := counters.split_once(':') or { return line }
	return if packets.is_int() && bytes.is_int() { rule.trim_space() } else { line }
}

pub fn detect_format(content string) !RuleSource {
	for line in content.split('\n') {
		text := strip_counters(line.trim_space())
		first_word := text.fields()[0] or { '' }
		if text.starts_with('*') || text.starts_with(':') || first_word in ['-A', '-I'] {
			return .iptables
		}
		if first_word == 'table' {
			return .nftables
		}
	}
	return error('unable to detect ruleset format')
}
