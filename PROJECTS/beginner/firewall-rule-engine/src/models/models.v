/*
©AngelaMos | 2026
models.v

Domain types for firewall rule representation and matching

Every rule parsed from iptables or nftables input lands in the same
unified Rule struct so the analyzer and generator never need to know
which format the original file used. Enums use explicit u8 backing for
compact storage when rulesets grow large. NetworkAddr and PortSpec carry
a negated flag so "! -s 10.0.0.0/8" round-trips cleanly through parse,
analyze, and export. MatchCriteria.unsupported holds the text of every
condition the other fields cannot express, so no module mistakes such a
rule for a wider one. MatchCriteria.ip_version is set for a rule that
only matches one IP version in a table that carries both, which is easy
to miss when no address says so. Rule.str names everything that decides
what a rule does, which makes two rules with the same text
interchangeable. Rule.iptables_rules splits a rule into the ones iptables
needs for it, so that the diff compares what the export writes. A Chain
records where the kernel runs it, and chain_key names it uniquely across
tables and address families. ip_to_u32 and cidr_contains power the
superset and overlap checks in the conflict analyzer by converting
dotted-quad addresses to a single u32 for prefix comparison.

Key exports:
  Protocol      - Network protocol enum (tcp, udp, icmp, icmpv6, all, sctp, gre)
  IpVersion     - IP version a rule is limited to (any, ipv4, ipv6)
  Action        - Firewall target action (accept, drop, reject, log, NAT variants)
  Table         - Netfilter table (filter, nat, mangle, raw, security)
  ChainType     - Built-in chain identifiers plus custom
  RuleSource    - Discriminates iptables from nftables origin
  Severity      - Finding severity for analyzer output (info, warning, critical)
  ConnState     - Bitflag set for conntrack states (new, established, related, invalid)
  NetworkAddr   - IP address with CIDR prefix length and negation
  PortSpec      - Single port or port range with negation
  MatchCriteria - Full match tuple: protocol, addresses, ports, interfaces, conntrack
  Rule          - One firewall rule: table, chain, action, criteria, line number, raw text
  Chain         - One declared chain: family, table, name, hook, type, priority
  Finding       - Analyzer result: severity, title, description, affected rules, suggestion
  Ruleset       - Collection of rules, chains and chain default policies
  version_of_family - IP version of the packets in a table of an address family
  no_conn_states - An empty ConnState value
  state_names   - Lists the names of the states set in a ConnState
  host_prefix   - Prefix length of a single host for an address
  ip_to_u32     - Converts dotted-quad IPv4 string to a 32-bit integer
  cidr_contains - Tests whether one CIDR prefix fully contains another
  port_range_contains - Tests whether one port range fully contains another
  chain_key     - Unique name of a chain, "INPUT" or "nat INPUT"
  iptables_chain - Describes an iptables chain with its hook, type and priority
  is_dormant    - Tests whether a statement of an nftables table switches the table off

Connects to:
  config/config.v   - reads prefix lengths, builtin_chains, priority maps, multiport_max,
                       icmpx_answers, default_limit_burst
  parser/common.v   - imports all enums and structs for parsing
  parser/iptables.v - imports Rule, Ruleset, Chain, MatchCriteria, Action, Table
  parser/nftables.v - imports Rule, Ruleset, Chain, MatchCriteria, Action, Table
  analyzer/conflict.v  - imports Rule, Ruleset, MatchCriteria, Finding, Action, NetworkAddr, PortSpec
  analyzer/optimizer.v - imports Rule, Ruleset, Chain, MatchCriteria, IpVersion, Finding, Action
  generator/generator.v - imports RuleSource
  generator/export.v    - imports Rule, Ruleset, Chain, NetworkAddr, PortSpec, Protocol, RuleSource
  display/display.v     - imports Ruleset, Chain, Finding, Action, Severity
*/

module models

import src.config

pub enum Protocol as u8 {
	tcp
	udp
	icmp
	icmpv6
	all
	sctp
	gre
}

pub fn (p Protocol) str() string {
	return match p {
		.tcp { 'tcp' }
		.udp { 'udp' }
		.icmp { 'icmp' }
		.icmpv6 { 'icmpv6' }
		.all { 'all' }
		.sctp { 'sctp' }
		.gre { 'gre' }
	}
}

pub enum IpVersion as u8 {
	any
	ipv4
	ipv6
}

pub fn (v IpVersion) str() string {
	return match v {
		.any { 'any' }
		.ipv4 { 'IPv4' }
		.ipv6 { 'IPv6' }
	}
}

pub fn version_of_family(family string) IpVersion {
	return match family {
		'ip' { .ipv4 }
		'ip6' { .ipv6 }
		else { .any }
	}
}

pub enum Action as u8 {
	accept
	drop
	reject
	log
	masquerade
	snat
	dnat
	return_action
	jump
	queue
	redirect
	no_verdict
}

pub fn (a Action) str() string {
	return match a {
		.accept { 'ACCEPT' }
		.drop { 'DROP' }
		.reject { 'REJECT' }
		.log { 'LOG' }
		.masquerade { 'MASQUERADE' }
		.snat { 'SNAT' }
		.dnat { 'DNAT' }
		.return_action { 'RETURN' }
		.jump { 'JUMP' }
		.queue { 'QUEUE' }
		.redirect { 'REDIRECT' }
		.no_verdict { 'NONE' }
	}
}

pub enum Table as u8 {
	filter
	nat
	mangle
	raw
	security
}

pub fn (t Table) str() string {
	return match t {
		.filter { 'filter' }
		.nat { 'nat' }
		.mangle { 'mangle' }
		.raw { 'raw' }
		.security { 'security' }
	}
}

pub enum ChainType as u8 {
	input
	output
	forward
	prerouting
	postrouting
	custom
}

pub fn (c ChainType) str() string {
	return match c {
		.input { 'INPUT' }
		.output { 'OUTPUT' }
		.forward { 'FORWARD' }
		.prerouting { 'PREROUTING' }
		.postrouting { 'POSTROUTING' }
		.custom { 'CUSTOM' }
	}
}

pub enum RuleSource as u8 {
	iptables
	nftables
}

pub fn (r RuleSource) str() string {
	return match r {
		.iptables { 'iptables' }
		.nftables { 'nftables' }
	}
}

pub enum Severity as u8 {
	info
	warning
	critical
}

pub fn (s Severity) str() string {
	return match s {
		.info { 'INFO' }
		.warning { 'WARNING' }
		.critical { 'CRITICAL' }
	}
}

@[flag]
pub enum ConnState {
	new_conn
	established
	related
	invalid
	untracked
}

// V 0.5.3 cannot compile ConnState.zero() outside the module that declares
// the enum, so every other module has to call this function instead.
pub fn no_conn_states() ConnState {
	return ConnState.zero()
}

pub fn state_names(states ConnState) []string {
	mut names := []string{}
	if states.has(.new_conn) {
		names << 'NEW'
	}
	if states.has(.established) {
		names << 'ESTABLISHED'
	}
	if states.has(.related) {
		names << 'RELATED'
	}
	if states.has(.invalid) {
		names << 'INVALID'
	}
	if states.has(.untracked) {
		names << 'UNTRACKED'
	}
	return names
}

pub struct NetworkAddr {
pub:
	address string
	cidr    int = config.cidr_max_v4
	negated bool
}

pub fn host_prefix(address string) int {
	return if address.contains(':') { config.cidr_max_v6 } else { config.cidr_max_v4 }
}

pub fn (n NetworkAddr) is_v6() bool {
	return n.address.contains(':')
}

pub fn (n NetworkAddr) ip_version() IpVersion {
	return if n.is_v6() { .ipv6 } else { .ipv4 }
}

pub fn (n NetworkAddr) is_any() bool {
	return n.cidr == 0 && !n.negated
}

pub fn (n NetworkAddr) str() string {
	mut s := ''
	if n.negated {
		s += '!'
	}
	s += n.address
	if n.cidr != host_prefix(n.address) {
		s += '/${n.cidr}'
	}
	return s
}

pub fn ip_to_u32(ip string) !u32 {
	parts := ip.split('.')
	if parts.len != 4 {
		return error('invalid IPv4 address: ${ip}')
	}
	mut result := u32(0)
	for part in parts {
		trimmed := part.trim_space()
		if trimmed.len == 0 {
			return error('invalid octet in address: ${ip}')
		}
		for ch in trimmed.bytes() {
			if ch < `0` || ch > `9` {
				return error('invalid octet in address: ${ip}')
			}
		}
		val := trimmed.int()
		if val < 0 || val > 255 {
			return error('invalid octet in address: ${ip}')
		}
		result = (result << 8) | u32(val)
	}
	return result
}

pub fn cidr_contains(outer NetworkAddr, inner NetworkAddr) bool {
	outer_ip := ip_to_u32(outer.address) or { return false }
	inner_ip := ip_to_u32(inner.address) or { return false }
	if outer.cidr > inner.cidr {
		return false
	}
	if outer.cidr == 0 {
		return true
	}
	shift := u32(32 - outer.cidr)
	return (outer_ip >> shift) == (inner_ip >> shift)
}

pub struct PortSpec {
pub:
	start   int
	end     int = -1
	negated bool
}

pub fn (p PortSpec) str() string {
	mut s := ''
	if p.negated {
		s += '!'
	}
	s += '${p.start}'
	if p.end > 0 && p.end != p.start {
		s += ':${p.end}'
	}
	return s
}

pub fn (p PortSpec) effective_end() int {
	if p.end < 0 {
		return p.start
	}
	return p.end
}

pub fn port_range_contains(outer PortSpec, inner PortSpec) bool {
	return outer.start <= inner.start && outer.effective_end() >= inner.effective_end()
}

pub struct MatchCriteria {
pub mut:
	ip_version        IpVersion
	protocol          Protocol = .all
	source            ?NetworkAddr
	destination       ?NetworkAddr
	src_ports         []PortSpec
	dst_ports         []PortSpec
	in_iface          ?string
	in_iface_negated  bool
	out_iface         ?string
	out_iface_negated bool
	states            ConnState
	icmp_types        []string
	limit_rate        ?string
	limit_burst       ?int
	comment           ?string
	unsupported       []string
}

pub fn (c MatchCriteria) is_v6() bool {
	return c.ip_version == .ipv6 || c.protocol == .icmpv6
}

pub fn (c MatchCriteria) other_conditions() []string {
	mut conditions := []string{}
	if c.ip_version != .any && c.source == none && c.destination == none
		&& c.protocol !in [.icmp, .icmpv6] {
		conditions << '${c.ip_version} only'
	}
	if iface := c.in_iface {
		sign := if c.in_iface_negated { '!' } else { '' }
		conditions << 'in ${sign}${iface}'
	}
	if iface := c.out_iface {
		sign := if c.out_iface_negated { '!' } else { '' }
		conditions << 'out ${sign}${iface}'
	}
	if c.src_ports.len > 0 {
		conditions << 'sport ${ports_text(c.src_ports)}'
	}
	if !c.states.is_empty() {
		conditions << 'state ${state_names(c.states).join(',')}'
	}
	if c.icmp_types.len > 0 {
		conditions << 'type ${c.icmp_types.sorted().join(',')}'
	}
	if rate := c.limit_rate {
		conditions << 'limit ${rate} burst ${c.limit_burst or { config.default_limit_burst }}'
	}
	conditions << c.unsupported
	return conditions
}

fn ports_text(ports []PortSpec) string {
	return merge_ports(ports).map(it.str()).join(',')
}

fn merge_ports(ports []PortSpec) []PortSpec {
	mut ranges := []PortSpec{}
	for port in ports.sorted(a.start < b.start) {
		if ranges.len == 0 || port.start > ranges.last().effective_end() + 1 {
			ranges << port
			continue
		}
		previous := ranges.pop()
		ranges << PortSpec{
			...previous
			end: int_max(previous.effective_end(), port.effective_end())
		}
	}
	return ranges
}

fn multiport_slots(ports []PortSpec) int {
	ranges := ports.filter(it.effective_end() > it.start)
	return ports.len + ranges.len
}

fn multiport_chunks(ports []PortSpec) ![][]PortSpec {
	if multiport_slots(ports) <= config.multiport_max {
		return [ports]
	}
	mut chunks := [][]PortSpec{}
	mut chunk := []PortSpec{}
	for port in merge_ports(ports) {
		if multiport_slots(chunk) + multiport_slots([port]) > config.multiport_max {
			chunks << chunk
			chunk = []PortSpec{}
		}
		chunk << port
	}
	chunks << chunk
	if chunks.len > 1 && ports[0].negated {
		return error('iptables cannot exclude more than ${config.multiport_max} ports in one rule')
	}
	return chunks
}

pub struct Rule {
pub:
	family      string
	table       Table = .filter
	table_name  string
	chain       string
	chain_type  ChainType
	action      Action = .no_verdict
	criteria    MatchCriteria
	target      string
	is_goto     bool
	target_args string
	log_args    ?string
	line_number int
	raw_text    string
	source      RuleSource
}

fn (r Rule) full_table_name() string {
	return if r.table_name.len > 0 { r.table_name } else { r.table.str() }
}

pub fn (r Rule) chain_key() string {
	return chain_key(r.family, r.full_table_name(), r.chain)
}

pub fn (r Rule) target_key() string {
	return chain_key(r.family, r.full_table_name(), r.target)
}

pub fn (r Rule) is_terminal() bool {
	return r.is_goto || r.action !in [.log, .jump, .no_verdict]
}

pub fn (r Rule) logs() bool {
	return r.action == .log || r.log_args != none
}

pub fn (r Rule) in_family(family string) Rule {
	version := r.criteria.ip_version
	return Rule{
		...r
		target_args: config.icmpx_answers[family][r.target_args] or { r.target_args }
		criteria:    MatchCriteria{
			...r.criteria
			ip_version: if version == version_of_family(family) { .any } else { version }
		}
	}
}

pub fn (r Rule) iptables_rules() ![]Rule {
	c := r.criteria
	types := if c.icmp_types.len > 1 { c.icmp_types.map([it]) } else { [c.icmp_types] }
	mut parts := []MatchCriteria{}
	for icmp_types in types {
		for src_ports in multiport_chunks(c.src_ports)! {
			for dst_ports in multiport_chunks(c.dst_ports)! {
				parts << MatchCriteria{
					...c
					icmp_types: icmp_types
					src_ports:  src_ports
					dst_ports:  dst_ports
				}
			}
		}
	}
	if parts.len > 1 && c.limit_rate != none {
		return error('this takes ${parts.len} iptables rules, which cannot share one rate limit')
	}
	mut rules := []Rule{}
	for part in parts {
		rules << Rule{
			...r
			criteria: part
		}.single_actions()
	}
	return rules
}

pub fn (r Rule) single_actions() []Rule {
	args := r.log_args or { return [r] }
	verdict := Rule{
		...r
		log_args: none
	}
	return [
		Rule{
			...verdict
			action:      .log
			target:      ''
			is_goto:     false
			target_args: args
		},
		verdict,
	]
}

pub fn (r Rule) verdict() string {
	name := if r.is_goto { 'GOTO' } else { r.action.str() }
	return '${name} ${r.target}'.trim_space()
}

pub fn (r Rule) str() string {
	mut parts := []string{}
	parts << r.criteria.protocol.str()
	if src := r.criteria.source {
		parts << src.str()
	} else {
		parts << '*'
	}
	if dst := r.criteria.destination {
		parts << dst.str()
	} else {
		parts << '*'
	}
	if r.criteria.dst_ports.len > 0 {
		parts << ports_text(r.criteria.dst_ports)
	} else {
		parts << '*'
	}
	parts << '${r.verdict()} ${r.target_args}'.trim_space()
	parts << r.criteria.other_conditions()
	if args := r.log_args {
		parts << 'log ${args}'.trim_space()
	}
	return parts.join('\t')
}

pub struct Chain {
pub:
	family   string
	table    string
	name     string
	label    string
	hook     string
	kind     string
	priority string
}

pub fn (c Chain) key() string {
	return chain_key(c.family, c.table, c.label)
}

pub fn (c Chain) iptables_table() string {
	return match true {
		c.kind == 'nat' { 'nat' }
		c.kind == 'route' { 'mangle' }
		c.kind == 'filter' && c.table == 'nat' { 'filter' }
		c.table in config.builtin_chains { c.table }
		else { 'filter' }
	}
}

pub fn (c Chain) iptables_name() string {
	return if c.hook.len > 0 { c.hook.to_upper() } else { c.name }
}

pub fn (c Chain) priority_number() string {
	names := if c.family == 'bridge' { config.nft_bridge_priorities } else { config.nft_priorities }
	words := c.priority.fields()
	base := names[words[0] or { '' }] or { return c.priority }
	return (base + words[1..].join('').int()).str()
}

pub fn chain_key(family string, table string, label string) string {
	mut parts := []string{}
	if family !in ['', 'inet'] {
		parts << family
	}
	if table != 'filter' {
		parts << table
	}
	parts << label
	return parts.join(' ')
}

pub fn iptables_chain(table Table, name string) Chain {
	if name !in config.builtin_chains[table.str()] {
		return Chain{
			table: table.str()
			name:  name
			label: name
		}
	}
	kind := match true {
		table == .nat { 'nat' }
		table == .mangle && name == 'OUTPUT' { 'route' }
		else { 'filter' }
	}
	priority := if table == .nat {
		config.nat_priorities[name]
	} else {
		config.table_priorities[table.str()]
	}
	return Chain{
		table:    table.str()
		name:     name
		label:    name
		hook:     name.to_lower()
		kind:     kind
		priority: priority.str()
	}
}

pub fn is_dormant(object string) bool {
	return object.starts_with('flags') && object.contains('dormant')
}

pub struct Finding {
pub:
	severity     Severity
	title        string
	description  string
	rule_indices []int
	suggestion   string
}

pub struct Ruleset {
pub mut:
	rules    []Rule
	chains   []Chain
	policies map[string]Action
	objects  map[string][]string
	warnings []string
	family   string = 'ip'
	source   RuleSource
}

pub fn (rs Ruleset) policy_of(chain Chain) Action {
	return rs.policies[chain.key()] or { Action.accept }
}

pub fn (rs Ruleset) family_of(chain Chain) string {
	return if chain.family.len > 0 { chain.family } else { rs.family }
}

pub fn (rs Ruleset) rules_by_chain() map[string][]int {
	mut result := map[string][]int{}
	for i, rule in rs.rules {
		result[rule.chain_key()] << i
	}
	return result
}

pub fn (rs Ruleset) all_chains() []Chain {
	mut chains := rs.chains.clone()
	mut keys := chains.map(it.key())
	for rule in rs.rules {
		if rule.chain_key() !in keys {
			chains << Chain{
				...iptables_chain(rule.table, rule.chain)
				family: rule.family
				table:  rule.full_table_name()
			}
			keys << rule.chain_key()
		}
	}
	return chains
}
