/*
©AngelaMos | 2026
export.v

Conversion of a parsed Ruleset into iptables or nftables text

export_ruleset returns an error that names every line it cannot convert.
It never writes a rule with a condition missing, because that rule would
match more traffic than the original. A rule that stays in its own format
is written from its original text. A rule that changes format goes
through rule_to_iptables or rule_to_nftables. Chains come from
Ruleset.all_chains, so a chain without rules keeps its policy, and in an
nftables file each one keeps the hook, type and priority it was declared
with. One nftables rule can need several iptables rules, which
Rule.iptables_rules returns. An iptables file covers IPv4 only and has no
place for tables that filter a bridge or ARP, so export_notes tells the
caller what an nftables ruleset loses on the way there. The priority of a
chain gets lost as well, and neither an error nor a note says so:
iptables has a fixed one for each built-in chain, so a chain can end up
on the other side of NAT, where a DROP may miss packets it caught before.
A dormant table is refused, because in iptables its rules would apply.

Key exports:
  export_ruleset - Converts a Ruleset to iptables or nftables string output
  export_notes   - Lists what the exported file does not cover

Connects to:
  config/config.v - reads builtin_chains, reject_reasons, log_levels, ipv4_families,
                     nft_statements, nft_transports, nft_comment_max, iptables_name_max
  models/models.v - imports Rule, Ruleset, Chain, NetworkAddr, PortSpec, Protocol, RuleSource
  main.v          - called from cmd_export
*/

module generator

import src.config
import src.models { Chain, NetworkAddr, PortSpec, Protocol, Rule, RuleSource, Ruleset }

pub fn export_ruleset(rs Ruleset, fmt RuleSource) !string {
	mut problems := rs.warnings.clone()
	text := match fmt {
		.iptables { export_as_iptables(rs, mut problems) }
		.nftables { export_as_nftables(rs, mut problems) }
	}
	if problems.len > 0 {
		return error(problems.join('\n'))
	}
	return text
}

pub fn export_notes(rs Ruleset, fmt RuleSource) []string {
	if rs.source == fmt || fmt == .nftables {
		return []
	}
	mut notes := []string{}
	chains := rs.all_chains()
	ipv6_rules := rs.rules.filter(is_ipv6_only(it)).map(it.line_number.str())
	if ipv6_rules.len > 0 {
		notes << 'rules that never match IPv4 were left out: line ${ipv6_rules.join(', ')}'
	}
	mut tables := map[string]bool{}
	for chain in chains {
		if chain.family !in config.ipv4_families {
			tables['${chain.family} ${chain.table}'] = true
		}
	}
	if tables.len > 0 {
		notes << 'tables an iptables file cannot hold were left out: ${tables.keys().join(', ')}'
	}
	if chains.any(it.hook.len > 0 && it.family in ['inet', 'ip6']) {
		notes << 'iptables rules cover IPv4 only, so this file does not filter IPv6'
	}
	return notes
}

fn is_ipv6_only(r Rule) bool {
	return r.family == 'ip6' || (r.family in config.ipv4_families && r.criteria.is_v6())
}

fn export_as_iptables(rs Ruleset, mut problems []string) string {
	chains_in_file := rs.all_chains()
	rules := rs.rules_by_chain()
	mut tables := map[string][]Chain{}
	for chain in chains_in_file {
		if chain.family in config.ipv4_families {
			tables[chain.iptables_table()] << chain
		}
	}
	if chains_in_file.len > 0 && tables.len == 0 {
		problems << 'an iptables file holds IPv4 rules and none of these tables filter IPv4'
	}
	for table, objects in rs.objects {
		if table.all_before(' ') in config.ipv4_families && objects.any(models.is_dormant(it)) {
			problems << 'table ${table} is dormant, so none of its rules apply, and iptables cannot switch a table off'
		}
	}
	mut blocks := []string{}
	for table, chains in tables {
		mut names := map[string]bool{}
		mut lines := ['*${table}']
		for chain in chains {
			name := chain.iptables_name()
			check_iptables_chain(chain, table, names) or {
				problems << 'chain ${chain.name}: ${err}'
			}
			names[name] = true
			policy := if chain.hook.len > 0 { rs.policy_of(chain).str() } else { '-' }
			lines << ':${name} ${policy} [0:0]'
		}
		for chain in chains {
			for i in rules[chain.key()] {
				rule := rs.rules[i]
				lines << iptables_lines(rule, chain.iptables_name(), names) or {
					problems << 'line ${rule.line_number}: ${err}'
					continue
				}
			}
		}
		lines << 'COMMIT'
		blocks << lines.join('\n')
	}
	return blocks.join('\n\n')
}

fn export_as_nftables(rs Ruleset, mut problems []string) string {
	rules := rs.rules_by_chain()
	mut tables := map[string][]Chain{}
	for chain in rs.all_chains() {
		tables['${rs.family_of(chain)} ${chain.table}'] << chain
	}
	mut lines := []string{}
	for table, chains in tables {
		mut names := map[string]bool{}
		for chain in chains {
			if chain.name in config.nft_statements || chain.name in config.nft_transports {
				problems << 'chain ${chain.name}: nftables reserves that word, so the chain needs another name'
			}
			names[chain.name] = true
		}
		lines << 'table ${table} {'
		for object in rs.objects[table] {
			lines << '    ${object}'
		}
		for chain in chains {
			lines << '    chain ${nft_name(chain, names)} {'
			if chain.hook.len > 0 {
				policy := rs.policy_of(chain).str().to_lower()
				lines << '        type ${chain.kind} hook ${chain.hook} priority ${chain.priority}; policy ${policy};'
			}
			for i in rules[chain.key()] {
				rule := rs.rules[i]
				line := nft_line(rule, names) or {
					problems << 'line ${rule.line_number}: ${err}'
					continue
				}
				lines << '        ${line}'
			}
			lines << '    }'
		}
		lines << '}'
	}
	return lines.join('\n')
}

fn check_iptables_chain(chain Chain, table string, taken map[string]bool) ! {
	name := chain.iptables_name()
	if chain.hook.len > 0 && name !in config.builtin_chains[table] {
		return error('the iptables ${table} table has no ${name} chain')
	}
	if name in taken {
		return error('the iptables ${table} table already has another ${name} chain')
	}
	if name.len > config.iptables_name_max {
		return error('iptables chain names hold ${config.iptables_name_max} characters at most')
	}
}

fn nft_name(chain Chain, taken map[string]bool) string {
	is_free := chain.hook.len > 0 && chain.hook !in taken
	return if chain.family == '' && is_free { chain.hook } else { chain.name }
}

fn iptables_lines(r Rule, chain string, chains map[string]bool) ![]string {
	if r.source == .iptables && r.raw_text.len > 0 {
		return [r.raw_text]
	}
	if r.source == .nftables && r.criteria.is_v6() {
		return []string{}
	}
	check_jump(r, chains)!
	rule := Rule{
		...r.in_family('ip')
		chain: chain
	}
	mut lines := []string{}
	for part in rule.iptables_rules()! {
		lines << rule_to_iptables(part)!
	}
	return lines
}

fn nft_line(r Rule, chains map[string]bool) !string {
	if r.source == .nftables && r.raw_text.len > 0 {
		return r.raw_text
	}
	check_jump(r, chains)!
	return rule_to_nftables(r)!
}

fn check_jump(r Rule, chains map[string]bool) ! {
	if r.action == .jump && r.target !in chains {
		return error('${r.target} is neither a chain of the table this rule goes into nor a target fwrule can convert')
	}
}

fn rule_to_iptables(r Rule) !string {
	c := r.criteria
	if c.unsupported.len > 0 {
		return error('cannot convert: ${c.unsupported.join(' ')}')
	}
	mut parts := []string{}
	parts << '-A ${r.chain}'
	if c.protocol != .all {
		parts << '-p ${c.protocol.str()}'
	}
	if src := c.source {
		sign := if src.negated { '! ' } else { '' }
		parts << '${sign}-s ${src.address}/${src.cidr}'
	}
	if dst := c.destination {
		sign := if dst.negated { '! ' } else { '' }
		parts << '${sign}-d ${dst.address}/${dst.cidr}'
	}
	if iface := c.in_iface {
		sign := if c.in_iface_negated { '! ' } else { '' }
		parts << '${sign}-i ${iface}'
	}
	if iface := c.out_iface {
		sign := if c.out_iface_negated { '! ' } else { '' }
		parts << '${sign}-o ${iface}'
	}
	if !c.states.is_empty() {
		parts << '-m conntrack --ctstate ${models.state_names(c.states).join(',')}'
	}
	if c.src_ports.len > 0 {
		parts << iptables_ports(c.protocol, 'sport', c.src_ports)
	}
	if c.dst_ports.len > 0 {
		parts << iptables_ports(c.protocol, 'dport', c.dst_ports)
	}
	if c.icmp_types.len > 0 {
		option := if c.protocol == .icmpv6 { '--icmpv6-type' } else { '--icmp-type' }
		parts << '${option} ${c.icmp_types.join(',')}'
	}
	if rate := c.limit_rate {
		parts << '-m limit --limit ${rate}'
		if burst := c.limit_burst {
			parts << '--limit-burst ${burst}'
		}
	}
	if comment := c.comment {
		parts << '-m comment --comment ${iptables_quote(comment)}'
	}
	target := iptables_target(r)!
	if target.len > 0 {
		parts << target
	}
	return parts.join(' ')
}

fn iptables_ports(protocol Protocol, option string, ports []PortSpec) string {
	sign := if ports[0].negated { '! ' } else { '' }
	values := ports.map(port_range(it, ':')).join(',')
	return if ports.len == 1 {
		'-m ${protocol.str()} ${sign}--${option} ${values}'
	} else {
		'-m multiport ${sign}--${option}s ${values}'
	}
}

fn port_range(p PortSpec, separator string) string {
	return if p.effective_end() > p.start {
		'${p.start}${separator}${p.end}'
	} else {
		p.start.str()
	}
}

fn iptables_quote(s string) string {
	return '"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'
}

fn iptables_target(r Rule) !string {
	if r.action == .jump {
		return if r.is_goto { '-g ${r.target}' } else { '-j ${r.target}' }
	}
	args := r.target_args
	return match r.action {
		.no_verdict { '' }
		.queue { '-j NFQUEUE' }
		.log { '-j LOG${iptables_log_args(args)!}' }
		.reject { '-j REJECT${iptables_reject_args(args)!}' }
		.dnat { '-j DNAT --to-destination ${args.all_after('to ')}' }
		.snat { '-j SNAT --to-source ${args.all_after('to ')}' }
		.masquerade, .redirect { '-j ${r.action.str()}${iptables_port_args(args)}' }
		else { '-j ${r.action.str()}' }
	}
}

fn iptables_port_args(args string) string {
	return if args.len > 0 { ' --to-ports ${args.all_after('to :')}' } else { '' }
}

fn iptables_log_args(args string) !string {
	mut result := ''
	mut unquoted := args
	if args.contains('"') {
		prefix := args.all_after('"').all_before('"')
		result += ' --log-prefix ${iptables_quote(prefix)}'
		unquoted = args.replace('"${prefix}"', '')
	}
	if unquoted.contains('level ') {
		level := unquoted.all_after('level ').all_before(' ')
		number := config.log_levels.index(level)
		if number < 0 {
			return error('cannot convert: log level ${level}')
		}
		result += ' --log-level ${number}'
	}
	return result
}

fn iptables_reject_args(args string) !string {
	if args.len == 0 {
		return ''
	}
	reason := config.reject_reasons[args.all_after('with ')] or {
		return error('cannot convert: reject ${args}')
	}
	return ' --reject-with ${reason}'
}

fn rule_to_nftables(r Rule) !string {
	c := r.criteria
	if c.unsupported.len > 0 {
		return error('cannot convert: ${c.unsupported.join(' ')}')
	}
	mut parts := []string{}
	if iface := c.in_iface {
		parts << 'iifname ${nft_iface(iface, c.in_iface_negated)}'
	}
	if iface := c.out_iface {
		parts << 'oifname ${nft_iface(iface, c.out_iface_negated)}'
	}
	if src := c.source {
		parts << nft_address('saddr', src)
	}
	if dst := c.destination {
		parts << nft_address('daddr', dst)
	}
	if !c.states.is_empty() {
		parts << 'ct state ${models.state_names(c.states).join(',').to_lower()}'
	}
	proto := c.protocol.str()
	if c.icmp_types.len > 0 {
		parts << '${proto} type ${nft_set(c.icmp_types)}'
	} else if c.src_ports.len == 0 && c.dst_ports.len == 0 && c.protocol != .all {
		parts << 'meta l4proto ${proto}'
	}
	if c.src_ports.len > 0 {
		parts << '${proto} sport ${nft_ports(c.src_ports)}'
	}
	if c.dst_ports.len > 0 {
		parts << '${proto} dport ${nft_ports(c.dst_ports)}'
	}
	if rate := c.limit_rate {
		parts << 'limit rate ${rate}'
		if burst := c.limit_burst {
			parts << 'burst ${burst} packets'
		}
	}
	if args := r.log_args {
		parts << 'log ${args}'.trim_space()
	}
	parts << nft_verdict(r)
	if comment := c.comment {
		parts << 'comment ${nft_quote(comment)}'
	}
	return parts.join(' ')
}

fn nft_iface(name string, negated bool) string {
	sign := if negated { '!= ' } else { '' }
	pattern := if name.ends_with('+') { name[..name.len - 1] + '*' } else { name }
	return '${sign}"${pattern}"'
}

fn nft_address(side string, addr NetworkAddr) string {
	family := if addr.is_v6() { 'ip6' } else { 'ip' }
	sign := if addr.negated { '!= ' } else { '' }
	return '${family} ${side} ${sign}${addr.address}/${addr.cidr}'
}

fn nft_ports(ports []PortSpec) string {
	sign := if ports[0].negated { '!= ' } else { '' }
	return sign + nft_set(ports.map(port_range(it, '-')))
}

fn nft_set(items []string) string {
	return if items.len == 1 { items[0] } else { '{ ${items.join(', ')} }' }
}

fn nft_quote(s string) string {
	text := s.replace('"', "'")
	return '"${text.limit(config.nft_comment_max)}"'
}

fn nft_verdict(r Rule) string {
	if r.action == .jump {
		return if r.is_goto { 'goto ${r.target}' } else { 'jump ${r.target}' }
	}
	if r.action == .no_verdict {
		return 'counter'
	}
	return '${r.action.str().to_lower()} ${r.target_args}'.trim_space()
}
