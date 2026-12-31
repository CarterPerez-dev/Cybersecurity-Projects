/*
©AngelaMos | 2026
display.v

Terminal output formatting for rulesets, findings, and diffs

Prints the reports of load, analyze, optimize and diff, which never call println directly. Every
color and style goes through paint, which leaves the text alone when it is redirected or when
NO_COLOR is set, so a saved report contains no escape codes. print_rule_table renders a fixed-width
table with columns for rule number, chain, protocol, source, destination, ports, and action,
followed by every other condition the rule has. Actions are color-coded green for ACCEPT, red for
DROP/REJECT, yellow for LOG. print_findings counts analyzer results by severity and prints them in
the order they come, with colored brackets and the suggestion arrow. compare_rulesets turns every
chain into a list of its policy and its rules in order and compares the lists. print_diff shows the
entries that only one side has, and the chains whose rules come in a different order. Two rulesets
in different formats are compared by the iptables chain each nftables chain corresponds to. If two
correspond to the same one, only one is compared with it, because a packet has to pass both. A rule
that logs and decides, or that lists more ICMP types or ports than one iptables rule holds, is
compared as the rules iptables needs for it, unless the export refuses to split it.

Key exports:
  print_banner     - Renders the boxed FWRULE header with version
  print_heading    - Renders the title line of a section
  print_warnings   - Reports lines the parser skipped on stderr
  print_rule_table - Renders a tabular view of all rules in a Ruleset
  print_summary    - Shows format, rule count, chains, policies, and partly read rules
  print_findings   - Renders a list of analyzer Findings with severity counts
  print_finding    - Renders a single Finding with colored severity tag
  print_diff       - Prints what compare_rulesets found
  compare_rulesets - Compares two Rulesets chain by chain
  Difference       - Entries of one side only, and chains in a different order

Connects to:
  config/config.v - reads column widths, Unicode symbols, version, no_color_variable, nft_unfollowed
  models/models.v - imports Ruleset, Chain, Finding, Action, Severity
  main.v          - called from cmd_load, cmd_analyze, cmd_optimize and cmd_diff
*/

module display

import arrays
import os
import term
import src.config
import src.models { Action, Chain, Finding, Ruleset, Severity }

pub struct Difference {
pub mut:
	only_left  []string
	only_right []string
	reordered  []string
}

pub fn (d Difference) is_empty() bool {
	return d.only_left.len == 0 && d.only_right.len == 0 && d.reordered.len == 0
}

fn paint(style fn (string) string, text string) string {
	return if os.getenv(config.no_color_variable).len > 0 {
		text
	} else {
		term.colorize(style, text)
	}
}

pub fn print_banner() {
	side := paint(term.bold, paint(term.cyan, '│'))
	name := paint(term.bold, 'FWRULE')
	version := paint(term.dim, 'v' + config.version)
	subtitle := paint(term.dim, 'Firewall Rule Engine for iptables/nft')
	println('')
	println(paint(term.bold, paint(term.cyan, '┌─────────────────────────────────────────┐')))
	println('${side}  ${name} ${version}                          ${side}')
	println('${side}  ${subtitle}  ${side}')
	println(paint(term.bold, paint(term.cyan, '└─────────────────────────────────────────┘')))
	println('')
}

pub fn print_heading(title string) {
	println(paint(term.bold, '  ${title}'))
}

pub fn print_warnings(rs Ruleset) {
	for warning in rs.warnings {
		eprintln('warning: ${warning}')
	}
}

pub fn print_rule_table(rs Ruleset) {
	header := pad_right('#', config.col_num) + pad_right('Chain', config.col_chain) +
		pad_right('Proto', config.col_proto) + pad_right('Source', config.col_source) +
		pad_right('Dest', config.col_dest) + pad_right('Ports', config.col_ports) +
		pad_right('Action', config.col_action) + 'Other conditions'
	println(paint(term.bold, header))
	println('${'─'.repeat(header.len)}')

	for i, rule in rs.rules {
		num := pad_right('${i + 1}', config.col_num)
		chain := pad_right(rule.chain_key(), config.col_chain)
		proto := pad_right(rule.criteria.protocol.str(), config.col_proto)
		src := pad_right(format_addr(rule.criteria.source), config.col_source)
		dst := pad_right(format_addr(rule.criteria.destination), config.col_dest)
		ports := pad_right(format_ports(rule.criteria.dst_ports), config.col_ports)
		action := colorize_action(rule.action, pad_right(rule.verdict(), config.col_action))
		conditions := paint(term.dim, rule.criteria.other_conditions().join('  '))
		println('${num}${chain}${proto}${src}${dst}${ports}${action}${conditions}')
	}
	println('')
}

pub fn print_finding(f Finding) {
	severity_str := colorize_severity(f.severity, f.severity.str())
	println('  ${severity_str} ${paint(term.bold, f.title)}')
	println('    ${f.description}')
	if f.rule_indices.len > 0 {
		rule_nums := f.rule_indices.map('${it + 1}')
		println('    ${paint(term.dim, 'Rules:')} ${rule_nums.join(', ')}')
	}
	if f.suggestion.len > 0 {
		println('    ${paint(term.dim, config.sym_arrow)} ${paint(term.green, f.suggestion)}')
	}
	println('')
}

pub fn print_findings(findings []Finding) {
	if findings.len == 0 {
		println('  ${paint(term.green, config.sym_check)} No issues found')
		return
	}
	mut criticals := 0
	mut warnings := 0
	mut infos := 0
	for f in findings {
		match f.severity {
			.critical { criticals++ }
			.warning { warnings++ }
			.info { infos++ }
		}
	}
	print_heading('Findings: ${findings.len} total')
	if criticals > 0 {
		println('    ${paint(term.red, '${criticals} critical')}')
	}
	if warnings > 0 {
		println('    ${paint(term.yellow, '${warnings} warnings')}')
	}
	if infos > 0 {
		println('    ${paint(term.cyan, '${infos} info')}')
	}
	println('')
	for f in findings {
		print_finding(f)
	}
}

pub fn print_summary(rs Ruleset) {
	print_heading('Ruleset Summary')
	println('    ${paint(term.dim, 'Format:')}  ${rs.source.str()}')
	println('    ${paint(term.dim, 'Rules:')}   ${rs.rules.len}')
	chains := rs.all_chains()
	rules := rs.rules_by_chain()
	println('    ${paint(term.dim, 'Chains:')}  ${chains.len}')
	for chain in chains {
		key := chain.key()
		policy_str := if p := rs.policies[key] {
			colorize_action(p, p.str())
		} else {
			paint(term.dim, '-')
		}
		println('      ${key}: ${rules[key].len} rules (policy: ${policy_str})')
	}
	mut partial := []string{}
	for i, rule in rs.rules {
		if rule.criteria.unsupported.len > 0 {
			partial << '${i + 1}'
		}
	}
	if partial.len > 0 {
		println('    ${paint(term.dim, 'Partial:')} rules with conditions fwrule does not model: ${partial.join(', ')}')
	}
	println('')
}

pub fn print_diff(left Ruleset, right Ruleset) {
	print_heading('Ruleset Comparison')
	println('    ${paint(term.dim, 'Left:')}  ${left.source.str()} (${left.rules.len} rules)')
	println('    ${paint(term.dim, 'Right:')} ${right.source.str()} (${right.rules.len} rules)')
	println('')
	diff := compare_rulesets(left, right)
	if diff.is_empty() {
		println('  ${paint(term.green, config.sym_check)} Rulesets are equivalent')
		return
	}
	if diff.only_left.len > 0 {
		print_heading('Only in left:')
		for entry in diff.only_left {
			println('    ${paint(term.red, '- ' + entry)}')
		}
	}
	if diff.only_right.len > 0 {
		print_heading('Only in right:')
		for entry in diff.only_right {
			println('    ${paint(term.green, '+ ' + entry)}')
		}
	}
	if diff.reordered.len > 0 {
		println('${paint(term.bold, '  Same rules in a different order:')} ${diff.reordered.join(', ')}')
	}
	println('')
}

pub fn compare_rulesets(left Ruleset, right Ruleset) Difference {
	mut iptables_family := ?string(none)
	if left.source != right.source {
		iptables_family = if left.source == .iptables { left.family } else { right.family }
	}
	mut own_names := map[string]bool{}
	for chain in arrays.append(left.chains, right.chains) {
		if chain.hook.len > 0 && chain.label == chain.name {
			own_names[chain.key()] = true
		}
	}
	left_chains := comparable_chains(left, iptables_family, own_names)
	right_chains := comparable_chains(right, iptables_family, own_names)
	mut names := left_chains.keys()
	names << right_chains.keys().filter(it !in left_chains)

	mut diff := Difference{}
	for name in names {
		left_common, only_left := split_by(left_chains[name], right_chains[name])
		right_common, only_right := split_by(right_chains[name], left_chains[name])
		diff.only_left << only_left.map('${name}\t${it}')
		diff.only_right << only_right.map('${name}\t${it}')
		if left_common != right_common {
			diff.reordered << name
		}
	}
	return diff
}

fn comparable_chains(rs Ruleset, iptables_family ?string, own_names map[string]bool) map[string][]string {
	mut result := map[string][]string{}
	rules := rs.rules_by_chain()
	mut chains := rs.all_chains()
	if family := iptables_family {
		made_by_iptables := chains.filter(is_iptables_chain(it, family))
		others := chains.filter(!is_iptables_chain(it, family))
		chains = arrays.append(made_by_iptables, others)
	}
	for chain in chains {
		mut entries := []string{}
		policy := rs.policy_of(chain)
		if policy != .accept {
			entries << 'policy ${policy}'
		}
		for i in rules[chain.key()] {
			rule := rs.rules[i].in_family(iptables_family or { '' })
			parts := rule.iptables_rules() or { rule.single_actions() }
			entries << parts.map(it.str())
		}
		if family := iptables_family {
			mut key := iptables_key(chain, family)
			if result[key].len > 0 {
				key += ' (${chain.name})'
			}
			result[key] << entries
			continue
		}
		if rs.source == .nftables && chain.hook.len > 0 && entries.len > 0 {
			entries << '${chain.kind} hook ${chain.hook} priority ${chain.priority_number()}'
		}
		own_name := models.chain_key(chain.family, chain.table, chain.name)
		key := if own_name in own_names { own_name } else { chain.key() }
		result[key] << entries
	}
	for table, objects in rs.objects {
		compared := objects.filter(iptables_family == none || changes_rules(it))
		result['table ${table}'] << compared.map(it.fields().join(' ')).sorted()
	}
	return result
}

fn changes_rules(object string) bool {
	return object.fields()[0] in config.nft_unfollowed || models.is_dormant(object)
}

fn is_iptables_chain(chain Chain, iptables_family string) bool {
	return chain.family == iptables_family && chain.table == chain.iptables_table()
		&& chain.name == chain.iptables_name()
}

fn iptables_key(chain Chain, iptables_family string) string {
	family := if chain.family == iptables_family { '' } else { chain.family }
	return models.chain_key(family, chain.iptables_table(), chain.iptables_name())
}

fn split_by(entries []string, others []string) ([]string, []string) {
	mut unmatched := others.clone()
	mut common := []string{}
	mut own := []string{}
	for entry in entries {
		position := unmatched.index(entry)
		if position < 0 {
			own << entry
			continue
		}
		unmatched.delete(position)
		common << entry
	}
	return common, own
}

fn format_addr(addr ?models.NetworkAddr) string {
	if a := addr {
		return truncate(a.str(), config.col_source - 2)
	}
	return '*'
}

fn format_ports(ports []models.PortSpec) string {
	if ports.len == 0 {
		return '*'
	}
	strs := ports.map(it.str())
	return truncate(strs.join(','), config.col_ports - 2)
}

fn colorize_action(a Action, text string) string {
	return match a {
		.accept { paint(term.green, text) }
		.drop { paint(term.red, text) }
		.reject { paint(term.red, text) }
		.log { paint(term.yellow, text) }
		else { text }
	}
}

fn colorize_severity(s Severity, text string) string {
	return match s {
		.critical { paint(term.bold, paint(term.red, '[${text}]')) }
		.warning { paint(term.yellow, '[${text}]') }
		.info { paint(term.cyan, '[${text}]') }
	}
}

fn pad_right(s string, width int) string {
	if s.len >= width {
		return s + ' '
	}
	return s + ' '.repeat(width - s.len)
}

fn truncate(s string, max_len int) string {
	if s.len <= max_len {
		return s
	}
	if max_len <= 3 {
		return s[..max_len]
	}
	return s[..max_len - 3] + '...'
}
