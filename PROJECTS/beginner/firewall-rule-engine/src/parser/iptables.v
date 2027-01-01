/*
©AngelaMos | 2026
iptables.v

Parser for iptables-save output format

Reads the *table / :CHAIN POLICY / -A rule / COMMIT structure that
iptables-save produces, with or without the packet counters of
iptables-save -c. Ruleset.rules holds the rules in the order the kernel
checks them, so an -I line is stored as the -A line it turns into, at the
position it asks for. tokenize_iptables splits each rule line into
tokens while respecting double quotes and backslash escapes so log
prefixes like "DROPPED: " stay intact. An apostrophe is plain text, as it
is for iptables-restore. parse_iptables_rule walks the token stream
option by option (-p, -s, -d, --dport, --state, -j, etc.) building a Rule
struct. A ! token applies to the option right after it and to nothing
else, so "! -s 10.0.0.0/8" sets NetworkAddr.negated. An option that
MatchCriteria has no field for goes into MatchCriteria.unsupported with
its arguments. So does a limit ahead of another match module: modules run
in the order they are written, so it counts packets the rest of the rule
does not match, and the model has no field for a position. Target
arguments are stored in nftables spelling, which is the one form both
exporters read, and one without such a spelling goes into unsupported as
well. Chain default policies (":INPUT DROP [0:0]") are stored in
Ruleset.policies, and every declared chain, user-defined ones included,
in Ruleset.chains.

Key exports:
  parse_iptables - Parses a full iptables-save string into a Ruleset

Connects to:
  config/config.v - reads iptables_modules, reject_reasons, log_levels, limit defaults,
                     default_queue
  parser/common.v - calls store_condition, parse_rate, parse_number, parse_action,
                     parse_table, parse_chain_type for every token type, strip_counters,
                     target argument helpers
  models/models.v - imports Rule, Ruleset, Chain, MatchCriteria, Action, Table
  main.v          - called from parse_ruleset when format is .iptables
*/

module parser

import src.config
import src.models { Action, Chain, MatchCriteria, Rule, Ruleset, Table }

const iptables_fields = {
	'-p':                  Field.protocol
	'--protocol':          Field.protocol
	'-s':                  Field.source
	'--source':            Field.source
	'--src':               Field.source
	'-d':                  Field.destination
	'--destination':       Field.destination
	'--dst':               Field.destination
	'--sport':             Field.src_ports
	'--sports':            Field.src_ports
	'--source-port':       Field.src_ports
	'--source-ports':      Field.src_ports
	'--dport':             Field.dst_ports
	'--dports':            Field.dst_ports
	'--destination-port':  Field.dst_ports
	'--destination-ports': Field.dst_ports
	'-i':                  Field.in_iface
	'--in-interface':      Field.in_iface
	'-o':                  Field.out_iface
	'--out-interface':     Field.out_iface
	'--state':             Field.states
	'--ctstate':           Field.states
	'--icmp-type':         Field.icmp_types
	'--icmpv6-type':       Field.icmp_types
}

const iptables_module_fields = [Field.src_ports, .dst_ports, .states, .icmp_types]

pub fn parse_iptables(content string) !Ruleset {
	mut ruleset := Ruleset{
		source: .iptables
	}
	mut current_table := Table.filter
	lines := content.split('\n')
	for i, line in lines {
		trimmed := line.trim_space()
		if trimmed.len == 0 || trimmed.starts_with('#') {
			continue
		}
		if trimmed == 'COMMIT' {
			continue
		}
		if trimmed.starts_with('*') {
			current_table = parse_table(trimmed[1..]) or { return error('line ${i + 1}: ${err}') }
			continue
		}
		if trimmed.starts_with(':') {
			chain_name, policy := parse_chain_policy(trimmed) or {
				return error('line ${i + 1}: ${err}')
			}
			chain := models.iptables_chain(current_table, chain_name)
			declare_chain(mut ruleset, chain)
			if policy != .no_verdict {
				ruleset.policies[chain.key()] = policy
			}
			continue
		}
		command := strip_counters(trimmed)
		if command.starts_with('-A') {
			ruleset.rules << parse_iptables_rule(command, current_table, i + 1)
			continue
		}
		if command.starts_with('-I') {
			append, position := parse_insert(command)
			rule := parse_iptables_rule(append, current_table, i + 1)
			if !insert_rule(mut ruleset, rule, position) {
				ruleset.warnings << 'line ${i + 1} inserts a rule at position ${position}, which the chain ${rule.chain} does not have'
			}
			continue
		}
		ruleset.warnings << 'line ${i + 1} is not in iptables-save format and was skipped: ${trimmed}'
	}
	ruleset.family = iptables_family(content, ruleset.rules)
	ruleset.rules = ruleset.rules.map(it.in_family(ruleset.family))
	return ruleset
}

fn parse_insert(line string) (string, int) {
	chain, rest := split_word(line[2..])
	number, conditions := split_word(rest)
	if number.is_int() {
		return '-A ${chain} ${conditions}', number.int()
	}
	return '-A ${chain} ${rest}', 1
}

fn split_word(s string) (string, string) {
	text := s.trim_space()
	word := text.fields()[0] or { '' }
	return word, text[word.len..].trim_space()
}

fn insert_rule(mut ruleset Ruleset, rule Rule, position int) bool {
	chain := ruleset.rules_by_chain()[rule.chain_key()]
	index := chain[position - 1] or { ruleset.rules.len }
	ruleset.rules.insert(index, rule)
	return position >= 1 && position <= chain.len + 1
}

fn iptables_family(content string, rules []Rule) string {
	if content.contains('Generated by iptables-save') {
		return 'ip'
	}
	is_v6 := content.contains('Generated by ip6tables-save') || rules.any(it.criteria.is_v6())
	return if is_v6 { 'ip6' } else { 'ip' }
}

fn declare_chain(mut ruleset Ruleset, chain Chain) Chain {
	for i, known in ruleset.chains {
		if known.key() == chain.key() {
			if chain.hook.len > 0 {
				ruleset.chains[i] = chain
			}
			return ruleset.chains[i]
		}
	}
	ruleset.chains << chain
	return chain
}

fn parse_table_header(line string) !Table {
	if !line.starts_with('*') {
		return error('expected table header starting with *')
	}
	return parse_table(line[1..])
}

fn parse_chain_policy(line string) !(string, Action) {
	if !line.starts_with(':') {
		return error('expected chain policy starting with :')
	}
	parts := line[1..].fields()
	if parts.len < 2 {
		return error('invalid chain policy: ${line}')
	}
	chain_name := parts[0]
	if parts[1] == '-' {
		return chain_name, Action.no_verdict
	}
	action := parse_action(parts[1])!
	return chain_name, action
}

fn parse_iptables_rule(line string, current_table Table, line_num int) Rule {
	tokens := tokenize_iptables(line)
	mut chain := ''
	mut criteria := MatchCriteria{}
	mut action := Action.no_verdict
	mut target := ''
	mut is_goto := false
	mut target_args := []string{}
	mut late := []string{}
	mut i := 0

	for i < tokens.len {
		start := i
		negated := tokens[i] == '!' && i + 1 < tokens.len
		if negated {
			i++
		}
		option := tokens[i]
		value := tokens[i + 1] or { '' }
		mut understood := true
		match option {
			'-A' {
				chain = value
			}
			'-m', '--match' {
				understood = value in config.iptables_modules
				if value == 'limit' {
					understood = criteria.limit_rate == none
					criteria.limit_rate = config.default_limit_rate
					criteria.limit_burst = config.default_limit_burst
				}
			}
			'--limit' {
				if rate := parse_rate(value) {
					criteria.limit_rate = rate
				} else {
					understood = false
				}
			}
			'--limit-burst' {
				if burst := parse_number(value, max_int) {
					criteria.limit_burst = burst
				} else {
					understood = false
				}
			}
			'--comment' {
				criteria.comment = value
			}
			'-j', '--jump', '-g', '--goto' {
				action = parse_target(value)
				is_goto = option in ['-g', '--goto']
				if action == .jump {
					target = value
				}
			}
			else {
				if field := iptables_fields[option] {
					understood = store_condition(mut criteria, Condition{
						field:   field
						values:  value.split(',')
						negated: negated
					})
					if understood && criteria.limit_rate != none && field in iptables_module_fields {
						late << tokens[start..i + 2].join(' ')
					}
				} else if arg := nft_target_arg(option, value) {
					target_args << arg
				} else {
					understood = false
				}
			}
		}
		if negated && option !in iptables_fields {
			understood = false
		}
		i++
		if understood {
			i++
			continue
		}
		for i < tokens.len && tokens[i] != '!' && !tokens[i].starts_with('-') {
			i++
		}
		criteria.unsupported << tokens[start..i].join(' ')
	}
	if late.len > 0 {
		criteria.unsupported << '-m limit ahead of ${late.join(' ')}'
	}

	return Rule{
		table:       current_table
		chain:       chain
		chain_type:  parse_chain_type(chain)
		action:      action
		criteria:    criteria
		target:      target
		is_goto:     is_goto
		target_args: target_args.filter(it.len > 0).join(' ')
		line_number: line_num
		raw_text:    line
		source:      .iptables
	}
}

fn parse_target(name string) Action {
	if name != name.to_upper() {
		return .jump
	}
	return parse_action(name) or { Action.jump }
}

fn nft_target_arg(option string, value string) !string {
	return match option {
		'--log-prefix' { 'prefix "${value.replace('"', "'")}"' }
		'--log-level' { log_level_arg(parse_log_level(value)!) }
		'--reject-with' { reject_reason_arg(parse_reject_reason(value)!) }
		'--to-destination', '--to-source' { 'to ${parse_nat_address(value)!}' }
		'--to-ports' { 'to :${value}' }
		'--queue-num' { parse_queue(value)! }
		else { error('unknown target option: ${option}') }
	}
}

fn parse_nat_address(s string) !string {
	return if s.contains('/') { error('nftables cannot shift a port range: ${s}') } else { s }
}

fn parse_queue(s string) !string {
	return if s == config.default_queue { '' } else { error('not the default queue: ${s}') }
}

fn parse_log_level(s string) !string {
	if s.is_int() {
		return config.log_levels[s.int()] or { error('unknown log level: ${s}') }
	}
	for level in config.log_levels {
		if s.starts_with(level) {
			return level
		}
	}
	return error('unknown log level: ${s}')
}

fn parse_reject_reason(s string) !string {
	for nft_reason, iptables_reason in config.reject_reasons {
		if s == iptables_reason {
			return nft_reason
		}
	}
	return error('unknown reject reason: ${s}')
}

fn tokenize_iptables(line string) []string {
	mut tokens := []string{}
	mut current := []u8{}
	mut in_quote := false
	mut escaped := false

	for ch in line.bytes() {
		if in_quote {
			if escaped {
				current << ch
				escaped = false
			} else if ch == `\\` {
				escaped = true
			} else if ch == `"` {
				in_quote = false
				tokens << current.bytestr()
				current.clear()
			} else {
				current << ch
			}
		} else if ch == `"` {
			in_quote = true
		} else if ch == ` ` || ch == `\t` {
			if current.len > 0 {
				tokens << current.bytestr()
				current.clear()
			}
		} else {
			current << ch
		}
	}
	if current.len > 0 {
		tokens << current.bytestr()
	}
	return tokens
}
