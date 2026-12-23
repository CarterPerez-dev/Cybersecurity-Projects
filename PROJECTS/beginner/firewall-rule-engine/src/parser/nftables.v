/*
©AngelaMos | 2026
nftables.v

Parser for nftables ruleset format

Works on tokens instead of lines, so a set may span several lines and
several statements may share one. tokenize_nft keeps a quoted string in
one token with its quotes, which means text inside a comment can never
look like a keyword, and it rejects a file whose braces do not match.
Every block is then read as a list of statements: a table holds chains
and named objects (sets, maps, flowtables), a chain holds its hook, its
policy and its rules. Objects are kept as raw text because an export has
to define the sets its rules refer to. An include or a define next to
them leaves a warning, because rules or values may be missing. The chains
go into the Ruleset once the whole file has been read: a base chain
"input" is only shown as INPUT if its table has no other chain of that
name. parse_nft_rule reads one statement expression by expression. An
expression that MatchCriteria has no field for goes into
MatchCriteria.unsupported, so the rule is never mistaken for a wider one.
A limit or log ahead of another condition goes there as well: it counts
or logs packets the rest of the rule does not match, and the model has no
field for a position. Some statements only apply to one IP version or to
TCP without naming it as a condition, such as "reject with icmp" and
"dnat ip to", so the parser adds that condition itself. In an ip or ip6
table the version says nothing and is left out.

Key exports:
  parse_nftables - Parses a full nftables ruleset string into a Ruleset

Connects to:
  config/config.v   - reads nft_families, ipv4_statements, ipv6_statements, nft_resets,
                       nft_unfollowed, nft_transports, nft_separators, nft_statements,
                       nft_order_sensitive, default_limit_burst, default_queue
  parser/common.v   - calls store_condition, parse_rate, parse_number, parse_action,
                       parse_table, parse_chain_type, target argument helpers
  parser/iptables.v - calls declare_chain
  models/models.v   - imports Rule, Ruleset, Chain, MatchCriteria, Action, Table
  main.v            - called from parse_ruleset when format is .nftables
*/

module parser

import src.config
import src.models { Action, Chain, MatchCriteria, Rule, Ruleset, Table }

const nft_fields = {
	'tcp sport':    Field.src_ports
	'tcp dport':    Field.dst_ports
	'udp sport':    Field.src_ports
	'udp dport':    Field.dst_ports
	'sctp sport':   Field.src_ports
	'sctp dport':   Field.dst_ports
	'ip saddr':     Field.source
	'ip daddr':     Field.destination
	'ip6 saddr':    Field.source
	'ip6 daddr':    Field.destination
	'meta nfproto': Field.ip_version
	'ip protocol':  Field.protocol
	'meta l4proto': Field.protocol
	'ct state':     Field.states
	'icmp type':    Field.icmp_types
	'icmpv6 type':  Field.icmp_types
	'iif':          Field.in_iface
	'iifname':      Field.in_iface
	'meta iif':     Field.in_iface
	'meta iifname': Field.in_iface
	'oif':          Field.out_iface
	'oifname':      Field.out_iface
	'meta oif':     Field.out_iface
	'meta oifname': Field.out_iface
}

struct NftToken {
	text  string
	line  int
	start int
	end   int
}

struct NftReader {
	content string
	tokens  []NftToken
mut:
	pos int
}

struct NftChain {
	chain  Chain
	policy Action
	rules  []NftReader
}

fn (r NftReader) more() bool {
	return r.pos < r.tokens.len
}

fn (r NftReader) peek() string {
	return if r.more() { r.tokens[r.pos].text } else { '' }
}

fn (mut r NftReader) next() string {
	text := r.peek()
	if r.more() {
		r.pos++
	}
	return text
}

fn (mut r NftReader) take(text string) bool {
	if r.peek() != text {
		return false
	}
	r.pos++
	return true
}

fn (r NftReader) line() int {
	return r.tokens[0].line
}

fn (r NftReader) text() string {
	return r.content[r.tokens[0].start..r.tokens.last().end]
}

fn (r NftReader) text_since(start int) string {
	return r.content[r.tokens[start].start..r.tokens[r.pos - 1].end].fields().join(' ')
}

fn (r NftReader) warning(reason string) string {
	return 'line ${r.line()} ${reason}: ${r.text().fields().join(' ')}'
}

fn (mut r NftReader) skip_until(stops []string) {
	mut depth := 0
	for r.more() {
		token := r.peek()
		if depth == 0 && token in stops {
			return
		}
		if token == '{' {
			depth++
		} else if token == '}' {
			depth--
		}
		r.pos++
	}
}

fn (mut r NftReader) slice_until(stops []string) NftReader {
	start := r.pos
	r.skip_until(stops)
	return NftReader{
		content: r.content
		tokens:  r.tokens[start..r.pos]
	}
}

fn (mut r NftReader) statement() ?NftReader {
	for r.peek() in config.nft_separators {
		r.pos++
	}
	if !r.more() {
		return none
	}
	return r.slice_until(config.nft_separators)
}

fn (mut r NftReader) block() ?NftReader {
	r.skip_until(['{'])
	if !r.take('{') {
		return none
	}
	return r.slice_until(['}'])
}

pub fn parse_nftables(content string) !Ruleset {
	mut ruleset := Ruleset{
		source: .nftables
	}
	mut reader := NftReader{
		content: content
		tokens:  tokenize_nft(content)!
	}
	mut blocks := []NftChain{}
	for {
		mut statement := reader.statement() or { break }
		if statement.peek() == 'table' {
			blocks << parse_nft_table(mut ruleset, mut statement)!
		} else if statement.peek() !in config.nft_resets || blocks.len > 0 {
			ruleset.warnings << statement.warning('is outside of any table and was skipped')
		}
	}
	chains := blocks.map(it.chain)
	for block in blocks {
		add_nft_chain(mut ruleset, block, chains)
	}
	return ruleset
}

fn parse_nft_table(mut ruleset Ruleset, mut header NftReader) ![]NftChain {
	header.next()
	family := if header.peek() in config.nft_families { header.next() } else { 'ip' }
	table_name := header.next()
	mut chains := []NftChain{}
	mut body := header.block() or { return chains }
	for {
		mut statement := body.statement() or { break }
		if statement.peek() == 'chain' {
			chains << parse_nft_chain(mut statement, family, table_name)!
			continue
		}
		if statement.peek() in config.nft_unfollowed {
			ruleset.warnings << statement.warning('is not followed, so rules or values may be missing')
		}
		ruleset.objects['${family} ${table_name}'] << statement.text()
	}
	return chains
}

fn parse_nft_chain(mut header NftReader, family string, table_name string) !NftChain {
	header.next()
	name := header.next()
	mut body := header.block() or { NftReader{} }
	mut hook := ''
	mut kind := ''
	mut priority := ''
	mut policy := Action.no_verdict
	mut rules := []NftReader{}
	for {
		statement := body.statement() or { break }
		match statement.peek() {
			'type' {
				spec := statement.tokens.map(it.text).join(' ')
				kind = spec.find_between('type ', ' hook ')
				hook = spec.find_between(' hook ', ' priority ')
				priority = spec.all_after(' priority ')
			}
			'policy' {
				policy = parse_action(statement.tokens.last().text) or {
					return error('line ${statement.line()}: ${err}')
				}
			}
			'comment' {}
			else {
				rules << statement
			}
		}
	}
	return NftChain{
		chain:  Chain{
			family:   family
			table:    table_name
			name:     name
			hook:     hook
			kind:     kind
			priority: priority
		}
		policy: policy
		rules:  rules
	}
}

fn add_nft_chain(mut ruleset Ruleset, block NftChain, chains []Chain) {
	chain := declare_chain(mut ruleset, Chain{
		...block.chain
		label: nft_chain_label(block.chain, chains)
	})
	key := chain.key()
	if block.policy != .no_verdict {
		ruleset.policies[key] = block.policy
	} else if chain.hook.len > 0 && key !in ruleset.policies {
		ruleset.policies[key] = .accept
	}
	for statement in block.rules {
		ruleset.rules << parse_nft_rule(statement, chain).in_family(chain.family)
	}
}

fn nft_chain_label(chain Chain, chains []Chain) string {
	if parse_chain_type(chain.name) == .custom {
		return chain.name
	}
	label := chain.name.to_upper()
	namesakes := chains.filter(it.family == chain.family && it.table == chain.table
		&& it.name.to_upper() == label)
	is_base_chain := namesakes.any(it.hook.len > 0)
	return if is_base_chain && namesakes.all(it.name == chain.name) { label } else { chain.name }
}

fn parse_nft_rule(statement NftReader, chain Chain) Rule {
	mut r := statement
	mut criteria := MatchCriteria{}
	mut action := Action.no_verdict
	mut target := ''
	mut is_goto := false
	mut target_args := ''
	mut log_args := ?string(none)
	mut early := ''
	mut late := []string{}

	for r.more() {
		start := r.pos
		word := r.next()
		mut understood := true
		match word {
			'accept', 'drop', 'return' {
				action = parse_action(word) or { Action.no_verdict }
			}
			'queue' {
				action = .queue
				if r.take('num') || r.take('to') {
					understood = r.next() == config.default_queue
				}
			}
			'continue' {}
			'jump', 'goto' {
				action = .jump
				target = r.next()
				is_goto = word == 'goto'
			}
			'reject' {
				action = .reject
				target_args = r.reject_args(mut criteria)
			}
			'snat', 'dnat', 'masquerade', 'redirect' {
				action = parse_action(word) or { Action.no_verdict }
				is_v6 := r.take('ip6')
				r.take('ip')
				if r.take('to') {
					address := r.next()
					target_args = 'to ${address}'
					understood = !is_v6 && address.contains_only('0123456789.:-')
				}
			}
			'log' {
				args := r.log_args()
				understood = log_args == none
				if understood {
					log_args = args
				}
			}
			'limit' {
				understood = r.store_limit(mut criteria)
			}
			'counter' {
				if r.take('packets') {
					r.next()
					r.take('bytes')
					r.next()
				} else if r.take('name') {
					r.next()
				}
			}
			'comment' {
				criteria.comment = r.next().trim('"')
			}
			else {
				understood = r.store_expression(mut criteria, word)
			}
		}
		text := r.text_since(start)
		if config.ipv4_statements.any(text.starts_with(it)) {
			criteria.ip_version = .ipv4
		} else if config.ipv6_statements.any(text.starts_with(it)) {
			criteria.ip_version = .ipv6
		}
		is_condition := word == 'limit' || word !in config.nft_statements
		if is_condition && early.len > 0 {
			late << text
		} else if !understood {
			criteria.unsupported << text
		} else if early.len == 0 && word in config.nft_order_sensitive {
			early = text
		}
	}
	if late.len > 0 {
		criteria.unsupported << '${early} ahead of ${late.join(' ')}'
	}
	if action == .no_verdict {
		if args := log_args {
			action = .log
			target_args = args
			log_args = none
		}
	}

	return Rule{
		family:      chain.family
		table:       parse_table(chain.iptables_table()) or { Table.filter }
		table_name:  chain.table
		chain:       chain.label
		chain_type:  parse_chain_type(chain.hook)
		action:      action
		criteria:    criteria
		target:      target
		is_goto:     is_goto
		target_args: target_args
		log_args:    log_args
		line_number: statement.line()
		raw_text:    statement.text()
		source:      .nftables
	}
}

fn (mut r NftReader) store_expression(mut c MatchCriteria, word string) bool {
	start := r.pos - 1
	selector := if word in nft_fields { word } else { '${word} ${r.next()}' }
	field := nft_fields[selector] or {
		r.pos = start
		r.skip_until(config.nft_statements)
		return false
	}
	negated := r.take('!=')
	mut values := r.operand()
	if field in [Field.in_iface, Field.out_iface] {
		values = values.map(iptables_iface(it))
	}
	if word in config.nft_transports && !store_condition(mut c, Condition{
		field:  .protocol
		values: [word]
	}) {
		return false
	}
	return store_condition(mut c, Condition{
		field:   field
		values:  values
		negated: negated
	})
}

fn (mut r NftReader) operand() []string {
	mut values := []string{}
	if r.take('{') {
		for r.more() && !r.take('}') {
			token := r.next()
			if token !in [',', '\n'] {
				values << token
			}
		}
		return values
	}
	values << r.next()
	for r.take(',') {
		values << r.next()
	}
	return values
}

fn iptables_iface(name string) string {
	plain := name.trim('"')
	return if plain.ends_with('*') { plain[..plain.len - 1] + '+' } else { plain }
}

fn (mut r NftReader) store_limit(mut c MatchCriteria) bool {
	if !r.take('rate') {
		return false
	}
	c.limit_rate = parse_rate(r.next()) or { return false }
	c.limit_burst = config.default_limit_burst
	if !r.take('burst') {
		return true
	}
	c.limit_burst = parse_number(r.next(), max_int) or { return false }
	return r.take('packets')
}

fn (mut r NftReader) log_args() string {
	mut args := []string{}
	for r.peek() in ['prefix', 'level'] {
		option := r.next()
		value := r.next()
		args << if option == 'level' { log_level_arg(value) } else { 'prefix ${value}' }
	}
	return args.filter(it.len > 0).join(' ')
}

fn (mut r NftReader) reject_args(mut c MatchCriteria) string {
	if !r.take('with') {
		return ''
	}
	protocol := r.next()
	if protocol == 'tcp' {
		store_condition(mut c, Condition{
			field:  .protocol
			values: [protocol]
		})
		return 'with tcp ${r.next()}'
	}
	r.take('type')
	return reject_reason_arg('${protocol} type ${r.next()}')
}

fn tokenize_nft(content string) ![]NftToken {
	mut tokens := []NftToken{}
	mut open_braces := []int{}
	mut line := 1
	mut i := 0
	for i < content.len {
		ch := content[i]
		start := i
		i++
		if ch == `#` {
			for i < content.len && content[i] != `\n` {
				i++
			}
			continue
		}
		if ch == `\\` && i < content.len && content[i] == `\n` {
			line++
			i++
			continue
		}
		if ch.is_space() && ch != `\n` {
			continue
		}
		if ch == `"` {
			i = content.index_after('"', i) or { return error('line ${line}: unclosed string') } + 1
		} else if ch == `!` && i < content.len && content[i] == `=` {
			i++
		} else if ch !in [`\n`, `;`, `,`, `{`, `}`] {
			for i < content.len && !content[i].is_space()
				&& content[i] !in [`;`, `,`, `{`, `}`, `"`, `#`, `!`] {
				i++
			}
		}
		tokens << NftToken{
			text:  content[start..i]
			line:  line
			start: start
			end:   i
		}
		match ch {
			`\n` {
				line++
			}
			`{` {
				open_braces << line
			}
			`}` {
				if open_braces.len == 0 {
					return error('line ${line}: } without a matching {')
				}
				open_braces.pop()
			}
			else {}
		}
	}
	if open_braces.len > 0 {
		return error('line ${open_braces.last()}: { is never closed')
	}
	return tokens
}
