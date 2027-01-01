/*
©AngelaMos | 2026
parser_test.v

Tests for parsing primitives, format detection, and full ruleset parsing

Covers every public function in common.v, iptables.v, and nftables.v.
Primitive tests verify network address CIDR, netmask and negation parsing,
single, ranged and named port specs, protocol name and number resolution,
action and table mapping, chain type classification, and conntrack state
flag combinations, and that text which is no IPv4 address, prefix length,
port, rate, ICMP type or state is an error. Format detection tests confirm
heuristic identification of iptables table headers, chain policies, rule
lines, and nftables table blocks, also behind lines that do not tell the
format, and an error for other text. Integration tests load fixture files
from testdata/ to verify rule counts, policy extraction, SSH port rules,
conntrack rules, multiport parsing, rate limits, and NAT/masquerade
actions. Also tests both tokenizers for quoted strings, ip_to_u32 for
valid/invalid addresses, IPv6 address handling, jump and goto targets,
user-defined chains, inserted rules, packet counters, and the conditions
that stay behind as text.

Connects to:
  parser/common.v   - tests parse_network_addr, parse_port_spec, parse_port_list,
                       parse_protocol, parse_action, parse_table, parse_chain_type,
                       parse_conn_states, parse_icmp_types, parse_rate, detect_format
  parser/iptables.v - tests parse_iptables, tokenize_iptables
  parser/nftables.v - tests parse_nftables, tokenize_nft
  models/models.v   - tests ip_to_u32 directly
  testdata/         - loads iptables_basic, iptables_complex, iptables_conflicts,
                       nftables_basic, nftables_complex fixtures
*/

module parser

import os
import src.models

fn test_parse_network_addr_plain() {
	addr := parse_network_addr('192.168.1.1')!
	assert addr.address == '192.168.1.1'
	assert addr.cidr == 32
	assert addr.negated == false
}

fn test_parse_network_addr_cidr() {
	addr := parse_network_addr('10.0.0.0/8')!
	assert addr.address == '10.0.0.0'
	assert addr.cidr == 8
	assert addr.negated == false
}

fn test_parse_network_addr_cidr_24() {
	addr := parse_network_addr('192.168.1.0/24')!
	assert addr.address == '192.168.1.0'
	assert addr.cidr == 24
}

fn test_parse_network_addr_negated() {
	addr := parse_network_addr('!172.16.0.0/12')!
	assert addr.address == '172.16.0.0'
	assert addr.cidr == 12
	assert addr.negated == true
}

fn test_parse_network_addr_ipv6_host_prefix() {
	addr := parse_network_addr('2001:db8::1')!
	assert addr.cidr == 128
	assert addr.str() == '2001:db8::1'
}

fn test_parse_network_addr_netmask() {
	for text, prefix in {
		'10.0.0.0/255.0.0.0':           8
		'!192.168.1.0/255.255.255.0':   24
		'192.0.2.7/255.255.255.255':    32
		'198.51.100.0/255.255.255.128': 25
		'0.0.0.0/0.0.0.0':              0
	} {
		assert parse_network_addr(text)!.cidr == prefix, text
	}
}

fn test_parse_network_addr_rejects_what_it_cannot_read() {
	for text in ['=', '{', '@blocklist', 'example.com', '10.0.0.1-10.0.0.9', '10.0.0.0/',
		'10.0.0.0/33', '10.0.0.0/8/8', '2001:db8::/129', '10.0.0.1/255.0.0.255', '10.0.0.0/255.0.0',
		'2001:db8::/255.255.0.0'] {
		if _ := parse_network_addr(text) {
			assert false, text
		}
	}
}

fn test_parse_port_spec_single() {
	ps := parse_port_spec('80')!
	assert ps.start == 80
	assert ps.end == -1
	assert ps.negated == false
}

fn test_parse_port_spec_range() {
	ps := parse_port_spec('1024:65535')!
	assert ps.start == 1024
	assert ps.end == 65535
	assert ps.negated == false
}

fn test_parse_port_spec_negated() {
	ps := parse_port_spec('!22')!
	assert ps.start == 22
	assert ps.negated == true
}

fn test_parse_port_spec_nftables_range() {
	ps := parse_port_spec('8000-8100')!
	assert ps.start == 8000
	assert ps.end == 8100
}

fn test_parse_port_spec_open_ended_range() {
	assert parse_port_spec('1024:')!.str() == '1024:65535'
	assert parse_port_spec(':1023')!.str() == '0:1023'
}

fn test_parse_port_spec_service_names() {
	for text, port in {
		'ssh':          '22'
		'!https':       '!443'
		'http-alt':     '8080'
		'ftp-data:ftp': '20:21'
		'mysql:':       '3306:65535'
	} {
		assert parse_port_spec(text)!.str() == port, text
	}
}

fn test_parse_port_spec_rejects_what_it_cannot_read() {
	for text in ['', '{', 'nosuchport', 'SSH', '80x', '65536', '-1', '100:50', '1:2:3'] {
		if _ := parse_port_spec(text) {
			assert false, text
		}
	}
}

fn test_parse_port_list() {
	ports := parse_port_list('80,443,8080')!
	assert ports.len == 3
	assert ports[0].start == 80
	assert ports[1].start == 443
	assert ports[2].start == 8080
}

fn test_parse_port_list_with_spaces() {
	ports := parse_port_list('22, 80, 443')!
	assert ports.len == 3
	assert ports[0].start == 22
	assert ports[1].start == 80
	assert ports[2].start == 443
}

fn test_parse_port_list_empty_is_not_every_port() {
	for text in ['', ','] {
		if _ := parse_port_list(text) {
			assert false, text
		}
	}
}

fn test_parse_rate_uses_full_unit_names() {
	assert parse_rate('3/min')! == '3/minute'
	assert parse_rate('1/sec')! == '1/second'
	assert parse_rate('10/hour')! == '10/hour'
	for text in ['5', '5/', 'over', '10/week', 'fast/minute'] {
		if _ := parse_rate(text) {
			assert false, text
		}
	}
}

fn test_parse_icmp_types_uses_the_name_both_formats_know() {
	assert parse_icmp_types(['8', 'echo-reply', '15'], .icmp)! == ['echo-request', 'echo-reply',
		'15']
	assert parse_icmp_types(['135'], .icmpv6)! == ['nd-neighbor-solicit']
	assert parse_icmp_types(['any'], .icmp)! == []
	for text in ['3/4', '256', 'nd-neighbor-solicit'] {
		if _ := parse_icmp_types([text], .icmp) {
			assert false, text
		}
	}
}

fn test_parse_protocol_tcp() {
	p := parse_protocol('tcp')!
	assert p == .tcp
}

fn test_parse_protocol_udp() {
	p := parse_protocol('udp')!
	assert p == .udp
}

fn test_parse_protocol_icmp() {
	p := parse_protocol('icmp')!
	assert p == .icmp
}

fn test_parse_protocol_number_tcp() {
	p := parse_protocol('6')!
	assert p == .tcp
}

fn test_parse_protocol_number_udp() {
	p := parse_protocol('17')!
	assert p == .udp
}

fn test_parse_protocol_case_insensitive() {
	p := parse_protocol('TCP')!
	assert p == .tcp
}

fn test_parse_action_accept() {
	a := parse_action('ACCEPT')!
	assert a == .accept
}

fn test_parse_action_drop() {
	a := parse_action('DROP')!
	assert a == .drop
}

fn test_parse_action_reject() {
	a := parse_action('REJECT')!
	assert a == .reject
}

fn test_parse_action_log() {
	a := parse_action('LOG')!
	assert a == .log
}

fn test_parse_action_masquerade() {
	a := parse_action('MASQUERADE')!
	assert a == .masquerade
}

fn test_parse_table_filter() {
	t := parse_table('filter')!
	assert t == .filter
}

fn test_parse_table_nat() {
	t := parse_table('nat')!
	assert t == .nat
}

fn test_parse_table_mangle() {
	t := parse_table('mangle')!
	assert t == .mangle
}

fn test_parse_chain_type_input() {
	ct := parse_chain_type('INPUT')
	assert ct == .input
}

fn test_parse_chain_type_output() {
	ct := parse_chain_type('OUTPUT')
	assert ct == .output
}

fn test_parse_chain_type_forward() {
	ct := parse_chain_type('FORWARD')
	assert ct == .forward
}

fn test_parse_chain_type_custom() {
	ct := parse_chain_type('MYCHAIN')
	assert ct == .custom
}

fn test_parse_conn_states_single() {
	states := parse_conn_states('ESTABLISHED')!
	assert states.has(.established)
	assert !states.has(.related)
	assert !states.has(.new_conn)
}

fn test_parse_conn_states_multiple() {
	states := parse_conn_states('ESTABLISHED,RELATED')!
	assert states.has(.established)
	assert states.has(.related)
	assert !states.has(.new_conn)
}

fn test_parse_conn_states_all_four() {
	states := parse_conn_states('NEW,ESTABLISHED,RELATED,INVALID')!
	assert states.has(.new_conn)
	assert states.has(.established)
	assert states.has(.related)
	assert states.has(.invalid)
}

fn test_parse_conn_states_case_insensitive() {
	states := parse_conn_states('established,related')!
	assert states.has(.established)
	assert states.has(.related)
}

fn test_parse_conn_states_rejects_unknown_names() {
	for text in ['DNAT', 'ESTABLISHED,SNAT', 'vmap', ''] {
		if _ := parse_conn_states(text) {
			assert false, text
		}
	}
}

fn test_detect_format_iptables_table_header() {
	fmt := detect_format('*filter\n:INPUT DROP [0:0]')!
	assert fmt == .iptables
}

fn test_detect_format_iptables_chain_policy() {
	fmt := detect_format(':INPUT DROP [0:0]\n-A INPUT -j ACCEPT')!
	assert fmt == .iptables
}

fn test_detect_format_iptables_rule_line() {
	fmt := detect_format('-A INPUT -j ACCEPT')!
	assert fmt == .iptables
}

fn test_detect_format_iptables_rule_line_with_counters() {
	fmt := detect_format('[5:400] -A INPUT -j ACCEPT')!
	assert fmt == .iptables
}

fn test_detect_format_nftables() {
	fmt := detect_format('table inet filter {\n    chain input {\n')!
	assert fmt == .nftables
}

fn test_detect_format_skips_comments() {
	fmt := detect_format('# this is a comment\n*filter\n')!
	assert fmt == .iptables
}

fn test_detect_format_looks_past_lines_that_do_not_tell() {
	for start in ['#!/usr/sbin/nft -f\n\nflush ruleset\n\n', 'destroy table inet filter\n',
		'define trusted = {\n\t10.0.0.0/8,\n\t192.168.0.0/16\n}\n',
		'include "/etc/nftables.d/*.nft"\n'] {
		assert detect_format(start + 'table inet filter {\n}\n')! == .nftables, start
	}
	assert detect_format('-P INPUT DROP\n-N GUARD\n-A INPUT -j GUARD\n')! == .iptables
}

fn test_detect_format_accepts_a_tab_after_the_first_word() {
	assert detect_format('table\tinet filter {\n}\n')! == .nftables
	assert detect_format('-A\tINPUT -j DROP\n')! == .iptables
	assert detect_format('-I\tINPUT -j DROP\n')! == .iptables
}

fn test_detect_format_rejects_text_without_a_ruleset() {
	for text in ['', 'hello world\nthis is not a ruleset\n', 'flush ruleset\n',
		'Tables and chains\ntables hold chains\n', '-All of it-\n-Installed-\n',
		'iptables -A INPUT -j DROP\n'] {
		if fmt := detect_format(text) {
			assert false, '${fmt}: ${text}'
		}
	}
}

fn test_parse_iptables_basic_rule_count() {
	content := os.read_file(@VMODROOT + '/testdata/iptables_basic.rules') or {
		panic('cannot read testdata: ${err}')
	}
	rs := parse_iptables(content)!
	assert rs.rules.len == 9
	assert rs.source == .iptables
}

fn test_parse_iptables_basic_policies() {
	content := os.read_file(@VMODROOT + '/testdata/iptables_basic.rules') or {
		panic('cannot read testdata: ${err}')
	}
	rs := parse_iptables(content)!
	assert rs.policies['INPUT'] == models.Action.drop
	assert rs.policies['FORWARD'] == models.Action.drop
	assert rs.policies['OUTPUT'] == models.Action.accept
}

fn test_parse_iptables_basic_first_rule() {
	content := os.read_file(@VMODROOT + '/testdata/iptables_basic.rules') or {
		panic('cannot read testdata: ${err}')
	}
	rs := parse_iptables(content)!
	assert rs.rules[0].chain == 'INPUT'
	assert rs.rules[0].action == .accept
	assert rs.rules[0].table == .filter
}

fn test_parse_iptables_basic_ssh_rule() {
	content := os.read_file(@VMODROOT + '/testdata/iptables_basic.rules') or {
		panic('cannot read testdata: ${err}')
	}
	rs := parse_iptables(content)!
	assert rs.rules[3].criteria.protocol == .tcp
	assert rs.rules[3].criteria.dst_ports.len == 1
	assert rs.rules[3].criteria.dst_ports[0].start == 22
	assert rs.rules[3].action == .accept
}

fn test_parse_iptables_basic_conntrack() {
	content := os.read_file(@VMODROOT + '/testdata/iptables_basic.rules') or {
		panic('cannot read testdata: ${err}')
	}
	rs := parse_iptables(content)!
	assert rs.rules[1].criteria.states.has(.established)
	assert rs.rules[1].criteria.states.has(.related)
	assert rs.rules[2].criteria.states.has(.invalid)
}

fn test_parse_iptables_conflicts_rule_count() {
	content := os.read_file(@VMODROOT + '/testdata/iptables_conflicts.rules') or {
		panic('cannot read testdata: ${err}')
	}
	rs := parse_iptables(content)!
	assert rs.rules.len == 11
}

fn test_parse_iptables_conflicts_source_addr() {
	content := os.read_file(@VMODROOT + '/testdata/iptables_conflicts.rules') or {
		panic('cannot read testdata: ${err}')
	}
	rs := parse_iptables(content)!
	src := rs.rules[3].criteria.source or { panic('expected source address') }

	assert src.address == '10.0.0.0'
	assert src.cidr == 8
}

fn test_parse_nftables_basic_rule_count() {
	content := os.read_file(@VMODROOT + '/testdata/nftables_basic.rules') or {
		panic('cannot read testdata: ${err}')
	}
	rs := parse_nftables(content)!
	assert rs.rules.len == 8
	assert rs.source == .nftables
}

fn test_parse_nftables_basic_policies() {
	content := os.read_file(@VMODROOT + '/testdata/nftables_basic.rules') or {
		panic('cannot read testdata: ${err}')
	}
	rs := parse_nftables(content)!
	assert rs.policies['INPUT'] == models.Action.drop
	assert rs.policies['FORWARD'] == models.Action.drop
	assert rs.policies['OUTPUT'] == models.Action.accept
}

fn test_parse_nftables_basic_first_rule() {
	content := os.read_file(@VMODROOT + '/testdata/nftables_basic.rules') or {
		panic('cannot read testdata: ${err}')
	}
	rs := parse_nftables(content)!
	assert rs.rules[0].chain == 'INPUT'
	assert rs.rules[0].action == .accept
}

fn test_parse_nftables_basic_conntrack() {
	content := os.read_file(@VMODROOT + '/testdata/nftables_basic.rules') or {
		panic('cannot read testdata: ${err}')
	}
	rs := parse_nftables(content)!
	assert rs.rules[1].criteria.states.has(.established)
	assert rs.rules[1].criteria.states.has(.related)
	assert rs.rules[2].criteria.states.has(.invalid)
}

fn test_parse_nftables_basic_tcp_port() {
	content := os.read_file(@VMODROOT + '/testdata/nftables_basic.rules') or {
		panic('cannot read testdata: ${err}')
	}
	rs := parse_nftables(content)!
	assert rs.rules[3].criteria.protocol == .tcp
	assert rs.rules[3].criteria.dst_ports.len == 1
	assert rs.rules[3].criteria.dst_ports[0].start == 22
}

fn test_tokenize_iptables_basic() {
	tokens := tokenize_iptables('-A INPUT -p tcp --dport 22 -j ACCEPT')
	assert tokens.len == 8
	assert tokens[0] == '-A'
	assert tokens[1] == 'INPUT'
	assert tokens[2] == '-p'
	assert tokens[3] == 'tcp'
	assert tokens[4] == '--dport'
	assert tokens[5] == '22'
	assert tokens[6] == '-j'
	assert tokens[7] == 'ACCEPT'
}

fn test_tokenize_iptables_quoted_string() {
	tokens := tokenize_iptables('-j LOG --log-prefix "DROPPED: "')
	assert tokens.len == 4
	assert tokens[0] == '-j'
	assert tokens[1] == 'LOG'
	assert tokens[2] == '--log-prefix'
	assert tokens[3] == 'DROPPED: '
}

fn test_tokenize_iptables_apostrophe_does_not_quote() {
	assert tokenize_iptables("--comment don't -j DROP") == ['--comment', "don't", '-j', 'DROP']
	assert tokenize_iptables("--comment 'my rule'") == ['--comment', "'my", "rule'"]
}

fn test_tokenize_iptables_keeps_an_empty_quoted_string() {
	assert tokenize_iptables('--comment "" -j DROP') == ['--comment', '', '-j', 'DROP']
}

fn test_tokenize_iptables_unescapes_inside_double_quotes() {
	tokens := tokenize_iptables('--comment "ssh \\"admin\\" it\\\'s C:\\\\" -j DROP')
	assert tokens == ['--comment', 'ssh "admin" it\'s C:\\', '-j', 'DROP']
}

fn test_tokenize_nft_ends_a_word_at_a_comment() {
	tokens := tokenize_nft('tcp dport 22 accept# from "anywhere" {\ndrop')!
	assert tokens.map(it.text) == ['tcp', 'dport', '22', 'accept', '\n', 'drop']
}

fn test_tokenize_nft_keeps_quoted_text_in_one_token() {
	tokens := tokenize_nft('drop comment "accept { this }" # accept')!
	assert tokens.map(it.text) == ['drop', 'comment', '"accept { this }"']
}

fn test_tokenize_nft_separates_a_negation_from_its_value() {
	tokens := tokenize_nft('tcp dport !=22 ip saddr != 10.0.0.0/8 iifname !="lo"')!
	assert tokens.map(it.text) == ['tcp', 'dport', '!=', '22', 'ip', 'saddr', '!=', '10.0.0.0/8',
		'iifname', '!=', '"lo"']
}

fn test_tokenize_nft_reports_the_line_of_a_broken_block() {
	for text, line in {
		'table ip a {\n\tchain b {\n\t}\n': 'line 1'
		'table ip a {\n}\n}\n':             'line 3'
		'table ip a {\n\tlog prefix "x':    'line 2'
	} {
		if _ := tokenize_nft(text) {
			assert false, text
		} else {
			assert err.msg().contains(line), err.msg()
		}
	}
}

fn test_parse_iptables_complex_multiport() {
	content := os.read_file(@VMODROOT + '/testdata/iptables_complex.rules') or {
		panic('cannot read testdata: ${err}')
	}
	rs := parse_iptables(content)!
	mut found_multiport := false
	for rule in rs.rules {
		if rule.criteria.dst_ports.len == 2 {
			if rule.criteria.dst_ports[0].start == 80 && rule.criteria.dst_ports[1].start == 443 {
				found_multiport = true
				break
			}
		}
	}
	assert found_multiport
}

fn test_parse_iptables_complex_rate_limit() {
	content := os.read_file(@VMODROOT + '/testdata/iptables_complex.rules') or {
		panic('cannot read testdata: ${err}')
	}
	rs := parse_iptables(content)!
	mut found_rate_limited := false
	for rule in rs.rules {
		if rate := rule.criteria.limit_rate {
			if rate.contains('3/minute') {
				found_rate_limited = true
				break
			}
		}
	}
	assert found_rate_limited
}

fn test_parse_iptables_complex_nat_table() {
	content := os.read_file(@VMODROOT + '/testdata/iptables_complex.rules') or {
		panic('cannot read testdata: ${err}')
	}
	rs := parse_iptables(content)!
	mut has_masquerade := false
	for rule in rs.rules {
		if rule.table == .nat && rule.action == .masquerade {
			has_masquerade = true
			break
		}
	}
	assert has_masquerade
}

fn test_ip_to_u32_valid() {
	result := models.ip_to_u32('192.168.1.1')!
	assert result == (u32(192) << 24) | (u32(168) << 16) | (u32(1) << 8) | u32(1)
}

fn test_ip_to_u32_zeros() {
	result := models.ip_to_u32('0.0.0.0')!
	assert result == u32(0)
}

fn test_ip_to_u32_max() {
	result := models.ip_to_u32('255.255.255.255')!
	assert result == u32(0xFFFFFFFF)
}

fn test_ip_to_u32_invalid_octet() {
	if _ := models.ip_to_u32('999.0.0.1') {
		assert false
	}
}

fn test_ip_to_u32_non_numeric() {
	if _ := models.ip_to_u32('hello.world.foo.bar') {
		assert false
	}
}

fn test_ip_to_u32_too_few_octets() {
	if _ := models.ip_to_u32('10.0.1') {
		assert false
	}
}

fn test_parse_nftables_complex_dnat() {
	content := os.read_file(@VMODROOT + '/testdata/nftables_complex.rules') or {
		panic('cannot read testdata: ${err}')
	}
	rs := parse_nftables(content)!
	mut found_dnat := false
	for rule in rs.rules {
		if rule.action == models.Action.dnat {
			found_dnat = true
			assert rule.target_args.contains('10.0.1.5')
			break
		}
	}
	assert found_dnat
}

fn test_parse_nftables_complex_masquerade() {
	content := os.read_file(@VMODROOT + '/testdata/nftables_complex.rules') or {
		panic('cannot read testdata: ${err}')
	}
	rs := parse_nftables(content)!
	mut found_masq := false
	for rule in rs.rules {
		if rule.action == models.Action.masquerade {
			found_masq = true
			break
		}
	}
	assert found_masq
}

fn test_parse_nftables_ipv6_saddr() {
	content := 'table inet filter {\n    chain input {\n        ip6 saddr 2001:db8::/32 drop\n    }\n}'
	rs := parse_nftables(content)!
	assert rs.rules.len == 1
	src := rs.rules[0].criteria.source or { panic('expected source') }
	assert src.address == '2001:db8::'
	assert src.cidr == 32
}

fn test_parse_nftables_ipv6_daddr() {
	content := 'table inet filter {\n    chain input {\n        ip6 daddr ::1/128 drop\n    }\n}'
	rs := parse_nftables(content)!
	assert rs.rules.len == 1
	dst := rs.rules[0].criteria.destination or { panic('expected destination') }
	assert dst.address == '::1'
	assert dst.cidr == 128
}

fn test_parse_iptables_goto() {
	rs := parse_iptables('-A INPUT -p tcp --dport 80 -g MYCHAIN')!
	assert rs.rules.len == 1
	assert rs.rules[0].action == models.Action.jump
	assert rs.rules[0].chain == 'INPUT'
	assert rs.rules[0].criteria.protocol == .tcp
}

fn test_parse_iptables_goto_long_form() {
	rs := parse_iptables('-A FORWARD -p udp --goto CUSTOM')!
	assert rs.rules.len == 1
	assert rs.rules[0].action == models.Action.jump
}

fn test_parse_iptables_keeps_the_jump_target() {
	rs := parse_iptables('-A INPUT -j F2B-SSH\n-A INPUT -g GUARD\n-A INPUT -j reject\n-A INPUT -j REJECT')!
	assert rs.rules.map(it.target) == ['F2B-SSH', 'GUARD', 'reject', '']
	assert rs.rules.map(it.is_goto) == [false, true, false, false]
	assert rs.rules[3].action == .reject
}

fn test_parse_iptables_declares_user_defined_chains() {
	rs := parse_iptables('*filter\n:INPUT DROP [0:0]\n:DOCKER - [0:0]\nCOMMIT')!
	assert rs.chains.map(it.name) == ['INPUT', 'DOCKER']
	assert rs.chains[0].hook == 'input'
	assert rs.chains[1].hook == ''
	assert 'DOCKER' !in rs.policies
}

fn test_parse_iptables_errors_name_the_line() {
	for text in ['*filter\n:INPUT BOGUS [0:0]', '*filter\n*nosuchtable', '*filter\n:INPUT'] {
		if _ := parse_iptables(text) {
			assert false, text
		} else {
			assert err.msg().starts_with('line 2: '), err.msg()
		}
	}
}

fn test_parse_iptables_reports_lines_it_does_not_read() {
	rs := parse_iptables('*filter\n-P INPUT DROP\n-A INPUT -j ACCEPT\nCOMMIT')!
	assert rs.rules.len == 1
	assert rs.warnings.len == 1
	assert rs.warnings[0].contains('line 2')
}

fn test_parse_iptables_reads_rules_saved_with_counters() {
	rs := parse_iptables('*filter\n:INPUT ACCEPT [10:900]\n[5:400] -A INPUT -p tcp -m tcp --dport 3306 -j ACCEPT\n[1:60] -A INPUT -j DROP\nCOMMIT')!
	assert rs.warnings == []
	assert rs.rules.map(it.raw_text) == [
		'-A INPUT -p tcp -m tcp --dport 3306 -j ACCEPT',
		'-A INPUT -j DROP',
	]
	assert rs.rules[0].criteria.dst_ports.map(it.start) == [3306]
	assert rs.rules[0].line_number == 3
}

fn test_parse_iptables_reports_a_line_with_broken_counters() {
	for line in ['[5:400 -A INPUT -j ACCEPT', '[in:out] -A INPUT -j ACCEPT', '[5:400]'] {
		rs := parse_iptables('*filter\n${line}\nCOMMIT')!
		assert rs.rules.len == 0
		assert rs.warnings.len == 1
		assert rs.warnings[0].contains(line), rs.warnings[0]
	}
}

fn test_parse_iptables_leaves_out_an_address_that_matches_everything() {
	for rule in ['-s 0.0.0.0/0 -d 0.0.0.0/0', '-s ::/0 -d ::/0'] {
		criteria := parse_iptables('-A INPUT ${rule} -p tcp --dport 22 -j ACCEPT')!.rules[0].criteria
		assert criteria.source == none, rule
		assert criteria.destination == none, rule
		assert criteria.ip_version == .any, rule
	}
	negated := parse_iptables('-A INPUT ! -s 0.0.0.0/0 -j ACCEPT')!.rules[0].criteria
	assert negated.source != none
	assert parse_iptables('-A INPUT -s ::/0 -j ACCEPT')!.family == 'ip6'
}

fn test_parse_iptables_recognizes_ip6tables_files() {
	saved := '# Generated by ip6tables-save v1.8.11 on Tue Dec 22 23:13:04 2026\n*filter\n'
	assert parse_iptables(saved + '-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT')!.family == 'ip6'
	assert parse_iptables('-A INPUT -s 2001:db8::/32 -j ACCEPT')!.family == 'ip6'
	assert parse_iptables('-A INPUT -d 2001:db8::1/128 -j ACCEPT')!.family == 'ip6'
	assert parse_iptables('-A INPUT -p ipv6-icmp -j ACCEPT')!.family == 'ip6'
	assert parse_iptables('-A INPUT -s 10.0.0.0/8 -j ACCEPT')!.family == 'ip'
	assert parse_iptables('# Generated by iptables-save v1.8.11 on Tue Dec 22 23:13:04 2026\n-A INPUT -p ipv6-icmp -j DROP')!.family == 'ip'
}

fn test_parse_iptables_reads_options_after_the_target() {
	criteria := parse_iptables('-A INPUT -p tcp -j ACCEPT --dport 22')!.rules[0].criteria
	assert criteria.dst_ports.map(it.start) == [22]
}

fn test_parse_iptables_limit_without_a_rate_uses_the_iptables_default() {
	rs := parse_iptables('-A INPUT -m limit -j LOG')!
	assert rs.rules[0].criteria.limit_rate or { '' } == '3/hour'
}

fn test_limit_without_a_burst_uses_the_default_of_both_tools() {
	saved := parse_iptables('-A INPUT -m limit --limit 3/min -j LOG')!.rules[0].criteria
	assert saved.limit_burst or { 0 } == 5
	listed := nft_input('limit rate 3/minute log')!.rules[0].criteria
	assert listed.limit_burst or { 0 } == 5
	chosen := parse_iptables('-A INPUT -m limit --limit-burst 20 --limit 3/min -j LOG')!
	assert chosen.rules[0].criteria.limit_burst or { 0 } == 20
}

fn test_target_argument_that_repeats_the_default_is_left_out() {
	for rule, args in {
		'-j REJECT --reject-with icmp-port-unreachable': ''
		'-j REJECT --reject-with icmp-host-prohibited':  'with icmp type host-prohibited'
		'-j LOG --log-prefix "a: " --log-level 4':       'prefix "a: "'
		'-j LOG --log-level warning':                    ''
		'-j LOG --log-prefix "a: " --log-level 7':       'prefix "a: " level debug'
	} {
		assert parse_iptables('-A INPUT ${rule}')!.rules[0].target_args == args, rule
	}
	for rule, args in {
		'reject with icmp type port-unreachable':  ''
		'reject with icmpx type port-unreachable': ''
		'reject with tcp reset':                   'with tcp reset'
		'log prefix "a: " level warn':             'prefix "a: "'
		'log prefix "a: " level debug':            'prefix "a: " level debug'
	} {
		assert nft_input(rule)!.rules[0].target_args == args, rule
	}
}

fn test_queue_is_the_same_target_in_both_formats() {
	for rule, text in {
		'-j NFQUEUE':                              ''
		'-j NFQUEUE --queue-num 0':                ''
		'-j NFQUEUE --queue-num 3':                '--queue-num 3'
		'-j NFQUEUE --queue-balance 0:3':          '--queue-balance 0:3'
		'-j NFQUEUE --queue-num 0 --queue-bypass': '--queue-bypass'
	} {
		parsed := parse_iptables('-A INPUT ${rule}')!.rules[0]
		assert parsed.action == .queue, rule
		assert parsed.criteria.unsupported.join(' ') == text, rule
		assert parsed.target_args == '', rule
	}
	for rule, text in {
		'queue':                   ''
		'queue num 0':             ''
		'queue to 0':              ''
		'queue to 3':              'queue to 3'
		'queue num 0-3':           'queue num 0-3'
		'queue num 0 bypass':      'bypass'
		'queue flags bypass to 0': 'flags bypass to 0'
	} {
		parsed := nft_input(rule)!.rules[0]
		assert parsed.action == .queue, rule
		assert parsed.criteria.unsupported.join(' ') == text, rule
	}
}

fn test_parse_iptables_keeps_a_shifted_port_range_as_text() {
	shifted := '--to-destination 10.0.0.1:180-190/80'
	rule := parse_iptables('-A PREROUTING -p tcp --dport 80:90 -j DNAT ${shifted}')!.rules[0]
	assert rule.criteria.unsupported == [shifted]
}

fn test_parse_iptables_position_of_a_limit_matters_to_match_modules() {
	for rule, text in {
		'-p tcp -m limit --limit 5/min -m tcp ! --dport 22':                   '-m limit ahead of ! --dport 22'
		'-p tcp -m limit --limit 5/min -m tcp --sport 1024:':                  '-m limit ahead of --sport 1024:'
		'-p icmp -m limit --limit 5/min -m icmp --icmp-type 8':                '-m limit ahead of --icmp-type 8'
		'-p tcp -m limit --limit 5/min -m tcp --dport nosuchport':             '--dport nosuchport'
		'-m limit --limit 5/min -p tcp --dport 22 -m conntrack --ctstate NEW': '-m limit ahead of --dport 22 --ctstate NEW'
		'-m limit --limit 5/min -m limit --limit 9/hour':                      '-m limit'
		'-m limit --limit 5/min -s 10.0.0.0/8 -i eth0':                        ''
		'-p tcp --dport 22 -m limit --limit 5/min -m comment --comment ssh':   ''
	} {
		rs := parse_iptables('-A INPUT ${rule} -j ACCEPT')!
		assert rs.rules[0].criteria.unsupported.join(' ') == text, rule
	}
}

fn test_parse_iptables_insert_puts_the_rule_where_the_kernel_does() {
	rs := parse_iptables('*filter\n-A INPUT -p tcp --dport 1 -j ACCEPT\n-A INPUT -p tcp --dport 2 -j ACCEPT\n-A FORWARD -p tcp --dport 9 -j DROP\n-I INPUT 2 -p tcp --dport 3 -j ACCEPT\n-I INPUT -p tcp --dport 4 -j ACCEPT\n-I OUTPUT -p tcp --dport 8 -j DROP\nCOMMIT')!
	chains := rs.rules_by_chain()
	assert chains['INPUT'].map(rs.rules[it].criteria.dst_ports[0].start) == [4, 1, 3, 2]
	assert chains['FORWARD'].map(rs.rules[it].criteria.dst_ports[0].start) == [9]
	assert chains['OUTPUT'].map(rs.rules[it].criteria.dst_ports[0].start) == [8]
	assert rs.warnings == []
}

fn test_parse_iptables_insert_counts_only_rules_of_its_own_table() {
	rs := parse_iptables('*nat\n-A OUTPUT -p tcp --dport 1 -j ACCEPT\nCOMMIT\n*filter\n-A OUTPUT -p tcp --dport 2 -j ACCEPT\n-A OUTPUT -p tcp --dport 4 -j ACCEPT\n-I OUTPUT 2 -p tcp --dport 3 -j ACCEPT\nCOMMIT')!
	assert rs.rules_by_chain()['OUTPUT'].map(rs.rules[it].criteria.dst_ports[0].start) == [
		2,
		3,
		4,
	]
}

fn test_parse_iptables_insert_is_stored_as_an_append() {
	rs := parse_iptables('-A INPUT -j DROP\n-I INPUT 1 -m comment --comment "a  b" -j ACCEPT\n[3:180] -I  INPUT\t-i lo -j ACCEPT')!
	assert rs.rules.map(it.raw_text) == ['-A INPUT -i lo -j ACCEPT',
		'-A INPUT -m comment --comment "a  b" -j ACCEPT', '-A INPUT -j DROP']
	assert rs.rules.map(it.line_number) == [3, 2, 1]
	assert rs.rules.all(it.criteria.unsupported.len == 0)
}

fn test_parse_iptables_reports_an_insert_position_the_chain_does_not_have() {
	for position in ['0', '3'] {
		rs := parse_iptables('-A INPUT -j DROP\n-I INPUT ${position} -i lo -j ACCEPT')!
		assert rs.rules.len == 2
		assert rs.warnings.len == 1, position
		assert rs.warnings[0].contains('line 2'), rs.warnings[0]
	}
}

fn test_parse_iptables_second_condition_on_a_field_is_kept_as_text() {
	rs := parse_iptables('-A INPUT -p tcp -m tcp --dport 1:100 -m multiport ! --dports 22,80 -j DROP')!
	assert rs.rules[0].criteria.dst_ports.map(it.str()) == ['1:100']
	assert rs.rules[0].criteria.unsupported == ['! --dports 22,80']
}

fn nft_input(rules string) !models.Ruleset {
	return parse_nftables('table inet filter {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n${rules}\n\t}\n}')!
}

fn test_parse_nftables_policy_can_stand_on_its_own_line() {
	for end in ['', ';'] {
		rs := parse_nftables('table inet filter {\nchain input {\ntype filter hook input priority filter${end}\npolicy drop${end}\ntcp dport 22 accept${end}\n}\n}')!
		assert rs.rules.len == 1
		assert rs.policies['INPUT'] == models.Action.drop
	}
}

fn test_parse_nftables_base_chain_without_a_policy_accepts() {
	rs := parse_nftables('table inet filter {\nchain input {\ntype filter hook input priority 0;\n}\n}')!
	assert rs.policies['INPUT'] == models.Action.accept
}

fn test_parse_nftables_reads_several_statements_on_one_line() {
	rs := parse_nftables('table inet filter { chain input { type filter hook input priority 0; policy drop; tcp dport {22,80} accept; } }')!
	assert rs.rules.len == 1
	assert rs.rules[0].criteria.dst_ports.map(it.start) == [22, 80]
}

fn test_parse_nftables_jump_and_goto() {
	rs := nft_input('tcp dport 22 jump ssh_guard\ntcp dport 23 goto ssh_guard')!
	assert rs.rules.map(it.target) == ['ssh_guard', 'ssh_guard']
	assert rs.rules.map(it.is_goto) == [false, true]
}

fn test_parse_nftables_rule_can_log_and_drop() {
	rule := nft_input('log prefix "DROPPED: " drop')!.rules[0]
	assert rule.action == .drop
	assert rule.logs()
	assert rule.log_args or { '' } == 'prefix "DROPPED: "'
}

fn test_parse_nftables_limit_ends_after_its_burst() {
	rule := nft_input('limit rate 5/second burst 10 packets tcp dport 22 accept')!.rules[0]
	assert rule.criteria.limit_rate or { '' } == '5/second'
	assert rule.criteria.limit_burst or { 0 } == 10
	assert rule.criteria.dst_ports.map(it.start) == [22]
	assert rule.action == .accept
}

fn test_parse_nftables_reads_the_verdict_after_a_limit() {
	for verdict, action in {
		'accept':     models.Action.accept
		'drop':       .drop
		'reject':     .reject
		'return':     .return_action
		'jump guard': .jump
		'goto guard': .jump
		'log':        .log
		'queue':      .queue
	} {
		rule := nft_input('tcp dport 80 limit rate 10/second ${verdict}')!.rules[0]
		assert rule.action == action, verdict
		assert rule.criteria.limit_rate or { '' } == '10/second', verdict
		assert rule.criteria.unsupported == [], verdict
	}
}

fn test_parse_nftables_keeps_text_it_cannot_store() {
	for rule, text in {
		'ct state vmap { established : accept, invalid : drop }':       'ct state vmap { established : accept, invalid : drop }'
		'ip saddr @blocklist tcp dport 22 drop':                        'ip saddr @blocklist'
		'ip saddr 10.0.0.0/8 ip saddr != 10.0.0.5 accept':              'ip saddr != 10.0.0.5'
		'iifname \$wan accept':                                         'iifname \$wan'
		'tcp dport 22 limit rate over 10/minute drop':                  'limit rate over 10/minute'
		'update @seen { ip saddr limit rate 3/minute } counter accept': 'update @seen { ip saddr limit rate 3/minute }'
		'dnat to numgen inc mod 2 map { 0 : 10.0.0.1, 1 : 10.0.0.2 }':  'dnat to numgen inc mod 2 map { 0 : 10.0.0.1, 1 : 10.0.0.2 }'
		'log prefix "a: " log prefix "b: " drop':                       'log prefix "b: "'
	} {
		assert nft_input(rule)!.rules[0].criteria.unsupported.join(' ') == text
	}
}

fn test_parse_nftables_position_of_a_limit_or_log_matters() {
	for rule, text in {
		'limit rate 5/second tcp dport 22 accept':                         'limit rate 5/second ahead of tcp dport 22'
		'limit rate 5/second counter ip saddr 10.0.0.1 tcp dport 22 drop': 'limit rate 5/second ahead of ip saddr 10.0.0.1 tcp dport 22'
		'limit rate 5/second limit rate 90/minute accept':                 'limit rate 5/second ahead of limit rate 90/minute'
		'limit rate 5/second log tcp dport 22 drop':                       'limit rate 5/second ahead of tcp dport 22'
		'log prefix "all: " limit rate 5/minute drop':                     'log prefix "all: " ahead of limit rate 5/minute'
		'tcp dport 22 limit rate 5/minute log prefix "few: " drop':        ''
		'tcp dport 22 limit rate 5/minute counter log accept':             ''
	} {
		assert nft_input(rule)!.rules[0].criteria.unsupported.join(' ') == text, rule
	}
}

fn test_parse_nftables_counter_is_not_a_condition() {
	assert nft_input('counter packets')!.rules[0].criteria.unsupported == []
	for counter in ['counter', 'counter packets 12 bytes 640', 'counter name "web"'] {
		rule := nft_input('${counter} tcp dport 443 accept')!.rules[0]
		assert rule.criteria.unsupported == [], counter
		assert rule.criteria.dst_ports.map(it.start) == [443], counter
	}
}

fn test_parse_nftables_reads_the_target_of_an_inet_dnat() {
	rs := parse_nftables('table inet nat {\nchain prerouting {\ntype nat hook prerouting priority dstnat;\ntcp dport 8443 dnat ip to 10.0.1.5:443\n}\n}')!
	assert rs.rules[0].target_args == 'to 10.0.1.5:443'
}

fn test_parse_nftables_hook_decides_what_a_chain_is() {
	rs := parse_nftables('table ip portfwd {\nchain before_routing {\ntype nat hook prerouting priority dstnat;\naccept\n}\nchain input {\naccept\n}\n}')!
	assert rs.rules.map(it.table) == [models.Table.nat, .filter]
	assert rs.rules.map(it.chain_type) == [models.ChainType.prerouting, .custom]
}

fn test_parse_nftables_type_of_a_chain_goes_before_the_name_of_its_table() {
	for table, chains in {
		'nat':    {
			'type filter hook input priority filter;': models.Table.filter
			'type nat hook input priority srcnat;':    .nat
		}
		'filter': {
			'type nat hook output priority dstnat;':   models.Table.nat
			'type route hook output priority mangle;': .mangle
		}
		'mangle': {
			'type filter hook input priority mangle;': models.Table.mangle
		}
	} {
		for hook, expected in chains {
			rs := parse_nftables('table inet ${table} {\nchain a {\n${hook}\naccept\n}\n}')!
			assert rs.rules[0].table == expected, '${table} ${hook}'
			assert rs.chains[0].iptables_table() == expected.str(), '${table} ${hook}'
		}
	}
}

fn test_parse_nftables_reopened_chain_stays_one_chain() {
	rs := parse_nftables('table inet filter {\nchain input {\ntype filter hook input priority 0; policy drop;\n}\n}\ntable inet filter {\nchain input {\ntcp dport 22 accept\n}\n}')!
	assert rs.chains.len == 1
	assert rs.chains[0].hook == 'input'
	assert rs.rules[0].chain_type == .input
}

fn test_parse_nftables_reopened_chain_keeps_its_policy_until_a_new_one_is_given() {
	hook := 'type filter hook input priority filter;'
	for first, cases in {
		'${hook} policy drop;':   {
			hook:                  models.Action.drop
			'tcp dport 22 accept': .drop
			'policy accept;':      .accept
		}
		'${hook} policy accept;': {
			'policy drop;': models.Action.drop
		}
		hook:                     {
			hook:                   models.Action.accept
			'${hook} policy drop;': .drop
		}
	} {
		for second, policy in cases {
			text := [first, second].map('table inet filter {\nchain input {\n${it}\n}\n}\n').join('')
			assert parse_nftables(text)!.policies['INPUT'] == policy, text
		}
	}
}

fn test_parse_nftables_chain_names_that_differ_in_case_stay_apart() {
	open := 'chain INPUT {\ntype filter hook input priority 0; policy accept;\ntcp dport 80 accept\n}\n'
	closed := 'chain input {\ntype filter hook input priority 10; policy drop;\ntcp dport 22 accept\n}\n'
	table := 'table ip filter {\n'
	for text in [table + open + closed + '}', table + closed + open + '}',
		table + closed + '}\n' + table + open + '}'] {
		rs := parse_nftables(text)!
		assert rs.policies['ip INPUT'] == models.Action.accept, text
		assert rs.policies['ip input'] == models.Action.drop, text
		rules := rs.rules_by_chain()
		assert rules['ip INPUT'].map(rs.rules[it].criteria.dst_ports[0].start) == [80], text
		assert rules['ip input'].map(rs.rules[it].criteria.dst_ports[0].start) == [22], text
	}
}

fn test_parse_nftables_same_name_in_another_table_does_not_matter() {
	hook := 'hook input priority 0;'
	rs := parse_nftables('table ip nat {\nchain INPUT {\ntype nat ${hook}\n}\n}\ntable ip filter {\nchain input {\ntype filter ${hook}\n}\n}')!
	assert rs.chains.map(it.key()) == ['ip nat INPUT', 'ip INPUT']
}

fn test_parse_nftables_jump_finds_a_user_defined_chain_called_input() {
	rs := parse_nftables('table inet filter {\nchain input {\ntcp dport 22 accept\n}\nchain inbound {\ntype filter hook input priority 0; policy drop;\njump input\n}\n}')!
	assert rs.chains.map(it.key()) == ['input', 'inbound']
	assert rs.rules[1].target_key() == rs.rules[0].chain_key()
}

fn test_parse_nftables_keeps_the_name_of_a_user_defined_chain() {
	rs := parse_nftables('table inet filter {\nchain my_chain { # handle 4\ntcp dport 22 accept # handle 5\n}\n}')!
	assert rs.chains[0].name == 'my_chain'
	assert rs.rules[0].chain == 'my_chain'
}

fn test_parse_nftables_reports_statements_outside_of_tables() {
	rs := parse_nftables('define trusted = {\n\t10.0.0.0/8,\n\t192.168.0.0/16\n}\ntable inet filter {\n}\ninclude "/etc/nftables.d/*.nft"\n')!
	assert rs.warnings == [
		'line 1 is outside of any table and was skipped: define trusted = { 10.0.0.0/8, 192.168.0.0/16 }',
		'line 7 is outside of any table and was skipped: include "/etc/nftables.d/*.nft"',
	]
}

fn test_parse_nftables_reports_statements_it_does_not_follow_inside_a_table() {
	for line in ['include "/etc/nftables.d/*.nft"', 'define ssh = 22', 'redefine ssh = 22',
		'undefine ssh'] {
		rs := parse_nftables('table inet filter {\n${line}\nchain input {\ntcp dport 22 accept\n}\n}')!
		assert rs.rules.len == 1, line
		assert rs.warnings.len == 1, line
		assert rs.warnings[0].starts_with('line 2 '), rs.warnings[0]
		assert rs.warnings[0].ends_with(line), rs.warnings[0]
	}
	for line in ['flags owner', 'comment "include nothing"', 'counter web {\n}',
		'set include {\ntype ipv4_addr\n}'] {
		rs := parse_nftables('table inet filter {\n${line}\nchain input {\n}\n}')!
		assert rs.warnings == [], line
	}
}

fn test_parse_nftables_clearing_old_rules_first_is_not_a_warning() {
	body := 'table inet filter {\nchain input {\ntype filter hook input priority 0; policy drop;\ntcp dport 22 accept\n}\n}\n'
	for start in ['table inet filter\ndelete table inet filter\n', 'destroy table inet filter\n',
		'flush ruleset\n'] {
		rs := parse_nftables(start + body)!
		assert rs.rules.len == 1, start
		assert rs.warnings == [], start
	}
	late := parse_nftables(body + 'delete table inet filter\n')!
	assert late.warnings.len == 1
	assert late.warnings[0].contains('line 7'), late.warnings[0]
}

fn test_parse_nftables_finds_the_ip_version_a_statement_is_limited_to() {
	for rule, version in {
		'ip saddr 10.0.0.1 accept':                       models.IpVersion.ipv4
		'ip saddr @blocklist drop':                       .ipv4
		'ip protocol tcp drop':                           .ipv4
		'icmp type echo-request accept':                  .ipv4
		'meta nfproto ipv4 accept':                       .ipv4
		'tcp dport 22 reject with icmp port-unreachable': .ipv4
		'tcp dport 443 dnat ip to 10.0.1.5':              .ipv4
		'oifname "eth0" snat ip to 203.0.113.1':          .ipv4
		'ip6 daddr ::1 drop':                             .ipv6
		'ip6 nexthdr tcp drop':                           .ipv6
		'icmpv6 type echo-request accept':                .ipv6
		'meta nfproto ipv6 drop':                         .ipv6
		'reject with icmpv6 type no-route':               .ipv6
		'tcp dport 443 dnat ip6 to 2001:db8::5':          .ipv6
		'oifname "eth0" snat ip6 to 2001:db8::1':         .ipv6
		'tcp dport 22 accept':                            .any
		'meta l4proto tcp drop':                          .any
		'reject with icmpx type no-route':                .any
		'tcp dport 80 redirect to :8080':                 .any
		'log prefix "ip " drop comment "ip6 "':           .any
	} {
		assert nft_input(rule)!.rules[0].criteria.ip_version == version, rule
	}
}

fn test_parse_nftables_open_address_leaves_only_its_ip_version() {
	for family, version in {
		'inet': models.IpVersion.ipv4
		'ip':   .any
	} {
		rs := parse_nftables('table ${family} filter {\nchain input {\nip saddr 0.0.0.0/0 tcp dport 22 accept\n}\n}')!
		assert rs.rules[0].criteria.source == none, family
		assert rs.rules[0].criteria.ip_version == version, family
	}
}
