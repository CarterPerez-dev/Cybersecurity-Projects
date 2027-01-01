/*
©AngelaMos | 2026
roundtrip_test.v

End-to-end tests from ruleset text to findings and exported text

Feeds iptables-save and nft list ruleset text through the parsers into
the analyzer, the exporter and the comparison of two rulesets, so a
condition that one module stores and another ignores shows up here. The
tests inside each module build their structs by hand or stop after
parsing, and cannot see that. These live in module main because parser,
analyzer, generator and display never import each other.

Connects to:
  main.v                - calls parse_ruleset
  analyzer/conflict.v   - tests analyze_conflicts
  analyzer/optimizer.v  - tests suggest_optimizations
  generator/generator.v - reads back what generate_hardened writes
  generator/export.v    - tests export_ruleset, export_notes
  display/display.v     - tests compare_rulesets
  testdata/             - converts every fixture to the other format
*/

module main

import os
import src.analyzer
import src.display
import src.generator
import src.models { Action, Finding, RuleSource, Ruleset }

fn iptables_file(policy string, rules []string) string {
	return '*filter\n:INPUT ${policy} [0:0]\n:FORWARD ${policy} [0:0]\n:OUTPUT ACCEPT [0:0]\n${rules.join('\n')}\nCOMMIT\n'
}

fn nftables_file(rules []string) string {
	return 'table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\t${rules.join('\n\t\t')}\n\t}\n}\n'
}

fn fixture(name string) !string {
	return os.read_file(@VMODROOT + '/testdata/${name}.rules')!
}

fn load(text string) !Ruleset {
	return parse_ruleset(text)!
}

fn export(text string, fmt RuleSource) !string {
	return generator.export_ruleset(load(text)!, fmt)!
}

fn refusal(text string, fmt RuleSource) string {
	if _ := export(text, fmt) {
		return ''
	} else {
		return err.msg()
	}
}

fn sorted_rules(iptables string) []string {
	mut rules := iptables.split('\n').filter(it.starts_with('-A '))
	rules.sort()
	return rules
}

fn conflicts(text string) ![]string {
	return analyzer.analyze_conflicts(load(text)!).map(it.title)
}

fn advice(text string) ![]string {
	return analyzer.suggest_optimizations(load(text)!).map(it.title)
}

fn advice_titled(text string, title string) ![]Finding {
	return analyzer.suggest_optimizations(load(text)!).filter(it.title == title)
}

fn test_user_defined_chain_loads_and_stays_declared() {
	text := '*filter\n:INPUT DROP [0:0]\n:GUARD - [0:0]\n-A INPUT -p tcp -m tcp --dport 22 -j GUARD\n-A INPUT -p tcp -m tcp --dport 23 -g GUARD\n-A GUARD -j RETURN\nCOMMIT\n'
	same := export(text, .iptables)!
	assert same.contains(':GUARD - [0:0]')
	assert same.contains('--dport 22 -j GUARD')
	nft := export(text, .nftables)!
	assert nft.contains('chain GUARD {')
	assert nft.contains('tcp dport 22 jump GUARD')
	assert nft.contains('tcp dport 23 goto GUARD')
	back := export(nft, .iptables)!
	assert back.contains(':GUARD - [0:0]')
	assert back.contains('--dport 22 -j GUARD')
	assert back.contains('--dport 23 -g GUARD')
}

fn test_jump_to_an_extension_target_blocks_the_conversion() {
	text := iptables_file('DROP', ['-A FORWARD -p tcp -j TCPMSS --clamp-mss-to-pmtu'])
	assert refusal(text, .nftables).contains('line 5: TCPMSS is neither a chain')
	assert export(text, .iptables)!.contains('-j TCPMSS --clamp-mss-to-pmtu')
}

fn test_chain_named_like_an_nftables_keyword_blocks_the_conversion() {
	text := '*filter\n:INPUT DROP [0:0]\n:reject - [0:0]\n-A INPUT -j reject\nCOMMIT\n'
	assert refusal(text, .nftables).contains('chain reject')
	assert export(text, .iptables)!.contains('-A INPUT -j reject')
}

fn test_rule_without_a_target_only_counts() {
	text := iptables_file('DROP', ['-A INPUT -p tcp -m tcp --dport 3306'])
	assert !export(text, .iptables)!.contains('-j')
	assert export(text, .nftables)!.contains('tcp dport 3306 counter')
}

fn test_recent_brute_force_recipe_does_not_shadow_its_own_drop() {
	recipe := '-A INPUT -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m recent'
	assert conflicts(iptables_file('DROP', ['${recipe} --set --name SSH --rsource',
		'${recipe} --update --seconds 60 --hitcount 4 --name SSH --rsource -j DROP',
		'-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT']))! == []
}

fn test_empty_comment_does_not_swallow_the_target() {
	text := iptables_file('ACCEPT', [
		'-A INPUT -s 198.51.100.66/32 -m comment --comment "" -j DROP',
	])
	assert export(text, .nftables)!.contains('ip saddr 198.51.100.66/32 drop')
}

fn test_negation_applies_to_the_next_option_only() {
	nft := export(iptables_file('ACCEPT', [
		'-A INPUT ! -i eth1 -p tcp -m tcp --dport 3306 -j DROP',
		'-A INPUT ! -i lo -s 127.0.0.0/8 -j DROP',
		'-A INPUT -p tcp -m multiport ! --dports 80,443 -j DROP',
		'-A FORWARD ! -s 10.0.0.0/8 ! -o docker0 -j DROP',
	]), .nftables)!
	assert nft.contains('iifname != "eth1" tcp dport 3306 drop'), nft
	assert nft.contains('iifname != "lo" ip saddr 127.0.0.0/8 drop'), nft
	assert nft.contains('tcp dport != { 80, 443 } drop'), nft
	assert nft.contains('oifname != "docker0" ip saddr != 10.0.0.0/8 drop'), nft
}

fn test_nftables_negation_reaches_iptables() {
	iptables := export(nftables_file([
		'iifname != "eth1" tcp dport 3306 drop',
		'ip saddr != 10.0.0.0/8 tcp dport != 22 drop',
		'tcp dport != { 80, 443 } drop',
	]), .iptables)!
	assert sorted_rules(iptables) == [
		'-A INPUT -p tcp ! -i eth1 -m tcp --dport 3306 -j DROP',
		'-A INPUT -p tcp ! -s 10.0.0.0/8 -m tcp ! --dport 22 -j DROP',
		'-A INPUT -p tcp -m multiport ! --dports 80,443 -j DROP',
	]
}

fn test_iptables_condition_outside_the_model_is_never_dropped() {
	for rule in ['-A INPUT -m iprange --src-range 203.0.113.5-203.0.113.9 -j ACCEPT',
		'-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN,RST,PSH,ACK,URG NONE -j DROP',
		'-A INPUT -m set --match-set allow src -j ACCEPT',
		'-A INPUT -m conntrack --ctstate DNAT -j ACCEPT', '-A INPUT -m socket -j ACCEPT',
		'-A INPUT ! -p tcp -j DROP', '-A INPUT -m conntrack ! --ctstate NEW -j ACCEPT',
		'-A INPUT -p icmp -m icmp ! --icmp-type 8 -j DROP', '-A INPUT -p esp -j ACCEPT',
		'-A INPUT -m limit ! --limit 5/min -j DROP',
		'-A INPUT -p tcp -m limit --limit 5/min -m tcp --dport 22 -j ACCEPT',
		'-A INPUT -p tcp -m tcp --dport nosuchport -j ACCEPT', '-A INPUT -i \$WAN -j DROP'] {
		text := iptables_file('DROP', [rule])
		assert export(text, .iptables)!.contains(rule), rule
		assert refusal(text, .nftables).starts_with('line 5: cannot convert: '), rule
		assert conflicts(iptables_file('DROP', [rule, '-A INPUT -p tcp -m tcp --dport 443 -j LOG']))! == [], rule
	}
}

fn test_nftables_condition_outside_the_model_is_never_dropped() {
	for rule in ['fib daddr type local accept', 'ip saddr { 10.0.0.1, 10.0.0.2 } accept',
		'ip saddr @trusted accept', 'iifname { "eth0", "eth1" } accept', 'ip protocol esp accept',
		'meta l4proto { tcp, udp } accept', 'tcp flags syn accept', 'meta nfproto != ipv6 accept',
		'ip protocol tcp meta nfproto ipv6 accept', 'ip saddr 10.0.0.0/8 ip saddr != 10.0.0.5 accept',
		'limit rate over 5/second drop', 'limit rate 5/second tcp dport 22 accept',
		'log prefix "all: " tcp dport 22 accept'] {
		text := nftables_file([rule])
		assert export(text, .nftables)!.contains(rule), rule
		assert refusal(text, .iptables).starts_with('line 4: cannot convert: '), rule
		assert conflicts(nftables_file([rule, 'tcp dport 443 log']))! == [], rule
	}
}

fn test_unread_line_blocks_the_export() {
	text := iptables_file('DROP', ['-P FORWARD ACCEPT', '-A INPUT -j DROP'])
	assert refusal(text, .iptables).contains('line 5')
	assert refusal(text, .nftables).contains('line 5')
}

fn test_config_file_is_read_past_the_statements_ahead_of_its_table() {
	text := nftables_file(['tcp dport 22 accept'])
	for start in ['#!/usr/sbin/nft -f\n\nflush ruleset\n\n', 'destroy table inet filter\n'] {
		assert export(start + text, .iptables)! == export(text, .iptables)!, start
	}
	for start in ['define wan = eth0\n', 'include "/etc/nftables.d/*.nft"\n'] {
		assert load(start + text)!.rules.len == 1, start
		assert refusal(start + text, .nftables).contains('line 1'), start
	}
}

fn test_named_set_does_not_hide_the_chains() {
	text := 'table inet filter {\n\tset blocklist {\n\t\ttype ipv4_addr\n\t\telements = { 198.51.100.66 }\n\t}\n\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tip saddr @blocklist drop\n\t\ttcp dport 3306 accept\n\t}\n}\n'
	assert load(text)!.rules.len == 2
	assert 'Overly permissive source' in advice(text)!
	nft := export(text, .nftables)!
	assert nft.contains('elements = { 198.51.100.66 }')
	assert nft.contains('ip saddr @blocklist drop')
}

fn test_multi_line_verdict_map_does_not_end_the_chain() {
	rs := load('table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tct state vmap {\n\t\t\testablished : accept,\n\t\t\tinvalid : drop\n\t\t}\n\t\ttcp dport 3306 accept\n\t}\n\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n\t\ttcp dport 6379 accept\n\t}\n}\n')!
	assert rs.rules.map(it.chain) == ['INPUT', 'INPUT', 'FORWARD']
	assert rs.policies['FORWARD'] == Action.accept
}

fn test_text_in_quotes_is_never_a_keyword() {
	iptables := export(nftables_file([
		'ip saddr 198.51.100.66 drop comment "do not accept tcp from this { host"',
		'log prefix "nft drop "',
	]), .iptables)!
	assert sorted_rules(iptables) == [
		'-A INPUT -j LOG --log-prefix "nft drop "',
		'-A INPUT -s 198.51.100.66/32 -m comment --comment "do not accept tcp from this { host" -j DROP',
	]
}

fn test_nftables_icmp_rule_is_not_an_unconditional_accept() {
	iptables := export(fixture('nftables_basic')!, .iptables)!
	assert !iptables.contains('-A INPUT -j ACCEPT'), iptables
	assert iptables.contains('--icmp-type echo-request -j ACCEPT'), iptables
}

fn test_nftables_state_set_and_multi_line_port_set_are_read() {
	iptables := export(nftables_file(['ct state { established, related } accept',
		'tcp dport {\n\t\t\t80,\n\t\t\t443\n\t\t} accept']), .iptables)!
	assert iptables.contains('--ctstate ESTABLISHED,RELATED -j ACCEPT'), iptables
	assert iptables.contains('--dports 80,443 -j ACCEPT'), iptables
}

fn test_nftables_rule_that_logs_and_drops_counts_as_logging() {
	text := nftables_file(['log prefix "DROPPED: " drop'])
	assert 'Missing drop logging' !in advice(text)!
	assert export(text, .iptables)!.contains('-A INPUT -j LOG --log-prefix "DROPPED: "\n-A INPUT -j DROP')
}

fn test_final_drop_that_logs_is_not_redundant() {
	assert 'Redundant terminal drop' in advice(nftables_file(['drop']))!
	assert 'Redundant terminal drop' !in advice(nftables_file([
		'log prefix "DROPPED: " drop',
	]))!
}

fn test_nat_policy_does_not_replace_the_filter_policy() {
	text := '*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n-A INPUT -i lo -j ACCEPT\nCOMMIT\n*nat\n:INPUT ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n-A POSTROUTING -o eth0 -j MASQUERADE\nCOMMIT\n'
	assert load(text)!.policies['INPUT'] == Action.drop
	filter_block := export(text, .iptables)!.all_before('*nat')
	assert filter_block.contains(':INPUT DROP')
	assert !filter_block.contains(':POSTROUTING')
}

fn test_same_chain_name_in_two_tables_is_two_chains() {
	text := '*nat\n:OUTPUT ACCEPT [0:0]\n-A OUTPUT -j ACCEPT\nCOMMIT\n*filter\n:OUTPUT ACCEPT [0:0]\n-A OUTPUT -d 169.254.169.254/32 -j DROP\nCOMMIT\n'
	assert conflicts(text)! == []
	block := '{\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\ttcp dport 22 accept\n\t}\n}\n'
	assert conflicts('table ip filter ${block}table ip6 filter ${block}')! == []
}

const own_chain = '\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\ttcp dport 22 accept\n\t\tdrop\n\t}\n'

const added_chain = '\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t\ttcp dport 22 jump GUARD\n\t}\n'

fn ip_filter(chains string) string {
	return 'table ip filter {\n\tchain GUARD {\n\t\treturn\n\t}\n${chains}}\n'
}

fn test_chains_whose_names_differ_in_case_are_never_mixed_up() {
	for text in [ip_filter(own_chain + added_chain), ip_filter(added_chain + own_chain)] {
		assert conflicts(text)! == [], text
		nft := export(text, .nftables)!
		closed := nft.find_between('chain input {', '}')
		open := nft.find_between('chain INPUT {', '}')
		assert closed.contains('policy drop;') && closed.contains('tcp dport 22 accept'), nft
		assert open.contains('policy accept;') && open.contains('jump GUARD'), nft
		assert !open.contains('tcp dport 22 accept'), nft
		assert refusal(text, .iptables).contains('already has another INPUT chain')
		assert differences(text, nft)!.is_empty(), nft
		assert !differences(text, text.replace('policy drop', 'policy accept'))!.is_empty(), text
	}
}

fn test_diff_blames_only_the_chain_that_was_added() {
	before := ip_filter(own_chain)
	diff := differences(before, ip_filter(own_chain + added_chain))!
	assert diff.only_left == []
	assert diff.reordered == []
	assert diff.only_right.len == 2
	assert diff.only_right.all(it.starts_with('ip INPUT\t')), diff.only_right.str()
	assert differences(before, before.replace('chain input', 'chain INPUT'))!.is_empty()
}

fn test_diff_does_not_read_two_chains_on_one_hook_as_one() {
	iptables := '*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT\nCOMMIT\n'
	ssh := 'chain a {\n\t\ttype filter hook input priority 0; policy drop;\n\t\ttcp dport 22 accept\n'
	web := 'chain b {\n\t\ttype filter hook input priority 1; policy accept;\n\t\ttcp dport 80 accept\n\t}'
	one_chain := 'table inet filter {\n\t${ssh}\t\ttcp dport 80 accept\n\t}\n}\n'
	assert differences(iptables, one_chain)!.is_empty()
	assert !differences(iptables, 'table inet filter {\n\t${ssh}\t}\n\t${web}\n}\n')!.is_empty()
	empty := 'chain c {\n\t\ttype filter hook input priority -1; policy accept;\n\t}'
	assert differences(iptables, one_chain.replace('chain a', '${empty}\n\tchain a'))!.is_empty()
}

fn test_diff_pairs_an_iptables_chain_with_the_one_iptables_created() {
	saved := '*filter\n:INPUT ACCEPT [0:0]\n:GUARD - [0:0]\n-A INPUT -p tcp -m tcp --dport 22 -j GUARD\n-A GUARD -j RETURN\nCOMMIT\n'
	for listed in [ip_filter(own_chain + added_chain), ip_filter(added_chain + own_chain)] {
		diff := differences(saved, listed)!
		assert diff.only_left == [], listed
		assert diff.only_right.len == 3, listed
		assert diff.only_right.all(it.starts_with('INPUT (input)\t')), diff.only_right.str()
	}
}

fn test_user_defined_chain_called_input_keeps_apart_from_the_input_chain() {
	text := '*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:input - [0:0]\n-A INPUT -p tcp -m tcp --dport 22 -j input\n-A input -s 192.0.2.0/24 -j ACCEPT\nCOMMIT\n'
	nft := export(text, .nftables)!
	base := nft.find_between('chain INPUT {', '}')
	assert base.contains('hook input') && base.contains('tcp dport 22 jump input'), nft
	assert nft.find_between('chain input {', '}').trim_space() == 'ip saddr 192.0.2.0/24 accept', nft
	assert nft.contains('chain forward {'), nft
	assert sorted_rules(export(nft, .iptables)!) == [
		'-A INPUT -p tcp -m tcp --dport 22 -j input',
		'-A input -s 192.0.2.0/24 -j ACCEPT',
	]
	assert differences(text, nft)!.is_empty()
}

fn test_reopened_chain_stays_closed_in_both_exports() {
	block := 'table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter;'
	text := '${block} policy drop;\n\t}\n}\n${block}\n\t\ttcp dport 22 accept\n\t}\n}\n'
	closed := nftables_file(['tcp dport 22 accept'])
	assert differences(text, closed)!.is_empty()
	assert export(text, .nftables)!.contains('priority filter; policy drop;')
	assert export(text, .iptables)! == export(closed, .iptables)!
}

fn test_statement_fwrule_does_not_follow_blocks_the_export() {
	closed := nftables_file(['tcp dport 22 accept'])
	for line in ['include "/etc/nftables.d/*.nft"', 'define ssh = 22'] {
		text := closed.replace('filter {', 'filter {\n\t${line}')
		for fmt in [RuleSource.iptables, .nftables] {
			assert refusal(text, fmt).starts_with('line 2 '), '${line} ${fmt}'
		}
		assert !differences(text, closed)!.is_empty(), line
	}
	inside := nftables_file(['include "/etc/input.d/*.nft"', 'tcp dport 22 accept'])
	assert refusal(inside, .iptables).starts_with('line 4: cannot convert: include')
}

fn test_table_that_is_switched_off_has_no_iptables_form() {
	for flags in ['flags dormant', 'flags dormant,owner', 'flags owner, dormant'] {
		text := nftables_file(['tcp dport 22 accept']).replace('filter {', 'filter {\n\t${flags};')
		assert refusal(text, .iptables).contains('table inet filter'), flags
		assert export(text, .nftables)!.contains(flags), flags
	}
	active := nftables_file(['tcp dport 22 accept'])
	ipv6_table := 'table ip6 filter {\n\tflags dormant;\n\tchain input {\n\t}\n}\n'
	for harmless in [active.replace('filter {', 'filter {\n\tflags owner;'),
		active.replace('filter {', 'filter {\n\tcomment "not dormant";'), active + ipv6_table] {
		assert sorted_rules(export(harmless, .iptables)!) == [
			'-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT',
		], harmless
	}
}

fn test_filter_chain_in_a_table_called_nat_is_a_filter_chain() {
	text := nftables_file(['tcp dport 22 accept', 'jump services']).replace('inet filter',
		'inet nat').replace('\n\t}\n}', '\n\t}\n\n\tchain services {\n\t\ttcp dport 3306 accept\n\t}\n}')
	assert exposed_ports(text)! == ['22', '3306']
	plain := nftables_file(['tcp dport 22 accept'])
	renamed := plain.replace('inet filter', 'inet nat')
	assert export(renamed, .iptables)! == export(plain, .iptables)!
}

fn test_dnat_to_a_shifted_port_range_blocks_the_conversion() {
	text := '*nat\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -p tcp -m tcp --dport 80:90 -j DNAT --to-destination 10.0.0.1:180-190/80\nCOMMIT\n'
	assert refusal(text, .nftables) == 'line 3: cannot convert: --to-destination 10.0.0.1:180-190/80'
	assert export(text, .iptables)!.contains('10.0.0.1:180-190/80')
	straight := export(text.replace('180-190/80', '180-190'), .nftables)!
	assert straight.contains('dnat to 10.0.0.1:180-190'), straight
}

fn test_apostrophe_in_a_comment_does_not_swallow_the_target() {
	nft := export(iptables_file('ACCEPT', [
		"-A INPUT -s 198.51.100.66/32 -m comment --comment don't -j DROP",
	]), .nftables)!
	assert nft.contains('ip saddr 198.51.100.66/32 drop comment "don\'t"'), nft
	quoted := iptables_file('DROP', [
		"-A INPUT -m comment --comment 'web server' -j ACCEPT",
	])
	assert refusal(quoted, .nftables) == "line 5: cannot convert: server'"
}

fn test_every_match_field_reaches_nftables() {
	nft := export(iptables_file('ACCEPT', [
		'-A INPUT -p tcp -m tcp ! --dport 22 -j DROP',
		'-A INPUT -p tcp -m tcp --dport 8000:8100 -j ACCEPT',
		'-A INPUT -p udp -m udp --sport 53 -j ACCEPT',
		'-A INPUT -p icmp -m icmp --icmp-type 0 -j ACCEPT',
		'-A INPUT -m conntrack --ctstate UNTRACKED -j ACCEPT',
		'-A INPUT -p tcp -m tcp --dport 22 -m limit --limit 3/min --limit-burst 20 -j ACCEPT',
		'-A INPUT -p gre -m comment --comment "tunnel" -j ACCEPT',
		'-A INPUT -d 10.0.0.1/32 -j REJECT --reject-with icmp-host-prohibited',
		'-A INPUT -j LOG --log-prefix "DROPPED: "',
	]), .nftables)!
	for expected in ['tcp dport != 22 drop', 'tcp dport 8000-8100 accept', 'udp sport 53 accept',
		'icmp type echo-reply accept', 'ct state untracked accept',
		'limit rate 3/minute burst 20 packets accept', 'meta l4proto gre accept comment "tunnel"',
		'ip daddr 10.0.0.1/32 reject with icmp type host-prohibited', 'log prefix "DROPPED: "'] {
		assert nft.contains(expected), expected
	}
}

fn test_every_match_field_reaches_iptables() {
	iptables := export(nftables_file([
		'meta nfproto ipv4 tcp dport 21 accept',
		'tcp dport 8000-8100 accept',
		'udp sport 53 accept',
		'ct state untracked accept',
		'tcp dport 22 limit rate 3/minute burst 20 packets accept',
		'oifname "eth0" meta l4proto gre accept comment "tunnel"',
		'ip daddr 10.0.0.1 reject with icmpx type admin-prohibited',
		'log prefix "D: " level debug',
	]), .iptables)!
	for expected in ['-p tcp -m tcp --dport 21 -j ACCEPT',
		'-p tcp -m tcp --dport 8000:8100 -j ACCEPT', '-p udp -m udp --sport 53 -j ACCEPT',
		'-m conntrack --ctstate UNTRACKED -j ACCEPT',
		'-m tcp --dport 22 -m limit --limit 3/minute --limit-burst 20 -j ACCEPT',
		'-p gre -o eth0 -m comment --comment "tunnel" -j ACCEPT',
		'-d 10.0.0.1/32 -j REJECT --reject-with icmp-admin-prohibited',
		'-j LOG --log-prefix "D: " --log-level 7'] {
		assert iptables.contains(expected), expected
	}
}

fn test_iptables_fixtures_survive_the_trip_through_nftables() {
	for name in ['iptables_basic', 'iptables_complex', 'iptables_conflicts'] {
		text := fixture(name)!
		original := load(text)!
		returned := load(export(export(text, .nftables)!, .iptables)!)!
		assert returned.policies == original.policies, name
		returned_chains := returned.rules_by_chain()
		for chain, indices in original.rules_by_chain() {
			before := indices.map(original.rules[it])
			after := returned_chains[chain].map(returned.rules[it])
			assert after.map(it.criteria) == before.map(it.criteria), '${name} ${chain}'
			assert after.map('${it.action} ${it.target_args}') == before.map('${it.action} ${it.target_args}'), '${name} ${chain}'
		}
	}
}

fn test_fixtures_that_say_the_same_convert_to_the_same_rules() {
	for name in ['basic', 'complex', 'conflicts'] {
		from_nftables := sorted_rules(export(fixture('nftables_${name}')!, .iptables)!)
		from_iptables := sorted_rules(export(export(fixture('iptables_${name}')!, .nftables)!,
			.iptables)!)
		assert from_nftables == from_iptables.filter(it != '-A OUTPUT -o lo -j ACCEPT'), name
	}
}

fn test_nat_chain_is_exported_with_its_own_type_and_priority() {
	nft := export(fixture('iptables_complex')!, .nftables)!
	assert nft.contains('type nat hook postrouting priority 100;'), nft
	assert nft.contains('type nat hook prerouting priority -100;'), nft
	assert nft.contains('dnat to 10.0.1.5:443'), nft
}

fn test_nat_target_is_translated_in_both_directions() {
	for saved, listed in {
		'-A PREROUTING -p tcp -m tcp --dport 80 -j REDIRECT --to-ports 8080':             'tcp dport 80 redirect to :8080'
		'-A PREROUTING -p tcp -m tcp --dport 443 -j DNAT --to-destination 10.0.1.5:8443': 'tcp dport 443 dnat to 10.0.1.5:8443'
		'-A POSTROUTING -p tcp -m tcp --dport 25 -j SNAT --to-source 203.0.113.1':        'tcp dport 25 snat to 203.0.113.1'
		'-A POSTROUTING -p tcp -m tcp --dport 21 -j MASQUERADE --to-ports 40000-50000':   'tcp dport 21 masquerade to :40000-50000'
	} {
		chain := saved.find_between('-A ', ' ')
		iptables := '*nat\n:${chain} ACCEPT [0:0]\n${saved}\nCOMMIT\n'
		assert export(iptables, .nftables)!.contains('        ${listed}\n'), listed
		hook := chain.to_lower()
		rule := listed.replace('nat to', 'nat ip to')
		nft := 'table inet nat {\n\tchain ${hook} {\n\t\ttype nat hook ${hook} priority 0;\n\t\t${rule}\n\t}\n}\n'
		assert sorted_rules(export(nft, .iptables)!) == [saved]
	}
}

fn test_base_chain_keeps_its_hook_whatever_its_name() {
	text := nftables_file(['tcp dport 22 accept']).replace('chain input', 'chain inbound')
	assert export(text, .nftables)!.contains('type filter hook input priority filter; policy drop;')
	iptables := export(text, .iptables)!
	assert iptables.contains(':INPUT DROP'), iptables
	assert iptables.contains('-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT'), iptables
}

fn test_chain_without_an_iptables_counterpart_blocks_the_conversion() {
	second := '\tchain late {\n\t\ttype filter hook input priority 10; policy accept;\n\t}\n'
	early := '\tchain early {\n\t\ttype filter hook prerouting priority 0; policy accept;\n\t}\n'
	long := '\tchain ${'x'.repeat(29)} {\n\t}\n'
	rest := nftables_file(['tcp dport 22 accept']).all_after('{\n')
	assert refusal('table inet filter {\n${second}${rest}', .iptables).contains('already has another INPUT chain')
	assert refusal('table inet filter {\n${early}${rest}', .iptables).contains('has no PREROUTING chain')
	assert refusal('table inet filter {\n${long}${rest}', .iptables).contains('28 characters')
}

fn test_chain_without_rules_keeps_its_policy() {
	text := iptables_file('DROP', []string{})
	assert export(text, .iptables)!.contains(':FORWARD DROP')
	assert export(text, .nftables)!.contains('hook forward priority 0; policy drop;')
	assert load(text)!.all_chains().map(it.key()) == ['INPUT', 'FORWARD', 'OUTPUT']
}

fn test_iptables_rules_keep_their_address_family() {
	assert export(fixture('iptables_basic')!, .nftables)!.contains('table ip filter {')
	v6 := export('# Generated by ip6tables-save v1.8.11 on Tue Dec 22 23:13:04 2026\n*filter\n:INPUT DROP [0:0]\n-A INPUT -s 2001:db8::1/128 -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -p ipv6-icmp -m icmp6 --icmpv6-type 135 -j ACCEPT\nCOMMIT\n',
		.nftables)!
	assert v6.contains('table ip6 filter {'), v6
	assert v6.contains('ip6 saddr 2001:db8::1/128 tcp dport 22 accept'), v6
	assert v6.contains('icmpv6 type nd-neighbor-solicit accept'), v6
}

fn test_ipv6_half_of_an_inet_table_is_named_in_the_notes() {
	text := nftables_file(['tcp dport 22 accept', 'ip6 saddr 2001:db8::/32 tcp dport 80 accept',
		'icmpv6 type nd-neighbor-solicit accept'])
	iptables := export(text, .iptables)!
	assert sorted_rules(iptables) == ['-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT']
	notes := generator.export_notes(load(text)!, .iptables)
	assert notes.len == 2
	assert notes[0].contains('line 5, 6')
	assert notes[1].contains('IPv6')
	assert generator.export_notes(load(text)!, .nftables).len == 0
}

fn test_icmpv6_answer_never_reaches_an_iptables_file() {
	text := nftables_file(['tcp dport 23 reject with icmp type host-prohibited',
		'tcp dport 23 reject with icmpv6 type addr-unreachable'])
	assert sorted_rules(export(text, .iptables)!) == [
		'-A INPUT -p tcp -m tcp --dport 23 -j REJECT --reject-with icmp-host-prohibited',
	]
	assert generator.export_notes(load(text)!, .iptables)[0].contains('line 5')
}

fn test_rules_of_an_ip6_table_are_named_in_the_notes() {
	v4 := nftables_file(['tcp dport 22 accept']).replace('table inet', 'table ip')
	text := v4 + v4.replace('table ip', 'table ip6')
	assert sorted_rules(export(text, .iptables)!) == [
		'-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT',
	]
	notes := generator.export_notes(load(text)!, .iptables)
	assert notes[0].contains('line 10'), notes[0]
}

fn test_every_table_an_iptables_file_leaves_out_is_named_in_the_notes() {
	kept := nftables_file(['tcp dport 22 accept']).replace('table inet', 'table ip')
	bridge := 'table bridge filter {\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t\tip saddr 198.51.100.66 drop\n\t}\n}\n'
	policy_only := bridge.replace('\t\tip saddr 198.51.100.66 drop\n', '')
	for text in [bridge + kept, policy_only + kept] {
		assert sorted_rules(export(text, .iptables)!) == [
			'-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT',
		]
		notes := generator.export_notes(load(text)!, .iptables)
		assert notes.len == 1, notes.str()
		assert notes[0].contains('bridge filter'), notes[0]
		assert !notes[0].contains('IPv4'), notes[0]
	}
	several := kept + policy_only + 'table arp guard {\n\tchain in {\n\t}\n\tchain out {\n\t}\n}\n'
	notes := generator.export_notes(load(several)!, .iptables)
	assert notes.len == 1, notes.str()
	assert notes[0].ends_with(': bridge filter, arp guard'), notes[0]
	assert generator.export_notes(load(kept)!, .iptables) == []
	assert generator.export_notes(load(several)!, .nftables) == []
}

fn test_ruleset_without_ipv4_tables_has_no_iptables_form() {
	text := nftables_file(['tcp dport 22 accept']).replace('table inet', 'table ip6')
	assert refusal(text, .iptables).contains('IPv4')
}

fn test_interface_wildcard_is_translated() {
	assert export(iptables_file('ACCEPT', ['-A INPUT -i tun+ -j DROP']), .nftables)!.contains('iifname "tun*" drop')
	assert export(nftables_file(['iifname "tun*" drop']), .iptables)!.contains('-i tun+ -j DROP')
}

fn test_log_and_jump_do_not_end_evaluation() {
	web := '-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT'
	for rule in ['-A INPUT -j LOG --log-prefix "all: "', '-A INPUT -j GUARD', '-A INPUT'] {
		assert conflicts(iptables_file('DROP', [rule, web]))! == [], rule
	}
	for rule in ['-A INPUT -j DROP', '-A INPUT -g GUARD'] {
		assert 'Shadowed rule detected' in conflicts(iptables_file('DROP', [rule, web]))!, rule
	}
}

fn test_drop_with_a_condition_is_not_a_catch_all() {
	web := '-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT'
	for condition in ['-m conntrack --ctstate INVALID', '-i eth1', '! -s 10.0.0.0/8', '-p udp',
		'-m limit --limit 5/min', '-m socket'] {
		drop := '-A INPUT ${condition} -j DROP'
		assert 'Unreachable rule after catch-all drop' !in advice(iptables_file('DROP',
			[drop, web]))!, condition
		assert 'Redundant terminal drop' !in advice(iptables_file('DROP', [web, drop]))!, condition
	}
	catch_all := '-A INPUT -j DROP'
	assert 'Unreachable rule after catch-all drop' in advice(iptables_file('DROP', [
		catch_all,
		web,
	]))!
	assert 'Redundant terminal drop' in advice(iptables_file('DROP', [web, catch_all]))!
}

fn test_final_drop_does_not_contradict_every_accept() {
	assert conflicts(iptables_file('DROP', [
		'-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT',
		'-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT',
		'-A INPUT -p tcp -j DROP',
		'-A INPUT -j DROP',
	]))! == []
	assert conflicts(iptables_file('DROP', [
		'-A INPUT -s 192.168.1.0/24 -p tcp -m tcp --dport 443 -j ACCEPT',
		'-A INPUT -s 192.168.0.0/16 -p tcp -m tcp --dport 443 -j DROP',
	]))! == [
		'Contradictory rules',
	]
}

fn test_only_the_conflict_fixtures_have_conflicts() {
	for name in ['iptables_basic', 'iptables_complex', 'nftables_basic', 'nftables_complex'] {
		assert conflicts(fixture(name)!)! == [], name
	}
	for name in ['iptables_conflicts', 'nftables_conflicts'] {
		assert conflicts(fixture(name)!)! == ['Duplicate rule', 'Contradictory rules',
			'Redundant rule'], name
	}
}

fn test_hardened_rulesets_have_no_conflicts() {
	for fmt in [RuleSource.iptables, .nftables] {
		text := generator.generate_hardened(['ssh', 'dns', 'https'], 'eth0', fmt)!
		assert conflicts(text)! == []
		assert 'Unreachable rule after catch-all drop' !in advice(text)!
	}
}

fn test_hardened_ssh_is_limited_but_still_open_to_every_source() {
	for fmt in [RuleSource.iptables, .nftables] {
		text := generator.generate_hardened(['ssh'], 'eth0', fmt)!
		assert 'Missing rate limit' !in advice(text)!
		assert '22' in exposed_ports(text)!
	}
}

fn test_hardened_nftables_file_is_read_completely() {
	rs := load(generator.generate_hardened(['ssh'], 'eth0', .nftables)!)!
	assert rs.warnings == []
	discovery := rs.rules.filter('nd-neighbor-solicit' in it.criteria.icmp_types)
	assert discovery.map(it.action) == [Action.accept]
	assert discovery[0].criteria.unsupported == []
}

fn test_second_dnat_for_the_same_port_is_shadowed_and_not_a_duplicate() {
	rule := '-A PREROUTING -p tcp -m tcp --dport 80 -j DNAT --to-destination'
	text := '*nat\n:PREROUTING ACCEPT [0:0]\n${rule} 10.0.0.2\n${rule} 10.0.0.3\nCOMMIT\n'
	assert conflicts(text)! == ['Shadowed rule detected']
	assert conflicts(text.replace('10.0.0.3', '10.0.0.2'))! == ['Duplicate rule']
}

fn test_two_rules_that_count_packets_are_not_duplicates() {
	ssh := '-A INPUT -p tcp -m tcp --dport 22'
	for condition in ['-m limit --limit 3/min', '-m limit --limit 3/min --limit-burst 20',
		'-m statistic --mode random --probability 0.5'] {
		rule := '${ssh} ${condition} -j ACCEPT'
		assert conflicts(iptables_file('DROP', [rule, rule]))! == [], rule
	}
	rule := '${ssh} -m comment --comment "ssh" -j ACCEPT'
	assert conflicts(iptables_file('DROP', [rule, rule]))! == ['Duplicate rule']
}

fn test_inserted_rule_is_compared_at_the_place_it_takes_effect() {
	text := iptables_file('DROP', ['-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT',
		'-I INPUT -s 198.51.100.66/32 -p tcp -m tcp --dport 22 -j DROP'])
	assert conflicts(text)! == ['Contradictory rules']
	rules := export(text, .iptables)!.split('\n').filter(it.starts_with('-A '))
	assert rules == [
		'-A INPUT -s 198.51.100.66/32 -p tcp -m tcp --dport 22 -j DROP',
		'-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT',
	]
	assert export(text, .nftables)!.contains('drop\n        tcp dport 22 accept')
}

fn test_insert_past_the_end_of_a_chain_blocks_the_export() {
	text := iptables_file('DROP', ['-I INPUT 2 -i lo -j ACCEPT'])
	assert refusal(text, .iptables).contains('position 2')
}

fn test_open_source_address_is_no_condition() {
	web := '-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT'
	text := iptables_file('DROP', ['-A INPUT -s 0.0.0.0/0 -j DROP', web])
	assert conflicts(text)! == ['Shadowed rule detected']
	assert 'Unreachable rule after catch-all drop' in advice(text)!
	assert 'Unconditional accept' in advice(iptables_file('DROP', [
		'-A INPUT -s 0.0.0.0/0 -d 0.0.0.0/0 -j ACCEPT',
	]))!
}

fn test_rule_for_one_ip_version_does_not_cover_the_other() {
	for rules in [
		['ip saddr 0.0.0.0/0 drop', 'tcp dport 443 accept'],
		['ip protocol tcp drop', 'tcp dport 22 accept'],
		['ip protocol tcp drop', 'ip6 saddr 2001:db8::/32 tcp dport 22 accept'],
		['ip daddr 192.0.2.0/24 tcp dport 22 accept', 'ip6 saddr 2001:db8::/32 tcp dport 22 drop'],
		['reject with icmp type port-unreachable', 'reject with icmpv6 type port-unreachable'],
		['reject with icmp type admin-prohibited', 'ip6 saddr 2001:db8::/32 accept'],
	] {
		text := nftables_file(rules)
		assert conflicts(text)! == [], rules.str()
		assert 'Unreachable rule after catch-all drop' !in advice(text)!, rules.str()
	}
	forwards := nftables_file(['tcp dport 443 dnat ip to 10.0.1.5',
		'tcp dport 443 dnat ip6 to 2001:db8::5']).replace('filter hook input priority filter',
		'nat hook prerouting priority dstnat')
	assert conflicts(forwards)! == []
}

fn test_rule_for_one_ip_version_covers_the_rest_of_that_version() {
	for rules in [
		['ip saddr 0.0.0.0/0 drop', 'icmp type echo-request accept'],
		['ip protocol tcp drop', 'ip saddr 10.0.0.0/8 tcp dport 22 accept'],
		['reject with icmp type port-unreachable', 'ip daddr 192.0.2.1 accept'],
		['reject with icmpv6 type port-unreachable', 'ip6 saddr 2001:db8::/32 accept'],
	] {
		assert conflicts(nftables_file(rules))! == ['Shadowed rule detected'], rules.str()
	}
	ipv4_table := nftables_file(['ip protocol tcp drop', 'tcp dport 22 accept']).replace('table inet',
		'table ip')
	assert conflicts(ipv4_table)! == ['Shadowed rule detected']
}

fn test_tcp_reset_is_an_answer_to_tcp_only() {
	text := nftables_file(['reject with tcp reset', 'udp dport 53 accept'])
	assert conflicts(text)! == []
	assert 'Unreachable rule after catch-all drop' !in advice(text)!
	assert conflicts(text.replace('udp', 'tcp'))! == ['Shadowed rule detected']
	assert export(text, .iptables)!.contains('-A INPUT -p tcp -j REJECT --reject-with tcp-reset')
}

fn exposed_ports(text string) ![]string {
	return advice_titled(text, 'Overly permissive source')!.map(it.description.find_between('port ',
		' from'))
}

fn test_every_exposed_sensitive_port_is_reported() {
	for match_text, ports in {
		'-s 0.0.0.0/0 -p tcp -m tcp --dport 3306':  '3306'
		'! -s 10.0.0.0/8 -p tcp -m tcp --dport 22': '22'
		'-p tcp -m tcp --dport mysql':              '3306'
		'-p tcp -m tcp --dport 20:25':              '22'
		'-p tcp -m tcp --dport 3000:6000':          '3306 5432'
		'-p tcp -m multiport --dports 22,3306':     '22 3306'
		'-p tcp -m tcp ! --dport 22':               '3306 5432 6379'
		'-p tcp -m multiport ! --dports 1:6000':    '6379'
		'-p tcp':                                   '22 3306 5432 6379'
		'-p tcp -m conntrack --ctstate NEW':        '22 3306 5432 6379'
		'-p tcp -m tcp --sport 80':                 '22 3306 5432 6379'
	} {
		text := iptables_file('DROP', ['-A INPUT ${match_text} -j ACCEPT'])
		assert exposed_ports(text)!.join(' ') == ports, match_text
	}
	assert exposed_ports(nftables_file([
		'ip saddr 0.0.0.0/0 tcp dport { ssh, 6379 } accept',
	]))! == ['22', '6379']
}

fn test_rule_that_opens_no_sensitive_port_is_not_exposed() {
	for match_text in ['-s 10.0.0.0/8 -p tcp -m tcp --dport 3306', '-p tcp -m tcp --dport 443',
		'-p udp -m udp --dport 1024:65535',
		'-p tcp -m tcp --dport 1024:65535 -m conntrack --ctstate RELATED,ESTABLISHED',
		'-p tcp -m multiport ! --dports 22,3306,5432,6379', '-s 10.0.0.0/8 -p tcp', '-p udp',
		'-p tcp -m conntrack --ctstate RELATED,ESTABLISHED', '-i wg0'] {
		text := iptables_file('DROP', ['-A INPUT ${match_text} -j ACCEPT'])
		assert exposed_ports(text)! == [], match_text
	}
}

fn test_tcp_rule_with_ports_fwrule_cannot_read_is_not_taken_for_every_port() {
	for match_text in ['-p tcp -m multiport --ports 80,443', '-p tcp -m tcp ! --syn'] {
		text := iptables_file('DROP', ['-A INPUT ${match_text} -j ACCEPT'])
		assert exposed_ports(text)! == [], match_text
		assert 'Missing rate limit' !in advice(text)!, match_text
	}
	assert exposed_ports(nftables_file(['tcp dport @web accept']))! == []
}

fn test_exposed_ports_are_looked_for_wherever_traffic_comes_in() {
	ssh := '-p tcp -m tcp --dport 22 -j ACCEPT'
	for text in [
		iptables_file('DROP', ['-A INPUT ${ssh}']),
		iptables_file('DROP', ['-A FORWARD ${ssh}']),
		iptables_file('DROP', ['-A INPUT ! -i lo ${ssh}']),
		iptables_file('DROP', ['-A INPUT -j SERVICES', '-A SERVICES -g WEB', '-A WEB ${ssh}']),
		iptables_file('DROP', ['-A OUTPUT -j BOTH', '-A INPUT -j BOTH', '-A BOTH ${ssh}']),
		iptables_file('DROP', ['-A GUARD ${ssh}']),
		nftables_file(['iifname vmap { "eth0" : jump world }\n\t}\n\n\tchain world {',
			'tcp dport 22 accept']),
	] {
		assert exposed_ports(text)! == ['22'], text
		assert 'Missing rate limit' in advice(text)!, text
	}
}

fn test_ports_are_not_exposed_by_traffic_that_starts_on_the_host() {
	ssh := '-p tcp -m tcp --dport 22 -j ACCEPT'
	accept := nftables_file(['tcp dport 22 accept'])
	for text in [
		iptables_file('DROP', ['-A OUTPUT ${ssh}']),
		iptables_file('DROP', ['-A OUTPUT -j USER-OUT', '-A USER-OUT -g ALLOW', '-A ALLOW ${ssh}']),
		iptables_file('DROP', ['-A INPUT -i lo ${ssh}']),
		nftables_file(['iif lo tcp dport 22 accept']),
		accept.replace('filter hook input', 'filter hook output'),
	] {
		assert exposed_ports(text)! == [], text
		assert 'Missing rate limit' !in advice(text)!, text
	}
}

fn test_accept_outside_of_the_filter_table_opens_nothing() {
	ssh := '-p tcp -m tcp --dport 22 -j ACCEPT'
	accept := nftables_file(['tcp dport 22 accept'])
	for text in [
		'*nat\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING ${ssh}\nCOMMIT\n',
		'*mangle\n:MARKS - [0:0]\n-A MARKS ${ssh}\nCOMMIT\n',
		accept.replace('filter hook input', 'nat hook input'),
		accept.replace('type filter hook input', 'type nat hook prerouting').replace('\t\ttcp',
			'\t\tjump web\n\t}\n\n\tchain web {\n\t\ttcp'),
	] {
		assert exposed_ports(text)! == [], text
		assert 'Missing rate limit' !in advice(text)!, text
	}
}

fn test_missing_connection_tracking_is_reported_for_filter_chains_only() {
	rules := [80, 443, 25].map('-A INPUT -p tcp -m tcp --dport ${it} -j ACCEPT')
	for chain in ['INPUT', 'FORWARD', 'OUTPUT'] {
		text := iptables_file('DROP', rules.map(it.replace('INPUT', chain)))
		assert 'Missing connection tracking' in advice(text)!, chain
	}
	guard := iptables_file('DROP', rules.map(it.replace('INPUT', 'GUARD')))
	assert 'Missing connection tracking' !in advice(guard)!
	nat := rules.map(it.replace('INPUT', 'PREROUTING').replace('ACCEPT', 'DNAT --to-destination 10.0.0.2'))
	assert 'Missing connection tracking' !in advice('*nat\n:PREROUTING ACCEPT [0:0]\n${nat.join('\n')}\nCOMMIT\n')!
}

fn test_connection_tracking_and_logging_count_in_the_chains_a_chain_jumps_to() {
	jumps := ['-A INPUT -j before-input', '-A INPUT -j user-input', '-A INPUT -j after-input']
	bare := advice(iptables_file('DROP', jumps))!
	assert 'Missing connection tracking' in bare
	assert advice_titled(iptables_file('DROP', jumps), 'Missing drop logging')!.map(it.description.all_before(' ')) == [
		'INPUT',
		'FORWARD',
	]
	mut rules := jumps.clone()
	rules << [
		'-A before-input -j before-tracked',
		'-A before-tracked -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT',
		'-A after-input -m limit --limit 3/min -j LOG --log-prefix "blocked "',
	]
	text := iptables_file('DROP', rules)
	assert 'Missing connection tracking' !in advice(text)!
	assert advice_titled(text, 'Missing drop logging')!.map(it.description.all_before(' ')) == [
		'FORWARD',
	]
}

fn test_connection_tracking_belongs_into_the_first_three_positions() {
	tracked := '-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT'
	mut rules := ['-A INPUT -i lo -j ACCEPT', '-A INPUT -p icmp -j ACCEPT', tracked]
	assert 'Late connection tracking rule' !in advice(iptables_file('DROP', rules))!
	rules.insert(2, '-A INPUT -p udp -m udp --dport 123 -j ACCEPT')
	findings := advice_titled(iptables_file('DROP', rules), 'Late connection tracking rule')!
	assert findings.map(it.rule_indices) == [[3]]
	assert findings[0].description.contains('at position 4'), findings[0].description
}

fn test_missing_connection_tracking_names_the_chain() {
	rules := [80, 443, 25].map('-A FORWARD -p tcp -m tcp --dport ${it} -j ACCEPT')
	findings := advice_titled(iptables_file('DROP', rules), 'Missing connection tracking')!
	assert findings.map(it.description) == [
		'No ESTABLISHED/RELATED rule found in the FORWARD chain',
	]
}

fn test_limit_per_source_does_not_restrict_the_source() {
	assert exposed_ports(iptables_file('DROP', [
		'-A INPUT -p tcp -m tcp --dport 22 -m hashlimit --hashlimit-upto 3/min --hashlimit-mode srcip --hashlimit-name ssh -j ACCEPT',
	]))! == ['22']
	assert exposed_ports(nftables_file([
		'tcp dport 22 update @ssh { ip saddr limit rate 3/minute } accept',
	]))! == ['22']
}

fn test_missing_rate_limit_is_reported_unless_the_accept_is_limited() {
	ssh := '-A INPUT -p tcp -m tcp --dport 22'
	too_many := '-m connlimit --connlimit-above 3'
	for rules in [
		'${ssh} -j ACCEPT',
		'${ssh} -m limit --limit 5/min -j LOG\n${ssh} -j ACCEPT',
		'${ssh} -m limit --limit 3/min -j ACCEPT\n${ssh} -j ACCEPT',
		'${ssh} -m limit --limit 3/min -j DROP\n${ssh} -j ACCEPT',
		'${ssh} -m connlimit --connlimit-upto 3 -j DROP\n${ssh} -j ACCEPT',
		'${ssh} ${too_many} -j LOG\n${ssh} -j ACCEPT',
		'${ssh} -s 10.0.0.0/8 ${too_many} -j DROP\n${ssh} -j ACCEPT',
		'${ssh} -m conntrack --ctstate ESTABLISHED ${too_many} -j DROP\n${ssh} -j ACCEPT',
		'${ssh} -j ACCEPT\n${ssh} ${too_many} -j DROP',
		'${ssh} -m recent --set --name SSH --rsource -j ACCEPT',
		'-A INPUT -p tcp -m tcp --dport 20:25 -j ACCEPT',
		'-A INPUT -p tcp -m tcp ! --dport 80 -j ACCEPT',
		'-A INPUT -p tcp -j ACCEPT',
	] {
		findings := advice_titled(iptables_file('DROP', [rules]), 'Missing rate limit')!
		assert findings.len == 1, rules
		assert findings[0].description == 'Port 22 is allowed without rate limiting'
	}
}

fn test_limited_ssh_needs_no_other_rate_limit() {
	ssh := '-A INPUT -p tcp -m tcp --dport 22'
	fresh := '${ssh} -m conntrack --ctstate NEW'
	recent := '${fresh} -m recent --set --name SSH --rsource\n${fresh} -m recent --update --seconds 60 --hitcount 4 --name SSH --rsource -j DROP'
	for rules in [
		'${ssh} -m limit --limit 3/min -j ACCEPT',
		'${ssh} -m hashlimit --hashlimit-upto 3/min --hashlimit-mode srcip --hashlimit-name ssh -j ACCEPT',
		'${recent}\n${ssh} -j ACCEPT',
		'-A INPUT -p tcp -m connlimit --connlimit-above 3 -j REJECT\n${ssh} -j ACCEPT',
		'${ssh} -m conntrack --ctstate ESTABLISHED -j ACCEPT',
		'-A INPUT -p tcp -m conntrack --ctstate ESTABLISHED -j ACCEPT',
		'-A INPUT -p tcp -m limit --limit 3/min -j ACCEPT',
		'-A INPUT -p tcp -m tcp ! --dport 22 -j ACCEPT',
		'-A INPUT -p udp -m udp --dport 22 -j ACCEPT',
		'${ssh} -j DROP',
	] {
		assert 'Missing rate limit' !in advice(iptables_file('DROP', [rules]))!, rules
	}
	assert 'Missing rate limit' !in advice(nftables_file([
		'tcp dport 22 limit rate over 10/minute drop',
		'tcp dport 22 accept',
	]))!
	assert 'Missing rate limit' in advice(nftables_file([
		'tcp dport 22 limit rate 10/minute drop',
		'tcp dport 22 accept',
	]))!
}

fn test_ports_are_merged_only_if_nothing_else_differs() {
	https := '-A INPUT -p tcp -m tcp --dport 443'
	for other in ['-A INPUT -i eth1 -p tcp -m tcp --dport 3306 -j ACCEPT',
		'-A INPUT ! -i eth1 -p tcp -m tcp --dport 3306 -j ACCEPT',
		'-A INPUT -p tcp -m tcp --sport 1024: --dport 3306 -j ACCEPT',
		'-A INPUT -p tcp -m tcp --dport 3306 -m conntrack --ctstate NEW -j ACCEPT',
		'-A INPUT -p tcp -m tcp --dport 3306 -m limit --limit 3/min -j ACCEPT',
		'-A INPUT -p tcp -m tcp --dport 8000:8100 -j ACCEPT',
		'-A INPUT -p tcp -m tcp ! --dport 3306 -j ACCEPT',
		'-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT',
		'-A INPUT -p tcp -m tcp --dport 3306 -g GUARD'] {
		text := iptables_file('DROP', ['${https} -j ACCEPT', other])
		assert 'Mergeable port rules' !in advice(text)!, other
	}
	assert 'Mergeable port rules' !in advice(nftables_file(['tcp dport 443 accept',
		'tcp dport 3306 log accept']))!
}

fn test_rules_that_count_packets_are_not_merged() {
	for condition in ['-m limit --limit 3/min', '-m statistic --mode nth --every 2 --packet 0'] {
		text := iptables_file('DROP', [
			'-A INPUT -p tcp -m tcp --dport 80 ${condition} -j ACCEPT',
			'-A INPUT -p tcp -m tcp --dport 443 ${condition} -j ACCEPT',
		])
		assert 'Mergeable port rules' !in advice(text)!, condition
	}
}

fn test_merge_names_every_port_once_and_the_rule_to_keep() {
	findings := advice_titled(fixture('iptables_conflicts')!, 'Mergeable port rules')!
	assert findings.len == 1
	assert findings[0].rule_indices == [2, 4, 5, 8]
	assert findings[0].suggestion == 'Merge into rule 3 with --dports 22,80,8080'
}

fn test_merge_does_not_move_a_port_past_a_rule_that_treats_it_differently() {
	http := '-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT'
	https := '-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT'
	for between in ['-A INPUT -s 203.0.113.0/24 -j DROP', '-A INPUT -j LOG', '-A INPUT -j GUARD',
		'-A INPUT -m set --match-set blocked src -j DROP'] {
		assert 'Mergeable port rules' !in advice(iptables_file('DROP', [http, between, https]))!, between
	}
	for between in ['-A INPUT -p udp -j DROP', '-A INPUT -p tcp -m tcp --dport 25 -j DROP',
		'-A INPUT -s 10.0.0.0/8 -j ACCEPT', '-A INPUT -p udp -m socket -j DROP'] {
		assert 'Mergeable port rules' in advice(iptables_file('DROP', [http, between, https]))!, between
	}
}

fn test_reordering_never_moves_an_accept_above_a_rule_it_overlaps() {
	start := ['-A INPUT -i lo -j ACCEPT',
		'-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT']
	https := '-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT'
	for blocker in ['-A INPUT -s 203.0.113.0/24 -j DROP', '-A INPUT -j LOG', '-A INPUT -j GUARD',
		'-A INPUT -m set --match-set blocked src -j DROP'] {
		mut rules := start.clone()
		rules << ['-A INPUT -p icmp -j ACCEPT', blocker, https]
		assert 'Rule ordering optimization' !in advice(iptables_file('DROP', rules))!, blocker
	}
	assert 'Rule ordering optimization' !in advice(nftables_file([
		'iifname "lo" accept',
		'ct state established,related accept',
		'ip6 saddr 2001:db8::/32 drop',
		'ip6 saddr 2001:db8:1::/48 tcp dport 443 accept',
	]))!
}

fn test_reordering_names_the_rule_that_has_to_stay_ahead() {
	invalid := '-A INPUT -m conntrack --ctstate INVALID -j DROP'
	text := iptables_file('DROP', ['-A INPUT -i lo -j ACCEPT', invalid,
		'-A INPUT -p tcp -m tcp --dport 8080 -j ACCEPT',
		'-A INPUT -p tcp -m tcp --dport 80:90 -j ACCEPT'])
	findings := advice_titled(text, 'Rule ordering optimization')!
	assert findings.map(it.description) == [
		'Rule 4 matches high-traffic port 80 but is at position 4 in the chain',
	]
	assert findings[0].suggestion == 'Move this rule earlier in the chain for better performance, but keep it behind rule 2'
	free := advice_titled(text.replace(invalid, '-A INPUT -p udp -j DROP'), 'Rule ordering optimization')!
	assert free.map(it.suggestion) == [
		'Move this rule earlier in the chain for better performance',
	]
	excluded := advice_titled(text.replace('--dport 80:90', '! --dport 80'), 'Rule ordering optimization')!
	assert excluded.map(it.description) == [
		'Rule 4 matches high-traffic port 443 but is at position 4 in the chain',
	]
}

fn test_only_an_accept_for_a_busy_port_further_down_is_told_to_move() {
	mail := '-A INPUT -p tcp -m tcp --dport 25 -j ACCEPT'
	web := '-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT'
	assert 'Rule ordering optimization' in advice(iptables_file('DROP', [mail, mail, mail, web]))!
	for rules in [
		'${mail}\n${mail}\n${web}',
		'${mail}\n${mail}\n${mail}\n-A INPUT -p tcp -m tcp --dport 80 -j DROP',
		'${mail}\n${mail}\n${mail}\n-A INPUT -i eth1 -j ACCEPT',
	] {
		assert 'Rule ordering optimization' !in advice(iptables_file('DROP', [rules]))!, rules
	}
}

fn differences(left string, right string) !display.Difference {
	return display.compare_rulesets(load(left)!, load(right)!)
}

fn test_diff_ignores_spelling_that_changes_nothing() {
	for spellings in [
		['-s 10.0.0.5 -j DROP', '-s 10.0.0.5/32 -j DROP'],
		['-s 10.0.0.0/255.0.0.0 -j DROP', '-s 10.0.0.0/8 -j DROP'],
		['-s 0.0.0.0/0 -p tcp --dport 22 -j ACCEPT', '-p tcp -m tcp --dport ssh -j ACCEPT'],
		['-p tcp -m multiport --dports 443,80 -j ACCEPT',
			'-p tcp -m multiport --dports 80,443 -j ACCEPT'],
		['-p tcp -m multiport ! --dports 20,21,40000:50000,49999 -j DROP',
			'-p tcp -m multiport ! --dports 20:21,40000:50000 -j DROP'],
		['-p icmp --icmp-type 8 -j ACCEPT', '-p icmp -m icmp --icmp-type echo-request -j ACCEPT'],
		['-m state --state RELATED,ESTABLISHED -j ACCEPT',
			'-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT'],
		['-m limit --limit 3/min -j LOG', '-m limit --limit 3/minute --limit-burst 5 -j LOG'],
		['-j REJECT', '-j REJECT --reject-with icmp-port-unreachable'],
		['-j LOG', '-j LOG --log-level 4'],
		['-i lo -j ACCEPT', '-i lo -m comment --comment "loopback" -j ACCEPT'],
	] {
		left := iptables_file('DROP', ['-A INPUT ${spellings[0]}'])
		right := iptables_file('DROP', ['-A INPUT ${spellings[1]}'])
		assert differences(left, right)!.is_empty(), spellings.str()
	}
}

fn test_diff_sees_a_change_in_every_part_of_a_rule() {
	rule := '-i eth0 -o eth1 -s 10.0.0.0/8 -d 10.1.0.0/16 -p tcp -m tcp --sport 1024: --dport 80 -m conntrack --ctstate NEW -m limit --limit 3/min --limit-burst 9 -m mark --mark 0x1 -j LOG --log-prefix "a: "'
	original := iptables_file('DROP', ['-A FORWARD ${rule}'])
	assert differences(original, original)!.is_empty()
	for before, after in {
		'-A FORWARD':        '-A INPUT'
		'FORWARD -i':        'FORWARD ! -i'
		'-i eth0':           '-i eth1'
		'-o eth1':           '! -o eth1'
		'-s 10.0.0.0/8':     '! -s 10.0.0.0/8'
		'-d 10.1.0.0/16':    '-d 10.1.0.0/17'
		'-p tcp -m tcp':     '-p udp -m udp'
		'--sport 1024:':     '--sport 1025:'
		'--dport 80':        '--dport 80:81'
		'--ctstate NEW':     '--ctstate NEW,RELATED'
		'--limit 3/min':     '--limit 3/sec'
		'--limit-burst 9':   '--limit-burst 8'
		'--mark 0x1':        '--mark 0x2'
		'-j LOG':            '-j DROP'
		'--log-prefix "a: ': '--log-prefix "b: '
		':FORWARD DROP':     ':FORWARD ACCEPT'
	} {
		changed := original.replace(before, after)
		assert changed != original, before
		assert !differences(original, changed)!.is_empty(), before
	}
	jump := iptables_file('DROP', ['-A INPUT -j GUARD'])
	assert !differences(jump, jump.replace('-j GUARD', '-g GUARD'))!.is_empty()
	assert !differences(jump, jump.replace('-j GUARD', '-j OTHER'))!.is_empty()
}

fn test_diff_lists_changes_and_reordering_side_by_side() {
	ssh := '-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT'
	web := '-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT'
	mail := '-A INPUT -p tcp -m tcp --dport 25 -j ACCEPT'
	diff := differences(iptables_file('DROP', [ssh, web, ssh]), iptables_file('DROP',
		[web, ssh, mail]))!
	assert diff.only_left == ['INPUT\ttcp\t*\t*\t22\tACCEPT']
	assert diff.only_right == ['INPUT\ttcp\t*\t*\t25\tACCEPT']
	assert diff.reordered == ['INPUT']
}

fn test_diff_treats_an_accept_policy_like_no_policy() {
	input_only := '*filter\n:INPUT DROP [0:0]\n-A INPUT -i lo -j ACCEPT\nCOMMIT\n'
	assert differences(input_only, input_only.replace('-A', ':OUTPUT ACCEPT [0:0]\n-A'))!.is_empty()
	assert differences(input_only, input_only.replace('-A', ':OUTPUT DROP [0:0]\n-A'))!.only_right == [
		'OUTPUT\tpolicy DROP',
	]
}

fn test_diff_recognizes_what_nft_lists_for_translated_iptables_rules() {
	listed := 'table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tiifname "lo" counter packets 0 bytes 0 accept\n\t\tct state established,related counter packets 0 bytes 0 accept\n\t\tct state invalid counter packets 0 bytes 0 drop\n\t\ttcp dport 22 counter packets 0 bytes 0 accept\n\t\ttcp dport 80 counter packets 0 bytes 0 accept\n\t\ttcp dport 443 counter packets 0 bytes 0 accept\n\t\ticmp type echo-request counter packets 0 bytes 0 accept\n\t\tcounter packets 0 bytes 0 log prefix "DROPPED: "\n\t\tcounter packets 0 bytes 0 drop\n\t}\n\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n\n\tchain OUTPUT {\n\t\ttype filter hook output priority filter; policy accept;\n\t}\n}\n'
	original := fixture('iptables_basic')!
	assert differences(original, listed)!.is_empty()
	assert differences(listed, original)!.is_empty()
	assert !differences(original, listed.replace('dport 80', 'dport 81'))!.is_empty()
}

fn test_diff_compares_an_nftables_rule_that_logs_with_two_iptables_rules() {
	iptables := '*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m tcp --dport 22 -j LOG --log-prefix "ssh "\n-A INPUT -p tcp -m tcp --dport 22 -g GUARD\nCOMMIT\n'
	assert differences(iptables, nftables_file([
		'tcp dport 22 log prefix "ssh " goto GUARD',
	]))!.is_empty()
	assert !differences(iptables, nftables_file(['tcp dport 22 goto GUARD']))!.is_empty()
}

fn test_diff_compares_a_set_of_icmp_types_with_one_rule_per_type() {
	iptables := '*filter\n:INPUT DROP [0:0]\n-A INPUT -p icmp -m icmp --icmp-type 0 -j ACCEPT\n-A INPUT -p icmp -m icmp --icmp-type 11 -j ACCEPT\nCOMMIT\n'
	types := 'icmp type { echo-reply, time-exceeded }'
	assert differences(iptables, nftables_file(['${types} accept']))!.is_empty()
	assert !differences(iptables, nftables_file(['icmp type echo-reply accept']))!.is_empty()
	limited := iptables.replace(' -j', ' -m limit --limit 1/sec -j')
	assert !differences(limited, nftables_file([
		'${types} limit rate 1/second accept',
	]))!.is_empty()
}

fn test_ruleset_equals_its_own_conversion() {
	for name in ['basic', 'complex', 'conflicts'] {
		iptables := fixture('iptables_${name}')!
		assert differences(iptables, export(iptables, .nftables)!)!.is_empty(), name
		nftables := fixture('nftables_${name}')!
		assert differences(nftables, export(nftables, .iptables)!)!.is_empty(), name
	}
	for rule in ['tcp dport 23 reject with icmpx type admin-prohibited',
		'reject with icmpx type host-unreachable', 'reject with icmpx type no-route', 'reject',
		'tcp dport 23 reject with tcp reset', 'tcp dport 22 queue', 'tcp dport 22 queue to 0',
		'tcp dport { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 } drop',
		'tcp dport { 61, 1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57 } log drop',
		'udp sport { 1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29, 31 } udp dport 53 accept',
		'tcp dport { 80, 443, 8000-8100 } accept', 'icmp type { echo-reply, echo-request } accept',
		'limit rate 5/minute log prefix "a: " level debug', 'iifname "tun*" counter',
		'tcp dport 443 log prefix "b: " jump guard'] {
		text := nftables_file([rule]) + 'table inet filter {\n\tchain guard {\n\t}\n}\n'
		assert differences(text, export(text, .iptables)!)!.is_empty(), rule
	}
	for rule in ['-j NFQUEUE', '-j NFQUEUE --queue-num 0', '-p tcp -j REJECT --reject-with tcp-reset',
		'-j REJECT --reject-with icmp-admin-prohibited', '-j LOG --log-prefix "c: " --log-level 7',
		'-p tcp -m multiport ! --dports 22,80:90 -j DROP', '-p icmp -m icmp --icmp-type 8 -j ACCEPT'] {
		text := iptables_file('DROP', ['-A INPUT ${rule}'])
		assert differences(text, export(text, .nftables)!)!.is_empty(), rule
		assert export(export(text, .nftables)!, .iptables)! != '', rule
	}
}

fn test_diff_with_iptables_skips_table_statements_that_change_no_rule() {
	plain := nftables_file(['tcp dport 22 accept'])
	iptables := export(plain, .iptables)!
	for statement, matters in {
		'set unused {\n\t\ttype ipv4_addr\n\t}': false
		'comment "mine"':                        false
		'flags owner':                           false
		'counter web {\n\t}':                    false
		'flags dormant':                         true
		'include "/etc/nftables.d/*.nft"':       true
		'define ssh = 22':                       true
	} {
		text := plain.replace('filter {', 'filter {\n\t${statement}')
		assert differences(text, iptables)!.is_empty() == !matters, statement
		assert differences(iptables, text)!.is_empty() == !matters, statement
		assert !differences(text, plain)!.is_empty(), statement
	}
}

fn test_diff_reads_icmpx_as_the_answer_of_the_ip_version_it_is_compared_with() {
	for icmpx, reasons in {
		'admin-prohibited': ['icmp-admin-prohibited', 'icmp6-adm-prohibited']
		'host-unreachable': ['icmp-host-unreachable', 'icmp6-addr-unreachable']
		'no-route':         ['icmp-net-unreachable', 'icmp6-no-route']
		'port-unreachable': ['icmp-port-unreachable', 'icmp6-port-unreachable']
	} {
		listed := nftables_file(['reject with icmpx type ${icmpx}'])
		for i, generated_by in ['iptables-save', 'ip6tables-save'] {
			saved := '# Generated by ${generated_by}\n*filter\n:INPUT DROP [0:0]\n-A INPUT -j REJECT --reject-with ${reasons[i]}\nCOMMIT\n'
			assert differences(saved, listed)!.is_empty(), saved
			assert !differences(saved, listed.replace(icmpx, 'other'))!.is_empty(), saved
		}
	}
}

fn test_diff_compares_a_long_port_set_whatever_its_order_and_spelling() {
	sorted := nftables_file([
		'tcp dport { 1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29, 31-40 } drop',
	])
	for spelling in ['31-40, 29, 27, 25, 23, 21, 19, 17, 15, 13, 11, 9, 7, 5, 3, 1',
		'1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29, 31-35, 36-40'] {
		other := nftables_file(['tcp dport { ${spelling} } drop'])
		assert differences(sorted, other)!.is_empty(), spelling
		assert differences(other, export(sorted, .iptables)!)!.is_empty(), spelling
	}
	assert !differences(sorted, sorted.replace('31-40', '31-41'))!.is_empty()
	ports := []int{len: 20, init: index + 1}.map(it.str()).join(', ')
	iptables := '*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m tcp --dport 1:20 -j DROP\nCOMMIT\n'
	assert differences(iptables, nftables_file(['tcp dport { ${ports} } drop']))!.is_empty()
}

fn test_diff_of_the_complex_fixtures_finds_the_one_rule_only_iptables_has() {
	diff := differences(fixture('iptables_complex')!, fixture('nftables_complex')!)!
	assert diff.only_left == ['OUTPUT\tall\t*\t*\t*\tACCEPT\tout lo']
	assert diff.only_right == []
	assert diff.reordered == []
}

fn test_diff_finds_the_iptables_counterpart_of_a_chain_by_its_hook() {
	iptables := iptables_file('DROP', ['-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT']).replace(':FORWARD DROP',
		':FORWARD ACCEPT')
	named := nftables_file(['tcp dport 22 accept']).replace('chain input', 'chain inbound').replace('inet filter',
		'inet firewall')
	assert differences(iptables, named)!.is_empty()
	v6 := iptables.replace('*filter', '# Generated by ip6tables-save v1.8.11\n*filter')
	assert differences(v6, named.replace('table inet', 'table ip6'))!.is_empty()
	assert !differences(iptables, named.replace('table inet', 'table ip6'))!.is_empty()
}

fn test_diff_tells_an_ipv4_rule_from_a_rule_for_both_versions() {
	both := nftables_file(['meta l4proto tcp drop'])
	ipv4 := nftables_file(['ip protocol tcp drop'])
	ipv6 := nftables_file(['ip6 saddr ::/0 meta l4proto tcp drop'])
	assert !differences(both, ipv4)!.is_empty()
	assert !differences(ipv4, ipv6)!.is_empty()
	iptables := '*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -j DROP\nCOMMIT\n'
	assert differences(iptables, both)!.is_empty()
	assert differences(iptables, ipv4)!.is_empty()
	assert !differences(iptables, ipv6)!.is_empty()
}

fn test_diff_of_two_nftables_files_covers_sets_hooks_and_families() {
	text := 'table inet filter {\n\tset blocked {\n\t\ttype ipv4_addr\n\t\telements = { 198.51.100.66 }\n\t}\n\n\tchain guard {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tip saddr @blocked drop\n\t}\n}\n'
	assert differences(text, text)!.is_empty()
	assert differences(text, text.replace('priority filter', 'priority 0'))!.is_empty()
	assert differences(text.replace('priority filter', 'priority filter - 5'), text.replace('priority filter',
		'priority -5'))!.is_empty()
	bridge := text.replace('table inet', 'table bridge')
	assert differences(bridge, bridge.replace('priority filter', 'priority -200'))!.is_empty()
	assert !differences(bridge, bridge.replace('priority filter', 'priority 0'))!.is_empty()
	for before, after in {
		'198.51.100.66':   '198.51.100.67'
		'hook input':      'hook forward'
		'priority filter': 'priority 10'
		'table inet':      'table ip'
		'filter {':        'other {'
	} {
		assert !differences(text, text.replace(before, after))!.is_empty(), before
	}
}

fn test_default_accept_is_reported_unless_the_chain_ends_in_a_drop() {
	assert 'Default accept policy' in advice(iptables_file('ACCEPT', []string{}))!
	assert 'Default accept policy' in advice(iptables_file('ACCEPT', [
		'-A INPUT -j ACCEPT',
		'-A FORWARD -j DROP',
	]))!
	assert 'Default accept policy' !in advice(iptables_file('ACCEPT', [
		'-A INPUT -j REJECT',
		'-A FORWARD -j DROP',
	]))!
	assert 'Default accept policy' !in advice(iptables_file('DROP', []string{}))!
	assert 'Unconditional accept' in advice(iptables_file('DROP', [
		'-A INPUT -j ACCEPT',
	]))!
	assert 'Unconditional accept' !in advice(iptables_file('DROP', [
		'-A INPUT -i lo -j ACCEPT',
		'-A OUTPUT -j ACCEPT',
	]))!
}

fn test_default_accept_is_not_reported_when_a_jump_leads_to_the_drop() {
	rhel := '*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:RH-Firewall-1-INPUT - [0:0]\n-A INPUT -j RH-Firewall-1-INPUT\n-A FORWARD -j RH-Firewall-1-INPUT\n-A RH-Firewall-1-INPUT -i lo -j ACCEPT\n-A RH-Firewall-1-INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT\n-A RH-Firewall-1-INPUT -s 192.0.2.0/24 -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT\n-A RH-Firewall-1-INPUT -j LOG --log-prefix "blocked "\n-A RH-Firewall-1-INPUT -j REJECT --reject-with icmp-host-prohibited\nCOMMIT\n'
	assert advice(rhel)! == ['Missing rate limit']
	for rules in [
		'-A INPUT -j OUTER\n-A OUTER -j GUARD\n-A GUARD -j DROP',
		'-A INPUT -p tcp -j GUARD\n-A INPUT -j OUTER\n-A OUTER -j GUARD\n-A GUARD -j DROP',
		'-A INPUT -s 10.0.0.0/8 -j RETURN\n-A INPUT -j DROP',
		'-A INPUT -g GUARD\n-A GUARD -p tcp -j ACCEPT\n-A GUARD -j DROP',
		'-A INPUT -j GUARD\n-A INPUT -j DROP\n-A GUARD -s 10.0.0.0/8 -j RETURN',
		'-A INPUT -j ZONES\n-A ZONES -i eth0 -g WAN\n-A ZONES -i eth1 -g WAN\n-A ZONES -j DROP\n-A WAN -j REJECT',
		'-A INPUT -i eth1 -g LAN\n-A INPUT -j DROP\n-A LAN -j ACCEPT',
	] {
		text := iptables_file('ACCEPT', [rules, '-A FORWARD -j DROP'])
		assert 'Default accept policy' !in advice(text)!, rules
	}
}

fn test_default_accept_is_reported_when_packets_get_past_the_drop() {
	ssh := '-A WAN -p tcp -m tcp --dport 22 -j ACCEPT'
	for rules in [
		'-A INPUT -p tcp -j GUARD\n-A GUARD -j DROP',
		'-A INPUT -j GUARD\n-A GUARD -p tcp -j DROP',
		'-A INPUT -j GUARD\n-A GUARD ! -s 198.51.100.0/24 -j RETURN\n-A GUARD -j DROP',
		'-A INPUT -j GUARD\n-A GUARD -j RETURN\n-A GUARD -j DROP',
		'-A INPUT -i eth0 -g WAN\n-A INPUT -j DROP\n${ssh}',
		'-A INPUT -g WAN\n-A INPUT -j DROP\n${ssh}',
		'-A INPUT -j ZONES\n-A ZONES -i eth0 -g WAN\n-A ZONES -j DROP\n${ssh}',
		'-A INPUT -j GUARD\n-A GUARD -j OTHER\n-A OTHER -j GUARD',
	] {
		text := iptables_file('ACCEPT', [rules, '-A FORWARD -j DROP'])
		assert 'Default accept policy' in advice(text)!, rules
	}
}

fn unconditional_accepts(text string) ![]string {
	return advice_titled(text, 'Unconditional accept')!.map(it.description)
}

fn test_unconditional_accept_is_found_behind_a_jump() {
	services := '-A INPUT -j SERVICES\n-A SERVICES -j ACCEPT'
	assert unconditional_accepts(iptables_file('DROP', [services]))! == [
		'Rule 2 accepts all traffic in the INPUT chain',
	]
	assert unconditional_accepts(iptables_file('DROP', [services, '-A FORWARD -g SERVICES']))! == [
		'Rule 2 accepts all traffic in the INPUT chain',
		'Rule 2 accepts all traffic in the FORWARD chain',
	]
	hidden_drop := iptables_file('ACCEPT', [services, '-A INPUT -j DROP', '-A FORWARD -j DROP'])
	assert advice_titled(hidden_drop, 'Default accept policy')!.map(it.description) == [
		'INPUT chain has an ACCEPT policy, and unmatched traffic gets through because no rule drops all of it',
	]
	wan := '-A ZONES -i eth0 -g WAN\n-A ZONES -g SERVICES\n-A WAN -p tcp -j ACCEPT'
	assert unconditional_accepts(iptables_file('DROP', [
		services.replace('-j SERVICES', '-j ZONES'),
		wan,
	]))!.len == 1
	assert unconditional_accepts(nftables_file([
		'meta nfproto ipv4 jump services\n\t}\n\n\tchain services {\n\t\taccept',
	]))! == [
		'Rule 2 accepts all IPv4 traffic in the INPUT chain',
	]
	for rules in [
		'-A INPUT -p tcp -j SERVICES\n-A SERVICES -j ACCEPT',
		'-A INPUT -g SERVICES\n-A INPUT -j ACCEPT\n-A SERVICES -p tcp -j ACCEPT',
		'-A INPUT -j LAN\n-A LAN ! -i eth1 -j RETURN\n-A LAN -j ACCEPT',
		'-A OUTPUT -j SERVICES\n-A SERVICES -j ACCEPT',
	] {
		assert unconditional_accepts(iptables_file('DROP', [rules]))! == [], rules
	}
}

fn test_default_accept_is_judged_for_each_ip_version() {
	for last_rules, traffic in {
		'reject with icmp type port-unreachable':                                           'unmatched IPv6 traffic'
		'meta nfproto ipv6 drop':                                                           'unmatched IPv4 traffic'
		'ip6 saddr ::/0 drop':                                                              'unmatched IPv4 traffic'
		'meta nfproto != ipv6 drop':                                                        'unmatched traffic'
		'reject with tcp reset':                                                            'unmatched traffic'
		'reject with icmp type port-unreachable\nreject with icmpv6 type port-unreachable': ''
		'reject with icmpx type admin-prohibited':                                          ''
	} {
		text := nftables_file([last_rules]).replace('policy drop', 'policy accept')
		findings := advice_titled(text, 'Default accept policy')!
		if traffic == '' {
			assert findings.len == 0, last_rules
			continue
		}
		assert findings.len == 1, last_rules
		assert findings[0].description.contains(traffic), findings[0].description
	}
	accepted := advice_titled(nftables_file(['ip saddr 0.0.0.0/0 accept']), 'Unconditional accept')!
	assert accepted.map(it.description) == [
		'Rule 1 accepts all IPv4 traffic in the INPUT chain',
	]
}
