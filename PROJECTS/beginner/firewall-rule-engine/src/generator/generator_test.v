/*
©AngelaMos | 2026
generator_test.v

Tests for hardened ruleset generation and cross-format export

Hardened generation tests verify both iptables and nftables output
formats: default-deny policies, loopback acceptance, conntrack early
in the chain, SSH rate limiting per source address, HTTP/HTTPS service
rules, RFC 1918 anti-spoofing drops, ICMP rate limiting, LOG before final
drop, COMMIT wrapping, DNS dual-protocol (tcp+udp), NTP udp-only, custom
interface names, the messages IPv6 depends on, that every known service
gets a rule and any other name is an error, and that loading the
nftables form again replaces the old rules. Serialization tests cover
rule_to_iptables and rule_to_nftables for TCP port rules, addresses with
negation, multiport sets, interface matching, target arguments, quoting,
and conditions that must be an error instead of a wider rule. Export
tests verify conversion of Rulesets including multi-table layouts with
filter and nat tables, correct chain nesting inside their parent tables,
empty ruleset edge cases, and nftables rules that take several iptables
rules.

Connects to:
  config/config.v       - reads service_ports
  generator/generator.v - tests generate_hardened
  generator/export.v    - tests export_ruleset, rule_to_iptables, rule_to_nftables
  models/models.v       - uses Rule, Ruleset, MatchCriteria, NetworkAddr, PortSpec, Action,
                           RuleSource
*/

module generator

import src.config
import src.models { Action, MatchCriteria, NetworkAddr, PortSpec, Rule, RuleSource, Ruleset }

fn test_generate_iptables_hardened_default_deny() {
	output := generate_hardened(['ssh'], 'eth0', .iptables)!
	assert output.contains(':INPUT DROP')
	assert output.contains(':FORWARD DROP')
	assert output.contains(':OUTPUT ACCEPT')
}

fn test_generate_iptables_hardened_loopback() {
	output := generate_hardened(['ssh'], 'eth0', .iptables)!
	assert output.contains('-A INPUT -i lo -j ACCEPT')
	assert output.contains('-A OUTPUT -o lo -j ACCEPT')
}

fn test_generate_iptables_hardened_conntrack() {
	output := generate_hardened(['ssh'], 'eth0', .iptables)!
	assert output.contains('--ctstate ESTABLISHED,RELATED -j ACCEPT')
	assert output.contains('--ctstate INVALID -j DROP')
}

fn test_generate_iptables_hardened_limits_ssh_per_source() {
	output := generate_hardened(['ssh'], 'eth0', .iptables)!
	ssh := output.split('\n').filter(it.contains('--dport 22'))
	assert ssh.len == 1
	assert ssh[0].contains('-m hashlimit --hashlimit-upto 3/minute --hashlimit-burst 5')
	assert ssh[0].contains('--hashlimit-mode srcip')
	assert !ssh[0].contains('-m limit')
}

fn test_generate_iptables_hardened_remembers_a_source_until_its_burst_is_back() {
	output := generate_hardened(['ssh'], 'eth0', .iptables)!
	expiry := output.find_between('--hashlimit-htable-expire ', ' ').int()
	assert expiry >= 5 * 60000 / 3
}

fn test_generate_iptables_hardened_http_https() {
	output := generate_hardened(['http', 'https'], 'eth0', .iptables)!
	assert output.contains('--dport 80 -j ACCEPT')
	assert output.contains('--dport 443 -j ACCEPT')
}

fn test_generate_iptables_hardened_anti_spoofing() {
	output := generate_hardened(['ssh'], 'eth0', .iptables)!
	assert output.contains('-s 10.0.0.0/8 -j DROP')
	assert output.contains('-s 172.16.0.0/12 -j DROP')
	assert output.contains('-s 192.168.0.0/16 -j DROP')
}

fn test_generate_iptables_hardened_icmp_rate_limit() {
	output := generate_hardened(['ssh'], 'eth0', .iptables)!
	assert output.contains('-p icmp')
	assert output.contains('echo-request')
	assert output.contains('--limit 1/second')
}

fn test_generate_iptables_hardened_logging() {
	output := generate_hardened(['ssh'], 'eth0', .iptables)!
	assert output.contains('-j LOG')
	assert output.contains('DROPPED: ')
}

fn test_generate_iptables_hardened_final_drop() {
	output := generate_hardened(['ssh'], 'eth0', .iptables)!
	lines := output.split('\n')
	mut last_rule := ''
	for line in lines {
		trimmed := line.trim_space()
		if trimmed.starts_with('-A INPUT') {
			last_rule = trimmed
		}
	}
	assert last_rule == '-A INPUT -j DROP'
}

fn test_generate_iptables_hardened_commit() {
	output := generate_hardened(['ssh'], 'eth0', .iptables)!
	assert output.contains('*filter')
	assert output.contains('COMMIT')
}

fn test_generate_iptables_hardened_dns_dual_protocol() {
	output := generate_hardened(['dns'], 'eth0', .iptables)!
	assert output.contains('-p tcp --dport 53 -j ACCEPT')
	assert output.contains('-p udp --dport 53 -j ACCEPT')
}

fn test_generate_iptables_hardened_ntp_udp() {
	output := generate_hardened(['ntp'], 'eth0', .iptables)!
	assert output.contains('-p udp --dport 123 -j ACCEPT')
}

fn test_generate_iptables_hardened_custom_iface() {
	output := generate_hardened(['ssh'], 'ens192', .iptables)!
	assert output.contains('-i ens192')
}

fn test_generate_nftables_hardened_structure() {
	output := generate_hardened(['ssh', 'http'], 'eth0', .nftables)!
	assert output.contains('table inet filter {')
	assert output.contains('chain input {')
	assert output.contains('policy drop;')
	assert output.contains('chain forward {')
	assert output.contains('chain output {')
}

fn test_generate_nftables_hardened_conntrack() {
	output := generate_hardened(['ssh'], 'eth0', .nftables)!
	assert output.contains('ct state established,related accept')
	assert output.contains('ct state invalid drop')
}

fn test_generate_nftables_hardened_limits_ssh_per_source() {
	output := generate_hardened(['ssh'], 'eth0', .nftables)!
	ssh := output.split('\n').filter(it.contains('tcp dport 22'))
	assert ssh.len == 2
	assert ssh[0].contains('update @ssh_v4 { ip saddr limit rate 3/minute burst 5 packets } accept')
	assert ssh[1].contains('update @ssh_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate 3/minute burst 5 packets } accept')
	for name in ['ssh_v4', 'ssh_v6'] {
		set := output.find_between('set ${name} {', '}')
		assert set.contains('flags dynamic')
		assert set.find_between('timeout ', 's').int() >= 5 * 60 / 3
	}
	assert !generate_hardened(['http'], 'eth0', .nftables)!.contains('set ')
}

fn test_generate_nftables_hardened_replaces_its_own_table() {
	output := generate_hardened(['ssh'], 'eth0', .nftables)!
	assert output.starts_with('table inet filter\ndelete table inet filter\n')
	assert !output.contains('flush ruleset')
}

fn test_generate_nftables_hardened_keeps_ipv6_working() {
	output := generate_hardened(['ssh'], 'eth0', .nftables)!
	accepted := output.find_between('icmpv6 type { ', ' } accept').split(', ')
	for icmp_type in ['nd-neighbor-solicit', 'nd-neighbor-advert', 'nd-router-advert',
		'mld-listener-query', 'packet-too-big', 'destination-unreachable', 'time-exceeded',
		'parameter-problem'] {
		assert icmp_type in accepted, icmp_type
	}
	assert output.contains('icmpv6 type echo-request limit rate 1/second burst 5 packets accept')
	assert output.contains('ip6 saddr fe80::/10 udp dport 546 accept')
}

fn test_generate_nftables_hardened_anti_spoofing() {
	output := generate_hardened(['ssh'], 'eth0', .nftables)!
	assert output.contains('ip saddr 10.0.0.0/8 drop')
	assert output.contains('ip saddr 172.16.0.0/12 drop')
	assert output.contains('ip saddr 192.168.0.0/16 drop')
}

fn test_generate_nftables_hardened_loopback() {
	output := generate_hardened(['ssh'], 'eth0', .nftables)!
	assert output.contains('iifname "lo" accept')
}

fn test_generate_nftables_hardened_dns_dual_protocol() {
	output := generate_hardened(['dns'], 'eth0', .nftables)!
	assert output.contains('tcp dport 53 accept')
	assert output.contains('udp dport 53 accept')
}

fn test_generate_hardened_opens_every_service_it_knows() {
	for name, port in config.service_ports {
		for fmt in [RuleSource.iptables, .nftables] {
			assert generate_hardened([name], 'eth0', fmt)!.contains('dport ${port} '), '${name} ${fmt}'
		}
	}
}

fn test_generate_hardened_refuses_a_service_it_does_not_know() {
	for fmt in [RuleSource.iptables, .nftables] {
		if output := generate_hardened(['ssh', 'postgres', 'htps'], 'eth0', fmt) {
			assert false, output
		} else {
			assert err.msg().contains('postgres, htps'), err.msg()
			assert err.msg().contains('ssh, dns, http'), err.msg()
		}
	}
}

fn test_rule_to_iptables_tcp_port() {
	r := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol:  .tcp
			dst_ports: [PortSpec{
				start: 80
			}]
		}
	}
	result := rule_to_iptables(r)!
	assert result.contains('-A INPUT')
	assert result.contains('-p tcp')
	assert result.contains('--dport 80')
	assert result.contains('-j ACCEPT')
}

fn test_rule_to_iptables_with_source() {
	r := Rule{
		chain:    'INPUT'
		action:   .drop
		criteria: MatchCriteria{
			protocol: .tcp
			source:   NetworkAddr{
				address: '10.0.0.0'
				cidr:    8
			}
		}
	}
	result := rule_to_iptables(r)!
	assert result.contains('-s 10.0.0.0/8')
	assert result.contains('-j DROP')
}

fn test_rule_to_iptables_negated_source() {
	r := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			source: NetworkAddr{
				address: '10.0.0.0'
				cidr:    8
				negated: true
			}
		}
	}
	result := rule_to_iptables(r)!
	assert result.contains('! -s 10.0.0.0/8')
}

fn test_rule_to_iptables_with_destination() {
	r := Rule{
		chain:    'FORWARD'
		action:   .reject
		criteria: MatchCriteria{
			destination: NetworkAddr{
				address: '192.168.1.0'
				cidr:    24
			}
		}
	}
	result := rule_to_iptables(r)!
	assert result.contains('-A FORWARD')
	assert result.contains('-d 192.168.1.0/24')
	assert result.contains('-j REJECT')
}

fn test_rule_to_iptables_multiport() {
	r := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol:  .tcp
			dst_ports: [PortSpec{
				start: 80
			}, PortSpec{
				start: 443
			}]
		}
	}
	result := rule_to_iptables(r)!
	assert result.contains('-m multiport --dports')
}

fn test_rule_to_iptables_interface() {
	r := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			in_iface: 'lo'
		}
	}
	result := rule_to_iptables(r)!
	assert result.contains('-i lo')
}

fn test_rule_to_iptables_out_interface() {
	r := Rule{
		chain:    'OUTPUT'
		action:   .accept
		criteria: MatchCriteria{
			out_iface: 'eth0'
		}
	}
	result := rule_to_iptables(r)!
	assert result.contains('-o eth0')
}

fn test_rule_to_nftables_tcp_port() {
	r := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol:  .tcp
			dst_ports: [PortSpec{
				start: 443
			}]
		}
	}
	result := rule_to_nftables(r)!
	assert result.contains('tcp dport 443')
	assert result.contains('accept')
}

fn test_rule_to_nftables_with_iface() {
	r := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			in_iface: 'lo'
		}
	}
	result := rule_to_nftables(r)!
	assert result.contains('iifname "lo"')
	assert result.contains('accept')
}

fn test_rule_to_nftables_with_source() {
	r := Rule{
		chain:    'INPUT'
		action:   .drop
		criteria: MatchCriteria{
			source: NetworkAddr{
				address: '10.0.0.0'
				cidr:    8
			}
		}
	}
	result := rule_to_nftables(r)!
	assert result.contains('ip saddr 10.0.0.0/8')
	assert result.contains('drop')
}

fn test_rule_to_nftables_negated_source() {
	r := Rule{
		chain:    'INPUT'
		action:   .drop
		criteria: MatchCriteria{
			source: NetworkAddr{
				address: '10.0.0.0'
				cidr:    8
				negated: true
			}
		}
	}
	result := rule_to_nftables(r)!
	assert result.contains('!= 10.0.0.0/8')
}

fn test_rule_to_nftables_multiport() {
	r := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol:  .tcp
			dst_ports: [PortSpec{
				start: 80
			}, PortSpec{
				start: 443
			}]
		}
	}
	result := rule_to_nftables(r)!
	assert result.contains('tcp dport {')
	assert result.contains('80')
	assert result.contains('443')
}

fn test_rule_to_nftables_log_with_prefix() {
	r := Rule{
		chain:       'INPUT'
		action:      .log
		target_args: 'prefix "DROPPED: "'
	}
	result := rule_to_nftables(r)!
	assert result.contains('log prefix "DROPPED: "')
}

fn test_export_ruleset_iptables() {
	rs := Ruleset{
		rules:    [
			Rule{
				table:    .filter
				chain:    'INPUT'
				action:   .accept
				criteria: MatchCriteria{
					protocol:  .tcp
					dst_ports: [PortSpec{
						start: 80
					}]
				}
				source:   .iptables
			},
		]
		policies: {
			'INPUT': Action.drop
		}
		source:   .iptables
	}
	output := export_ruleset(rs, .iptables)!
	assert output.contains('*filter')
	assert output.contains(':INPUT DROP')
	assert output.contains('-A INPUT')
	assert output.contains('COMMIT')
}

fn test_export_ruleset_nftables() {
	rs := Ruleset{
		rules:    [
			Rule{
				table:    .filter
				chain:    'INPUT'
				action:   .accept
				criteria: MatchCriteria{
					protocol:  .tcp
					dst_ports: [PortSpec{
						start: 80
					}]
				}
				source:   .iptables
			},
		]
		policies: {
			'INPUT': Action.drop
		}
		source:   .iptables
	}
	output := export_ruleset(rs, .nftables)!
	assert output.contains('table ip filter')
	assert output.contains('chain input')
	assert output.contains('tcp dport 80')
}

fn test_export_empty_ruleset() {
	rs := Ruleset{
		source: .iptables
	}
	assert export_ruleset(rs, .iptables)! == ''
	assert export_ruleset(rs, .nftables)! == ''
}

fn test_export_nftables_multi_table() {
	rs := Ruleset{
		rules:    [
			Rule{
				table:    .filter
				chain:    'INPUT'
				action:   .accept
				criteria: MatchCriteria{
					protocol:  .tcp
					dst_ports: [PortSpec{
						start: 80
					}]
				}
				source:   .iptables
			},
			Rule{
				table:    .nat
				chain:    'POSTROUTING'
				action:   .masquerade
				criteria: MatchCriteria{
					out_iface: 'eth0'
				}
				source:   .iptables
			},
		]
		policies: {
			'INPUT':           Action.drop
			'nat POSTROUTING': Action.accept
		}
		source:   .iptables
	}
	output := export_ruleset(rs, .nftables)!
	assert output.contains('table ip filter {')
	assert output.contains('table ip nat {')
	filter_pos := output.index('table ip filter') or { -1 }
	nat_pos := output.index('table ip nat') or { -1 }
	assert filter_pos >= 0 && nat_pos >= 0
	assert output.contains('chain input {')
	assert output.contains('chain postrouting {')
}

fn test_export_nftables_multi_table_chains_inside_correct_table() {
	rs := Ruleset{
		rules:    [
			Rule{
				table:  .filter
				chain:  'INPUT'
				action: .accept
				source: .iptables
			},
			Rule{
				table:  .nat
				chain:  'POSTROUTING'
				action: .masquerade
				source: .iptables
			},
		]
		policies: {
			'INPUT':           Action.drop
			'nat POSTROUTING': Action.accept
		}
		source:   .iptables
	}
	output := export_ruleset(rs, .nftables)!
	lines := output.split('\n')
	mut in_filter := false
	mut in_nat := false
	mut input_in_filter := false
	mut postrouting_in_nat := false
	for line in lines {
		trimmed := line.trim_space()
		if trimmed.starts_with('table ip filter') {
			in_filter = true
			in_nat = false
		} else if trimmed.starts_with('table ip nat') {
			in_nat = true
			in_filter = false
		}
		if in_filter && trimmed.starts_with('chain input') {
			input_in_filter = true
		}
		if in_nat && trimmed.starts_with('chain postrouting') {
			postrouting_in_nat = true
		}
	}
	assert input_in_filter
	assert postrouting_in_nat
}

fn test_unsupported_condition_is_an_error_in_both_formats() {
	r := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			unsupported: ['ip saddr @trusted']
		}
	}
	if line := rule_to_iptables(r) {
		assert false, line
	} else {
		assert err.msg().contains('ip saddr @trusted')
	}
	if line := rule_to_nftables(r) {
		assert false, line
	}
}

fn test_single_port_keeps_its_module_next_to_a_port_list() {
	r := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol:  .tcp
			src_ports: [PortSpec{
				start: 1024
				end:   65535
			}, PortSpec{
				start: 80
			}]
			dst_ports: [PortSpec{
				start: 443
			}]
		}
	}
	assert rule_to_iptables(r)! == '-A INPUT -p tcp -m multiport --sports 1024:65535,80 -m tcp --dport 443 -j ACCEPT'
	assert rule_to_nftables(r)! == 'tcp sport { 1024-65535, 80 } tcp dport 443 accept'
}

fn test_target_arguments_in_both_formats() {
	for action, forms in {
		Action.log:  ['prefix "D: " level debug', 'log prefix "D: " level debug',
			'-j LOG --log-prefix "D: " --log-level 7']
		.reject:     ['with icmp type host-prohibited', 'reject with icmp type host-prohibited',
			'-j REJECT --reject-with icmp-host-prohibited']
		.dnat:       ['to 10.0.1.5:443', 'dnat to 10.0.1.5:443',
			'-j DNAT --to-destination 10.0.1.5:443']
		.snat:       ['to 203.0.113.1', 'snat to 203.0.113.1', '-j SNAT --to-source 203.0.113.1']
		.redirect:   ['to :8080', 'redirect to :8080', '-j REDIRECT --to-ports 8080']
		.masquerade: ['', 'masquerade', '-j MASQUERADE']
		.queue:      ['', 'queue', '-j NFQUEUE']
	} {
		r := Rule{
			chain:       'INPUT'
			action:      action
			target_args: forms[0]
		}
		assert rule_to_nftables(r)! == forms[1]
		assert rule_to_iptables(r)! == '-A INPUT ${forms[2]}'
	}
}

fn test_target_arguments_without_an_iptables_form_are_an_error() {
	for r in [
		Rule{
			chain:       'INPUT'
			action:      .log
			target_args: 'level audit'
		},
		Rule{
			chain:       'INPUT'
			action:      .reject
			target_args: 'with icmp type frag-needed'
		},
	] {
		if line := rule_to_iptables(r) {
			assert false, line
		}
	}
}

fn test_quotes_in_a_comment_follow_the_rules_of_each_format() {
	r := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			comment: 'the "admin" C:\\'
		}
	}
	assert rule_to_iptables(r)! == '-A INPUT -m comment --comment "the \\"admin\\" C:\\\\" -j ACCEPT'
	assert rule_to_nftables(r)! == 'accept comment "the \'admin\' C:\\"'
}

fn test_long_comment_is_cut_to_what_nftables_loads() {
	r := Rule{
		action:   .accept
		criteria: MatchCriteria{
			comment: 'a'.repeat(200)
		}
	}
	assert rule_to_nftables(r)! == 'accept comment "${'a'.repeat(128)}"'
}

fn nft_rule(criteria MatchCriteria) Ruleset {
	return Ruleset{
		rules:  [
			Rule{
				family:     'inet'
				table_name: 'filter'
				chain:      'INPUT'
				action:     .accept
				criteria:   criteria
				source:     .nftables
			},
		]
		source: .nftables
	}
}

fn test_icmp_type_set_becomes_one_iptables_rule_per_type() {
	output := export_ruleset(nft_rule(MatchCriteria{
		protocol:   .icmp
		icmp_types: ['echo-reply', 'time-exceeded']
	}), .iptables)!
	assert output.contains('-A INPUT -p icmp --icmp-type echo-reply -j ACCEPT\n-A INPUT -p icmp --icmp-type time-exceeded -j ACCEPT')
}

fn test_long_port_set_is_split_at_the_multiport_limit() {
	mut ports := []PortSpec{}
	for port in 1 .. 15 {
		ports << PortSpec{
			start: port * 10
		}
	}
	ports << PortSpec{
		start: 8000
		end:   8100
	}
	output := export_ruleset(nft_rule(MatchCriteria{
		protocol:  .tcp
		dst_ports: ports
	}), .iptables)!
	assert output.contains('--dports 10,20,30,40,50,60,70,80,90,100,110,120,130,140 -j ACCEPT')
	assert output.contains('--dport 8000:8100 -j ACCEPT')
}

fn test_port_set_is_joined_into_ranges_only_if_it_is_too_long() {
	for count, exported in {
		15: '-m multiport --dports 15,14,13,12,11,10,9,8,7,6,5,4,3,2,1'
		16: '-m tcp --dport 1:16'
	} {
		output := export_ruleset(nft_rule(MatchCriteria{
			protocol:  .tcp
			dst_ports: []PortSpec{len: count, init: PortSpec{
				start: count - index
			}}
		}), .iptables)!
		assert output.contains('-A INPUT -p tcp ${exported} -j ACCEPT'), output
	}
}

fn test_split_rule_cannot_share_a_rate_limit() {
	if output := export_ruleset(nft_rule(MatchCriteria{
		protocol:   .icmp
		icmp_types: ['echo-reply', 'echo-request']
		limit_rate: '1/second'
	}), .iptables)
	{
		assert false, output
	}
}

fn test_long_list_of_excluded_ports_is_an_error() {
	mut ports := []PortSpec{}
	for port in 1 .. 17 {
		ports << PortSpec{
			start:   port * 10
			negated: true
		}
	}
	if output := export_ruleset(nft_rule(MatchCriteria{
		protocol:  .tcp
		dst_ports: ports
	}), .iptables)
	{
		assert false, output
	}
}
