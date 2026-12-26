/*
©AngelaMos | 2026
analyzer_test.v

Tests for conflict detection and optimization analysis

Tests both conflict.v and optimizer.v functions. Conflict tests cover
shadowed rules (broad ACCEPT before narrow DROP), contradictions
(overlapping criteria with opposing actions), duplicates (identical
criteria and action), and redundant rules (strict subset with same
action). Also verifies that disjoint rules (different protocols, non-
overlapping ports) produce no false positives, and neither do rules that
do not end evaluation. Comparison helper tests exercise matches_overlap,
are_disjoint, match_is_superset, criteria_equal, actions_conflict,
ports_overlap, ports_is_superset, addr_is_superset, addrs_overlap,
iface_is_superset, iface_overlaps, and opt_str_equal with various
none/some combinations and with negation on either side. The advice that
depends on several rules at once is tested in roundtrip_test.v, where a
rule can be written as text. Optimizer tests cover default-accept
chains, mergeable ports, missing SSH rate limits, missing conntrack,
unreachable rules after catch-all drops, overly permissive source-less
rules on sensitive ports, redundant terminal drops against chain policy,
and CIDR /0 containment.

Connects to:
  analyzer/conflict.v  - tests analyze_conflicts, find_shadowed_rules,
                          find_contradictions, find_duplicates, find_redundant_rules,
                          matches_overlap, are_disjoint, match_is_superset, is_unconditional,
                          criteria_equal, actions_conflict, ports_overlap,
                          ports_is_superset, addr_is_superset, addrs_overlap,
                          iface_is_superset, iface_overlaps, opt_str_equal
  analyzer/optimizer.v - tests find_default_accept, find_mergeable_ports,
                          find_missing_rate_limits, find_missing_conntrack,
                          find_unreachable_after_drop, find_overly_permissive,
                          find_redundant_terminal_drop
  models/models.v      - uses MatchCriteria, NetworkAddr, PortSpec, Rule, Ruleset,
                          Chain, Action, tests cidr_contains directly
*/

module analyzer

import src.models { Action, Chain, MatchCriteria, NetworkAddr, PortSpec, Rule, Ruleset }

fn test_find_shadowed_rule() {
	broad := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol: .tcp
		}
	}
	narrow := Rule{
		chain:    'INPUT'
		action:   .drop
		criteria: MatchCriteria{
			protocol:  .tcp
			dst_ports: [PortSpec{
				start: 80
			}]
		}
	}
	findings := find_shadowed_rules([broad, narrow], [0, 1])
	assert findings.len == 1
	assert findings[0].severity == .critical
	assert findings[0].title.contains('Shadowed')
}

fn test_find_contradiction() {
	r1 := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol:  .tcp
			source:    NetworkAddr{
				address: '192.168.1.0'
				cidr:    24
			}
			dst_ports: [PortSpec{
				start: 80
			}]
		}
	}
	r2 := Rule{
		chain:    'INPUT'
		action:   .drop
		criteria: MatchCriteria{
			protocol:    .tcp
			destination: NetworkAddr{
				address: '10.0.0.0'
				cidr:    8
			}
			dst_ports:   [PortSpec{
				start: 80
			}]
		}
	}
	findings := find_contradictions([r1, r2], [0, 1])
	assert findings.len == 1
	assert findings[0].severity == .warning
	assert findings[0].title.contains('Contradictory')
}

fn test_find_duplicate() {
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
	findings := find_duplicates([r, r], [0, 1])
	assert findings.len == 1
	assert findings[0].severity == .warning
	assert findings[0].title.contains('Duplicate')
}

fn test_find_redundant() {
	broad := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol: .tcp
		}
	}
	narrow := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol:  .tcp
			dst_ports: [PortSpec{
				start: 80
			}]
		}
	}
	findings := find_redundant_rules([broad, narrow], [0, 1])
	assert findings.len == 1
	assert findings[0].severity == .info
	assert findings[0].title.contains('Redundant')
}

fn test_disjoint_rules_are_never_in_conflict() {
	accept := Rule{
		action:   .accept
		criteria: tcp_port(53)
	}
	same_port_over_udp := MatchCriteria{
		...tcp_port(53)
		protocol: .udp
	}
	for criteria in [same_port_over_udp, tcp_port(54)] {
		for action in [Action.accept, .drop] {
			other := Rule{
				action:   action
				criteria: criteria
			}
			assert analyze_conflicts(Ruleset{ rules: [accept, other] }).len == 0
			assert analyze_conflicts(Ruleset{ rules: [other, accept] }).len == 0
		}
	}
}

fn test_matches_overlap_same_protocol() {
	a := MatchCriteria{
		protocol:  .tcp
		dst_ports: [PortSpec{
			start: 80
		}]
	}
	b := MatchCriteria{
		protocol:  .tcp
		dst_ports: [PortSpec{
			start: 80
		}]
	}
	assert matches_overlap(a, b)
}

fn test_matches_overlap_different_protocol() {
	a := MatchCriteria{
		protocol: .tcp
	}
	b := MatchCriteria{
		protocol: .udp
	}
	assert !matches_overlap(a, b)
}

fn test_matches_overlap_all_protocol() {
	a := MatchCriteria{
		protocol: .all
	}
	b := MatchCriteria{
		protocol: .tcp
	}
	assert matches_overlap(a, b)
}

fn test_matches_overlap_no_port_overlap() {
	a := MatchCriteria{
		protocol:  .tcp
		dst_ports: [PortSpec{
			start: 80
		}]
	}
	b := MatchCriteria{
		protocol:  .tcp
		dst_ports: [PortSpec{
			start: 443
		}]
	}
	assert !matches_overlap(a, b)
}

fn test_matches_overlap_empty_ports() {
	a := MatchCriteria{
		protocol: .tcp
	}
	b := MatchCriteria{
		protocol:  .tcp
		dst_ports: [PortSpec{
			start: 80
		}]
	}
	assert matches_overlap(a, b)
}

fn test_match_is_superset_broader() {
	outer := MatchCriteria{
		protocol: .tcp
	}
	inner := MatchCriteria{
		protocol:  .tcp
		dst_ports: [PortSpec{
			start: 80
		}]
	}
	assert match_is_superset(outer, inner)
}

fn test_match_is_superset_narrower_not_superset() {
	outer := MatchCriteria{
		protocol:  .tcp
		dst_ports: [PortSpec{
			start: 80
		}]
	}
	inner := MatchCriteria{
		protocol: .tcp
	}
	assert !match_is_superset(outer, inner)
}

fn test_match_is_superset_all_protocol() {
	outer := MatchCriteria{
		protocol: .all
	}
	inner := MatchCriteria{
		protocol:  .tcp
		dst_ports: [PortSpec{
			start: 80
		}]
	}
	assert match_is_superset(outer, inner)
}

fn test_match_is_superset_cidr_containment() {
	outer := MatchCriteria{
		source: NetworkAddr{
			address: '10.0.0.0'
			cidr:    8
		}
	}
	inner := MatchCriteria{
		source: NetworkAddr{
			address: '10.1.2.0'
			cidr:    24
		}
	}
	assert match_is_superset(outer, inner)
}

fn test_match_is_superset_cidr_not_contained() {
	outer := MatchCriteria{
		source: NetworkAddr{
			address: '10.0.0.0'
			cidr:    24
		}
	}
	inner := MatchCriteria{
		source: NetworkAddr{
			address: '172.16.0.0'
			cidr:    24
		}
	}
	assert !match_is_superset(outer, inner)
}

fn test_criteria_equal_identical() {
	a := MatchCriteria{
		protocol:  .tcp
		dst_ports: [PortSpec{
			start: 80
		}]
	}
	b := MatchCriteria{
		protocol:  .tcp
		dst_ports: [PortSpec{
			start: 80
		}]
	}
	assert criteria_equal(a, b)
}

fn test_criteria_equal_different_ports() {
	a := MatchCriteria{
		protocol:  .tcp
		dst_ports: [PortSpec{
			start: 80
		}]
	}
	b := MatchCriteria{
		protocol:  .tcp
		dst_ports: [PortSpec{
			start: 443
		}]
	}
	assert !criteria_equal(a, b)
}

fn test_criteria_equal_different_protocol() {
	a := MatchCriteria{
		protocol: .tcp
	}
	b := MatchCriteria{
		protocol: .udp
	}
	assert !criteria_equal(a, b)
}

fn test_criteria_equal_with_addresses() {
	a := MatchCriteria{
		source: NetworkAddr{
			address: '10.0.0.0'
			cidr:    8
		}
	}
	b := MatchCriteria{
		source: NetworkAddr{
			address: '10.0.0.0'
			cidr:    8
		}
	}
	assert criteria_equal(a, b)
}

fn test_criteria_equal_none_vs_some() {
	a := MatchCriteria{}
	b := MatchCriteria{
		source: NetworkAddr{
			address: '10.0.0.0'
			cidr:    8
		}
	}
	assert !criteria_equal(a, b)
}

fn test_actions_conflict_accept_drop() {
	assert actions_conflict(.accept, .drop)
}

fn test_actions_conflict_accept_reject() {
	assert actions_conflict(.accept, .reject)
}

fn test_actions_conflict_drop_accept() {
	assert actions_conflict(.drop, .accept)
}

fn test_actions_no_conflict_same() {
	assert !actions_conflict(.accept, .accept)
	assert !actions_conflict(.drop, .drop)
}

fn test_actions_no_conflict_drop_reject() {
	assert !actions_conflict(.drop, .reject)
}

fn test_ports_overlap_same_port() {
	a := [PortSpec{
		start: 80
	}]
	b := [PortSpec{
		start: 80
	}]
	assert ports_overlap(a, b)
}

fn test_ports_overlap_different_ports() {
	a := [PortSpec{
		start: 80
	}]
	b := [PortSpec{
		start: 443
	}]
	assert !ports_overlap(a, b)
}

fn test_ports_overlap_range_contains_single() {
	a := [PortSpec{
		start: 1
		end:   1024
	}]
	b := [PortSpec{
		start: 80
	}]
	assert ports_overlap(a, b)
}

fn test_ports_overlap_empty_matches_all() {
	a := []PortSpec{}
	b := [PortSpec{
		start: 80
	}]
	assert ports_overlap(a, b)
}

fn test_ports_overlap_both_empty() {
	a := []PortSpec{}
	b := []PortSpec{}
	assert ports_overlap(a, b)
}

fn test_ports_is_superset_empty_outer() {
	assert ports_is_superset([]PortSpec{}, [PortSpec{ start: 80 }])
}

fn test_ports_is_superset_empty_inner() {
	assert !ports_is_superset([PortSpec{ start: 80 }], []PortSpec{})
}

fn test_ports_is_superset_range() {
	outer := [PortSpec{
		start: 1
		end:   1024
	}]
	inner := [PortSpec{
		start: 80
	}]
	assert ports_is_superset(outer, inner)
}

fn test_ports_is_superset_not_contained() {
	outer := [PortSpec{
		start: 80
	}]
	inner := [PortSpec{
		start: 443
	}]
	assert !ports_is_superset(outer, inner)
}

fn test_addr_is_superset_broader_cidr() {
	outer := NetworkAddr{
		address: '10.0.0.0'
		cidr:    8
	}
	inner := NetworkAddr{
		address: '10.1.2.3'
		cidr:    32
	}
	assert addr_is_superset(outer, inner)
}

fn test_addr_is_superset_none_outer() {
	inner := NetworkAddr{
		address: '10.0.0.0'
		cidr:    8
	}
	assert addr_is_superset(none, inner)
}

fn test_addr_is_superset_none_inner() {
	outer := NetworkAddr{
		address: '10.0.0.0'
		cidr:    8
	}
	assert !addr_is_superset(outer, none)
}

fn test_addr_is_superset_both_none() {
	assert addr_is_superset(?NetworkAddr(none), ?NetworkAddr(none))
}

fn test_addrs_overlap_both_none() {
	assert addrs_overlap(?NetworkAddr(none), ?NetworkAddr(none))
}

fn test_addrs_overlap_one_none() {
	addr := NetworkAddr{
		address: '10.0.0.0'
		cidr:    8
	}
	assert addrs_overlap(addr, ?NetworkAddr(none))
	assert addrs_overlap(?NetworkAddr(none), addr)
}

fn test_addrs_overlap_contained() {
	a := NetworkAddr{
		address: '10.0.0.0'
		cidr:    8
	}
	b := NetworkAddr{
		address: '10.1.0.0'
		cidr:    16
	}
	assert addrs_overlap(a, b)
}

fn test_addrs_overlap_disjoint() {
	a := NetworkAddr{
		address: '10.0.0.0'
		cidr:    8
	}
	b := NetworkAddr{
		address: '172.16.0.0'
		cidr:    12
	}
	assert !addrs_overlap(a, b)
}

fn test_find_mergeable_ports() {
	r1 := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol:  .tcp
			dst_ports: [PortSpec{
				start: 80
			}]
		}
	}
	r2 := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol:  .tcp
			dst_ports: [PortSpec{
				start: 443
			}]
		}
	}
	r3 := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol:  .tcp
			dst_ports: [PortSpec{
				start: 8080
			}]
		}
	}
	findings := find_mergeable_ports([r1, r2, r3], [0, 1, 2])
	assert findings.len == 1
	assert findings[0].title == 'Mergeable port rules'
}

fn test_rules_with_other_targets_or_unread_conditions_are_not_mergeable() {
	to_web := Rule{
		action:      .dnat
		target_args: 'to 10.0.0.2'
		criteria:    tcp_port(80)
	}
	to_mail := Rule{
		action:      .dnat
		target_args: 'to 10.0.0.3'
		criteria:    tcp_port(25)
	}
	assert find_mergeable_ports([to_web, to_mail], [0, 1]).len == 0
	partly_read := Rule{
		action:   .accept
		criteria: MatchCriteria{
			...tcp_port(22)
			unsupported: ['-m mac --mac-source 00:11:22:33:44:55']
		}
	}
	open := Rule{
		action:   .accept
		criteria: tcp_port(443)
	}
	assert find_mergeable_ports([partly_read, open], [0, 1]).len == 0
}

fn test_find_missing_rate_limits_ssh() {
	r := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol:  .tcp
			dst_ports: [PortSpec{
				start: 22
			}]
		}
	}
	findings := find_missing_rate_limits([r], [0])
	assert findings.len == 1
	assert findings[0].severity == .warning
	assert findings[0].title.contains('rate limit')
}

fn test_find_missing_conntrack_empty() {
	findings := find_missing_conntrack(Ruleset{}, 'INPUT', [])
	assert findings.len == 0
}

fn test_opt_str_equal_both_none() {
	assert opt_str_equal(?string(none), ?string(none))
}

fn test_opt_str_equal_same() {
	assert opt_str_equal('eth0', 'eth0')
}

fn test_opt_str_equal_different() {
	assert !opt_str_equal('eth0', 'lo')
}

fn test_opt_str_equal_one_none() {
	assert !opt_str_equal('eth0', ?string(none))
	assert !opt_str_equal(?string(none), 'eth0')
}

fn test_find_shadowed_same_action_not_reported() {
	broad := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol: .tcp
		}
	}
	narrow := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol:  .tcp
			dst_ports: [PortSpec{
				start: 80
			}]
		}
	}
	findings := find_shadowed_rules([broad, narrow], [0, 1])
	assert findings.len == 0
}

fn test_find_shadowed_different_action_reported() {
	broad := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol: .tcp
		}
	}
	narrow := Rule{
		chain:    'INPUT'
		action:   .drop
		criteria: MatchCriteria{
			protocol:  .tcp
			dst_ports: [PortSpec{
				start: 80
			}]
		}
	}
	findings := find_shadowed_rules([broad, narrow], [0, 1])
	assert findings.len == 1
	assert findings[0].severity == .critical
	assert findings[0].description.contains('DROP')
	assert findings[0].description.contains('ACCEPT')
}

fn test_cidr_contains_slash_zero() {
	outer := NetworkAddr{
		address: '0.0.0.0'
		cidr:    0
	}
	inner := NetworkAddr{
		address: '192.168.1.1'
		cidr:    32
	}
	assert models.cidr_contains(outer, inner)
}

fn test_cidr_contains_slash_zero_any_addr() {
	outer := NetworkAddr{
		address: '0.0.0.0'
		cidr:    0
	}
	inner := NetworkAddr{
		address: '10.255.0.1'
		cidr:    24
	}
	assert models.cidr_contains(outer, inner)
}

fn test_find_unreachable_after_drop() {
	catch_all := Rule{
		chain:    'INPUT'
		action:   .drop
		criteria: MatchCriteria{}
	}
	unreachable := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol:  .tcp
			dst_ports: [PortSpec{
				start: 80
			}]
		}
	}
	findings := find_unreachable_after_drop([catch_all, unreachable], [0, 1])
	assert findings.len == 1
	assert findings[0].severity == .warning
	assert findings[0].title.contains('Unreachable')
}

fn test_find_unreachable_no_catchall() {
	r1 := Rule{
		chain:    'INPUT'
		action:   .drop
		criteria: MatchCriteria{
			protocol:  .tcp
			dst_ports: [PortSpec{
				start: 22
			}]
		}
	}
	r2 := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol:  .tcp
			dst_ports: [PortSpec{
				start: 80
			}]
		}
	}
	findings := find_unreachable_after_drop([r1, r2], [0, 1])
	assert findings.len == 0
}

fn test_find_overly_permissive_ssh() {
	r := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol:  .tcp
			dst_ports: [PortSpec{
				start: 22
			}]
		}
	}
	findings := find_overly_permissive([r], [0])
	assert findings.len == 1
	assert findings[0].severity == .warning
	assert findings[0].title.contains('permissive')
}

fn test_find_overly_permissive_with_source() {
	r := Rule{
		chain:    'INPUT'
		action:   .accept
		criteria: MatchCriteria{
			protocol:  .tcp
			source:    NetworkAddr{
				address: '10.0.0.0'
				cidr:    8
			}
			dst_ports: [PortSpec{
				start: 22
			}]
		}
	}
	findings := find_overly_permissive([r], [0])
	assert findings.len == 0
}

fn test_find_overly_permissive_non_sensitive_port() {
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
	findings := find_overly_permissive([r], [0])
	assert findings.len == 0
}

fn test_find_redundant_terminal_drop() {
	catch_all := Rule{
		chain:    'INPUT'
		action:   .drop
		criteria: MatchCriteria{}
	}
	policies := {
		'INPUT': Action.drop
	}
	findings := find_redundant_terminal_drop([catch_all], [0], policies, 'INPUT')
	assert findings.len == 1
	assert findings[0].severity == .info
	assert findings[0].title.contains('Redundant')
}

fn test_find_redundant_terminal_drop_accept_policy() {
	catch_all := Rule{
		chain:    'INPUT'
		action:   .drop
		criteria: MatchCriteria{}
	}
	policies := {
		'INPUT': Action.accept
	}
	findings := find_redundant_terminal_drop([catch_all], [0], policies, 'INPUT')
	assert findings.len == 0
}

fn test_find_redundant_terminal_drop_needs_the_action_of_the_policy() {
	policies := {
		'INPUT': Action.drop
	}
	findings := find_redundant_terminal_drop([Rule{ chain: 'INPUT', action: .reject }],
		[0], policies, 'INPUT')
	assert findings.len == 0
}

fn tcp_port(port int) MatchCriteria {
	return MatchCriteria{
		protocol:  .tcp
		dst_ports: [PortSpec{
			start: port
		}]
	}
}

fn network(address string, cidr int, negated bool) NetworkAddr {
	return NetworkAddr{
		address: address
		cidr:    cidr
		negated: negated
	}
}

fn test_only_rules_that_end_evaluation_shadow() {
	web := Rule{
		action:   .accept
		criteria: tcp_port(443)
	}
	for rule in [Rule{
		action: .log
	}, Rule{
		action: .jump
		target: 'GUARD'
	}, Rule{}] {
		assert !rule.is_terminal()
		assert find_shadowed_rules([rule, web], [0, 1]).len == 0
	}
	goto_rule := Rule{
		action:  .jump
		target:  'GUARD'
		is_goto: true
	}
	assert find_shadowed_rules([goto_rule, web], [0, 1]).len == 1
}

fn test_different_targets_are_not_duplicates() {
	first := Rule{
		action: .jump
		target: 'DOCKER-USER'
	}
	second := Rule{
		action: .jump
		target: 'DOCKER-ISOLATION-STAGE-1'
	}
	assert find_duplicates([first, second], [0, 1]).len == 0
	assert find_duplicates([first, first], [0, 1]).len == 1
}

fn test_narrower_log_rule_is_not_redundant() {
	all := Rule{
		action:      .log
		target_args: 'prefix "all "'
	}
	ssh := Rule{
		action:      .log
		target_args: 'prefix "all "'
		criteria:    tcp_port(22)
	}
	assert find_redundant_rules([all, ssh], [0, 1]).len == 0
}

fn test_limited_or_partly_read_rule_is_never_a_superset() {
	assert match_is_superset(MatchCriteria{}, tcp_port(22))
	assert !match_is_superset(MatchCriteria{ limit_rate: '3/minute' }, tcp_port(22))
	assert !match_is_superset(MatchCriteria{ unsupported: ['-m socket'] }, tcp_port(22))
}

fn test_is_unconditional_looks_at_every_condition() {
	assert is_unconditional(MatchCriteria{})
	assert is_unconditional(MatchCriteria{ comment: 'drop the rest' })
	for criteria in [
		MatchCriteria{
			protocol: .tcp
		},
		MatchCriteria{
			source: network('10.0.0.0', 8, false)
		},
		MatchCriteria{
			in_iface: 'eth0'
		},
		MatchCriteria{
			icmp_types: ['echo-request']
		},
		MatchCriteria{
			limit_rate: '5/minute'
		},
		MatchCriteria{
			unsupported: ['fib daddr type local']
		},
	] {
		assert !is_unconditional(criteria)
	}
}

fn test_negated_addresses_in_comparisons() {
	lan := network('10.0.0.0', 8, false)
	not_lan := network('10.0.0.0', 8, true)
	lan_host := network('10.1.2.3', 32, false)
	outside := network('192.168.1.1', 32, false)
	assert addr_is_superset(not_lan, outside)
	assert !addr_is_superset(not_lan, lan_host)
	assert !addr_is_superset(lan, not_lan)
	assert !addr_is_superset(network('10.1.0.0', 16, true), lan)
	assert addr_is_superset(network('10.1.0.0', 16, true), not_lan)
	assert !addr_is_superset(not_lan, network('10.1.0.0', 16, true))
	assert addrs_overlap(not_lan, outside)
	assert !addrs_overlap(not_lan, lan_host)
	assert !addrs_overlap(lan_host, not_lan)
	assert addrs_overlap(network('0.0.0.0', 0, false), not_lan)
}

fn test_ipv6_addresses_are_compared_only_when_identical() {
	prefix := network('2001:db8::', 32, false)
	host := network('2001:db8::1', 128, false)
	assert addr_is_superset(prefix, prefix)
	assert !addr_is_superset(prefix, host)
	assert !addr_is_superset(network('2001:db8::', 32, true), host)
	assert !addrs_overlap(prefix, host)
}

fn test_negated_ports_in_comparisons() {
	ssh := [PortSpec{
		start: 22
	}]
	not_ssh := [PortSpec{
		start:   22
		negated: true
	}]
	web := [PortSpec{
		start: 80
	}, PortSpec{
		start: 443
	}]
	assert ports_is_superset(not_ssh, web)
	assert !ports_is_superset(not_ssh, ssh)
	assert !ports_is_superset(ssh, not_ssh)
	assert !ports_overlap(not_ssh, ssh)
	assert ports_overlap(not_ssh, web)
}

fn port_range(start int, end int, negated bool) PortSpec {
	return PortSpec{
		start:   start
		end:     end
		negated: negated
	}
}

fn test_neighbouring_ports_cover_the_range_they_form() {
	parts := [port_range(1024, 2047, false), port_range(2048, 4095, false)]
	assert ports_is_superset(parts, [port_range(1500, 3000, false)])
	assert !ports_is_superset(parts, [port_range(1500, 4096, false)])
	assert !ports_is_superset([port_range(20, 21, false), port_range(23, 25, false)],
		[port_range(20, 25, false)])
	excluded := [port_range(20, 21, true), port_range(22, 22, true)]
	assert !ports_overlap(excluded, [port_range(20, 22, false)])
	assert ports_overlap(excluded, [port_range(20, 23, false)])
}

fn test_port_lists_that_leave_nothing_out() {
	low := port_range(0, 1023, false)
	high := port_range(1024, 65535, false)
	not_low := port_range(0, 1023, true)
	not_high := port_range(1024, 65535, true)
	assert ports_is_superset([low, high], []PortSpec{})
	assert !ports_is_superset([high], []PortSpec{})
	assert ports_is_superset([high], [not_low])
	assert !ports_is_superset([port_range(1025, 65535, false)], [not_low])
	assert !ports_overlap([not_low], [not_high])
	assert ports_overlap([not_low], [port_range(1025, 65535, true)])
}

fn test_rules_are_disjoint_only_if_a_condition_proves_it() {
	unread := MatchCriteria{
		...tcp_port(22)
		unsupported: ['-m recent --rcheck']
	}
	assert !are_disjoint(unread, tcp_port(22))
	assert are_disjoint(unread, tcp_port(80))
	net := MatchCriteria{
		source: network('2001:db8::', 32, false)
	}
	host := MatchCriteria{
		source: network('2001:db8::1', 128, false)
	}
	assert !are_disjoint(net, host)
	assert !matches_overlap(net, host)
	assert are_disjoint(net, MatchCriteria{ source: network('10.0.0.0', 8, false) })
	first := MatchCriteria{
		destination: network('192.0.2.1', 32, false)
	}
	second := MatchCriteria{
		destination: network('192.0.2.2', 32, false)
	}
	assert are_disjoint(first, second)
	assert !are_disjoint(first, first)
}

fn test_interface_wildcards_in_comparisons() {
	assert iface_is_superset('tun+', false, 'tun0', false)
	assert !iface_is_superset('tun0', false, 'tun+', false)
	assert !iface_is_superset('tun+', false, 'eth0', false)
	assert iface_is_superset('tun+', true, 'eth0', false)
	assert !iface_is_superset('tun+', true, 'tun0', false)
	assert iface_overlaps('tun0', false, 'tun+', false)
	assert !iface_overlaps('tun+', true, 'tun0', false)
}

fn test_overlap_needs_a_common_state_and_icmp_type() {
	mut tracked := MatchCriteria{}
	tracked.states.set(.established)
	mut invalid := MatchCriteria{}
	invalid.states.set(.invalid)
	assert !matches_overlap(tracked, invalid)
	assert matches_overlap(tracked, tracked)
	reply := MatchCriteria{
		protocol:   .icmp
		icmp_types: ['echo-reply']
	}
	request := MatchCriteria{
		protocol:   .icmp
		icmp_types: ['echo-request']
	}
	assert !matches_overlap(reply, request)
	assert !criteria_equal(reply, request)
}

fn test_blocked_network_ahead_of_an_open_port_is_not_a_contradiction() {
	block := Rule{
		action:   .drop
		criteria: MatchCriteria{
			source: network('203.0.113.0', 24, false)
		}
	}
	open := Rule{
		action:   .accept
		criteria: tcp_port(443)
	}
	assert find_contradictions([block, open], [0, 1]).len == 0
	assert find_contradictions([open, block], [0, 1]).len == 1
}

fn test_limited_accept_with_a_drop_for_the_rest_is_not_a_conflict() {
	limited := Rule{
		action:   .accept
		criteria: MatchCriteria{
			...tcp_port(22)
			limit_rate: '3/minute'
		}
	}
	rest := Rule{
		action:   .drop
		criteria: tcp_port(22)
	}
	assert analyze_conflicts(Ruleset{ rules: [limited, rest] }).len == 0
}

fn test_unread_source_condition_is_not_an_open_source() {
	for condition, count in {
		'-m iprange --src-range 10.0.0.1-10.0.0.9': 0
		'ip saddr @trusted':                        0
		'--tcp-flags FIN,SYN,RST,ACK SYN':          1
	} {
		rule := Rule{
			action:   .accept
			criteria: MatchCriteria{
				...tcp_port(22)
				unsupported: [condition]
			}
		}
		assert find_overly_permissive([rule], [0]).len == count, condition
	}
}

fn test_verdict_map_counts_as_connection_tracking() {
	mut rules := []Rule{len: 3, init: Rule{
		action:   .accept
		criteria: tcp_port(80)
	}}
	assert find_missing_conntrack(Ruleset{ rules: rules }, 'INPUT', [0, 1, 2]).len == 1
	rules[0] = Rule{
		criteria: MatchCriteria{
			unsupported: ['ct state vmap', '{ established : accept, invalid : drop }']
		}
	}
	assert find_missing_conntrack(Ruleset{ rules: rules }, 'INPUT', [0, 1, 2]).len == 0
}

fn input_chain(family string, table string) Chain {
	return Chain{
		family: family
		table:  table
		name:   'input'
		label:  'INPUT'
		hook:   'input'
		kind:   'filter'
	}
}

fn test_accept_policy_is_fine_when_another_chain_on_the_hook_drops() {
	rs := Ruleset{
		chains:   [input_chain('ip', 'filter'), input_chain('inet', 'firewall')]
		policies: {
			'ip INPUT':       Action.accept
			'firewall INPUT': Action.drop
		}
	}
	assert find_default_accept(rs).len == 0
}

fn test_accept_policy_is_reported_when_the_dropping_chain_covers_another_family() {
	rs := Ruleset{
		chains:   [input_chain('ip', 'filter'), input_chain('ip6', 'filter')]
		policies: {
			'ip INPUT':  Action.drop
			'ip6 INPUT': Action.accept
		}
	}
	findings := find_default_accept(rs)
	assert findings.len == 1
	assert findings[0].description.contains('ip6 INPUT')
}

fn test_dropping_chains_on_another_hook_or_below_ip_do_not_close_an_input_chain() {
	forward := Chain{
		...input_chain('inet', 'router')
		label: 'FORWARD'
		hook:  'forward'
	}
	rs := Ruleset{
		chains:   [input_chain('inet', 'firewall'), forward, input_chain('bridge', 'filter')]
		policies: {
			'firewall INPUT': Action.accept
			'router FORWARD': Action.drop
			'bridge INPUT':   Action.drop
		}
	}
	findings := find_default_accept(rs)
	assert findings.len == 1
	assert findings[0].description.contains('firewall INPUT')
}

fn test_accept_policy_below_ip_is_normal() {
	rs := Ruleset{
		chains:   [input_chain('bridge', 'filter'), input_chain('arp', 'filter')]
		policies: {
			'bridge INPUT': Action.accept
			'arp INPUT':    Action.accept
		}
	}
	assert find_default_accept(rs).len == 0
}

fn test_accept_policy_of_other_tables_and_hooks_is_normal() {
	rs := Ruleset{
		chains:   [
			models.iptables_chain(.filter, 'OUTPUT'),
			models.iptables_chain(.nat, 'INPUT'),
			models.iptables_chain(.mangle, 'FORWARD'),
		]
		policies: {
			'OUTPUT':         Action.accept
			'nat INPUT':      Action.accept
			'mangle FORWARD': Action.accept
		}
	}
	assert find_default_accept(rs).len == 0
}
