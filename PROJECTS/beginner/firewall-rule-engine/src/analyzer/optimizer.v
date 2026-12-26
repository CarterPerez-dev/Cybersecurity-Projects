/*
©AngelaMos | 2026
optimizer.v

Optimization and hardening suggestions for firewall rulesets

Produces advisory Findings that do not indicate bugs but highlight ways
to tighten or simplify a ruleset. find_default_accept reports inbound
chains that let unmatched traffic through, and judges IPv4 and IPv6
separately because an inet chain can be closed for one and open for the
other. catch_all tells it which rule decides about the packets no other
rule has matched. That rule can be in another chain, as long as every
packet is sent there and none comes back before it. find_mergeable_ports
groups rules that differ only in destination port and suggests combining
them into a single multiport rule. suggest_reordering flags high-traffic
port rules (HTTP, HTTPS, DNS) buried deep in a chain where they slow
traversal. Following either suggestion must not change what happens to
any packet, so last_barrier finds the rule that another one cannot be
moved past. find_missing_rate_limits warns when SSH accepts new
connections and neither the rule nor a DROP ahead of it limits them.
find_overly_permissive flags sensitive ports (SSH, MySQL, PostgreSQL,
Redis) open to any source. Both ask opens_port, which looks inside port
ranges and knows that a TCP rule without a port opens them all. Both only
make sense for traffic that comes in, so they run for the chains
inbound_chains returns: the input and forward chains and what they jump
to. A user-defined chain without a known jump is one of them, because the
parser does not see a jump inside a verdict map.
find_missing_conntrack looks for an ESTABLISHED/RELATED rule near the top
of the built-in filter chains, and find_missing_logging for a LOG rule in
the chains that drop by default. A rule in a chain they jump to is just as
good, because on a host with ufw the built-in chains contain only jumps.
find_unreachable_after_drop and find_redundant_terminal_drop look for
rules that drop everything, which is_unconditional decides from every
field of MatchCriteria.

Key exports:
  suggest_optimizations - Scans a Ruleset and returns optimization Findings

Connects to:
  config/config.v        - reads port lists, leading_rules, rate-limit defaults, multiport_max,
                            loopback_iface, builtin_chains, source_conditions,
                            limit_conditions, excess_conditions
  models/models.v        - imports Rule, Ruleset, Chain, MatchCriteria, IpVersion, Action,
                            Finding
  analyzer/conflict.v    - sibling module, both called from main.v cmd_analyze,
                            provides is_exact, is_unconditional, match_is_superset,
                            are_disjoint, same_verdict, covers_port
  main.v                 - called from cmd_analyze and cmd_optimize
  display/display.v      - Findings are rendered by print_findings
*/

module analyzer

import src.config
import src.models { Action, Chain, Finding, IpVersion, MatchCriteria, Rule, Ruleset }

const no_rule = -1

pub fn suggest_optimizations(rs Ruleset) []Finding {
	mut findings := find_default_accept(rs)
	filter_chains := rs.all_chains().filter(is_filter_chain(it)).map(it.key())
	inbound := inbound_chains(rs)
	for chain_name, indices in rs.rules_by_chain() {
		rules := indices.map(rs.rules[it])
		findings << find_mergeable_ports(rules, indices)
		findings << suggest_reordering(rules, indices)
		if chain_name in inbound {
			findings << find_missing_rate_limits(rules, indices)
			findings << find_overly_permissive(rules, indices)
		}
		if chain_name in filter_chains {
			findings << find_missing_conntrack(rs, chain_name, indices)
		}
		findings << find_unreachable_after_drop(rules, indices)
		findings << find_redundant_terminal_drop(rules, indices, rs.policies, chain_name)
	}
	findings << find_missing_logging(rs)
	return findings
}

fn is_filter_chain(chain Chain) bool {
	return chain.hook.to_upper() in config.builtin_chains['filter']
		&& chain.iptables_table() == 'filter'
}

fn is_inbound_filter(chain Chain) bool {
	return is_filter_chain(chain) && chain.hook != 'output'
}

fn inbound_chains(rs Ruleset) []string {
	chains := rs.all_chains()
	hooked := chains.filter(it.hook.len > 0)
	inbound := reached_from(rs, hooked.filter(is_inbound_filter(it)).map(it.key()))
	elsewhere := reached_from(rs, hooked.filter(!is_inbound_filter(it)).map(it.key()))
	return chains.filter(it.key() in inbound
		|| (it.key() !in elsewhere && it.iptables_table() == 'filter')).map(it.key())
}

fn rules_from(rs Ruleset, chain_name string) []Rule {
	reached := reached_from(rs, [chain_name])
	return rs.rules.filter(it.chain_key() in reached)
}

fn reached_from(rs Ruleset, start []string) []string {
	rules := rs.rules_by_chain()
	mut keys := start.clone()
	for i := 0; i < keys.len; i++ {
		for index in rules[keys[i]] {
			rule := rs.rules[index]
			if rule.action == .jump && rule.target_key() !in keys {
				keys << rule.target_key()
			}
		}
	}
	return keys
}

fn find_default_accept(rs Ruleset) []Finding {
	mut findings := []Finding{}
	inbound := rs.all_chains().filter(is_inbound_filter(it))
	for chain in inbound {
		key := chain.key()
		versions := ip_versions(rs.family_of(chain))
		mut accepted := map[int][]IpVersion{}
		for version in versions {
			index := catch_all(rs, key, version) or { continue }
			if rs.rules[index].action == .accept {
				accepted[index] << version
			}
		}
		for index, accepted_versions in accepted {
			traffic := traffic_of(accepted_versions, versions)
			findings << Finding{
				severity:     .warning
				title:        'Unconditional accept'
				description:  'Rule ${index + 1} accepts all ${traffic} in the ${key} chain'
				rule_indices: [index]
				suggestion:   'Accept only the services that need to be reachable'
			}
		}
		if key !in rs.policies {
			continue
		}
		on_hook := inbound.filter(it.hook == chain.hook)
		open := versions.filter(!denies_by_default(rs, on_hook, it))
		if open.len > 0 {
			traffic := traffic_of(open, versions)
			findings << Finding{
				severity:     .warning
				title:        'Default accept policy'
				description:  '${key} chain has an ACCEPT policy, and unmatched ${traffic} gets through because no rule drops all of it'
				rule_indices: []
				suggestion:   'Set the ${key} policy to DROP and accept only what is needed'
			}
		}
	}
	return findings
}

fn ip_versions(family string) []IpVersion {
	return match family {
		'ip' { [IpVersion.ipv4] }
		'ip6' { [IpVersion.ipv6] }
		'inet' { [IpVersion.ipv4, .ipv6] }
		else { []IpVersion{} }
	}
}

fn covers_version(c MatchCriteria, version IpVersion) bool {
	return match_is_superset(c, MatchCriteria{ ip_version: version })
}

fn traffic_of(versions []IpVersion, all_versions []IpVersion) string {
	return if versions == all_versions { 'traffic' } else { '${versions[0]} traffic' }
}

fn denies_by_default(rs Ruleset, chains []Chain, version IpVersion) bool {
	deny := [Action.drop, Action.reject]
	for chain in chains {
		if version !in ip_versions(rs.family_of(chain)) {
			continue
		}
		if rs.policy_of(chain) in deny {
			return true
		}
		index := catch_all(rs, chain.key(), version) or { continue }
		if rs.rules[index].action in deny {
			return true
		}
	}
	return false
}

fn catch_all(rs Ruleset, start string, version IpVersion) ?int {
	chains := rs.rules_by_chain()
	reached := reached_from(rs, [start])
	mut found := map[string]int{}
	for _ in reached {
		previous := found.clone()
		for name in reached.reverse() {
			found[name] = last_word(rs.rules, chains[name], name == start, version, found)
		}
		if found == previous {
			break
		}
	}
	return if found[start] == no_rule { none } else { found[start] }
}

fn last_word(rules []Rule, indices []int, is_base_chain bool, version IpVersion, found map[string]int) int {
	mut leaks := false
	for index in indices {
		rule := rules[index]
		applies := covers_version(rule.criteria, version)
		if rule.action == .return_action && (applies || !is_base_chain) {
			return no_rule
		}
		decided_by := match rule.action {
			.accept, .drop, .reject { index }
			.jump { found[rule.target_key()] or { no_rule } }
			else { no_rule }
		}
		if decided_by == no_rule {
			if applies && rule.is_goto {
				return no_rule
			}
			leaks = leaks || rule.is_goto
		} else if applies {
			return if leaks && rules[decided_by].action != .accept { no_rule } else { decided_by }
		}
	}
	return no_rule
}

fn find_mergeable_ports(rules []Rule, indices []int) []Finding {
	mut findings := []Finding{}
	mut groups := map[string][]int{}
	for i, rule in rules {
		if is_mergeable(rule.criteria) {
			groups[text_without_ports(rule)] << i
		}
	}
	for _, members in groups {
		mut ports := []string{}
		for i in members {
			port := rules[i].criteria.dst_ports[0].str()
			if port !in ports {
				ports << port
			}
		}
		if ports.len < 2 || ports.len > config.multiport_max {
			continue
		}
		first := members[0]
		if members.any((last_barrier(rules, it) or { -1 }) > first) {
			continue
		}
		findings << Finding{
			severity:     .info
			title:        'Mergeable port rules'
			description:  '${members.len} rules could be combined into a single multiport rule'
			rule_indices: members.map(indices[it])
			suggestion:   'Merge into rule ${indices[first] + 1} with --dports ${ports.join(',')}'
		}
	}
	return findings
}

fn is_mergeable(c MatchCriteria) bool {
	return c.dst_ports.len == 1 && !c.dst_ports[0].negated
		&& c.dst_ports[0].effective_end() == c.dst_ports[0].start && is_exact(c)
}

fn text_without_ports(rule Rule) string {
	return Rule{
		...rule
		criteria: MatchCriteria{
			...rule.criteria
			dst_ports: []
		}
	}.str()
}

fn last_barrier(rules []Rule, index int) ?int {
	for i := index - 1; i >= 0; i-- {
		if !same_verdict(rules[i], rules[index])
			&& !are_disjoint(rules[i].criteria, rules[index].criteria) {
			return i
		}
	}
	return none
}

fn suggest_reordering(rules []Rule, indices []int) []Finding {
	mut findings := []Finding{}
	for i, rule in rules {
		if i < config.leading_rules || rule.action != .accept || rule.criteria.dst_ports.len == 0 {
			continue
		}
		ports := config.high_traffic_ports.filter(covers_port(rule.criteria.dst_ports,
			it))
		barrier := last_barrier(rules, i) or { -1 }
		if ports.len == 0 || barrier == i - 1 {
			continue
		}
		limit := if barrier >= 0 { ', but keep it behind rule ${indices[barrier] + 1}' } else { '' }
		findings << Finding{
			severity:     .info
			title:        'Rule ordering optimization'
			description:  'Rule ${indices[i] + 1} matches high-traffic port ${ports[0]} but is at position ${
				i + 1} in the chain'
			rule_indices: [indices[i]]
			suggestion:   'Move this rule earlier in the chain for better performance${limit}'
		}
	}
	return findings
}

fn opens_port(rule Rule, port int) bool {
	c := rule.criteria
	covers := if c.dst_ports.len > 0 {
		c.protocol in [.tcp, .all] && covers_port(c.dst_ports, port)
	} else {
		c.protocol == .tcp && c.unsupported.len == 0
	}
	return covers && rule.action == .accept && admits_new_connections(c) && !is_loopback(c)
}

fn is_loopback(c MatchCriteria) bool {
	return !c.in_iface_negated && (c.in_iface or { '' }) == config.loopback_iface
}

fn admits_new_connections(c MatchCriteria) bool {
	return c.states.is_empty() || c.states.has(.new_conn)
}

fn find_missing_rate_limits(rules []Rule, indices []int) []Finding {
	mut findings := []Finding{}
	for i, rule in rules {
		if is_limited(rule.criteria) || rules[..i].any(drops_excess_of(it, rule)) {
			continue
		}
		for port in config.brute_force_ports.filter(opens_port(rule, it)) {
			findings << Finding{
				severity:     .warning
				title:        'Missing rate limit'
				description:  'Port ${port} is allowed without rate limiting'
				rule_indices: [indices[i]]
				suggestion:   'Add a rate limit per source address (e.g., ${config.ssh_rate_limit} burst ${config.ssh_rate_burst}) for port ${port}'
			}
		}
	}
	return findings
}

fn is_limited(c MatchCriteria) bool {
	return c.limit_rate != none
		|| c.unsupported.any(it.contains_any_substr(config.limit_conditions))
}

fn drops_excess_of(limiter Rule, rule Rule) bool {
	c := limiter.criteria
	if limiter.action !in [.drop, .reject] || !admits_new_connections(c)
		|| !c.unsupported.any(it.contains_any_substr(config.excess_conditions)) {
		return false
	}
	guarded := MatchCriteria{
		...c
		states:      models.no_conn_states()
		limit_rate:  none
		unsupported: []
	}
	return match_is_superset(guarded, rule.criteria)
}

fn find_missing_logging(rs Ruleset) []Finding {
	mut findings := []Finding{}
	for chain_name, policy in rs.policies {
		if policy in [.drop, .reject] && !rules_from(rs, chain_name).any(it.logs()) {
			findings << Finding{
				severity:     .info
				title:        'Missing drop logging'
				description:  '${chain_name} chain has ${policy.str()} policy but no LOG rule'
				rule_indices: []
				suggestion:   'Add a LOG rule before the final drop to track rejected traffic'
			}
		}
	}
	return findings
}

fn find_missing_conntrack(rs Ruleset, chain_name string, indices []int) []Finding {
	mut findings := []Finding{}
	mut position := -1
	for i, index in indices {
		if matches_established(rs.rules[index].criteria) {
			position = i
			break
		}
	}
	if position >= config.leading_rules {
		findings << Finding{
			severity:     .info
			title:        'Late connection tracking rule'
			description:  'ESTABLISHED/RELATED rule is at position ${position + 1}, should be near the top'
			rule_indices: [indices[position]]
			suggestion:   'Move the conntrack rule to position 1 or 2 in the chain for optimal performance'
		}
	} else if position < 0 && indices.len >= config.leading_rules
		&& !rules_from(rs, chain_name).any(matches_established(it.criteria)) {
		findings << Finding{
			severity:     .warning
			title:        'Missing connection tracking'
			description:  'No ESTABLISHED/RELATED rule found in the ${chain_name} chain'
			rule_indices: []
			suggestion:   'Add a conntrack rule early in the chain to allow established connections'
		}
	}
	return findings
}

fn matches_established(c MatchCriteria) bool {
	return c.states.has(.established) || c.unsupported.any(it.to_lower().contains('established'))
}

fn find_unreachable_after_drop(rules []Rule, indices []int) []Finding {
	mut findings := []Finding{}
	for i := 0; i < rules.len; i++ {
		is_catchall := (rules[i].action == .drop || rules[i].action == .reject)
			&& is_unconditional(rules[i].criteria)
		if is_catchall && i + 1 < rules.len {
			for j := i + 1; j < rules.len; j++ {
				findings << Finding{
					severity:     .warning
					title:        'Unreachable rule after catch-all drop'
					description:  'Rule ${indices[j] + 1} appears after a catch-all ${rules[i].action.str()} at position ${
						indices[i] + 1} and can never be reached'
					rule_indices: [indices[i], indices[j]]
					suggestion:   'Remove rule ${indices[j] + 1} or move it before the catch-all drop'
				}
			}
			break
		}
	}
	return findings
}

fn find_overly_permissive(rules []Rule, indices []int) []Finding {
	mut findings := []Finding{}
	for i, rule in rules {
		origin := open_origin(rule.criteria) or { continue }
		for port in config.sensitive_ports.filter(opens_port(rule, it)) {
			findings << Finding{
				severity:     .warning
				title:        'Overly permissive source'
				description:  'Rule ${indices[i] + 1} allows access to port ${port} from ${origin}'
				rule_indices: [indices[i]]
				suggestion:   'Restrict the source address to trusted networks for port ${port}'
			}
		}
	}
	return findings
}

fn open_origin(c MatchCriteria) ?string {
	if c.unsupported.any(it.contains_any_substr(config.source_conditions)
		&& !it.contains_any_substr(config.limit_conditions))
	{
		return none
	}
	source := c.source or { return 'any source address' }
	if source.negated {
		return 'any source address outside ${source.address}/${source.cidr}'
	}
	return none
}

fn find_redundant_terminal_drop(rules []Rule, indices []int, policies map[string]Action, chain_name string) []Finding {
	mut findings := []Finding{}
	if rules.len == 0 {
		return findings
	}
	policy := policies[chain_name] or { return findings }
	if policy != .drop && policy != .reject {
		return findings
	}
	last := rules[rules.len - 1]
	if last.action == policy && !last.logs() && is_unconditional(last.criteria) {
		findings << Finding{
			severity:     .info
			title:        'Redundant terminal drop'
			description:  'Rule ${indices[rules.len - 1] + 1} explicitly drops all traffic but the chain policy is already ${policy.str()}'
			rule_indices: [indices[rules.len - 1]]
			suggestion:   'Remove the explicit drop since the chain policy handles it'
		}
	}
	return findings
}
