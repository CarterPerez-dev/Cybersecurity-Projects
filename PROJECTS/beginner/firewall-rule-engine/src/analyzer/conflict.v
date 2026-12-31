/*
©AngelaMos | 2026
conflict.v

Conflict detection engine for firewall rulesets

Walks every chain pairwise comparing rules to find four classes of problems: shadowed
rules (a broader rule with a different verdict appears earlier, making the narrower rule
unreachable), contradictions (two rules about the same traffic overlap but have opposing
accept/deny actions), duplicates (identical criteria and verdict), and redundant rules (a
strict subset of an earlier rule with the same verdict). Only a rule that ends evaluation
can hide a later one, so LOG and plain jumps never do. about_same_traffic keeps the
closing default-deny rule, and blocked networks listed ahead of open ports, out of the
contradictions. The comparison logic uses match_is_superset for subset testing and
matches_overlap for partial intersection. Both compare every field of MatchCriteria but
the comment and the rate limit. Addresses, ports and interfaces can be negated, and
signed_superset and signed_overlap hold the logic for that in one place. is_exact is false
for a rule with a rate limit or an unsupported condition. Such a rule is never a superset,
because some packets it seems to cover pass it by, and never a duplicate, because each of
two rules that count packets has a count of its own. matches_overlap and are_disjoint are
not opposites: the first is true if some packet surely matches both rules, the second if
surely none does, and what the model cannot tell is neither. CIDR containment delegates to
models.cidr_contains for the actual prefix arithmetic.

Key exports:
  analyze_conflicts - Scans a Ruleset and returns all conflict Findings

Connects to:
  config/config.v        - reads port_max
  models/models.v        - imports Rule, Ruleset, MatchCriteria, Finding, Action,
                            NetworkAddr, PortSpec, cidr_contains, port_range_contains
  analyzer/optimizer.v   - sibling module, both called from main.v cmd_analyze,
                            calls is_exact, is_unconditional, match_is_superset, are_disjoint,
                            same_verdict, covers_port
  main.v                 - called from cmd_analyze
  display/display.v      - Findings are rendered by print_findings
*/

module analyzer

import arrays
import src.config
import src.models {
	Action,
	Finding,
	MatchCriteria,
	NetworkAddr,
	PortSpec,
	Rule,
	Ruleset,
}

const every_port = [PortSpec{
	end: config.port_max
}]

struct Relation {
	contains  bool
	contained bool
	touches   bool
	exhausts  bool
}

pub fn analyze_conflicts(rs Ruleset) []Finding {
	mut findings := []Finding{}
	chains := rs.rules_by_chain()
	for _, indices in chains {
		rules := indices.map(rs.rules[it])
		findings << find_duplicates(rules, indices)
		findings << find_shadowed_rules(rules, indices)
		findings << find_contradictions(rules, indices)
		findings << find_redundant_rules(rules, indices)
	}
	return findings
}

fn find_shadowed_rules(rules []Rule, indices []int) []Finding {
	mut findings := []Finding{}
	for i := 0; i < rules.len; i++ {
		if !rules[i].is_terminal() {
			continue
		}
		for j := i + 1; j < rules.len; j++ {
			if !same_verdict(rules[i], rules[j])
				&& match_is_superset(rules[i].criteria, rules[j].criteria) {
				findings << Finding{
					severity:     .critical
					title:        'Shadowed rule detected'
					description:  'Rule ${indices[j] + 1} (${rules[j].action.str()}) can never match because rule ${
						indices[i] + 1} (${rules[i].action.str()}) catches all its traffic first'
					rule_indices: [indices[i], indices[j]]
					suggestion:   'Remove rule ${indices[j] + 1} or reorder it before rule ${
						indices[i] + 1}'
				}
			}
		}
	}
	return findings
}

fn find_contradictions(rules []Rule, indices []int) []Finding {
	mut findings := []Finding{}
	for i := 0; i < rules.len; i++ {
		if rules[i].criteria.limit_rate != none {
			continue
		}
		for j := i + 1; j < rules.len; j++ {
			if actions_conflict(rules[i].action, rules[j].action)
				&& about_same_traffic(rules[i], rules[j])
				&& matches_overlap(rules[i].criteria, rules[j].criteria) {
				if match_is_superset(rules[i].criteria, rules[j].criteria) {
					continue
				}
				findings << Finding{
					severity:     .warning
					title:        'Contradictory rules'
					description:  'Rules ${indices[i] + 1} (${rules[i].action.str()}) and ${
						indices[j] + 1} (${rules[j].action.str()}) overlap but have opposing actions'
					rule_indices: [indices[i], indices[j]]
					suggestion:   'Review whether both rules are needed and clarify the intended behavior'
				}
			}
		}
	}
	return findings
}

fn find_duplicates(rules []Rule, indices []int) []Finding {
	mut findings := []Finding{}
	for i := 0; i < rules.len; i++ {
		if !is_exact(rules[i].criteria) {
			continue
		}
		for j := i + 1; j < rules.len; j++ {
			if same_verdict(rules[i], rules[j])
				&& criteria_equal(rules[i].criteria, rules[j].criteria) {
				findings << Finding{
					severity:     .warning
					title:        'Duplicate rule'
					description:  'Rules ${indices[i] + 1} and ${indices[j] + 1} have identical match criteria and action'
					rule_indices: [indices[i], indices[j]]
					suggestion:   'Remove rule ${indices[j] + 1}'
				}
			}
		}
	}
	return findings
}

fn find_redundant_rules(rules []Rule, indices []int) []Finding {
	mut findings := []Finding{}
	for i := 0; i < rules.len; i++ {
		if !rules[i].is_terminal() {
			continue
		}
		for j := i + 1; j < rules.len; j++ {
			if same_verdict(rules[i], rules[j])
				&& match_is_superset(rules[i].criteria, rules[j].criteria)
				&& !criteria_equal(rules[i].criteria, rules[j].criteria) {
				findings << Finding{
					severity:     .info
					title:        'Redundant rule'
					description:  'Rule ${indices[j] + 1} is a subset of rule ${indices[i] + 1} with the same action'
					rule_indices: [indices[i], indices[j]]
					suggestion:   'Rule ${indices[j] + 1} can be safely removed'
				}
			}
		}
	}
	return findings
}

fn same_verdict(a Rule, b Rule) bool {
	return a.action == b.action && a.target == b.target && a.is_goto == b.is_goto
		&& a.target_args == b.target_args && opt_str_equal(a.log_args, b.log_args)
}

fn about_same_traffic(earlier Rule, later Rule) bool {
	a := earlier.criteria
	b := later.criteria
	if (a.source != none && b.source != none)
		|| (a.destination != none && b.destination != none)
		|| (a.src_ports.len > 0 && b.src_ports.len > 0)
		|| (a.dst_ports.len > 0 && b.dst_ports.len > 0) {
		return true
	}
	return earlier.action == .accept && names_address_or_port(a) && names_address_or_port(b)
}

fn names_address_or_port(c MatchCriteria) bool {
	return c.source != none || c.destination != none || c.src_ports.len > 0 || c.dst_ports.len > 0
}

fn is_exact(c MatchCriteria) bool {
	return c.limit_rate == none && c.unsupported.len == 0
}

fn is_unconditional(c MatchCriteria) bool {
	return match_is_superset(c, MatchCriteria{})
}

fn matches_overlap(a MatchCriteria, b MatchCriteria) bool {
	if a.unsupported.len > 0 || b.unsupported.len > 0 {
		return false
	}
	return !are_disjoint(a, b) && addrs_overlap(a.source, b.source)
		&& addrs_overlap(a.destination, b.destination)
}

fn are_disjoint(a MatchCriteria, b MatchCriteria) bool {
	if a.ip_version != .any && b.ip_version != .any && a.ip_version != b.ip_version {
		return true
	}
	if a.protocol != .all && b.protocol != .all && a.protocol != b.protocol {
		return true
	}
	if !ports_overlap(a.dst_ports, b.dst_ports) {
		return true
	}
	if !ports_overlap(a.src_ports, b.src_ports) {
		return true
	}
	if !iface_overlaps(a.in_iface, a.in_iface_negated, b.in_iface, b.in_iface_negated) {
		return true
	}
	if !iface_overlaps(a.out_iface, a.out_iface_negated, b.out_iface, b.out_iface_negated) {
		return true
	}
	if !a.states.is_empty() && !b.states.is_empty() && !a.states.has(b.states) {
		return true
	}
	if a.icmp_types.len > 0 && b.icmp_types.len > 0 && !a.icmp_types.any(it in b.icmp_types) {
		return true
	}
	sources_meet := addrs_meet(a.source, b.source) or { true }
	destinations_meet := addrs_meet(a.destination, b.destination) or { true }
	return !sources_meet || !destinations_meet
}

fn match_is_superset(outer MatchCriteria, inner MatchCriteria) bool {
	if !is_exact(outer) {
		return false
	}
	if outer.ip_version != .any && outer.ip_version != inner.ip_version {
		return false
	}
	if outer.protocol != .all && outer.protocol != inner.protocol {
		return false
	}
	if !ports_is_superset(outer.dst_ports, inner.dst_ports) {
		return false
	}
	if !ports_is_superset(outer.src_ports, inner.src_ports) {
		return false
	}
	if !iface_is_superset(outer.in_iface, outer.in_iface_negated, inner.in_iface, inner.in_iface_negated) {
		return false
	}
	if !iface_is_superset(outer.out_iface, outer.out_iface_negated, inner.out_iface, inner.out_iface_negated) {
		return false
	}
	if !outer.states.is_empty() {
		if inner.states.is_empty() || !outer.states.all(inner.states) {
			return false
		}
	}
	if outer.icmp_types.len > 0 {
		if inner.icmp_types.len == 0 || !inner.icmp_types.all(it in outer.icmp_types) {
			return false
		}
	}
	if !addr_is_superset(outer.source, inner.source) {
		return false
	}
	if !addr_is_superset(outer.destination, inner.destination) {
		return false
	}
	return true
}

fn criteria_equal(a MatchCriteria, b MatchCriteria) bool {
	if a.ip_version != b.ip_version || a.protocol != b.protocol {
		return false
	}
	if !ports_equal(a.dst_ports, b.dst_ports) {
		return false
	}
	if !ports_equal(a.src_ports, b.src_ports) {
		return false
	}
	if !addrs_equal(a.source, b.source) {
		return false
	}
	if !addrs_equal(a.destination, b.destination) {
		return false
	}
	if !opt_str_equal(a.in_iface, b.in_iface) || a.in_iface_negated != b.in_iface_negated {
		return false
	}
	if !opt_str_equal(a.out_iface, b.out_iface) || a.out_iface_negated != b.out_iface_negated {
		return false
	}
	if a.states != b.states {
		return false
	}
	if a.icmp_types != b.icmp_types {
		return false
	}
	if !opt_str_equal(a.limit_rate, b.limit_rate) {
		return false
	}
	if (a.limit_burst or { 0 }) != (b.limit_burst or { 0 }) {
		return false
	}
	return a.unsupported == b.unsupported
}

fn actions_conflict(a Action, b Action) bool {
	accept_like := [Action.accept]
	deny_like := [Action.drop, Action.reject]
	a_allows := a in accept_like
	b_allows := b in accept_like
	a_denies := a in deny_like
	b_denies := b in deny_like
	return (a_allows && b_denies) || (a_denies && b_allows)
}

fn signed_superset(r Relation, outer_negated bool, inner_negated bool) bool {
	return match true {
		outer_negated && inner_negated { r.contained }
		outer_negated { !r.touches }
		inner_negated { r.exhausts }
		else { r.contains }
	}
}

fn signed_overlap(r Relation, a_negated bool, b_negated bool) bool {
	return match true {
		a_negated && b_negated { !r.exhausts }
		a_negated { !r.contains }
		b_negated { !r.contained }
		else { r.touches }
	}
}

fn addr_relation(a NetworkAddr, b NetworkAddr) ?Relation {
	identical := a.address == b.address && a.cidr == b.cidr
	if !identical && (a.is_v6() || b.is_v6()) {
		return none
	}
	contains := identical || models.cidr_contains(a, b)
	contained := identical || models.cidr_contains(b, a)
	return Relation{
		contains:  contains
		contained: contained
		touches:   contains || contained
		exhausts:  a.cidr == 0 || b.cidr == 0
	}
}

fn addrs_meet(a ?NetworkAddr, b ?NetworkAddr) ?bool {
	a_val := a or { return true }
	b_val := b or { return true }
	if a_val.is_v6() != b_val.is_v6() {
		return false
	}
	relation := addr_relation(a_val, b_val) or { return none }
	return signed_overlap(relation, a_val.negated, b_val.negated)
}

fn addrs_overlap(a ?NetworkAddr, b ?NetworkAddr) bool {
	return addrs_meet(a, b) or { false }
}

fn addr_is_superset(outer ?NetworkAddr, inner ?NetworkAddr) bool {
	ov := outer or { return true }
	iv := inner or { return false }
	relation := addr_relation(ov, iv) or { return false }
	return signed_superset(relation, ov.negated, iv.negated)
}

fn addrs_equal(a ?NetworkAddr, b ?NetworkAddr) bool {
	if av := a {
		if bv := b {
			return av.address == bv.address && av.cidr == bv.cidr && av.negated == bv.negated
		}
		return false
	}
	if _ := b {
		return false
	}
	return true
}

fn port_relation(a []PortSpec, b []PortSpec) Relation {
	mut touches := false
	for pa in a {
		for pb in b {
			if pa.start <= pb.effective_end() && pb.start <= pa.effective_end() {
				touches = true
			}
		}
	}
	return Relation{
		contains:  touches && port_ranges_cover(a, b)
		contained: touches && port_ranges_cover(b, a)
		touches:   touches
		exhausts:  (a[0].negated || b[0].negated)
			&& port_ranges_cover(arrays.append(a, b), every_port)
	}
}

fn port_ranges_cover(outer []PortSpec, inner []PortSpec) bool {
	for range in inner {
		mut port := range.start
		for port <= range.effective_end() {
			covering := range_with_port(outer, port) or { return false }
			port = covering.effective_end() + 1
		}
	}
	return true
}

fn range_with_port(ranges []PortSpec, port int) ?PortSpec {
	for range in ranges {
		if models.port_range_contains(range, PortSpec{ start: port }) {
			return range
		}
	}
	return none
}

fn covers_port(ports []PortSpec, port int) bool {
	return ports_is_superset(ports, [PortSpec{ start: port }])
}

fn ports_overlap(a []PortSpec, b []PortSpec) bool {
	if a.len == 0 || b.len == 0 {
		return true
	}
	return signed_overlap(port_relation(a, b), a[0].negated, b[0].negated)
}

fn ports_is_superset(outer []PortSpec, inner []PortSpec) bool {
	if outer.len == 0 {
		return true
	}
	ports := if inner.len == 0 { every_port } else { inner }
	return signed_superset(port_relation(outer, ports), outer[0].negated, ports[0].negated)
}

fn ports_equal(a []PortSpec, b []PortSpec) bool {
	if a.len != b.len {
		return false
	}
	for i, pa in a {
		if pa.start != b[i].start || pa.effective_end() != b[i].effective_end()
			|| pa.negated != b[i].negated {
			return false
		}
	}
	return true
}

fn iface_relation(a string, b string) Relation {
	contains := iface_covers(a, b)
	contained := iface_covers(b, a)
	return Relation{
		contains:  contains
		contained: contained
		touches:   contains || contained
	}
}

fn iface_covers(pattern string, name string) bool {
	return if pattern.ends_with('+') {
		name.starts_with(pattern[..pattern.len - 1])
	} else {
		pattern == name
	}
}

fn iface_overlaps(a ?string, a_negated bool, b ?string, b_negated bool) bool {
	a_val := a or { return true }
	b_val := b or { return true }
	return signed_overlap(iface_relation(a_val, b_val), a_negated, b_negated)
}

fn iface_is_superset(outer ?string, outer_negated bool, inner ?string, inner_negated bool) bool {
	ov := outer or { return true }
	iv := inner or { return false }
	return signed_superset(iface_relation(ov, iv), outer_negated, inner_negated)
}

fn opt_str_equal(a ?string, b ?string) bool {
	if av := a {
		if bv := b {
			return av == bv
		}
		return false
	}
	if _ := b {
		return false
	}
	return true
}
