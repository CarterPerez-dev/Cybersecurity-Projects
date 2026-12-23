#!/usr/bin/env bash
# ©AngelaMos | 2026
# test_registry.sh
#
# Tests for the control definitions
#
# Verifies that every registered control has a check function and either
# the number of the matching CIS recommendation or an explicit "none",
# and that the control counts in the README, DEMO.md, and learn/, with
# the number of controls without a match, are the ones that the registry
# and the check files really hold.
#
# Connects to:
#   controls/registry_data.sh - definitions under test, CTRL_CIS_ID
#   lib/registry.sh           - REGISTERED_IDS, CTRL_CHECK_FN,
#                                get_controls_for_section
#   README.md, DEMO.md, learn/ - documented counts
#   tests/test_helpers.sh     - assert_equals, assert_contains

test_every_control_has_a_check_function() {
    CURRENT_TEST="test_every_control_has_a_check_function"
    local id
    local missing=""
    for id in "${REGISTERED_IDS[@]}"; do
        declare -F "${CTRL_CHECK_FN[$id]}" > /dev/null || missing+=" ${id}"
    done
    assert_equals "controls without a check" "" "$missing"
}

test_every_control_has_a_cis_number_or_none() {
    CURRENT_TEST="test_every_control_has_a_cis_number_or_none"
    local id
    local missing=""
    for id in "${REGISTERED_IDS[@]}"; do
        [[ "${CTRL_CIS_ID[$id]:-}" =~ ^(none|[1-7](\.[1-9][0-9]?){2,4})$ ]] || missing+=" ${id}"
    done
    assert_equals "controls without a CIS number" "" "$missing"
    assert_equals "entries in CTRL_CIS_ID" "${#REGISTERED_IDS[@]}" "${#CTRL_CIS_ID[@]}"
}

test_cis_numbers_are_shared_only_by_the_three_chain_policies() {
    CURRENT_TEST="test_cis_numbers_are_shared_only_by_the_three_chain_policies"
    local id
    local shared=""
    for id in "${REGISTERED_IDS[@]}"; do
        [[ "${CTRL_CIS_ID[$id]}" != "4.4.2.1" ]] || shared+=" ${id}"
    done
    assert_equals "controls for one firewall recommendation" " 3.3.2 3.3.3 3.3.4" "$shared"
    assert_equals "numbers used more than once" "4.4.2.1" \
        "$(printf '%s\n' "${CTRL_CIS_ID[@]}" | grep -vx "none" | sort | uniq -d)"
}

test_x11_forwarding_does_not_stand_for_disable_forwarding() {
    CURRENT_TEST="test_x11_forwarding_does_not_stand_for_disable_forwarding"
    # CIS 5.1.8 asks for DisableForwarding. X11Forwarding no, which 5.2.5
    # checks, leaves TCP and agent forwarding on.
    assert_equals "controls mapped to CIS 5.1.8" "0" \
        "$(printf '%s\n' "${CTRL_CIS_ID[@]}" | grep -cx "5\.1\.8" || true)"
}

test_documented_counts_match_the_registry() {
    CURRENT_TEST="test_documented_counts_match_the_registry"
    local total="${#REGISTERED_IDS[@]}"
    local number=0
    local readme section
    readme=$(< "${PROJECT_DIR}/README.md")

    for section in "${SECTION_ORDER[@]}"; do
        ((++number))
        assert_contains "README" \
            "| ${number} | ${section} | $(get_controls_for_section "$section" | wc -l) |" "$readme"
    done
    assert_contains "README" "| | **Total** | **${total}** |" "$readme"
    assert_equals "every count of controls in the documentation" "$total" \
        "$(grep -ohE '\b[0-9]{3} (([[:alpha:]]+ ){0,3}controls?|`?register_control)\b' \
            "${PROJECT_DIR}"/{README,DEMO}.md "${PROJECT_DIR}"/learn/*.md | cut -d' ' -f1 | sort -u)"
}

test_documented_number_of_unmapped_controls_matches_the_registry() {
    CURRENT_TEST="test_documented_number_of_unmapped_controls_matches_the_registry"
    local words=(zero one two three four five six seven eight nine ten)
    local unmapped
    unmapped="${words[$(printf '%s\n' "${CTRL_CIS_ID[@]}" | grep -cx "none")]}"

    assert_equals "README lines that say ${unmapped}" "1" \
        "$(grep -c "${unmapped^} controls have no counterpart in that benchmark" \
            "${PROJECT_DIR}/README.md" || true)"
    assert_equals "learn/01 lines that say ${unmapped}" "1" \
        "$(grep -c "All but ${unmapped} of them match a recommendation" \
            "${PROJECT_DIR}/learn/01-CONCEPTS.md" || true)"
}

test_documented_checks_per_file_match_the_source() {
    CURRENT_TEST="test_documented_checks_per_file_match_the_source"
    local file
    for file in "${PROJECT_DIR}"/src/checks/0[1-9]_*.sh; do
        assert_equals "checks in ${file##*/}" "$(grep -cE '^check_[0-9_]+\(\)' "$file")" \
            "$(sed -nE "s/.* ${file##*/} +# ([0-9]+) checks .*/\1/p" "${PROJECT_DIR}/learn/03-IMPLEMENTATION.md")"
    done
}
