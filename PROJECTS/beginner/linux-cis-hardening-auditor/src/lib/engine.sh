#!/usr/bin/env bash
# ©AngelaMos | 2026
# engine.sh
#
# Score computation engine for CIS audit results
#
# Iterates recorded check results to tally per-section pass/fail/warn/skip
# counts, then computes percentage scores at three levels: per-section
# (SCORE_BY_SECTION), per-CIS-level (SCORE_LEVEL1, SCORE_LEVEL2), and
# overall (SCORE_OVERALL). Scores are calculated as pass/(pass+fail)*100
# over the scored controls, ignoring warn and skip results. Unscored
# controls appear in the counts only. Sections with zero scored results
# receive "N/A" instead of a numeric score.
#
# Connects to:
#   lib/constants.sh  - SECTION_ORDER, STATUS_PASS/FAIL/WARN/SKIP
#   lib/registry.sh   - REGISTERED_IDS, RESULT_ORDER, RESULT_STATUS,
#                        CTRL_SECTION, CTRL_SCORED,
#                        get_controls_for_section, get_controls_for_level

declare -gA SCORE_BY_SECTION
declare -gA SECTION_PASS
declare -gA SECTION_FAIL
declare -gA SECTION_WARN
declare -gA SECTION_SKIP
declare -g SCORE_OVERALL=0
declare -g SCORE_LEVEL1=0
declare -g SCORE_LEVEL2=0

compute_scores() {
    local section
    for section in "${SECTION_ORDER[@]}"; do
        SECTION_PASS["$section"]=0
        SECTION_FAIL["$section"]=0
        SECTION_WARN["$section"]=0
        SECTION_SKIP["$section"]=0
    done

    local id
    for id in "${RESULT_ORDER[@]}"; do
        section="${CTRL_SECTION[$id]}"
        case "${RESULT_STATUS[$id]}" in
            "$STATUS_PASS") ((SECTION_PASS["$section"]++)) || true ;;
            "$STATUS_FAIL") ((SECTION_FAIL["$section"]++)) || true ;;
            "$STATUS_WARN") ((SECTION_WARN["$section"]++)) || true ;;
            "$STATUS_SKIP") ((SECTION_SKIP["$section"]++)) || true ;;
        esac
    done

    for section in "${SECTION_ORDER[@]}"; do
        SCORE_BY_SECTION["$section"]=$(get_controls_for_section "$section" | _score)
    done

    SCORE_LEVEL1=$(get_controls_for_level 1 | _score)
    SCORE_LEVEL2=$(get_controls_for_level 2 | _score)

    SCORE_OVERALL=$(printf '%s\n' "${REGISTERED_IDS[@]}" | _score)
    if [[ "$SCORE_OVERALL" == "N/A" ]]; then
        SCORE_OVERALL="0.0"
    fi
}

_score() {
    local pass=0
    local fail=0
    local id

    while read -r id; do
        [[ "${CTRL_SCORED[$id]}" == "yes" ]] || continue
        case "${RESULT_STATUS[$id]:-}" in
            "$STATUS_PASS") ((pass++)) || true ;;
            "$STATUS_FAIL") ((fail++)) || true ;;
        esac
    done

    if (( pass + fail > 0 )); then
        awk "BEGIN { printf \"%.1f\", $pass / ($pass + $fail) * 100 }"
    else
        echo "N/A"
    fi
}

get_section_total() {
    local section="$1"
    local p="${SECTION_PASS[$section]:-0}"
    local f="${SECTION_FAIL[$section]:-0}"
    local w="${SECTION_WARN[$section]:-0}"
    local s="${SECTION_SKIP[$section]:-0}"
    echo $((p + f + w + s))
}
