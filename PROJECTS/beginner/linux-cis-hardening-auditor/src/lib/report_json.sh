#!/usr/bin/env bash
# ©AngelaMos | 2026
# report_json.sh
#
# JSON report emitter for machine-readable audit output
#
# Serializes complete audit results into a structured JSON document
# via emit_json_report. Output includes version, CIS benchmark ID,
# ISO 8601 timestamp, hostname, OS detection, a summary block with
# totals and overall/level scores, a sections array with per-section
# pass/fail/warn/skip counts and scores, and a controls array with
# each control's ID, CIS number, section, title, rationale, level,
# scored flag, status, evidence, and remediation. Provides json_escape
# for safe string encoding, whatever bytes a scanned file contains, and
# null for N/A scores and for controls without a CIS number.
#
# Connects to:
#   lib/constants.sh - VERSION, CIS_BENCHMARK, SECTION_ORDER
#   lib/utils.sh     - is_utf8
#   lib/registry.sh  - RESULT_ORDER, RESULT_STATUS, RESULT_EVIDENCE,
#                       CTRL_CIS_ID, CTRL_TITLE, CTRL_SECTION,
#                       CTRL_DESCRIPTION, CTRL_LEVEL, CTRL_SCORED
#   lib/engine.sh    - SCORE_OVERALL, SCORE_LEVEL1, SCORE_LEVEL2,
#                       SCORE_BY_SECTION, SECTION_PASS/FAIL/WARN/SKIP
#   lib/baseline.sh  - save_baseline calls emit_json_report

json_escape() {
    local LC_ALL=C
    local s="$1"
    local code character

    is_utf8 "$s" || s="${s//[^[:ascii:]]/$'\xef\xbf\xbd'}"

    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    s="${s//$'\t'/\\t}"
    s="${s//$'\r'/\\r}"

    if [[ "$s" == *[[:cntrl:]]* ]]; then
        for code in {1..31}; do
            printf -v code '%02x' "$code"
            printf -v character '%b' "\\x${code}"
            s="${s//"$character"/\\u00${code}}"
        done
    fi

    printf '%s' "$s"
}

_json_score() {
    local val="$1"
    if [[ "$val" == "N/A" ]]; then
        printf 'null'
    else
        printf '%s' "$val"
    fi
}

_json_bool() {
    local val="$1"
    if [[ "$val" == "yes" ]]; then
        printf 'true'
    else
        printf 'false'
    fi
}

_json_cis_id() {
    local cis_id="${CTRL_CIS_ID[$1]:-none}"
    if [[ "$cis_id" == "none" ]]; then
        printf 'null'
    else
        printf '"%s"' "$cis_id"
    fi
}

emit_json_report() {
    local timestamp
    timestamp=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    local hn
    hn=$(uname -n 2>/dev/null || echo "unknown")
    local total=$((TOTAL_PASS + TOTAL_FAIL + TOTAL_WARN + TOTAL_SKIP))

    printf '{\n'
    printf '  "version": "%s",\n' "$(json_escape "$VERSION")"
    printf '  "cis_benchmark": "%s",\n' "$(json_escape "$CIS_BENCHMARK")"
    printf '  "timestamp": "%s",\n' "$timestamp"
    printf '  "hostname": "%s",\n' "$(json_escape "$hn")"
    printf '  "os_id": "%s",\n' "$(json_escape "$DETECTED_ID")"
    printf '  "os_version": "%s",\n' "$(json_escape "$DETECTED_VERSION")"

    printf '  "summary": {\n'
    printf '    "total": %d,\n' "$total"
    printf '    "pass": %d,\n' "$TOTAL_PASS"
    printf '    "fail": %d,\n' "$TOTAL_FAIL"
    printf '    "warn": %d,\n' "$TOTAL_WARN"
    printf '    "skip": %d,\n' "$TOTAL_SKIP"
    printf '    "score_percent": %s,\n' "$(_json_score "$SCORE_OVERALL")"
    printf '    "level1_score": %s,\n' "$(_json_score "$SCORE_LEVEL1")"
    printf '    "level2_score": %s\n' "$(_json_score "$SCORE_LEVEL2")"
    printf '  },\n'

    printf '  "sections": [\n'
    local sec_count=0
    local sec_total="${#SECTION_ORDER[@]}"
    for section in "${SECTION_ORDER[@]}"; do
        ((sec_count++)) || true
        local p="${SECTION_PASS[$section]:-0}"
        local f="${SECTION_FAIL[$section]:-0}"
        local w="${SECTION_WARN[$section]:-0}"
        local s="${SECTION_SKIP[$section]:-0}"
        local score="${SCORE_BY_SECTION[$section]:-N/A}"

        printf '    {\n'
        printf '      "name": "%s",\n' "$(json_escape "$section")"
        printf '      "pass": %d,\n' "$p"
        printf '      "fail": %d,\n' "$f"
        printf '      "warn": %d,\n' "$w"
        printf '      "skip": %d,\n' "$s"
        printf '      "score_percent": %s\n' "$(_json_score "$score")"
        printf '    }'

        if (( sec_count < sec_total )); then
            printf ','
        fi
        printf '\n'
    done
    printf '  ],\n'

    printf '  "controls": [\n'
    local ctrl_count=0
    local ctrl_total="${#RESULT_ORDER[@]}"
    for id in "${RESULT_ORDER[@]}"; do
        ((ctrl_count++)) || true
        local status="${RESULT_STATUS[$id]}"
        local evidence="${RESULT_EVIDENCE[$id]:-}"
        local title="${CTRL_TITLE[$id]}"
        # shellcheck disable=SC2153 # CTRL_SECTION is a populated global associative array
        local ctrl_section="${CTRL_SECTION[$id]}"
        local level="${CTRL_LEVEL[$id]}"
        local scored="${CTRL_SCORED[$id]}"
        local description="${CTRL_DESCRIPTION[$id]}"
        local remediation="${CTRL_REMEDIATION[$id]:-}"

        printf '    {\n'
        printf '      "id": "%s",\n' "$(json_escape "$id")"
        printf '      "cis_id": %s,\n' "$(_json_cis_id "$id")"
        printf '      "section": "%s",\n' "$(json_escape "$ctrl_section")"
        printf '      "title": "%s",\n' "$(json_escape "$title")"
        printf '      "description": "%s",\n' "$(json_escape "$description")"
        printf '      "level": %d,\n' "$level"
        printf '      "scored": %s,\n' "$(_json_bool "$scored")"
        printf '      "status": "%s",\n' "$(json_escape "$status")"
        printf '      "evidence": "%s",\n' "$(json_escape "$evidence")"
        printf '      "remediation": "%s"\n' "$(json_escape "$remediation")"
        printf '    }'

        if (( ctrl_count < ctrl_total )); then
            printf ','
        fi
        printf '\n'
    done
    printf '  ]\n'

    printf '}\n'
}
