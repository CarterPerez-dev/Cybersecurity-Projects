#!/usr/bin/env bash
# ©AngelaMos | 2026
# test_engine.sh
#
# Tests for the scoring engine
#
# Verifies compute_scores produces correct results across six
# scenarios: overall score is non-zero when checks produce mixed
# results from fixtures, per-section scores are populated for Initial
# Setup and Network Configuration, all-pass checks yield exactly
# 100.0 overall, one pass plus one fail yields exactly 50.0, unscored
# controls are counted but change no score, and reset_results clears
# all counters and result arrays to zero.
#
# Connects to:
#   lib/engine.sh       - compute_scores, SCORE_OVERALL, SCORE_BY_SECTION
#   lib/registry.sh     - reset_results, TOTAL_PASS/FAIL, RESULT_ORDER
#   tests/test_helpers.sh - setup_test, assert_equals,
#                            TEST_TOTAL/PASS/FAIL counters

test_engine_compute_scores_pass_fixtures() {
    CURRENT_TEST="test_engine_compute_scores_pass_fixtures"
    setup_test "${PROJECT_DIR}/testdata/fixtures"

    check_1_1_1
    check_1_2_1
    check_1_5_1
    check_3_1_1
    check_3_2_5
    check_6_2_1
    check_6_2_4

    compute_scores

    ((TEST_TOTAL++)) || true
    if [[ "$SCORE_OVERALL" != "0.0" && "$SCORE_OVERALL" != "N/A" ]]; then
        ((TEST_PASS++)) || true
    else
        ((TEST_FAIL++)) || true
        echo "  FAIL: ${CURRENT_TEST} — SCORE_OVERALL should be > 0, got ${SCORE_OVERALL}" >&2
    fi
}

test_engine_section_scores_populated() {
    CURRENT_TEST="test_engine_section_scores_populated"
    setup_test "${PROJECT_DIR}/testdata/fixtures"

    check_1_1_1
    check_1_2_1
    check_3_1_1
    check_6_2_1

    compute_scores

    local initial_score="${SCORE_BY_SECTION[$SECTION_INITIAL_SETUP]:-}"
    ((TEST_TOTAL++)) || true
    if [[ -n "$initial_score" && "$initial_score" != "N/A" ]]; then
        ((TEST_PASS++)) || true
    else
        ((TEST_FAIL++)) || true
        echo "  FAIL: ${CURRENT_TEST} — Initial Setup section score empty or N/A: '${initial_score}'" >&2
    fi

    local network_score="${SCORE_BY_SECTION[$SECTION_NETWORK]:-}"
    ((TEST_TOTAL++)) || true
    if [[ -n "$network_score" && "$network_score" != "N/A" ]]; then
        ((TEST_PASS++)) || true
    else
        ((TEST_FAIL++)) || true
        echo "  FAIL: ${CURRENT_TEST} — Network section score empty or N/A: '${network_score}'" >&2
    fi
}

test_engine_all_pass_is_100() {
    CURRENT_TEST="test_engine_all_pass_is_100"
    setup_test "${PROJECT_DIR}/testdata/fixtures"

    check_1_1_1
    check_1_2_1
    check_3_1_1

    compute_scores

    ((TEST_TOTAL++)) || true
    if [[ "$SCORE_OVERALL" == "100.0" ]]; then
        ((TEST_PASS++)) || true
    else
        ((TEST_FAIL++)) || true
        echo "  FAIL: ${CURRENT_TEST} — Expected 100.0 overall, got ${SCORE_OVERALL}" >&2
    fi
}

test_engine_mixed_results() {
    CURRENT_TEST="test_engine_mixed_results"
    setup_test "${PROJECT_DIR}/testdata/fixtures"

    check_1_1_1

    SYSROOT="${PROJECT_DIR}/testdata/fixtures_fail"
    check_3_1_1

    compute_scores

    ((TEST_TOTAL++)) || true
    if [[ "$SCORE_OVERALL" == "50.0" ]]; then
        ((TEST_PASS++)) || true
    else
        ((TEST_FAIL++)) || true
        echo "  FAIL: ${CURRENT_TEST} — Expected 50.0 for 1 pass + 1 fail, got ${SCORE_OVERALL}" >&2
    fi
}

test_engine_unscored_controls_change_no_score() {
    CURRENT_TEST="test_engine_unscored_controls_change_no_score"
    setup_test "${PROJECT_DIR}/testdata/fixtures"

    check_1_1_1
    check_1_3_1

    compute_scores

    assert_equals "overall score" "100.0" "$SCORE_OVERALL"
    assert_equals "section score" "100.0" "${SCORE_BY_SECTION[$SECTION_INITIAL_SETUP]}"
    assert_equals "Level 1 score" "100.0" "$SCORE_LEVEL1"
    assert_equals "failed controls" "1" "$TOTAL_FAIL"
    assert_equals "failed controls in the section" "1" "${SECTION_FAIL[$SECTION_INITIAL_SETUP]}"

    reset_results
    record_result "3.1.1" "$STATUS_FAIL" "forwarding is on"
    record_result "4.2.4" "$STATUS_PASS" "logging is configured"

    compute_scores

    assert_equals "overall score with an unscored pass" "0.0" "$SCORE_OVERALL"
    assert_equals "score of a section without scored results" "N/A" \
        "${SCORE_BY_SECTION[$SECTION_LOGGING]}"
}

test_engine_reset_clears_state() {
    CURRENT_TEST="test_engine_reset_clears_state"
    setup_test "${PROJECT_DIR}/testdata/fixtures"

    check_1_1_1
    check_3_1_1

    reset_results

    ((TEST_TOTAL++)) || true
    if [[ "$TOTAL_PASS" -eq 0 && "$TOTAL_FAIL" -eq 0 && "${#RESULT_ORDER[@]}" -eq 0 ]]; then
        ((TEST_PASS++)) || true
    else
        ((TEST_FAIL++)) || true
        echo "  FAIL: ${CURRENT_TEST} — reset_results did not clear state" >&2
    fi
}
