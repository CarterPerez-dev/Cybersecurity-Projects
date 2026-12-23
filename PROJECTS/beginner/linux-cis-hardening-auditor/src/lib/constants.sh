#!/usr/bin/env bash
# ©AngelaMos | 2026
# constants.sh
#
# Global constants and configuration values
#
# Defines the tool version string, the CIS benchmark that the numbers in
# CTRL_CIS_ID belong to, process exit codes, ANSI terminal color
# escape sequences, audit status labels (PASS/FAIL/WARN/SKIP), the
# default SYSROOT path for live vs test-mode filesystem access, the byte
# pattern that matches the control characters U+0080 to U+009F in UTF-8,
# the directory where systemd links the services it starts at boot, the
# sshd_config path with the Include depth sshd allows and the audited
# keywords it does not accept in a Match block, the file mode rsyslog
# uses when none is set, and the six section names with their display
# ordering.
#
# Connects to:
#   cisaudit.sh  - sourced first, values used by all modules
#   lib/utils.sh - ANSI colors used in logging functions,
#                   UTF8_C1_CONTROLS, ENABLED_SERVICES_DIR
#   lib/engine.sh - SECTION_ORDER drives per-section score iteration
#   controls/registry_data.sh - CTRL_CIS_ID refers to CIS_BENCHMARK
#   checks/00_shared.sh - ENABLED_SERVICES_DIR
#   checks/04_logging.sh - RSYSLOG_DEFAULT_FILE_MODE
#   checks/05_access.sh - SSHD_* constants for reading sshd_config

declare -gr VERSION="1.0.0"
declare -gr CIS_BENCHMARK="CIS Debian Linux 12 Benchmark v1.1.0"

declare -gr EXIT_OK=0
declare -gr EXIT_FAIL=1
declare -gr EXIT_USAGE=2

declare -gr RED='\033[0;31m'
declare -gr GREEN='\033[0;32m'
declare -gr YELLOW='\033[1;33m'
declare -gr CYAN='\033[0;36m'
declare -gr BLUE='\033[0;34m'
declare -gr MAGENTA='\033[0;35m'
declare -gr BOLD='\033[1m'
declare -gr DIM='\033[2m'
declare -gr RESET='\033[0m'

declare -gr STATUS_PASS="PASS"
declare -gr STATUS_FAIL="FAIL"
declare -gr STATUS_WARN="WARN"
declare -gr STATUS_SKIP="SKIP"

declare -g SYSROOT="/"

declare -gr EVIDENCE_LIST_LIMIT=8
declare -gr UTF8_C1_CONTROLS=$'\xc2[\x80-\x9f]'

declare -gr ENABLED_SERVICES_DIR="/etc/systemd/system/multi-user.target.wants"

declare -gr SSHD_CONFIG="/etc/ssh/sshd_config"
declare -gr SSHD_INCLUDE_DEPTH=16
declare -gr SSHD_GLOBAL_KEYWORDS=" ciphers kexalgorithms logingracetime macs permituserenvironment "

declare -gr RSYSLOG_DEFAULT_FILE_MODE="0644"

declare -gr SECTION_INITIAL_SETUP="Initial Setup"
declare -gr SECTION_SERVICES="Services"
declare -gr SECTION_NETWORK="Network Configuration"
declare -gr SECTION_LOGGING="Logging and Auditing"
declare -gr SECTION_ACCESS="Access, Authentication and Authorization"
declare -gr SECTION_MAINTENANCE="System Maintenance"

declare -ga SECTION_ORDER=(
    "$SECTION_INITIAL_SETUP"
    "$SECTION_SERVICES"
    "$SECTION_NETWORK"
    "$SECTION_LOGGING"
    "$SECTION_ACCESS"
    "$SECTION_MAINTENANCE"
)
