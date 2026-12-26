"""
©AngelaMos | 2026
extractor.py

Stateless per-request feature extraction producing 23
features from a parsed log entry

extract_request_features computes: http_method, path_depth,
path_entropy (Shannon), path_length, query_string_length,
query_param_count, has_encoded_chars, has_double_encoding,
status_code, status_class (Nxx), response_size, hour_of_
day, day_of_week, is_weekend, ua_length, ua_entropy,
is_known_bot, is_known_scanner, has_attack_pattern,
special_char_ratio, file_extension, country_code, and
is_private_ip. has_attack_pattern is set when any pattern
rule matches, by the same matcher the rule engine uses, and
bot/scanner detection uses the signature sets

Connects to:
  core/features/
    matcher          - matching_rules, request_uri
  core/features/
    patterns         - DOUBLE_ENCODED, ENCODED_CHARS
  core/features/
    signatures       - BOT_USER_AGENTS, is_known_scanner
  core/ingestion/
    parsers          - ParsedLogEntry input
  core/ingestion/
    pipeline         - called in feature_worker stage
"""

import ipaddress
import math
from collections import Counter
from posixpath import splitext

from app.core.features.matcher import matching_rules, request_uri
from app.core.features.patterns import DOUBLE_ENCODED, ENCODED_CHARS
from app.core.features.signatures import BOT_USER_AGENTS, is_known_scanner
from app.core.ingestion.parsers import ParsedLogEntry


def _shannon_entropy(s: str) -> float:
    """
    Compute Shannon entropy of a string.
    """
    if not s:
        return 0.0
    length = len(s)
    counts = Counter(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_private_ip(ip_str: str) -> bool:
    """
    Check whether an IP address is in a private or loopback range.
    """
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False


def extract_request_features(
    entry: ParsedLogEntry,
    country_code: str = "",
) -> dict[str,
          int | float | bool | str]:
    """
    Extract 23 stateless per-request features from a parsed log entry.
    """
    uri = request_uri(entry)
    ua_lower = entry.user_agent.lower()
    non_alnum = sum(1 for c in entry.path if not c.isalnum())
    path_len = len(entry.path)

    _, ext = splitext(entry.path)

    return {
        "http_method":
        entry.method,
        "path_depth":
        len([s for s in entry.path.split("/") if s]),
        "path_entropy":
        _shannon_entropy(entry.path),
        "path_length":
        path_len,
        "query_string_length":
        len(entry.query_string),
        "query_param_count":
        (len(entry.query_string.split("&")) if entry.query_string else 0),
        "has_encoded_chars":
        bool(ENCODED_CHARS.search(uri)),
        "has_double_encoding":
        bool(DOUBLE_ENCODED.search(uri)),
        "status_code":
        entry.status_code,
        "status_class":
        f"{entry.status_code // 100}xx",
        "response_size":
        entry.response_size,
        "hour_of_day":
        entry.timestamp.hour,
        "day_of_week":
        entry.timestamp.weekday(),
        "is_weekend":
        entry.timestamp.weekday() >= 5,
        "ua_length":
        len(entry.user_agent),
        "ua_entropy":
        _shannon_entropy(entry.user_agent),
        "is_known_bot":
        any(sig in ua_lower for sig in BOT_USER_AGENTS),
        "is_known_scanner":
        is_known_scanner(entry.user_agent),
        "has_attack_pattern":
        bool(matching_rules(entry)),
        "special_char_ratio":
        non_alnum / path_len if path_len else 0.0,
        "file_extension":
        ext,
        "country_code":
        country_code,
        "is_private_ip":
        _is_private_ip(entry.ip),
    }
