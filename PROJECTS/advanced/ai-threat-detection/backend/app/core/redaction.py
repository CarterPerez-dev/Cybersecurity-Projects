"""
©AngelaMos | 2026
redaction.py

Masks credentials in query strings

Clients put access tokens, API keys, OAuth codes, and even
passwords in URLs. redact_query keeps every parameter name but
replaces the values of credential parameters, so that a log
line or a stored event shows what was requested without
keeping a secret. Names ending in a word such as token, pass,
or sessid are masked, with or without a number or brackets
behind it. key and code are ambiguous. They are masked when
they are the whole name or say what they open, as in auth_key
and reset_code, and not in sort_key and country_code.
redact_url does the same for a Referer, which is the address
of another page

Both cut what they are given, by default to what one log line
may hold. A stored event has room for all the text the rules
inspect, because padding must not push a payload out of it

Connects to:
  core/alerts/dispatcher  - logged events and live alerts
  services/threat_service - stored events
  cli/main                - printed settings
"""

import re
from urllib.parse import unquote_plus


MASK = "***"
MAX_LOGGED_CHARS = 2048

_WHAT_IT_OPENS = (
    r"(?:api|access|auth(?:entication|orization)?|private|secret|session|security|"
    r"login|otp|totp|mfa|2fa|sms|one[_-]?time|reset|recovery|verif(?:y|ication)|"
    r"confirm(?:ation)?|activation|subscription|invit(?:e|ation))"
)

_CREDENTIAL_NAME = re.compile(
    r".*(?:passw.*|(?:pass|passphrase|passcode|pwd?|tokens?|secret|jwt|signature|"
    r"credentials?|verifier|samlresponse|session(?:[_-]?id)?|sess[_-]?id|" +
    _WHAT_IT_OPENS + r"[_-]?(?:key|code))[\d\[\]]*)|"
    r"key|code|sess|sid|sig|auth|authorization|bearer|otp|totp|pin",
    re.IGNORECASE,
)


def redact_query(query: str, limit: int = MAX_LOGGED_CHARS) -> str:
    """
    The first characters of a query string with credential values masked
    """
    return "&".join(_redact_pair(pair) for pair in query[: limit].split("&"))


def redact_url(url: str, limit: int = MAX_LOGGED_CHARS) -> str:
    """
    The first characters of a URL with credential values masked
    """
    address, separator, query = url[: limit].partition("?")
    return address + separator + redact_query(query, limit)


def _redact_pair(pair: str) -> str:
    """
    One name=value pair with its value masked if the name calls for it
    """
    name, separator, _ = pair.partition("=")
    if separator and _CREDENTIAL_NAME.fullmatch(unquote_plus(name)):
        return f"{name}={MASK}"
    return pair
