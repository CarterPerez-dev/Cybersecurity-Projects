"""
©AngelaMos | 2026
patterns.py

Attack pattern rules covering 10 web attack categories, plus encoding anomaly patterns

PATTERN_RULES holds one PatternRule per category: a name, a case-insensitive
regex, a score, and which text it is matched against. LOG4SHELL covers
${jndi:...} lookups and nested ${${...}} obfuscation, and also inspects the
logged headers. COMMAND_INJECTION covers a separator followed by a shell
command with a shell-like argument, which is an option, a path, or the name of
a file or a host. "cats; cat food" is ordinary text. A name that is no word,
such as wget, counts with any argument, and whoami, ls, and a few others count
without one. id, pwd, and env take none and are ordinary field names too, so
behind a single pipe they only count after an empty value or an address. Inside
$() and backticks the command alone is enough. Text also quotes names in
backticks, so a command alone in them does not count if a word follows.
SQL_INJECTION needs a quote, a stacked statement, or an SQL construct such as
union select or order by N. XSS covers script tags, tags with event handlers,
script URIs, and DOM sinks. XXE_INJECTION covers entity and doctype
declarations, FILE_INCLUSION covers stream wrappers, SSRF covers cloud metadata
hosts and parameters holding an internal URL, and CRLF_INJECTION covers a line
break followed by a response header. PATH_TRAVERSAL covers ../ sequences and
sensitive file names. OPEN_REDIRECT is matched against the URI as sent, because
a properly encoded redirect_uri is part of every OAuth login

The regexes run on hostile input inside the event loop, so each one has to
finish in time proportional to the length of the text. matcher.py reduces every
whitespace run to one character, which is why \\s is never repeated here. Any
other repetition that can restart at many offsets is bounded, or excludes the
character it starts with

Connects to:
  core/features/matcher   - runs PATTERN_RULES on a request
  core/features/extractor - DOUBLE_ENCODED, ENCODED_CHARS
  core/detection/rules    - DOUBLE_ENCODED
"""

import re
from typing import NamedTuple


ENCODED_CHARS = re.compile(r"%[0-9a-fA-F]{2}")
DOUBLE_ENCODED = re.compile(r"%25[0-9a-fA-F]{2}")

_SQL_COMPARISON = r"(?:=|<|>|!=|like\b|in\b|is\b|between\b|rlike\b|regexp\b)"

_SQL_FUNCTION = (
    r"(?:ascii|benchmark|char|concat|count|database|exists|extractvalue|hex|"
    r"if|length|load_file|mid|ord|sleep|substr|substring|unhex|updatexml|"
    r"user|version)\("
)

_SQLI = (
    r"(?:\bunion\b[\s(]{1,8}(?:(?:all|distinct)\b[\s(]{1,8})?select\b|"
    r"['\"]\){0,8}\s?(?:or|and|\|\||&&)\s?\({0,8}\s?(?:"
    r"['\"]?[\w.@%-]{0,64}['\"]?\s?" + _SQL_COMPARISON +
    r"\s?\({0,8}(?:['\"(\d]|null\b|not\b|true\b|false\b)|"
    r"(?:not\s)?" + _SQL_FUNCTION + r"|"
    r"select\b)|"
    r"\b(?:or|and)\s\({0,8}(?P<operand>\w{1,32})\s?=\s?(?P=operand)\b|"
    r"\w['\"]\){0,8}(?:--|\#|/\*)|"
    r"['\"][^'\"&]{0,200}(?:--|(?<![a-z])\#)[\s-]{0,8}(?:$|&)|"
    r"\b(?:union|select|or|and|from|where|by)/\*.{0,64}?\*/|"
    r"/\*!|"
    r";\s?(?:(?:drop|alter|create|truncate)\s(?:table|database|user|view)\b|"
    r"insert\sinto\b|delete\sfrom\b|update\s\w{1,64}\sset\b|"
    r"exec(?:ute)?\s\w|select\s.{1,128}?\sfrom\s)|"
    r"\b(?:pg_)?sleep\(\s?\d|"
    r"\bbenchmark\(\s?\d{1,32}\s?,|"
    r"\bwaitfor\sdelay\b|"
    r"\b(?:extractvalue|updatexml|load_file)\s?\(|"
    r"\binto\s(?:out|dump)file\b|"
    r"\bgroup\sby\s.{1,128}?\bhaving\b|"
    r"\border\sby\s\d{1,8}\s?(?:--|\#|/\*|,|;|\)|&|$)|"
    r"\binformation_schema\b|"
    r"(?<!%[0-9a-f])\w\([^()]{0,64}\b0x[0-9a-f]{2})"
)

_XSS = (
    r"(?:<\s?(?:script|iframe)|"
    r"<\s?[a-z][^<>]*?\bon[a-z]{2,30}\s?=|"
    r"(?<![\w?&-])on(?:error|load|click|mouse\w{1,16}|focus|blur|submit|change)\s?=|"
    r"(?:java|vb)script\s?:\s?(?:[\w$.]{1,64}\s?[(=\[]|['\"`(\[{/])|"
    r"\bdocument\s?\.\s?(?:cookie|write|location)|"
    r"\bwindow\s?\.\s?(?:location|open)|"
    r"\b(?:eval|alert|prompt|confirm|expression)\(|"
    r"\bString\s?\.\s?fromCharCode)"
)

_PATH_TRAVERSAL = (
    r"(?:\.\.[/\\]|"
    r"%c0%(?:ae|af|2f|5c)|"
    r"etc/(?:passwd|shadow|hosts)|"
    r"proc/self/|"
    r"windows[/\\]system32|"
    r"boot\.ini|"
    r"web\.config|"
    r"(?:^|[/\\=])\.env(?:\.\w{1,32})?(?:[/?&]|$)|"
    r"\.git/config|"
    r"wp-config\.php)"
)

_SHELL_SEPARATOR = r"(?:;|\|\|?|&&|\n)\s?"
_COMMAND_END = r"\s?(?:$|[;|&\#\n])"
_FILE_OR_HOST = r"['\"]?[a-z_][\w/-]{0,64}\.[a-z]"

_FILE_TOOL = r"(?:cat|ls|rm|cp|mv|bash|sh|python3?|perl|ruby|php|dig)"
_SHELL_TOOL = r"(?:" + _FILE_TOOL + r"|id|env|set|ip|pwd|uname|netstat|ifconfig)"
_DISTINCT_TOOL = r"(?:curl|wget|chmod|chown|nc|ping|nslookup|busybox)"
_SUBSTITUTED_TOOL = (
    r"(?:" + _SHELL_TOOL + r"|" + _DISTINCT_TOOL + r"|whoami|who|printenv|hostname|"
    r"host|date|printf|echo|sleep|grep|awk|sed|base64|xxd|ps|df|ncat|telnet|ssh|"
    r"sudo)"
)

_COMMAND_INJECTION = (
    r"(?:" + _SHELL_SEPARATOR + r"(?:" + _SHELL_TOOL + r"\s[-/~$.*]|" + _FILE_TOOL +
    r"\s" + _FILE_OR_HOST + r"|" + _DISTINCT_TOOL + r"\s[\w'\"$-]|"
    r"(?:cat|ls|sh|bash)[$<]|(?:/usr)?/s?bin/\w|"
    r"(?:whoami|printenv|uname|ifconfig|netstat|ls|ip\sa(?:ddr)?|sleep\s\d{1,3})" +
    _COMMAND_END + r")|"
    r"(?:;|&&|\|\||\n|[=\d]\|)\s?(?:id|pwd|env)" + _COMMAND_END + r"|"
    r"\$\(\s?(?:" + _SUBSTITUTED_TOOL + r"\b|<|\(\d|[.~]{0,2}/|"
    r"[a-z][\w.-]{0,31}\s(?:-{1,2}\w|[.~]{0,2}/|" + _FILE_OR_HOST + r"))|"
    r"`\s?" + _SUBSTITUTED_TOOL + r"(?:\s[^`]{1,256}`|"
    r"\s?`(?!(?:[ +]|%20)\w|,|%2c))|"
    r"\$\{(?:IFS\b|\d|@|T\s?\(|[\w.]{1,64}\()|"
    r">\s?/(?:etc|tmp|var)/)"
)

_FILE_INCLUSION = r"(?<![\w.+-])(?:php|file|data|expect|input|zip|phar|glob)://"

_XXE_INJECTION = (
    r"(?:<!\s?(?:ENTITY|DOCTYPE)\b|"
    r"\bSYSTEM\s[\"']\s?(?:file|https?|ftp|php|data)://|"
    r"\bxmlns\s?:\s?xi\s?=|"
    r"&(?:xxe|xml|ext|file);)"
)

_INTERNAL_HOST = (
    r"(?:localhost(?![\w.-])|127\.\d|0x7f[0-9a-f]{6}|2130706433|0\.0\.0\.0|"
    r"10\.\d|192\.168\.\d|172\.(?:1[6-9]|2\d|3[01])\.\d|169\.254\.\d|\[::1\])"
)

_SSRF = (
    r"(?:169\.254\.169\.254|"
    r"metadata\.google\.internal|"
    r"169\.254\.170\.2|"
    r"100\.100\.100\.200|"
    r"[?&](?!(?:redirect|return|callback|next|continue)[\w-]{0,32}=)"
    r"[\w.\[\]-]{1,64}=\s?(?:https?:)?//" + _INTERNAL_HOST + r"|"
    r"file:///(?:etc|proc|sys)|"
    r"(?<![\w.+-])(?:dict|gopher)://)"
)

_LOG4SHELL = (
    r"\$\{\s?(?:\$\{|[:\#]|[^{}$]{1,64}:-|"
    r"(?:jndi|java|lower|upper|env|sys|date|main|ctx|docker|k8s|web|bundle|"
    r"log4j|spring|base64|script)\s?:)"
)

_CRLF_INJECTION = (
    r"\n(?:"
    r"(?:set-cookie|content-(?:type|length|disposition)|"
    r"x-(?:forwarded|xss|frame|content|injected)[\w-]{0,32})\s?:|"
    r"(?:location|refresh)\s?:\s?(?:https?:|/|\d)|"
    r"http/\d\.\d\s)"
)

_OPEN_REDIRECT = (
    r"(?:redirect|return|next|url|rurl|dest|destination|redir|redirect_uri|"
    r"return_to|checkout_url|continue|return_path)"
    r"\s?=\s?(?:https?://|//|\\\\)"
)


class PatternRule(NamedTuple):
    """
    An attack pattern, its score, and the text it is matched against
    """

    name: str
    pattern: re.Pattern[str]
    score: float
    decoded: bool = True
    headers: bool = False


def _rule(
    name: str,
    regex: str,
    score: float,
    decoded: bool = True,
    headers: bool = False,
) -> PatternRule:
    """
    Compile a case-insensitive pattern rule
    """
    return PatternRule(name, re.compile(regex, re.IGNORECASE), score, decoded, headers)


PATTERN_RULES: tuple[PatternRule,
                     ...] = (
                         _rule("LOG4SHELL",
                               _LOG4SHELL,
                               0.95,
                               headers = True),
                         _rule("COMMAND_INJECTION",
                               _COMMAND_INJECTION,
                               0.90),
                         _rule("SQL_INJECTION",
                               _SQLI,
                               0.85),
                         _rule("XXE_INJECTION",
                               _XXE_INJECTION,
                               0.82),
                         _rule("XSS",
                               _XSS,
                               0.80),
                         _rule("FILE_INCLUSION",
                               _FILE_INCLUSION,
                               0.75),
                         _rule("SSRF",
                               _SSRF,
                               0.70),
                         _rule("CRLF_INJECTION",
                               _CRLF_INJECTION,
                               0.65),
                         _rule("PATH_TRAVERSAL",
                               _PATH_TRAVERSAL,
                               0.60),
                         _rule("OPEN_REDIRECT",
                               _OPEN_REDIRECT,
                               0.55,
                               decoded = False),
                     )
