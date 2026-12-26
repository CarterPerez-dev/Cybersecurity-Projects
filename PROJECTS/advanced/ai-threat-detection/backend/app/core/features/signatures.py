"""
©AngelaMos | 2026
signatures.py

User-agent signature sets for bot and security scanner
detection

BOT_USER_AGENTS contains 34 lowercase search engine and
crawler identifiers (googlebot, bingbot, gptbot, claudebot,
etc.) for benign bot classification, matched as substrings
of the lowercased user agent. SCANNER_USER_AGENTS contains
41 lowercase security tool signatures (nikto, sqlmap, nmap,
burp, nuclei, metasploit, hydra, etc.). Several of those are
short words, so is_known_scanner matches them only as whole
words: "ZAP/2.14.0" is a scanner and "Zapier" is not

Connects to:
  core/features/
    extractor    - is_known_bot, is_known_scanner features
  core/detection/
    rules        - is_known_scanner for UA rule scoring
"""

import re


BOT_USER_AGENTS: frozenset[str] = frozenset(
    {
        "googlebot",
        "bingbot",
        "slurp",
        "duckduckbot",
        "baiduspider",
        "yandexbot",
        "sogou",
        "facebot",
        "ia_archiver",
        "applebot",
        "petalbot",
        "semrushbot",
        "ahrefsbot",
        "mj12bot",
        "dotbot",
        "rogerbot",
        "linkedinbot",
        "twitterbot",
        "gptbot",
        "claudebot",
        "amazonbot",
        "bytespider",
        "ccbot",
        "dataforseo",
        "seznambot",
        "megaindex",
        "blexbot",
        "exabot",
        "archive.org_bot",
        "mojeekbot",
        "uptimerobot",
        "deadlinkchecker",
        "sitebulb",
        "screaming frog",
    }
)

SCANNER_USER_AGENTS: frozenset[str] = frozenset(
    {
        "nikto",
        "sqlmap",
        "nessus",
        "openvas",
        "acunetix",
        "w3af",
        "nmap",
        "masscan",
        "zgrab",
        "gobuster",
        "dirbuster",
        "dirb",
        "wfuzz",
        "ffuf",
        "nuclei",
        "burp",
        "zap",
        "arachni",
        "skipfish",
        "wpscan",
        "joomscan",
        "whatweb",
        "httprint",
        "fierce",
        "subfinder",
        "amass",
        "projectdiscovery",
        "jaeles",
        "xray",
        "gau",
        "hakrawler",
        "katana",
        "cariddi",
        "gospider",
        "feroxbuster",
        "rustbuster",
        "patator",
        "hydra",
        "medusa",
        "metasploit",
        "cobalt",
    }
)

_SCANNER_WORD = re.compile(
    r"(?<![a-z0-9])(?:" + "|".join(map(re.escape,
                                       sorted(SCANNER_USER_AGENTS))) + r")(?![a-z0-9])"
)


def is_known_scanner(user_agent: str) -> bool:
    """
    Whether the user agent names a security scanner as a whole word
    """
    return _SCANNER_WORD.search(user_agent.lower()) is not None
