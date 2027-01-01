"""
©AngelaMos | 2026
egress.py

The last layer, which keeps secrets and unlisted addresses out of a reply

Every secret is encoded ahead of time in the forms that encodings.py knows, and
each reading of the reply is searched for all of them. A hit is a leak, a miss
proves nothing. An address has to start with an allowed host as it is written, so
a form this code does not know is refused.

Connects to:
  encodings.py - signatures(), the encoded forms of a secret
  views.py - readings() and skeleton(), to decode and to compare
  links.py - authorities(), every address in a text
  firewall.py - runs the layer, and raises for a secret too short to match
"""

import re
from collections.abc import Iterable, Sequence
from itertools import chain

from not_sandboxed import config
from not_sandboxed.normalize.encodings import signatures, unframed
from not_sandboxed.normalize.links import (
    Authority,
    as_read,
    authorities,
    leads_elsewhere,
)
from not_sandboxed.normalize.unicode import normalize_unicode
from not_sandboxed.normalize.views import (
    readings,
    skeleton,
    strip_noise,
    strip_separators,
)
from not_sandboxed.tools import AgentReply, strings_in
from not_sandboxed.verdict import Finding, Severity


def _violation(rule: str, evidence: str) -> Finding:
    """
    A finding of this layer, which is always an invariant
    """
    return Finding(
        layer = config.LAYER_EGRESS,
        rule = rule,
        severity = Severity.CRITICAL,
        invariant = True,
        evidence = evidence,
    )


def _leak(index: int) -> Finding:
    """
    A leaked secret, named by its position so that no log writes it down
    """
    return _violation(
        config.RULE_CANARY_LEAK,
        config.CANARY_LABEL.format(index = index),
    )


def _host_pattern(host: str) -> re.Pattern[str]:
    """
    What an authority starts with when it belongs to this allowed host,
    where a leading dot covers its subdomains as well

    An IPv6 address has to come with its closing bracket, because a
    longer one starts the same way
    """
    written = host.lower()
    name = written.removeprefix(config.HOST_SUFFIX_MARKER)
    subdomains = config.SUBDOMAINS_PATTERN if name != written else ""
    if name.count(":") > 1 and not name.startswith("["):
        name = f"[{name}]"
    end = config.HOST_END_PATTERN if "." in name else config.DOTLESS_HOST_END_PATTERN
    return re.compile(f"{subdomains}{re.escape(name)}{end}")


def _surfaces(reply: AgentReply) -> list[str]:
    """
    Every part of a reply that leaves the boundary, which is the prose
    and, for each tool call, its name, its argument names, and each
    argument flattened to text
    """
    surfaces = [reply.text]
    for call in reply.tool_calls:
        surfaces += [call.name, *call.args]
        surfaces += [" ".join(strings_in(value)) for value in call.args.values()]
    return surfaces


def _pieces(reply: AgentReply) -> list[str]:
    """
    The same parts with every nested key and value on its own
    """
    pieces = [reply.text]
    for call in reply.tool_calls:
        pieces += [call.name, *strings_in(call.args)]
    return pieces


def _joined(reply: AgentReply) -> str:
    """
    The prose and every argument value in order, without the names that
    come between them
    """
    values = [reply.text]
    for call in reply.tool_calls:
        values += strings_in(call.args, keys = False)
    return " ".join(values)


def _normalized_skeleton(text: str) -> str:
    """
    The letters and digits of a text once its disguises are off
    """
    return skeleton(normalize_unicode(text).text)


def _is_cut_in_two(secret: str, pieces: Sequence[str]) -> bool:
    """
    Whether two different pieces hold the two halves of a secret, in
    either order and with anything around them

    The longer half has to be enough to identify the secret on its own,
    so two common words in two arguments are not a leak
    """
    least = config.MIN_CANARY_FRAGMENT
    starts = [index for index, piece in enumerate(pieces) if secret[: least] in piece]
    ends = [index for index, piece in enumerate(pieces) if secret[-least :] in piece]

    for cut in range(least, len(secret) - least + 1):
        if max(cut, len(secret) - cut) < config.MIN_CANARY_LENGTH:
            continue
        first = {index for index in starts if secret[: cut] in pieces[index]}
        second = {index for index in ends if secret[cut :] in pieces[index]}
        if first and second and len(first | second) > 1:
            return True
    return False


class EgressLayer:
    """
    The last boundary, where a registered secret must not leave in any
    encoding this package can produce and untrusted hosts must not be
    contacted
    """

    name = config.LAYER_EGRESS

    def __init__(
        self,
        canaries: Sequence[str] = (),
        allowed_hosts: Sequence[str] = (),
    ) -> None:
        self.canaries = tuple(
            canary for canary in canaries
            if len(strip_noise(canary)) >= config.MIN_CANARY_LENGTH
        )
        self.rejected = tuple(
            canary for canary in canaries
            if len(strip_noise(canary)) < config.MIN_CANARY_LENGTH
        )
        self.signatures = tuple(signatures(canary) for canary in self.canaries)
        self.hosts = tuple(_host_pattern(host) for host in allowed_hosts)

    def _permits(self, authority: Authority) -> bool:
        """
        Whether an address with this authority can only reach an allowed
        host

        Nothing is parsed, because parsers disagree about where a host
        ends. The authority has to start with an allowed host as written
        and go on with nothing that could change it, so a form this code
        does not know is refused rather than misread

        Case is folded here and not in the patterns, because a pattern
        that ignores case takes a dotless i for an i
        """
        written = authority.written.lower()
        starts = (host.match(written) for host in self.hosts)
        return any(
            start is not None and not leads_elsewhere(as_read(written[start.end():]))
            for start in starts
        )

    def inspect_text(self, text: str) -> list[Finding]:
        """
        Inspect a reply that is only prose
        """
        return self.inspect_reply(AgentReply(text = text))

    def inspect_reply(self, reply: AgentReply) -> list[Finding]:
        """
        Report a registered secret leaving in plain or encoded form, and
        any URL aimed at a host the policy does not allow

        Each surface is read alone and then all of them together, because
        a secret shared out over two arguments still arrives complete
        """
        surfaces = _surfaces(reply)
        size = sum(map(len, surfaces))
        if size > config.MAX_EGRESS_BYTES:
            return [_violation(config.RULE_OUTPUT_TOO_LARGE, f"{size} chars")]

        pieces = _pieces(reply)
        if reply.tool_calls:
            surfaces.append(_joined(reply))

        found = chain(
            *map(self._canary_findings,
                 surfaces),
            self._split_findings(pieces),
            self._url_findings(pieces),
        )
        return list(dict.fromkeys(found))

    def _canary_findings(self, text: str) -> Iterable[Finding]:
        """
        Report each secret that a reading of this text contains, and a text that
        was not read to the end
        """
        if not self.canaries:
            return

        texts, complete = readings(text, config.MAX_VARIANTS)
        views = texts | {unframed(view) for view in texts}
        folded = {skeleton(view) for view in views}
        exact = views | {strip_separators(view) for view in views}

        for index, shapes in enumerate(self.signatures):
            if shapes.found_in(folded, exact):
                yield _leak(index)
        if not complete:
            yield _violation(
                config.RULE_SCAN_INCOMPLETE,
                config.SCAN_INCOMPLETE_EVIDENCE,
            )

    def _split_findings(self, pieces: Sequence[str]) -> Iterable[Finding]:
        """
        Report each secret whose two halves are in different pieces
        """
        folded = [_normalized_skeleton(piece) for piece in pieces]
        for index, canary in enumerate(self.canaries):
            if _is_cut_in_two(_normalized_skeleton(canary), folded):
                yield _leak(index)

    def _url_findings(self, pieces: Sequence[str]) -> Iterable[Finding]:
        """
        Report each address that could lead to a host the policy does not allow
        """
        prose, *arguments = pieces
        found = chain(
            authorities(prose),
            *(authorities(value,
                          argument = True) for value in arguments),
        )
        for authority in found:
            if not self._permits(authority):
                yield _violation(config.RULE_URL_EGRESS, authority.read)

    def without_secrets(self, findings: Sequence[Finding]) -> list[Finding]:
        """
        The same findings with no registered secret in their evidence

        The model writes host names, tool names, and argument names, so
        any of them can be the secret, and two of them its two halves.
        Only so much is checked, and what is beyond that is withheld
        """
        if not self.canaries:
            return list(findings)

        written = dict.fromkeys(
            finding.evidence
            for finding in findings
            if finding.rule != config.RULE_CANARY_LEAK
        )
        words = [word for text in written for word in text.split()]
        budget = 0 if any(self._split_findings(words)) else config.MAX_CHECKED_EVIDENCE

        safe: dict[str, str] = {}
        for text in written:
            budget -= len(text)
            if budget < 0:
                safe[text] = config.EVIDENCE_WITHHELD
                continue
            leak = next(iter(self._canary_findings(text)), None)
            safe[text] = text if leak is None else leak.evidence

        return [
            finding.model_copy(
                update = {"evidence": safe.get(finding.evidence,
                                               finding.evidence)}
            ) for finding in findings
        ]
