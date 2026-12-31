"""
©AngelaMos | 2026
audit.py

A JSONL log of verdicts that holds no text of a prompt or a reply

Evidence and the ref of an origin are written as digests. They have no key, so
somebody with the log can still check a guess against them. A full file is renamed
and takes the place of the one before it. The lock for that covers one process
only, so two that write to the same file can lose a whole one.

Key exports:
  AuditLog, audit_log_from_env() - the log, and the one that a variable names
  audit_record() - one verdict as a line of JSON
  label(), digest() - a plain name or its digest, and the digest alone

Connects to:
  app.py - the arena and the proxy log every inspection
  firewall.py - label() for the origin on a fence
"""

import hashlib
import json
import os
import re
import threading
from pathlib import Path
from typing import Final

from not_sandboxed import config
from not_sandboxed.context import Context, Span
from not_sandboxed.verdict import Finding, Verdict


_PLAIN_LABEL: Final = re.compile(config.PLAIN_LABEL_PATTERN)


def digest(text: str) -> str:
    """
    A fingerprint that matches two records without keeping what was in
    them, defined for any string a request can carry
    """
    raw = text.encode("utf-8", "surrogatepass")
    return hashlib.sha256(raw).hexdigest()[: config.AUDIT_DIGEST_CHARS]


def label(text: str) -> str:
    """
    A name somebody else chose, spelled out only when nobody could read
    it as anything but a name
    """
    if _PLAIN_LABEL.fullmatch(text) is not None:
        return text
    return config.DIGESTED_LABEL.format(digest = digest(text))


def _span_entry(span: Span) -> dict[str, str | None]:
    """
    What the log keeps of a span, which is its trust level and its origin
    """
    origin = span.origin
    return {
        "trust":
        str(span.trust),
        "origin": (
            f"{label(origin.channel)}:{digest(origin.ref)}"
            if origin is not None else None
        ),
    }


def _finding_entry(finding: Finding) -> dict[str, object]:
    """
    What the log keeps of a finding, with a digest in place of the evidence
    """
    return {
        "layer": finding.layer,
        "rule": finding.rule,
        "severity": finding.severity.name,
        "invariant": finding.invariant,
        "span_index": finding.span_index,
        "evidence_digest": digest(finding.evidence),
    }


def audit_record(verdict: Verdict, ctx: Context) -> bytes:
    """
    Serialise one inspection as a JSONL line that carries no attacker
    content, so the log is safe to keep

    The origin ref is digested along with the evidence because in proxy
    mode it comes straight out of the request body
    """
    payload = {
        "policy_id": verdict.policy_id,
        "decision": str(verdict.decision),
        "elapsed_ms": round(verdict.elapsed_ms,
                            3),
        "spans": [_span_entry(span) for span in ctx.spans],
        "findings": [_finding_entry(finding) for finding in verdict.findings],
    }
    return json.dumps(payload).encode() + b"\n"


class AuditLog:
    """
    An append-only JSONL sink that writes nothing at all when no path
    is configured, so the default posture keeps no records

    A full file is renamed and the one renamed before it is dropped,
    because whoever sends the requests decides how much gets logged
    """
    def __init__(self, path: Path | None = None) -> None:
        self.path = path
        self._lock = threading.Lock()
        if path is not None:
            path.parent.mkdir(parents = True, exist_ok = True)

    @property
    def enabled(self) -> bool:
        """
        Whether this log has somewhere to write
        """
        return self.path is not None

    def write(self, verdict: Verdict, ctx: Context) -> None:
        """
        Append one record, doing nothing when the log is disabled
        """
        if self.path is None:
            return

        record = audit_record(verdict, ctx)
        with self._lock:
            written = self.path.stat().st_size if self.path.exists() else 0
            if written and written + len(record) > config.MAX_AUDIT_BYTES:
                older = config.OLDER_AUDIT_NAME.format(name = self.path.name)
                self.path.replace(self.path.with_name(older))
            with self.path.open("ab") as sink:
                sink.write(record)


def audit_log_from_env(variable: str) -> AuditLog:
    """
    Build the sink named by an environment variable, disabled when the
    variable is unset or empty
    """
    raw = os.environ.get(variable, "").strip()
    return AuditLog(Path(raw) if raw else None)
