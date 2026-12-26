"""
©AngelaMos | 2026
data_loader.py

CSIC 2010 HTTP dataset loader with feature extraction for
ML training

parse_csic_file reads a CSIC dataset file, splits on HTTP
request line boundaries, and produces CSICRequest objects
(method, path, query_string, headers, body, label). The
request lines of the dataset hold full addresses. Clients
send a web server only what follows the host, so scheme and
host are left out. csic_to_parsed_entry converts CSICRequests
to bare ParsedLogEntrys, since the dataset holds requests
without clients, times, or responses. load_csic_dataset loads
normal (label=0) and attack (label=1) files, fills in what is
missing through as_sessions, and returns (X, y) numpy arrays
of 35-dim vectors. load_csic_normal loads a single
normal-only file

Connects to:
  core/ingestion/parsers  - ParsedLogEntry
  ml/sessions             - bare_request, as_sessions,
                            vectorize
  cli/main                - loaded in train command
"""

import logging
import re
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from app.core.ingestion.parsers import ParsedLogEntry
from ml.sessions import as_sessions, bare_request, vectorize


logger = logging.getLogger(__name__)

_REQUEST_LINE_RE = re.compile(
    r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE)"
    r"\s+(\S+)\s+(HTTP/\d\.\d)\s*$"
)

_ORIGIN_RE = re.compile(r"^https?://[^/?]*", re.IGNORECASE)

_DEFAULT_UA = (
    "Mozilla/5.0 (compatible; Konqueror/3.5; Linux)"
    " KHTML/3.5.8 (like Gecko)"
)


@dataclass
class CSICRequest:
    """
    Single HTTP request parsed from CSIC 2010 dataset format
    """

    method: str
    path: str
    query_string: str
    protocol: str
    headers: dict[str, str]
    body: str
    label: int


def parse_csic_file(
    path: Path,
    label: int,
) -> list[CSICRequest]:
    """
    Parse a CSIC 2010 dataset file into a list of CSICRequest objects
    """
    text = path.read_text(encoding = "utf-8", errors = "replace")
    lines = text.splitlines()

    blocks: list[list[str]] = []
    current: list[str] = []

    for line in lines:
        match = _REQUEST_LINE_RE.match(line)
        if match and current:
            blocks.append(current)
            current = [line]
        elif match:
            current = [line]
        elif current:
            current.append(line)

    if current:
        blocks.append(current)

    results: list[CSICRequest] = []
    for block in blocks:
        req = _parse_request_block(block, label)
        if req is not None:
            results.append(req)

    logger.info(
        "Parsed %d requests from %s (label=%d)",
        len(results),
        path.name,
        label,
    )
    return results


def _parse_request_block(
    lines: list[str],
    label: int,
) -> CSICRequest | None:
    """
    Parse a single request block into a CSICRequest
    """
    if not lines:
        return None

    match = _REQUEST_LINE_RE.match(lines[0])
    if not match:
        return None

    method, target, protocol = match.groups()
    path, _, query_string = _ORIGIN_RE.sub("", target).partition("?")

    headers: dict[str, str] = {}
    body_start = len(lines)

    for i, line in enumerate(lines[1 :], 1):
        if not line.strip():
            body_start = i + 1
            break
        if ": " in line:
            key, value = line.split(": ", 1)
            headers[key] = value

    body_lines = [ln for ln in lines[body_start :] if ln.strip()]
    body = "\n".join(body_lines)

    return CSICRequest(
        method = method,
        path = path,
        query_string = query_string,
        protocol = protocol,
        headers = headers,
        body = body,
        label = label,
    )


def csic_to_parsed_entry(req: CSICRequest) -> ParsedLogEntry:
    """
    Convert a CSICRequest to a ParsedLogEntry with synthesized defaults
    for fields not present in the CSIC dataset
    """
    query = req.query_string
    if req.body:
        query = (f"{query}&{req.body}" if query else req.body)

    return bare_request(
        req.method,
        req.path,
        query,
        user_agent = req.headers.get("User-Agent",
                                     _DEFAULT_UA),
    )


def _to_vectors(requests: list[CSICRequest]) -> list[list[float]]:
    """
    Feature vectors of CSIC requests, spread over clients and times
    """
    return vectorize(as_sessions([csic_to_parsed_entry(req) for req in requests]))


def load_csic_dataset(
    normal_path: Path,
    attack_path: Path,
) -> tuple[np.ndarray,
           np.ndarray]:
    """
    Load CSIC 2010 normal and attack files, extract features,
    and return (X, y) arrays ready for model training
    """
    normal = _to_vectors(parse_csic_file(normal_path, label = 0))
    attack = _to_vectors(parse_csic_file(attack_path, label = 1))

    X = np.array(normal + attack, dtype = np.float32)
    y = np.array([0] * len(normal) + [1] * len(attack), dtype = np.int32)

    logger.info(
        "Dataset loaded: X=%s, y=%s (normal=%d, attack=%d)",
        X.shape,
        y.shape,
        np.sum(y == 0),
        np.sum(y == 1),
    )

    return X, y


def load_csic_normal(
    path: Path,
) -> tuple[np.ndarray,
           np.ndarray]:
    """
    Load a CSIC 2010 normal traffic file and return (X, y) arrays
    with all labels set to 0
    """
    vectors = _to_vectors(parse_csic_file(path, label = 0))

    X = np.array(vectors, dtype = np.float32)
    y = np.zeros(len(vectors), dtype = np.int32)

    logger.info(
        "Loaded %d normal samples from %s",
        len(vectors),
        path.name,
    )

    return X, y
