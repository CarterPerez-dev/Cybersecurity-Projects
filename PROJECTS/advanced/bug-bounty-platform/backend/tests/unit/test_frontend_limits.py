"""
©AngelaMos | 2026
test_frontend_limits.py

Tests that the frontend follows the rules of the server

The frontend repeats limits and the workflow of a report, so that a form
can say what is wrong before it is sent. It also repeats what a slug looks
like, because it asks for no other. The tests read its source with regular
expressions, so a new limit has to be a plain number in one of the objects
whose names end in _CONSTRAINTS.

Tests:
  Every limit in config.ts has the value of its constant here
  The frontend asks for every slug that a program can have
  The triage form offers the steps that the server accepts

Connects to:
  constants.py, Report.py - the limits, the slugs and NEXT_STATUSES
  config.ts, program.types.ts, report.types.ts - the copies of the frontend
"""

import re
from pathlib import Path

import pytest

from config import (
    ASSET_DESCRIPTION_MAX_LENGTH,
    ASSET_IDENTIFIER_MAX_LENGTH,
    COMMENT_MAX_LENGTH,
    CWE_ID_MAX_LENGTH,
    FULL_NAME_MAX_LENGTH,
    INTEGER_MAX,
    PASSWORD_MAX_LENGTH,
    PASSWORD_MIN_LENGTH,
    PROGRAM_DESCRIPTION_MAX_LENGTH,
    PROGRAM_NAME_MAX_LENGTH,
    PROGRAM_RULES_MAX_LENGTH,
    PROGRAM_SLUGS_RESERVED,
    PROGRAM_SLUG_MAX_LENGTH,
    REPORT_DESCRIPTION_MAX_LENGTH,
    REPORT_IMPACT_MAX_LENGTH,
    REPORT_STEPS_MAX_LENGTH,
    REPORT_TITLE_MAX_LENGTH,
    RESPONSE_SLA_HOURS_DEFAULT,
    RESPONSE_SLA_HOURS_MAX,
    RESPONSE_SLA_HOURS_MIN,
    ReportStatus,
)
from core.constants import PROGRAM_SLUG_PATTERN
from report.Report import NEXT_STATUSES


FRONTEND = Path(__file__).resolve().parents[3] / "frontend" / "src"

LIMITS = {
    "PASSWORD.MIN_LENGTH": PASSWORD_MIN_LENGTH,
    "PASSWORD.MAX_LENGTH": PASSWORD_MAX_LENGTH,
    "USER.FULL_NAME_MAX_LENGTH": FULL_NAME_MAX_LENGTH,
    "PROGRAM.NAME_MAX_LENGTH": PROGRAM_NAME_MAX_LENGTH,
    "PROGRAM.SLUG_MAX_LENGTH": PROGRAM_SLUG_MAX_LENGTH,
    "PROGRAM.DESCRIPTION_MAX_LENGTH": PROGRAM_DESCRIPTION_MAX_LENGTH,
    "PROGRAM.RULES_MAX_LENGTH": PROGRAM_RULES_MAX_LENGTH,
    "PROGRAM.SLA_HOURS_DEFAULT": RESPONSE_SLA_HOURS_DEFAULT,
    "PROGRAM.SLA_HOURS_MIN": RESPONSE_SLA_HOURS_MIN,
    "PROGRAM.SLA_HOURS_MAX": RESPONSE_SLA_HOURS_MAX,
    "ASSET.IDENTIFIER_MAX_LENGTH": ASSET_IDENTIFIER_MAX_LENGTH,
    "ASSET.DESCRIPTION_MAX_LENGTH": ASSET_DESCRIPTION_MAX_LENGTH,
    "REPORT.TITLE_MAX_LENGTH": REPORT_TITLE_MAX_LENGTH,
    "REPORT.DESCRIPTION_MAX_LENGTH": REPORT_DESCRIPTION_MAX_LENGTH,
    "REPORT.STEPS_MAX_LENGTH": REPORT_STEPS_MAX_LENGTH,
    "REPORT.IMPACT_MAX_LENGTH": REPORT_IMPACT_MAX_LENGTH,
    "REPORT.CWE_ID_MAX_LENGTH": CWE_ID_MAX_LENGTH,
    "REPORT.COMMENT_MAX_LENGTH": COMMENT_MAX_LENGTH,
    "MONEY.MAX_CENTS": INTEGER_MAX,
}

pytestmark = pytest.mark.skipif(
    not FRONTEND.is_dir(),
    reason = "the backend container has only its own folder",
)


def test_the_limits_of_a_form_are_the_ones_of_the_server() -> None:
    """
    Read each limit of config.ts, and miss none that was added or taken away
    """
    source = (FRONTEND / "config.ts").read_text()
    groups = re.findall(r"const (\w+)_CONSTRAINTS = \{(.*?)\n\}", source, re.DOTALL)

    limits = {
        f"{group}.{name}": int(value)
        for group, body in groups
        for name, value in re.findall(r"(\w+): (.+),", body)
    }

    assert limits == LIMITS


def test_the_frontend_knows_which_slugs_a_program_can_have() -> None:
    """
    A program with any other slug could not be opened, because nobody would ask for it
    """
    config = (FRONTEND / "config.ts").read_text()
    types = (FRONTEND / "api" / "types" / "program.types.ts").read_text()

    [reserved] = re.findall(r"RESERVED_SLUGS: readonly string\[\] = \[(.*)\]", config)
    [pattern] = re.findall(r"\.regex\(/(.*)/\)", types)

    assert set(re.findall(r"'([^']+)'", reserved)) == PROGRAM_SLUGS_RESERVED
    assert pattern == PROGRAM_SLUG_PATTERN


def test_the_triage_form_offers_what_can_follow_a_status() -> None:
    """
    Compare the two copies of the workflow status by status
    """
    source = (FRONTEND / "api" / "types" / "report.types.ts").read_text()
    _, table = source.split("const NEXT_REPORT_STATUSES")

    offered = {}
    for status, steps in re.findall(r"(\w+): \[(.*?)\]", table, re.DOTALL):
        names = re.findall(r"ReportStatus\.(\w+)", steps)
        offered[status] = {ReportStatus[name] for name in names}

    accepted = {status: NEXT_STATUSES.get(status, set()) for status in ReportStatus}
    assert offered == accepted
