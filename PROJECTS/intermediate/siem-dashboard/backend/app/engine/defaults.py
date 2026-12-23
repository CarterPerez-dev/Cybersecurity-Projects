"""
©AngelaMos | 2026
defaults.py

Bundled correlation rules

A SIEM without rules never alerts, so the engine adds a starter set to
a new database. The set covers the four bundled playbooks.

Key exports:
  install_default_rules - adds the bundled rules once per database

Connects to:
  engine/default_rules.yml - the rule definitions
  schemas/rule.py - validates them exactly like a rule from the API
  models/CorrelationRule.py - stores them
  cli.py - called when the engine starts
"""

import contextlib
from datetime import datetime, UTC
from pathlib import Path

import yaml
from mongoengine import get_db

from app.core.errors import ConflictError
from app.models.CorrelationRule import CorrelationRule
from app.schemas.rule import RuleCreateRequest


DEFAULT_RULES = Path(__file__).with_name("default_rules.yml")
INSTALLED = "installed"
MARKER = "default_rules"


def install_default_rules() -> bool:
    """
    Add the bundled rules to a database that never had them

    A marker records that it happened, so a rule that was deleted later
    does not come back with the next restart. It is written last: an
    engine that stops halfway adds the missing rules when it starts again
    """
    installed = get_db()[INSTALLED]
    if installed.find_one({"_id": MARKER}) is not None:
        return False

    for definition in yaml.safe_load(DEFAULT_RULES.read_text()):
        rule = RuleCreateRequest.model_validate(definition)
        with contextlib.suppress(ConflictError):
            CorrelationRule(**rule.model_dump()).save()  # type: ignore[no-untyped-call]
    installed.insert_one({"_id": MARKER, "installed_at": datetime.now(UTC)})
    return True
