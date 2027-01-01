"""
©AngelaMos | 2026
rule.py

Pydantic schemas for correlation rule endpoints

Defines condition schemas for each rule type (threshold, sequence,
aggregation). check_conditions validates a conditions dict against the
schema for its rule type and returns it with every value converted, so
the engine only ever sees conditions it can evaluate.

Key exports:
  RuleCreateRequest - creation schema with conditions validation
  RuleUpdateRequest - partial update schema
  RuleTestRequest - hours window for dry-run evaluation
  check_conditions - validates conditions for a rule type
  ThresholdConditions, SequenceConditions, AggregationConditions

Connects to:
  models/CorrelationRule.py - imports RuleType, MAX_WINDOW_EVENTS
  models/LogEvent.py - imports Severity
  config.py - reads TIMELINE_DEFAULT_HOURS, RULE_TEST_MAX_HOURS
  core/errors.py - calls describe_errors
  schemas/common.py - extends Body, calls require_plain_name
  controllers/rule_ctrl.py - calls check_conditions on update
  routes/rules.py - passed to S()
"""

from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    Field,
    ValidationError,
    model_validator,
)

from app.config import settings
from app.core.errors import describe_errors
from app.models.CorrelationRule import MAX_WINDOW_EVENTS, RuleType
from app.models.LogEvent import Severity
from app.schemas.common import Body, require_plain_name


MAX_NAME_LENGTH = 100
MAX_STEPS = 20
MAX_WINDOW_SECONDS = 604_800
CLEARABLE = frozenset({"mitre_tactic", "mitre_technique"})

FilterValue = str | int | bool


def _require_values(wanted: dict[str, FilterValue]) -> dict[str, FilterValue]:
    """
    Refuse an empty text, which no event can ever match
    """
    if empty := [name for name, value in wanted.items() if value == ""]:
        raise ValueError(f"no value given for {', '.join(empty)}")
    return wanted


FieldName = Annotated[
    str,
    Field(min_length = 1),
    AfterValidator(require_plain_name),
]
EventFilter = Annotated[dict[FieldName, FilterValue], AfterValidator(_require_values)]
RuleName = Annotated[str, Field(min_length = 1, max_length = MAX_NAME_LENGTH)]
Count = Annotated[int, Field(ge = 1, le = MAX_WINDOW_EVENTS)]
WindowSeconds = Annotated[int, Field(ge = 1, le = MAX_WINDOW_SECONDS)]


class ThresholdConditions(Body):
    """
    Conditions for threshold-based correlation rules
    """
    event_filter: EventFilter
    threshold: Count
    window_seconds: WindowSeconds
    group_by: FieldName


class SequenceStep(Body):
    """
    A single step in a sequence correlation rule
    """
    event_filter: EventFilter
    count: Count = 1


class SequenceConditions(Body):
    """
    Conditions for sequence-based correlation rules
    """
    steps: list[SequenceStep] = Field(min_length = 2, max_length = MAX_STEPS)
    window_seconds: WindowSeconds
    group_by: FieldName

    @model_validator(mode = "after")
    def require_steps_that_fit(self) -> SequenceConditions:
        """
        Refuse steps that need more events than the engine keeps for one source
        """
        if sum(step.count for step in self.steps) > MAX_WINDOW_EVENTS:
            raise ValueError(f"the counts add up to more than {MAX_WINDOW_EVENTS}")
        return self


class AggregationConditions(Body):
    """
    Conditions for aggregation-based correlation rules
    """
    event_filter: EventFilter
    aggregation: Literal["count_distinct"]
    aggregation_field: FieldName
    threshold: Count
    window_seconds: WindowSeconds
    group_by: FieldName


CONDITION_SCHEMAS: dict[RuleType,
                        type[Body]] = {
                            RuleType.THRESHOLD: ThresholdConditions,
                            RuleType.SEQUENCE: SequenceConditions,
                            RuleType.AGGREGATION: AggregationConditions,
                        }


def check_conditions(
    rule_type: RuleType,
    conditions: dict[str,
                     Any],
) -> dict[str,
          Any]:
    """
    Return the conditions with their values converted, or raise ValueError
    """
    try:
        checked = CONDITION_SCHEMAS[rule_type].model_validate(conditions)
    except ValidationError as exc:
        raise ValueError(describe_errors(exc)) from exc
    return checked.model_dump()


class RuleCreateRequest(Body):
    """
    Schema for creating a new correlation rule
    """
    name: RuleName
    description: str = ""
    rule_type: RuleType
    conditions: dict[str, Any]
    severity: Severity
    enabled: bool = True
    mitre_tactic: str | None = None
    mitre_technique: str | None = None

    @model_validator(mode = "after")
    def validate_conditions(self) -> RuleCreateRequest:
        """
        Validate conditions dict matches the expected structure for rule_type
        """
        self.conditions = check_conditions(self.rule_type, self.conditions)
        return self


class RuleUpdateRequest(Body):
    """
    Schema for updating an existing correlation rule
    """
    name: RuleName | None = None
    description: str | None = None
    conditions: dict[str, Any] | None = None
    severity: Severity | None = None
    enabled: bool | None = None
    mitre_tactic: str | None = None
    mitre_technique: str | None = None

    def changes(self) -> dict[str, Any]:
        """
        The fields to write, where null clears a field that is optional
        """
        return {
            name: value
            for name, value in self.model_dump(exclude_unset = True).items()
            if value is not None or name in CLEARABLE
        }


class RuleTestRequest(Body):
    """
    Schema for testing a rule against historical events
    """
    hours: int = Field(
        default = settings.TIMELINE_DEFAULT_HOURS,
        ge = 1,
        le = settings.RULE_TEST_MAX_HOURS,
    )
