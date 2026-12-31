"""
©AngelaMos | 2026
test_schemas.py

Tests that request schemas refuse what their table cannot store

A value that passes the schema and fails in the database ends in a 500.
STORED_AS names the table of each request body, and its fields are compared
with the columns. Columns for long texts have no length to compare with.

Tests:
  Every request body that ends up in a table is in STORED_AS
  null is accepted where the column can be empty, and only there
  NUL characters, integers over 32 bits and overlong strings are refused
  A required text cannot be blank

Connects to:
  schemas.py of user, program, report and admin - under test
  User.py, Program.py, Report.py and three more models - the columns
  factory.py - lists the request bodies in the API document
"""

import json
import re
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import Column, Integer, String

from admin.schemas import AdminProgramUpdate, AdminReportUpdate
from core.Base import Base
from core.base_schema import BaseSchema
from factory import create_app
from program.Asset import Asset
from program.Program import Program
from program.RewardTier import RewardTier
from program.schemas import (
    AssetCreate,
    AssetUpdate,
    ProgramCreate,
    ProgramUpdate,
    RewardTierCreate,
)
from report.Comment import Comment
from report.Report import Report
from report.schemas import (
    CommentCreate,
    ReportCreate,
    ReportTriageUpdate,
    ReportUpdate,
)
from user.schemas import (
    AdminUserCreate,
    UserCreate,
    UserUpdate,
    UserUpdateAdmin,
)
from user.User import User


STORED_AS: dict[type[BaseSchema],
                type[Base]] = {
                    UserCreate: User,
                    UserUpdate: User,
                    UserUpdateAdmin: User,
                    AdminUserCreate: User,
                    ProgramCreate: Program,
                    ProgramUpdate: Program,
                    AdminProgramUpdate: Program,
                    AssetCreate: Asset,
                    AssetUpdate: Asset,
                    RewardTierCreate: RewardTier,
                    ReportCreate: Report,
                    ReportUpdate: Report,
                    ReportTriageUpdate: Report,
                    AdminReportUpdate: Report,
                    CommentCreate: Comment,
                }

NOT_STORED = {"PasswordChange", "Body_login_v1_auth_login_post"}

FIELDS = [
    pytest.param(schema,
                 model.__table__.c[field],
                 id = f"{schema.__name__}.{field}")
    for schema, model in STORED_AS.items()
    for field in schema.model_fields
    if field in model.__table__.c
]


def refuses(schema: type[BaseSchema], column: Column[Any], value: Any) -> bool:
    """
    Check if a schema has something against a value for the field of a column
    """
    try:
        schema.model_validate({column.name: value})
    except ValidationError as error:
        return any(detail["loc"][0] == column.name for detail in error.errors())
    return False


def test_every_request_body_is_compared_with_its_table():
    """
    A new schema has to be added to the list above
    """
    paths = create_app().openapi()["paths"]
    bodies = [
        operation.get("requestBody")
        for path in paths.values()
        for operation in path.values()
    ]
    used = set(re.findall(r"#/components/schemas/(\w+)", json.dumps(bodies)))

    assert used - NOT_STORED == {schema.__name__ for schema in STORED_AS}


@pytest.mark.parametrize(("schema", "column"), FIELDS)
def test_null_is_accepted_only_where_the_column_can_be_empty(
    schema: type[BaseSchema],
    column: Column[Any],
):
    """
    A field that is left out keeps its value or gets the default, null clears it
    """
    assert refuses(schema, column, None) is not column.nullable


@pytest.mark.parametrize(("schema", "column"), FIELDS)
def test_values_the_column_cannot_hold_are_refused(
    schema: type[BaseSchema],
    column: Column[Any],
):
    """
    PostgreSQL has no NUL in text, 32 bits for an integer and a length for a varchar
    """
    if isinstance(column.type, Integer):
        assert refuses(schema, column, 2**31)
    if isinstance(column.type, String):
        assert refuses(schema, column, "a\x00b")
    if isinstance(column.type, String) and column.type.length:
        assert refuses(schema, column, "a" * (column.type.length + 1))


@pytest.mark.parametrize(("schema", "column"), FIELDS)
def test_required_text_cannot_be_blank(
    schema: type[BaseSchema],
    column: Column[Any],
):
    """
    A program or a report without a name is a row that nobody can read or click
    """
    if isinstance(column.type, String) and not column.nullable:
        assert refuses(schema, column, "   ")
