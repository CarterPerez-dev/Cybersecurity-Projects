"""
©AngelaMos | 2026
test_models.py

Test that the database deletes what belongs to a deleted row

Every relationship with a delete cascade has to set passive_deletes and
use a foreign key with ON DELETE CASCADE. Base only knows the models that
were imported, which conftest.py does by importing the app.

Connects to:
  Base.py - its registry has the relationships of all models
  conftest.py - imports the app before the tests are collected
"""

from typing import Any

import pytest
from sqlalchemy.orm import RelationshipProperty

from core.Base import Base


OWNED_COLLECTIONS = [
    relationship for mapper in Base.registry.mappers
    for relationship in mapper.relationships if relationship.cascade.delete
]


@pytest.mark.parametrize("collection", OWNED_COLLECTIONS, ids = str)
def test_children_are_deleted_by_the_database(
    collection: RelationshipProperty[Any],
) -> None:
    """
    SQLAlchemy does not load the children first to delete the rows one by one
    """
    actions = {
        key.ondelete
        for _, column in collection.local_remote_pairs
        for key in column.foreign_keys
    }

    assert collection.passive_deletes
    assert actions == {"CASCADE"}
