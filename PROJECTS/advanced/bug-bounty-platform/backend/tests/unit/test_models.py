"""
©AngelaMos | 2026
test_models.py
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
