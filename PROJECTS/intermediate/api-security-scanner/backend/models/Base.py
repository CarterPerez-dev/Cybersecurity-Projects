"""
ⒸAngelaMos | 2025
Base.py

Base model class

Common fields of all models: an integer id, and created_at and updated_at in
UTC. A model without __tablename__ gets its class name in lower case, but all
three set their own.

Key exports:
  BaseModel - parent of the models, the schemas use the one from Pydantic

Connects to:
  database.py - Base, which collects the tables for create_all()
  User.py, Scan.py, TestResult.py - inherit from BaseModel
"""

from sqlalchemy import (
    Column,
    DateTime,
    Integer,
)
from datetime import datetime, UTC
from sqlalchemy.ext.declarative import declared_attr

from core.database import Base


class BaseModel(Base):
    """
    Abstract base model with common fields
    All models inherit from this class
    """

    __abstract__ = True

    id = Column(Integer, primary_key = True, index = True, autoincrement = True)
    created_at = Column(DateTime(timezone = True), default = lambda: datetime.now(UTC))
    updated_at = Column(
        DateTime(timezone = True),
        default = lambda: datetime.now(UTC),
        onupdate = lambda: datetime.now(UTC),
    )

    @declared_attr
    def __tablename__(cls) -> str:
        """
        Auto-generate table name from class name
        """
        return cls.__name__.lower()

    def __repr__(self) -> str:
        """
        String representation of model
        """
        return f"<{self.__class__.__name__}(id={self.id})>"
