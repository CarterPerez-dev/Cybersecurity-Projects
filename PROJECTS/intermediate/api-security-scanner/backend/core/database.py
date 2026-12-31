"""
ⒸAngelaMos | 2025
database.py

Database configuration and session management using SQLAlchemy

The engine is created on import, which is why conftest.py replaces the
settings before that. It checks a pooled connection before it hands it out,
and prints every statement while DEBUG is on. get_db() closes the session at
the end of a request, which rolls back whatever was not committed.

Key exports:
  engine, SessionLocal, Base - connections, sessions, parent of the models
  get_db() - dependency that gives a request its session

Connects to:
  Base.py - BaseModel inherits from Base
  factory.py - creates the tables, then closes the pooled connection
  auth.py, scans.py, dependencies.py - get their session from get_db()
"""

from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

from config import settings


engine = create_engine(
    settings.DATABASE_URL,
    pool_pre_ping = True,
    echo = settings.DEBUG,
)

SessionLocal = sessionmaker(autocommit = False, autoflush = False, bind = engine)

Base = declarative_base()


def get_db() -> Generator[Session]:
    """
    FastAPI dependency for database sessions
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
