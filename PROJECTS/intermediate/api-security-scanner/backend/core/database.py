"""
ⒸAngelaMos | 2025
database.py

Database configuration and session management using SQLAlchemy

The engine is created on import, which is why conftest.py replaces the
settings before that. It checks a pooled connection before it hands it out,
and prints every statement while DEBUG is on. get_db() closes the session at
the end of a request, which rolls back whatever was not committed.

psycopg waits for an answer for as long as it takes, and every request that
waits keeps a thread. An ImpatientConnection hangs up on a server that says
nothing, so the request ends with an OperationalError.

Key exports:
  engine, SessionLocal, Base - connections, sessions, parent of the models
  build_engine() - an engine with these limits, also for the tests
  get_db() - dependency that gives a request its session
  database_answers() - whether the database is there, for the health check

Connects to:
  config.py - DATABASE_PATIENCE_SECONDS is the limit of every wait
  outage.py - makes a 503 of what a missing database raises
  Base.py - BaseModel inherits from Base
  factory.py - creates the tables, then closes the pooled connection
  auth.py, scans.py, dependencies.py - get their session from get_db()
"""

from collections.abc import Generator
from typing import Any

from psycopg import Connection, OperationalError
from psycopg.abc import RV, PQGen
from psycopg.pq import TransactionStatus
from sqlalchemy import Engine, create_engine, event, exc
from sqlalchemy.dialects.postgresql.psycopg import PGDialect_psycopg
from sqlalchemy.orm import Session, declarative_base, sessionmaker

from config import settings


class ImpatientConnection(Connection[Any]):
    """
    A connection to PostgreSQL that gives up on a server which says nothing
    """
    def wait(self, gen: PQGen[RV], *_args: Any, **_limits: Any) -> RV:
        """
        Wait for one answer, and close the connection if it does not come
        """
        try:
            return super().wait(gen, timeout = settings.DATABASE_PATIENCE_SECONDS)
        except OperationalError:
            if self.info.transaction_status == TransactionStatus.ACTIVE:
                self.close()
            raise


@event.listens_for(PGDialect_psycopg, "do_connect")
def connect_impatiently(
    _dialect: PGDialect_psycopg,
    _entry: Any,
    arguments: tuple[Any,
                     ...],
    parameters: dict[str,
                     Any],
) -> ImpatientConnection:
    """
    Open every connection to PostgreSQL with a limit
    """
    limit = {"connect_timeout": settings.DATABASE_PATIENCE_SECONDS}
    return ImpatientConnection.connect(*arguments, **limit | parameters)


def build_engine(url: str) -> Engine:
    """
    An engine whose pool looks after its connections
    """
    return create_engine(
        url,
        pool_pre_ping = True,
        pool_timeout = settings.DATABASE_PATIENCE_SECONDS,
        echo = settings.DEBUG,
    )


engine = build_engine(settings.DATABASE_URL)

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


def database_answers() -> bool:
    """
    Whether the database takes a connection right now
    """
    try:
        with SessionLocal() as db:
            db.connection()
    except (exc.OperationalError, exc.TimeoutError):
        return False
    return True
