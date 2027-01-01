"""
©AngelaMos | 2026
cli.py

Flask CLI commands for account management and the engine

The admin group has a create command that creates a new admin user under
the rules of a registration. If the username or email belongs to an
account, that one is promoted, and reactivated if somebody had switched
it off, which is the way back in for a locked-out admin. The engine group
runs correlation and scenario playback as a process of its own. An engine
that starts before MongoDB waits for it, and says so in the same two lines
as one that loses it later.

Key exports:
  admin_cli, engine_cli - Click command groups
  register_cli - attaches both groups to the Flask app

Connects to:
  __init__.py - calls register_cli
  config.py - reads CORRELATION_ERROR_BACKOFF_SECONDS
  core/auth.py - calls hash_password
  core/errors.py - calls describe_errors, catches ConflictError, and says what
    UnavailableError says
  core/logs.py - reports a missing database with Outage
  engine/correlation.py - runs CorrelationEngine
  engine/defaults.py - calls install_default_rules
  models/User.py - finds, creates, promotes and reactivates accounts
  models/ScenarioRun.py - closes runs left over from an earlier engine
  scenarios/runner.py - starts the scenario watcher
  schemas/auth.py - checks a new account with RegisterRequest
"""

import contextlib
import signal
import threading

import click
import structlog
from flask import Flask
from mongoengine import OperationError
from pydantic import ValidationError, validate_email
from pymongo.errors import PyMongoError

from app.config import settings
from app.core.auth import hash_password
from app.core.errors import ConflictError, UnavailableError, describe_errors
from app.core.logs import Outage
from app.engine.correlation import CorrelationEngine
from app.engine.defaults import install_default_rules
from app.models.ScenarioRun import ScenarioRun
from app.models.User import User, UserRole
from app.scenarios.runner import watch
from app.schemas.auth import RegisterRequest


logger = structlog.get_logger()


@click.group("admin")
def admin_cli() -> None:
    """
    Administrative commands for the SIEM platform
    """


@admin_cli.command("create")
@click.option("--username", required = True, help = "Admin username")
@click.option("--email", required = True, help = "Admin email address")
@click.option("--password", help = "Admin password, asked for if it is needed")
def create_admin(username: str, email: str, password: str | None) -> None:
    """
    Create a new admin account, or make an existing one an active admin
    """
    try:
        existing = User.find_by_username(username) or _find_by_address(email)
        if existing is not None:
            click.echo(_make_active_admin(existing))
            return
        _register_admin(username, email, password)
    except ValidationError as exc:
        raise click.ClickException(describe_errors(exc)) from exc
    except ConflictError as exc:
        raise click.ClickException(exc.message) from exc
    except (PyMongoError, OperationError) as exc:
        raise click.ClickException(UnavailableError.message) from exc
    click.echo(f"Admin account '{username}' created successfully.")


def _register_admin(username: str, email: str, password: str | None) -> None:
    """
    Store a new admin, whose password is asked for if none was given
    """
    if password is None:
        password = click.prompt(
            "Password",
            hide_input = True,
            confirmation_prompt = True,
        )
    account = RegisterRequest(
        username = username,
        email = email,
        password = password,
    )
    User.create_user(
        username = account.username,
        email = account.email,
        password_hash = hash_password(account.password),
        role = UserRole.ADMIN,
    )


def _find_by_address(email: str) -> User | None:
    """
    Find an account by its address as typed, or as a registration stores it
    """
    found = User.find_by_email(email)
    if found is None:
        with contextlib.suppress(ValueError):
            _, normalized = validate_email(email)
            found = User.find_by_email(normalized)
    return found


def _make_active_admin(user: User) -> str:
    """
    Give an existing account whatever it lacks, and say what that was
    """
    changes = []
    if not user.is_active:
        user.activate()
        changes.append("reactivated")
    if user.role != UserRole.ADMIN:
        user.set_role(UserRole.ADMIN)
        changes.append("promoted to admin")
    if not changes:
        return f"User '{user.username}' is already an admin."
    return (
        f"Existing user '{user.username}' ({user.email}) was "
        f"{' and '.join(changes)}. The password stays the same."
    )


@click.group("engine")
def engine_cli() -> None:
    """
    The process that detects attacks and plays scenarios
    """


@engine_cli.command("run")
def run_engine() -> None:
    """
    Run the engine until the process is asked to stop

    Exactly one of these may run at a time, because the sliding windows
    live in its memory
    """
    stop = threading.Event()
    for received in (signal.SIGTERM, signal.SIGINT):
        signal.signal(received, lambda *_: stop.set())

    _tidy_up(stop)
    threading.Thread(
        target = watch,
        args = (stop,
                ),
        name = "scenario-watcher",
        daemon = True,
    ).start()
    CorrelationEngine(stop).run()
    logger.info("engine_stopped")


def _tidy_up(stop: threading.Event) -> None:
    """
    Add the default rules and close old runs, as soon as MongoDB answers
    """
    outage = Outage("correlation_interrupted", "correlation_resumed")
    while not stop.is_set():
        try:
            if install_default_rules():
                logger.info("default_rules_installed")
            abandoned = ScenarioRun.stop_abandoned()
        except (PyMongoError, OperationError) as exc:
            outage.failed(exc)
            stop.wait(settings.CORRELATION_ERROR_BACKOFF_SECONDS)
        else:
            outage.worked()
            logger.info("engine_started", abandoned_runs = abandoned)
            return


def register_cli(app: Flask) -> None:
    """
    Attach all CLI command groups to the Flask app
    """
    app.cli.add_command(admin_cli)
    app.cli.add_command(engine_cli)
