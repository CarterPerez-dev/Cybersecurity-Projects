"""
©AngelaMos | 2026
cli.py

Flask CLI commands for account management and the engine

The admin group has a create command that either creates a new admin
user or promotes an existing user by username or email. The engine
group runs correlation and scenario playback as a process of its own.

Key exports:
  admin_cli, engine_cli - Click command groups
  register_cli - attaches both groups to the Flask app

Connects to:
  __init__.py - calls register_cli
  core/auth.py - calls hash_password
  engine/correlation.py - runs CorrelationEngine
  engine/defaults.py - calls install_default_rules
  models/User.py - calls find_by_username, create_user, set_role
  models/ScenarioRun.py - closes runs left over from an earlier engine
  scenarios/runner.py - starts the scenario watcher
"""

import signal
import threading

import click
import structlog
from flask import Flask

from app.core.auth import hash_password
from app.engine.correlation import CorrelationEngine
from app.engine.defaults import install_default_rules
from app.models.ScenarioRun import ScenarioRun
from app.models.User import User, UserRole
from app.scenarios.runner import watch


logger = structlog.get_logger()


@click.group("admin")
def admin_cli() -> None:
    """
    Administrative commands for the SIEM platform
    """


@admin_cli.command("create")
@click.option("--username", required = True, help = "Admin username")
@click.option("--email", required = True, help = "Admin email address")
@click.option(
    "--password",
    prompt = True,
    hide_input = True,
    confirmation_prompt = True,
    help = "Admin password"
)
def create_admin(username: str, email: str, password: str) -> None:
    """
    Create a new admin account or promote an existing user
    """
    existing = User.find_by_username(username)
    if existing is not None:
        if existing.role == UserRole.ADMIN:
            click.echo(f"User '{username}' is already an admin.")
            return
        existing.set_role(UserRole.ADMIN)
        click.echo(f"Promoted existing user '{username}' to admin.")
        return

    existing_email = User.find_by_email(email)
    if existing_email is not None:
        if existing_email.role == UserRole.ADMIN:
            click.echo(f"User with email '{email}' is already an admin.")
            return
        existing_email.set_role(UserRole.ADMIN)
        click.echo(f"Promoted existing user '{existing_email.username}' to admin.")
        return

    hashed = hash_password(password)
    User.create_user(
        username = username,
        email = email,
        password_hash = hashed,
        role = UserRole.ADMIN,
    )
    click.echo(f"Admin account '{username}' created successfully.")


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

    if install_default_rules():
        logger.info("default_rules_installed")
    abandoned = ScenarioRun.stop_abandoned()
    logger.info("engine_started", abandoned_runs = abandoned)

    threading.Thread(
        target = watch,
        args = (stop,
                ),
        name = "scenario-watcher",
        daemon = True,
    ).start()
    CorrelationEngine(stop).run()
    logger.info("engine_stopped")


def register_cli(app: Flask) -> None:
    """
    Attach all CLI command groups to the Flask app
    """
    app.cli.add_command(admin_cli)
    app.cli.add_command(engine_cli)
