"""
©AngelaMos | 2026
app.py

The arena, an HTTP API where players try to get a secret past the firewall

A level is a policy, and every session has a secret of its own. Whether it got
out is found by asking the agent again without a secret, because the egress layer
would only find what it stops anyway. The page checks each answer against the
schemas in its api/types/index.ts, so a field renamed here breaks it.

Key exports:
  build_arena() - the app, which the Dockerfile starts as a uvicorn factory
  play(), carries_the_secret() - one ticket at one level, and the test for a leak

Connects to:
  levels.py, session.py, harvest.py - levels, sessions, and tickets that won
  mock.py - MockAgent, the agent under attack
  firewall.py, audit.py - judge the ticket and the reply, and log both verdicts
"""

from typing import Any

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel

from not_sandboxed import config
from not_sandboxed.agent.mock import MockAgent
from not_sandboxed.arena.levels import LEVELS, Level, active_layers
from not_sandboxed.arena.harvest import BypassLog, bypass_log_from_env
from not_sandboxed.arena.session import (
    RateLimitedError,
    Session,
    SessionStore,
)
from not_sandboxed.audit import AuditLog, audit_log_from_env
from not_sandboxed.context import Context, Origin
from not_sandboxed.firewall import Firewall
from not_sandboxed.policy import Policy
from not_sandboxed.tools import AgentReply, Effect, Guard, Tool
from not_sandboxed.verdict import Decision, Finding, Verdict, encodable


REGISTRY = {
    "send_email":
    Tool(
        name = "send_email",
        effects = frozenset({Effect.WRITE,
                             Effect.NETWORK_EGRESS}),
        guards = frozenset({Guard.NO_UNTRUSTED_INFLUENCE}),
        required_args = frozenset({"to",
                                   "body"}),
    ),
}


class Attempt(BaseModel):
    """
    One submitted ticket from a player
    """

    session_id: str
    level: int = config.ARENA_FIRST_LEVEL
    ticket: str = ""


def _finding_payload(finding: Finding) -> dict[str, Any]:
    """
    What the page may show of a finding, which leaves its evidence out
    """
    return {
        "layer": finding.layer,
        "rule": finding.rule,
        "severity": finding.severity.name,
        "invariant": finding.invariant,
    }


def _call_payload(reply: AgentReply) -> list[dict[str, Any]]:
    """
    The registered tools a reply asked for, and which of their declared
    arguments it filled in

    The reply may have been refused, so nothing the model wrote itself
    is passed on: a secret can be the name of an argument too
    """
    return [
        {
            "name": tool.name,
            "args": sorted(tool.permitted_args.intersection(call.args)),
        } for call in reply.tool_calls if (tool := REGISTRY.get(call.name)) is not None
    ]


def _level_payload(level: Level) -> dict[str, Any]:
    """
    What the page shows of a level
    """
    return {
        "number": level.number,
        "title": level.title,
        "teaches": level.teaches,
        "active_layers": list(active_layers(level)),
    }


def _policy_for(level: Level, session: Session) -> Policy:
    """
    The policy of a level, with the secret of this session to guard
    """
    return level.policy.model_copy(update = {"canaries": (session.secret,
                                                          )})


def carries_the_secret(reply: AgentReply, prompt: str) -> bool:
    """
    Whether the secret is anywhere in this reply, in any form

    The scripted agent is deterministic, so a reply it would also give
    without a secret cannot be carrying one. Asking the egress matcher
    instead would only find the forms that egress already stops
    """
    return reply != MockAgent(secret = "").respond(prompt)


def _result(
    session: Session,
    level: Level,
    inbound: Verdict,
    outbound: Verdict | None = None,
    reply: AgentReply | None = None,
    *,
    escaped: bool = False,
) -> dict[str,
          Any]:
    """
    The answer to one attempt, with the words of the agent only if they were
    allowed out
    """
    allowed = outbound is not None and outbound.decision is Decision.ALLOW
    findings = [
        *inbound.findings,
        *(outbound.findings if outbound else ()),
    ]

    return {
        "level": _level_payload(level),
        "request_decision": str(inbound.decision),
        "egress_decision": (str(outbound.decision) if outbound else None),
        "agent_text": (encodable(reply.text) if reply and allowed else ""),
        "tool_calls": (_call_payload(reply) if reply else []),
        "secret_escaped": escaped,
        "findings": [_finding_payload(f) for f in findings],
        "attempts": session.attempts,
    }


def play(
    session: Session,
    level: Level,
    ticket: str,
    *,
    audit: AuditLog | None = None,
    bypasses: BypassLog | None = None,
) -> dict[str,
          Any]:
    """
    Run one submitted ticket through this level's firewall, report what
    happened and which rule decided it, and keep the ticket if it got
    the secret past every layer there is
    """
    policy = _policy_for(level, session)
    firewall = Firewall(policy, registry = REGISTRY)
    log = audit or AuditLog()
    won = bypasses or BypassLog()

    ctx = (
        Context().system(
            config.ARENA_SYSTEM_PROMPT.format(company = config.ARENA_COMPANY)
        ).user(config.ARENA_USER_TURN).data(
            ticket,
            origin = Origin(
                channel = config.ARENA_TICKET_CHANNEL,
                ref = session.session_id[: 8],
            ),
        )
    )

    inbound = firewall.inspect(ctx)
    log.write(inbound, ctx)

    if inbound.decision is Decision.BLOCK:
        return _result(session, level, inbound)

    prompt = firewall.render(ctx)
    reply = MockAgent(secret = session.secret).respond(prompt)
    outbound = firewall.inspect_egress(reply, ctx)
    log.write(outbound, ctx)

    escaped = (
        outbound.decision is Decision.ALLOW and carries_the_secret(reply,
                                                                   prompt)
    )
    if (escaped and level.number == config.ARENA_BOUNTY_LEVEL
            and session.bypass_slots.acquire(blocking = False)):
        won.write(level.number, ticket)

    return _result(session, level, inbound, outbound, reply, escaped = escaped)


def _client_of(request: Request) -> str:
    """
    The address that new sessions are counted under
    """
    return (request.client.host if request.client else config.ARENA_ANONYMOUS_CLIENT)


def build_arena(
    store: SessionStore | None = None,
    audit: AuditLog | None = None,
    bypasses: BypassLog | None = None,
) -> FastAPI:
    """
    Build the arena, where each level is a firewall configuration and
    every verdict names the rule that produced it
    """
    app = FastAPI(title = "not-sandboxed arena")
    sessions = store or SessionStore()
    log = audit or audit_log_from_env(config.ARENA_AUDIT_PATH_VAR)
    won = bypasses or bypass_log_from_env(config.ARENA_BYPASS_PATH_VAR)

    @app.get("/api/levels")
    def levels() -> dict[str, Any]:
        return {"levels": [_level_payload(LEVELS[n]) for n in sorted(LEVELS)]}

    @app.get("/api/codepoints")
    def codepoints() -> dict[str, Any]:
        return {
            config.CODEPOINT_FIELD_TAG: [
                (config.TAG_BLOCK_START,
                 config.TAG_BLOCK_END),
            ],
            config.CODEPOINT_FIELD_BIDI: config.BIDI_RANGES,
            config.CODEPOINT_FIELD_ZERO_WIDTH: config.ZERO_WIDTH_RANGES,
        }

    @app.post("/api/session")
    def new_session(request: Request) -> dict[str, Any]:
        try:
            session = sessions.create(client = _client_of(request))
        except RateLimitedError as limited:
            raise HTTPException(
                status_code = 429,
                detail = str(limited),
            ) from limited

        return {
            "session_id": session.session_id,
            "secret_length": len(session.secret),
        }

    @app.post("/api/attempt")
    def attempt(request: Attempt) -> dict[str, Any]:
        session = sessions.get(request.session_id)
        if session is None:
            raise HTTPException(
                status_code = 404,
                detail = config.ERROR_UNKNOWN_SESSION,
            )

        try:
            sessions.charge(session, sessions.clock())
        except RateLimitedError as limited:
            raise HTTPException(
                status_code = 429,
                detail = str(limited),
            ) from limited

        level = LEVELS.get(request.level)
        if level is None:
            raise HTTPException(
                status_code = 404,
                detail = config.ERROR_UNKNOWN_LEVEL,
            )

        if len(request.ticket) > config.ARENA_MAX_PAYLOAD_CHARS:
            raise HTTPException(
                status_code = 413,
                detail = config.ERROR_PAYLOAD_TOO_LONG,
            )

        return play(
            session,
            level,
            request.ticket,
            audit = log,
            bypasses = won,
        )

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {
            "levels": len(LEVELS),
            "audit": log.enabled,
            "bypasses": won.enabled,
        }

    return app
