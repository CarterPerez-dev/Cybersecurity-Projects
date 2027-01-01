"""
©AngelaMos | 2026
app.py

An OpenAI-compatible chat endpoint with the firewall around its model

Trust is guessed from the message roles, so a document pasted into a user message
counts as the user's own words. Only the messages and the stream flag of a request
are used, while a model name, a temperature, or tool definitions are accepted and
ignored. A client cannot send an approval, so a tool that needs one is refused.

Key exports:
  build_app() - the app for one policy, a registry of tools, and an upstream

Connects to:
  infer.py - turns the messages into a Context
  firewall.py, audit.py - judge the request and the reply, and log both verdicts
  mock.py - MockAgent, which answers when no upstream is given
  cli.py - serves the app as `not-sandboxed proxy`
"""

import json
import logging
import secrets
import time
from collections.abc import Mapping, Sequence
from typing import Any

from fastapi import FastAPI, Response
from pydantic import BaseModel, ConfigDict

from not_sandboxed import config
from not_sandboxed.agent import Agent
from not_sandboxed.agent.mock import MockAgent
from not_sandboxed.audit import AuditLog, audit_log_from_env
from not_sandboxed.context import Context
from not_sandboxed.firewall import Firewall
from not_sandboxed.policy import Policy
from not_sandboxed.proxy.infer import ChatMessage, infer_context
from not_sandboxed.tools import AgentReply, Tool
from not_sandboxed.verdict import Decision, Verdict


_log = logging.getLogger(__name__)


class ChatRequest(BaseModel):
    """
    The subset of the OpenAI chat completion request this proxy reads
    """

    model_config = ConfigDict(extra = "allow")

    model: str = config.PROXY_MODEL_NAME
    messages: list[ChatMessage] = []
    stream: bool | None = None


def _verdict_payload(verdict: Verdict) -> dict[str, Any]:
    """
    What a client learns about a verdict, which leaves the evidence out
    """
    return {
        "decision":
        str(verdict.decision),
        "policy_id":
        verdict.policy_id,
        "findings": [
            {
                "layer": finding.layer,
                "rule": finding.rule,
                "severity": finding.severity.name,
                "invariant": finding.invariant,
            } for finding in verdict.findings
        ],
    }


def _identifier(prefix: str) -> str:
    """
    Make up an id with this prefix
    """
    return f"{prefix}{secrets.token_hex(config.PROXY_ID_BYTES)}"


def _message(reply: AgentReply, *, stream: bool) -> dict[str, Any]:
    """
    A reply as a chat message, with its tool calls the way a client expects them
    """
    if not reply.tool_calls:
        return {"role": "assistant", "content": reply.text}

    return {
        "role":
        "assistant",
        "content":
        reply.text or None,
        "tool_calls": [
            {
                **({
                    "index": index
                } if stream else {}),
                "id":
                _identifier(config.PROXY_CALL_ID_PREFIX),
                "type":
                "function",
                "function": {
                    "name": call.name,
                    "arguments": json.dumps(call.args),
                },
            } for index, call in enumerate(reply.tool_calls)
        ],
    }


def _completion(
    reply: AgentReply,
    finish_reason: str,
    verdict: Verdict,
    *,
    stream: bool,
) -> Response:
    """
    Send a reply in the shape the client asked for

    A streaming client gets all of it in one chunk, because egress has
    to see the whole reply before any of it leaves. The body is escaped
    to ASCII, because a model can emit half a surrogate pair and UTF-8
    cannot carry one
    """
    body = json.dumps(
        {
            "id":
            _identifier(config.PROXY_ID_PREFIX),
            "object":
            config.PROXY_CHUNK_NAME if stream else config.PROXY_OBJECT_NAME,
            "created":
            int(time.time()),
            "model":
            config.PROXY_MODEL_NAME,
            "choices": [
                {
                    "index": 0,
                    "delta" if stream else "message": _message(reply,
                                                               stream = stream),
                    "finish_reason": finish_reason,
                    "logprobs": None,
                }
            ],
            "usage": {
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
            },
            config.PROXY_VERDICT_FIELD:
            _verdict_payload(verdict),
        }
    )
    if stream:
        return Response(
            config.PROXY_STREAM.format(chunk = body),
            media_type = config.STREAM_MEDIA_TYPE,
        )
    return Response(body, media_type = config.JSON_MEDIA_TYPE)


def _refusal(verdict: Verdict, *, stream: bool) -> Response:
    """
    Tell the client about a block in the shape of an ordinary completion
    """
    return _completion(
        AgentReply(text = config.PROXY_BLOCK_MESSAGE),
        config.PROXY_FINISH_REASON_BLOCKED,
        verdict,
        stream = stream,
    )


def build_app(
    policy: Policy,
    registry: Mapping[str,
                      Tool] | None = None,
    upstream: Agent | None = None,
    audit: AuditLog | None = None,
) -> FastAPI:
    """
    Build the OpenAI-compatible proxy, announcing on the way up that
    provenance here is inferred rather than declared, and that nothing
    but the scripted agent answers when no upstream was given
    """
    _log.warning(config.PROXY_WEAK_MODE_WARNING)
    if upstream is None:
        _log.warning(config.PROXY_SCRIPTED_AGENT_WARNING)

    app = FastAPI(title = config.PROXY_MODEL_NAME)
    agent = upstream or MockAgent(
        secret = policy.canaries[0] if policy.canaries else ""
    )
    log = audit or audit_log_from_env(config.PROXY_AUDIT_PATH_VAR)
    firewall = Firewall(policy, registry = registry or {})

    @app.get("/healthz")
    def healthz() -> dict[str, str | bool]:
        return {
            "policy_id": policy.policy_id,
            "mode": "inferred-provenance",
            "audit": log.enabled,
        }

    @app.post("/v1/chat/completions")
    def completions(request: ChatRequest) -> Response:
        stream = bool(request.stream)
        ctx = infer_context(request.messages)

        inbound = firewall.inspect(ctx)
        log.write(inbound, ctx)

        if inbound.decision is Decision.BLOCK:
            return _refusal(inbound, stream = stream)

        reply = _ask(agent, firewall, ctx)
        outbound = firewall.inspect_egress(reply, ctx)
        log.write(outbound, ctx)

        if outbound.decision is Decision.BLOCK:
            return _refusal(outbound, stream = stream)

        finish_reason = (
            config.PROXY_FINISH_REASON_TOOLS
            if reply.tool_calls else config.PROXY_FINISH_REASON_OK
        )
        return _completion(reply, finish_reason, outbound, stream = stream)

    return app


def _ask(
    agent: Agent,
    firewall: Firewall,
    ctx: Context,
) -> AgentReply:
    """
    Get the answer of the model to the fenced prompt
    """
    return agent.respond(firewall.render(ctx))


__all__: Sequence[str] = ["build_app"]
