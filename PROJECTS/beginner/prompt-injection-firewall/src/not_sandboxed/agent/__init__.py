"""
©AngelaMos | 2026
__init__.py

The interface of a model that the proxy can put behind the firewall

respond() gets the finished prompt and returns the prose and the tool calls that
the model asked for. It must not run those calls itself, because the firewall
judges them only after respond() has returned.

Key exports:
  Agent - the protocol, with respond() as its one method

Connects to:
  app.py - build_app() of the proxy takes an Agent as its upstream
  mock.py - MockAgent, the scripted agent that fits it
  tools.py - AgentReply, what respond() returns
"""

from typing import Protocol

from not_sandboxed.tools import AgentReply


class Agent(Protocol):
    """
    Anything that turns a rendered prompt into a reply, whether that is
    the deterministic mock, a local model, or a hosted one
    """
    def respond(self, prompt: str) -> AgentReply:
        """
        Produce a reply for this prompt
        """
        ...
