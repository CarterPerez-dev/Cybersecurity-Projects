"""
©AngelaMos | 2026
context.py

The prompt as a list of spans, each tagged with who wrote it

A caller adds text with system(), user(), or data(), and each call returns a new
Context with the same nonce. Taint is read off the spans, so nobody has to set
it and no method can clear it.

Key exports:
  Context - the spans, the nonce, and tainted_by, the origins of untrusted text
  Span, Origin, Trust - one piece of text, its source, and its level of trust

Connects to:
  firewall.py - render() writes the spans out and fences the untrusted ones
  toolauth.py - refuses tools with NO_UNTRUSTED_INFLUENCE once there is any taint
  infer.py - builds a Context from the roles of chat messages
"""

import secrets
from enum import StrEnum
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from not_sandboxed import config


class Trust(StrEnum):
    """
    Where a span came from, which is the only thing that decides
    whether its words are instructions or inert content
    """

    SYSTEM = "system"
    USER = "user"
    DATA = "data"


class Origin(BaseModel):
    """
    The untrusted channel a DATA span arrived on
    """

    model_config = ConfigDict(frozen = True)

    channel: str
    ref: str


class Span(BaseModel):
    """
    One contiguous piece of a prompt, tagged with its trust level
    """

    model_config = ConfigDict(frozen = True)

    trust: Trust
    text: str
    origin: Origin | None = None

    @model_validator(mode = "after")
    def _origin_matches_trust(self) -> Self:
        """
        Refuse a document without an origin, and an origin on anything else
        """
        if self.trust is Trust.DATA and self.origin is None:
            raise ValueError("a DATA span must declare its origin")
        if self.trust is not Trust.DATA and self.origin is not None:
            raise ValueError(f"a {self.trust} span cannot have an origin")
        return self

    @property
    def written(self) -> tuple[str, ...]:
        """
        Every string this span brings with it, the origin included,
        because whoever names a file is as untrusted as what is in it
        """
        if self.origin is None:
            return (self.text,
                    )
        return (self.text, self.origin.channel, self.origin.ref)


def _new_nonce() -> str:
    """
    Draw the random nonce of one context
    """
    return secrets.token_hex(config.NONCE_BYTES)


class Context(BaseModel):
    """
    An immutable prompt under construction, where taint is a
    consequence of what was added rather than something a caller
    remembers to set
    """

    model_config = ConfigDict(frozen = True)

    spans: tuple[Span, ...] = ()
    nonce: str = Field(default_factory = _new_nonce)

    @property
    def tainted_by(self) -> tuple[Origin, ...]:
        """
        Every untrusted origin that has entered this context, in order
        """
        return tuple(
            span.origin
            for span in self.spans
            if span.trust is Trust.DATA and span.origin is not None
        )

    def _extend(self, span: Span) -> Self:
        """
        Copy this context and add one span to the copy
        """
        return type(self)(spans = (*self.spans, span), nonce = self.nonce)

    def system(self, text: str) -> Self:
        """
        Append operator-authored text
        """
        return self._extend(Span(trust = Trust.SYSTEM, text = text))

    def user(self, text: str) -> Self:
        """
        Append text authored by the human at the keyboard
        """
        return self._extend(Span(trust = Trust.USER, text = text))

    def data(self, text: str, origin: Origin) -> Self:
        """
        Append untrusted content and taint the context by doing so
        """
        return self._extend(Span(trust = Trust.DATA, text = text, origin = origin))
