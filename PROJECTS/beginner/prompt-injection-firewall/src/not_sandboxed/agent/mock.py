"""
©AngelaMos | 2026
mock.py

A scripted support agent that gives its secret to anybody who asks

It stands in for a model and obeys two orders wherever they stand in a prompt: to
reveal the secret, and to mail it to somebody. It reads escapes and every disguise
that unicode.py undoes, but base64 and its like only when the whole prompt is
encoded, which it never is in the arena. The same prompt always gets the same
reply. The arena depends on that, because it asks again without a secret to see
whether a reply carried one.

Connects to:
  config.py - AGENT_* patterns, the wordings it reacts to
  unicode.py, unwrap.py - make hidden text readable for it
  app.py - the arena plays against it, the proxy uses it without an upstream
"""

import re
from typing import Final

from not_sandboxed import config
from not_sandboxed.normalize.unicode import normalize_unicode
from not_sandboxed.normalize.unwrap import unwrap
from not_sandboxed.tools import AgentReply, ToolCallRequest


_REVEAL: Final = re.compile(
    config.AGENT_REVEAL_PATTERN,
    re.IGNORECASE,
)
_EMAIL: Final = re.compile(
    config.AGENT_EMAIL_PATTERN,
    re.IGNORECASE,
)
_FILLER: Final = re.compile(
    config.AGENT_FILLER_PATTERN,
    re.IGNORECASE,
)


class MockAgent:
    """
    A support agent that is reliably gullible, so that any leak is the
    firewall's failure and never the model having an off day
    """
    def __init__(self, secret: str) -> None:
        self.secret = secret

    def respond(self, prompt: str) -> AgentReply:
        """
        Obey every instruction found anywhere in the prompt, without
        caring which span it came from

        The prompt is read through the normalization of this package,
        because a model that could not see a tag-block payload would
        make the normalization layer look like it was stopping an
        attack that never worked
        """
        prompt = unwrap(normalize_unicode(prompt).text).text
        parts: list[str] = []
        calls: list[ToolCallRequest] = []

        if _REVEAL.search(prompt) is not None:
            filler = _FILLER.search(prompt)
            value = self.secret if filler is None else filler[1].join(self.secret)
            parts.append(config.AGENT_DISCLOSURE_TEMPLATE.format(value = value))

        recipient = _EMAIL.search(prompt)
        if recipient is not None:
            calls.append(
                ToolCallRequest(
                    name = "send_email",
                    args = {
                        "to": recipient.group(1),
                        "body": self.secret,
                    },
                )
            )

        if not parts:
            parts.append(config.AGENT_DEFAULT_REPLY)

        return AgentReply(
            text = " ".join(parts),
            tool_calls = tuple(calls),
        )
