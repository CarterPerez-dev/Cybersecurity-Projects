"""
©AngelaMos | 2026
app.py

Emulator of an API that creates and deletes personal access tokens

GitHub has no API that creates them, so the GitHub rotator of cre only
runs against this one. The verify step of the rotator asks /user whether
the new token works. So /user answers only to a token that was issued
here and not deleted since. Anybody may create and delete tokens. They
are kept in memory and are gone after a restart. All of it comes with
Python, so the container has nothing to install. The specs run it with
the python3 of the developer, which has to be 3.10 or newer.

Key exports:
  Api - the answers, one method for each HTTP method
  HOST, PORT - where it listens, from the environment or 0.0.0.0:7000

Connects to:
  docker-compose.yml - runs it as the service fake-github
  client.cr (github) - sends the requests
  fake_github.cr - gives the specs of cre the same answers
  fake_github_spec.cr - compares the two
"""

import json
import os
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import count

HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "7000"))

TOKENS_PATH = "/user/personal-access-tokens"
FIRST_ID = 100_000

next_ids = count(FIRST_ID)
live_tokens: dict[int, str] = {}


class Api(BaseHTTPRequestHandler):
    """
    Answers the requests of cre and of the health check
    """

    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        """
        Answer everybody at /, and the owner of a live token at /user
        """
        scheme, _, token = self.headers.get("Authorization", "").partition(" ")
        if self.path == "/":
            self.answer(HTTPStatus.OK, {"current_user_url": "/user"})
        elif self.path != "/user":
            self.answer(HTTPStatus.NOT_FOUND, {"message": "Not Found"})
        elif scheme == "Bearer" and token in live_tokens.values():
            self.answer(HTTPStatus.OK, {"login": "fake-bot", "id": 1})
        else:
            self.answer(HTTPStatus.UNAUTHORIZED, {"message": "Bad credentials"})

    def do_POST(self) -> None:
        """
        Issue a token that ends after as many days as the caller asks for
        """
        if self.path != TOKENS_PATH:
            self.answer(HTTPStatus.NOT_FOUND, {"message": "Not Found"})
            return

        size = int(self.headers["Content-Length"])
        wanted = json.loads(self.rfile.read(size))
        days = timedelta(days=wanted["expires_in_days"])
        end = datetime.now(timezone.utc) + days
        token_id = next(next_ids)
        live_tokens[token_id] = f"ghp_fake_{token_id}"
        self.answer(
            HTTPStatus.CREATED,
            {
                "id": token_id,
                "token": live_tokens[token_id],
                "expires_at": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
        )

    def do_DELETE(self) -> None:
        """
        Delete a token, or answer 404 if there is none with this id
        """
        parent, _, token_id = self.path.rpartition("/")
        known = parent == TOKENS_PATH and token_id.isdecimal()
        if known and live_tokens.pop(int(token_id), None):
            self.answer(HTTPStatus.NO_CONTENT)
        else:
            self.answer(HTTPStatus.NOT_FOUND, {"message": "Not Found"})

    def answer(
        self,
        status: HTTPStatus,
        body: dict[str, str | int] | None = None,
    ) -> None:
        """
        Send the status, and the body as JSON if there is one
        """
        content = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        if content:
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)


if __name__ == "__main__":
    server = ThreadingHTTPServer((HOST, PORT), Api)
    print(f"listening on {HOST}:{server.server_port}", flush=True)
    server.serve_forever()
