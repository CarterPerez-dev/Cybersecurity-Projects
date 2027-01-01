"""
©AngelaMos | 2026
redis_server.py

A small Redis for tests, which can refuse, take its time or fall asleep

It counts and knows the commands of the limiter and of the health check.
Its threads are its own, because a route can wait for Redis on the event
loop, where a server that belongs to the test could not answer.

Key exports:
  RedisServer - runs on a free port as long as its with block

Connects to:
  integration/test_shared_limits.py, integration/test_health.py - ask it
"""

import contextlib
import socketserver
import threading
import time
from collections import Counter
from typing import Any, Self


OK = "+OK"

FIXED_REPLIES = {
    "HELLO": "%1\r\n+proto\r\n:3",
    "PING": "+PONG",
}


class RedisServer(socketserver.ThreadingTCPServer):
    """
    Counts like Redis, until a test wants something else

    is_known and is_awake are for the ones that look for it and that ask it, who wait
    as long as a test has cleared them
    """
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), Conversation)
        self.port = self.server_address[1]
        self.questions: list[str] = []
        self.transactions = 0
        self.counters: Counter[str] = Counter()
        self.windows: dict[str, float] = {}
        self.refusals: dict[str, str] = {}
        self.seconds_for_a_transaction = 0.0
        self.is_known = threading.Event()
        self.is_awake = threading.Event()
        self.recover()

    def __enter__(self) -> Self:
        """
        Begin to serve
        """
        threading.Thread(target = self.serve_forever, daemon = True).start()
        return self

    def __exit__(self, *_: Any) -> None:
        """
        Leave nobody waiting, and stop
        """
        self.recover()
        self.shutdown()
        self.server_close()

    def recover(self) -> None:
        """
        Forget all troubles, and answer whoever is still waiting
        """
        self.refusals.clear()
        self.seconds_for_a_transaction = 0.0
        self.is_known.set()
        self.is_awake.set()

    def let_windows_end_in(self, seconds: float) -> None:
        """
        Act as if all windows had begun a while ago
        """
        self.windows = dict.fromkeys(self.windows, time.monotonic() + seconds)

    def answer(self, name: str, *words: str) -> str:
        """
        Do what a command says, or refuse it
        """
        if name in self.refusals:
            return f"-{self.refusals[name]}"
        if name == "INCRBY":
            key, amount = words
            self.counters[key] += int(amount)
            return f":{self.counters[key]}"
        if name == "EXPIRE":
            key, seconds, _ = words
            is_new = key not in self.windows
            self.windows.setdefault(key, time.monotonic() + int(seconds))
            return f":{int(is_new)}"
        if name == "PTTL":
            [key] = words
            return f":{int((self.windows[key] - time.monotonic()) * 1000)}"
        return FIXED_REPLIES.get(name, OK)


class Conversation(socketserver.StreamRequestHandler):
    """
    One connection, with the transaction that is open on it
    """
    disable_nagle_algorithm = True
    server: RedisServer

    def handle(self) -> None:
        """
        Answer one command after the other, those of a transaction at its end
        """
        results: list[str] | None = None
        with contextlib.suppress(ConnectionError):
            while size := self.rfile.readline()[1 :]:
                name, *words = [self.read_word() for _ in range(int(size))]
                self.server.questions.append(name)
                self.server.is_awake.wait()

                if name == "EXEC":
                    self.server.transactions += 1
                    time.sleep(self.server.seconds_for_a_transaction)
                    reply = self.close_transaction(results or [])
                    results = None
                else:
                    reply = self.server.answer(name, *words)
                    if results is not None:
                        results.append(reply)
                        reply = reply if reply.startswith("-") else "+QUEUED"
                    if name == "MULTI":
                        results = []
                self.wfile.write(f"{reply}\r\n".encode())

    def read_word(self) -> str:
        """
        Read one word of a command, which its length comes before
        """
        length = int(self.rfile.readline()[1 :])
        return self.rfile.read(length + len("\r\n")).decode().strip()

    def close_transaction(self, results: list[str]) -> str:
        """
        Hand over all results, or none if a command was refused
        """
        if any(result.startswith("-") for result in results):
            return "-EXECABORT Transaction discarded because of previous errors."
        return "\r\n".join([f"*{len(results)}", *results])
