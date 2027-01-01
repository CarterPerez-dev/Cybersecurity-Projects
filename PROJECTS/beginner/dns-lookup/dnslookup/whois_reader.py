"""
ⒸAngelaMos | 2026
whois_reader.py

Reading of a WHOIS reply in a process that can be stopped

python-whois searches a reply with patterns, and some of them run for hours on
a short text that was made up for that. No thread can end such a search, because
Python lets none run until it is over. An alarm signal could, but only in the
main thread and not on Windows. A process can always be stopped from outside, so
each reply is read in one of its own.

Both ends of it are in this file. read_in_time() runs in the tool and stops the
process when the time is over. main() runs in the process. They send each other
JSON in plain ASCII, which is the same in every encoding. The process starts anew
for each reply, so this file imports the library and nothing else of the tool.

The process has to find the same modules as the tool, so it is told first where
to look for them. PYTHONPATH could not hold a folder with a colon in its name. The
current folder is left out, because a file in it can be named like a module.

If the tool is killed while it waits, nobody is left to stop the process. It
therefore ends itself after twice the time.

Key exports:
  READING_TIME - Seconds after which the reading of a reply is given up
  PROGRAM - What Python runs in the process
  read_in_time() - Reads a reply with the parser for its domain, or raises TimeoutError

Connects to:
  whois_lookup.py - read_in_time() called in read_reply()
"""

from __future__ import annotations

import faulthandler
import json
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from whois import WhoisEntry
from whois.exceptions import WhoisDomainNotFoundError, WhoisError


READING_TIME = 10.0
DATE = "isoformat"
PROGRAM = f"""
import json, sys
sys.path, *question = json.load(sys.stdin.buffer)
from {__name__} import main
main(*question)
"""


def mark_date(date: datetime) -> dict[str, str]:
    """
    Write a date as an object, so that it cannot be taken for a text
    """
    return {DATE: date.isoformat()}


def restore_date(value: dict[str, Any]) -> Any:
    """
    Turn an object that stands for a date back into one
    """
    return datetime.fromisoformat(value[DATE]) if DATE in value else value


def module_folders() -> list[str]:
    """
    List where the tool finds its modules, without the current folder
    """
    own_folder = str(Path(__file__).parents[1])
    folders = [folder for folder in sys.path if isinstance(folder, str) and folder]
    return folders if own_folder in folders else [own_folder, *folders]


def read_in_time(domain: str, text: str) -> dict[str, Any]:
    """
    Read a reply with the parser for its domain, or give up on it when the time is over
    """
    question = json.dumps([module_folders(), READING_TIME, domain, text])
    try:
        reader = subprocess.run(
            [sys.executable,
             "-P",
             "-c",
             PROGRAM],
            input = question.encode(),
            env = os.environ | {
                "PYTHONPATH": "",
                "PYTHON_COLORS": "0"
            },
            capture_output = True,
            check = True,
            timeout = READING_TIME,
        )
    except subprocess.TimeoutExpired:
        raise TimeoutError("its reply takes too long to read") from None
    except subprocess.CalledProcessError as e:
        output = e.stderr.decode(errors = "replace").splitlines()
        reason = output[-1] if output else e
        raise RuntimeError(f"The reply could not be read: {reason}") from e
    except OSError as e:
        raise RuntimeError(f"The reply could not be read: {e}") from e

    fields: dict[str, Any] | None
    fields, error, is_missing = json.loads(reader.stdout, object_hook = restore_date)
    if fields is None:
        raise WhoisDomainNotFoundError(error) if is_missing else WhoisError(error)

    return fields


def main(limit: float, domain: str, text: str) -> None:
    """
    Read a reply, and write its fields or the error of the library to stdout
    """
    faulthandler.dump_traceback_later(2 * limit, exit = True)
    try:
        entry = WhoisEntry.load(domain, text)
        answer = json.dumps([entry, None, False], default = mark_date)
    except Exception as e:
        is_missing = isinstance(e, WhoisDomainNotFoundError)
        answer = json.dumps([None, str(e), is_missing])

    sys.stdout.buffer.write(answer.encode())
