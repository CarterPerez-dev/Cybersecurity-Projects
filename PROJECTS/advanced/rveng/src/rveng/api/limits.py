"""
©AngelaMos | 2026
limits.py

Limits on what a request may send and ask for

A hex dump is cut off at MAX_HEX_BYTES, whatever length was asked for. What goes
over another limit is refused, a session name with status 422 and the rest with
413. MAX_DISASM_BYTES only counts for a function that is asked for by name. The
limit for one by address is the default of disassemble_at().

Key exports:
  MAX_BODY_BYTES, MAX_ANSWER_LEN, MAX_SESSION_LEN - how much a request may send
  MAX_HEX_BYTES, MAX_DISASM_BYTES - how much of a target it may ask for
  DEFAULT_SESSION - the session of a request that names none
  DEV_ORIGIN_REGEX - which other origins may read the API, in production too

Connects to:
  routes.py - applies the limits
  schemas.py - checks the answer and the session of a submission
  app.py - gives DEV_ORIGIN_REGEX to the CORS middleware
"""

MAX_HEX_BYTES = 4096
MAX_DISASM_BYTES = 65536
MAX_ANSWER_LEN = 8192
MAX_SESSION_LEN = 128
MAX_BODY_BYTES = 65536
DEFAULT_SESSION = "local"

DEV_ORIGIN_REGEX = r"^http://(localhost|127\.0\.0\.1)(:\d+)?$"
