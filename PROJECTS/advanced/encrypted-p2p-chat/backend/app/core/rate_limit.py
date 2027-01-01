"""
©AngelaMos | 2026
rate_limit.py

Limiter that counts HTTP requests per client address, in the memory of the process
"""

from slowapi import Limiter
from slowapi.util import get_remote_address


limiter = Limiter(key_func = get_remote_address)
