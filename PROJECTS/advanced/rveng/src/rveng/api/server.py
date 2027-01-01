"""
©AngelaMos | 2026
server.py

ASGI entry point, which uvicorn starts as rveng.api.server:app
"""

from rveng.api.app import create_app


app = create_app()
