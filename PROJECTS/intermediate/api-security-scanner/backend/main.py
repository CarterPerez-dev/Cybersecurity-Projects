"""
ⒸCertGames.com | 2026
ⒸAngelaMos | CarterPerez-dev
main.py
----

API Security Scanner FastAPI entry point

Importing this file creates the tables and builds the app. The containers
load it as main:app, with uvicorn in development and gunicorn in production.
Run directly, it starts uvicorn on BACKEND_HOST and BACKEND_PORT.

Key exports:
  app - the FastAPI application

Connects to:
  factory.py - create_app() builds the app
  config.py - host, port, and DEBUG, which turns on reloading
  conftest.py, test_deployment.py - send their requests to this app
"""

import uvicorn

from config import settings
from factory import create_app


app = create_app()

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host = settings.BACKEND_HOST,
        port = settings.BACKEND_PORT,
        reload = settings.DEBUG,
    )
