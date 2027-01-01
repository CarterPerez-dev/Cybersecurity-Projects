"""
ⒸAngelaMos | 2025
main.py

Application entry point with uvicorn server command

Serves the app on port 8000 of every interface. In development it reloads when
a file changes, and DEBUG turns on debug logging. The containers do without
this file and start uvicorn with app.factory:create_app themselves.

Connects to:
  factory.py - create_app() builds the app
  config.py - host, port, ENV and DEBUG
"""

import uvicorn

from app.config import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    settings,
)


def main() -> None:
    """
    Run the FastAPI application with uvicorn
    """
    uvicorn.run(
        "app.factory:create_app",
        factory = True,
        host = DEFAULT_HOST,
        port = DEFAULT_PORT,
        reload = settings.is_development,
        log_level = "debug" if settings.DEBUG else "info",
        access_log = True,
    )


if __name__ == "__main__":
    main()
