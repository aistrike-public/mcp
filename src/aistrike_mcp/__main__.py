"""The `aistrike-mcp` command: serves the tools over stdio."""

import logging
import os

from aistrike_mcp.api.client import AiStrikeClient
from aistrike_mcp.config import Settings
from aistrike_mcp.server import create_server


def main() -> None:
    logging.basicConfig(level=logging.WARNING)  # On stderr: stdout carries the MCP messages.
    try:
        settings = Settings.from_environment(os.environ)
    except ValueError as error:
        raise SystemExit(f"Check the AISTRIKE_ settings. {error}.") from None
    client = AiStrikeClient(settings)
    create_server(lambda: client).run("stdio")


if __name__ == "__main__":
    main()
