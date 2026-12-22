"""The error that the tools report."""

from mcp.server.mcpserver.exceptions import ToolError


class AiStrikeError(ToolError):
    """A failed API call, with a message that is safe to show to the model."""
