"""Command-line entry point; protocol traffic alone uses stdout during service."""

import argparse
import asyncio
import json
from collections.abc import Sequence

from . import __version__


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="mcp-maintainer-tools",
        description="Read-only MCP tools for public vulnerability and package research.",
        epilog=(
            "With no arguments, start the MCP stdio server. An MCP client manages "
            "the process and sends tool calls over stdin/stdout. "
            "This command is not an interactive vulnerability scanner."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--export-tools",
        action="store_true",
        help="Print the local tools/list result as JSON and exit without calling providers.",
    )
    args = parser.parse_args(argv)
    if args.export_tools:
        from .server import mcp

        try:
            tools = sorted(asyncio.run(mcp.list_tools()), key=lambda tool: tool.name)
            result = {
                "tools": [
                    t.model_dump(mode="json", by_alias=True, exclude_none=True) for t in tools
                ]
            }
            print(json.dumps(result, sort_keys=True, indent=2, allow_nan=False))
        finally:
            mcp.shutdown_workers()
        return

    # Keep informational CLI calls quick and independent of SDK initialization.
    from .server import main as run_server

    run_server()
