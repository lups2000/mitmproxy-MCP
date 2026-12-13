"""Start mitmweb, mitmdump, or the mitmproxy console UI with the MCP addon loaded."""

from __future__ import annotations

from collections.abc import Sequence
from importlib import metadata
from pathlib import Path
import sys

PROG = "mitmproxy-mcp-addon"
ADDON_SCRIPT = Path(__file__).parent / "script" / "mitmproxy_mcp_addon_script.py"
DEFAULT_COMMAND = "web"
# Subcommand -> function name in mitmproxy.tools.main.
TOOL_ENTRY_POINTS = {
    "web": "mitmweb",
    "dump": "mitmdump",
    "tui": "mitmproxy",
}

USAGE = f"""\
usage: {PROG} [web|dump|tui] [mitmproxy options...]
       {PROG} addon-path
       {PROG} --version

Start a mitmproxy tool with the MCP server addon loaded.

commands:
  web         mitmweb, the browser UI (default)
  dump        mitmdump, no UI
  tui         mitmproxy, the console UI (macOS, Linux, or WSL)
  addon-path  print the addon script path, for -s in your own mitmproxy

Options after the command go to the mitmproxy tool unchanged, for example:
  {PROG} dump -p 9090 -w traffic.mitm
Run "{PROG} dump --help" to see the tool's own options.

MCP options (pass with --set name=value):
  mcp_host       MCP server host (default 127.0.0.1)
  mcp_port       MCP server port (default 8000)
  mcp_transport  streamable-http (default) or sse
"""


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    command = args[0] if args else DEFAULT_COMMAND

    if command in ("-h", "--help", "help"):
        print(USAGE, end="")
        return 0
    if command == "--version":
        print(_version())
        return 0
    if command == "addon-path":
        print(ADDON_SCRIPT)
        return 0

    if command in TOOL_ENTRY_POINTS:
        tool_args = args[1:]
    elif command.startswith("-"):
        # Options without a command, such as "-p 9090", go to the default tool.
        command, tool_args = DEFAULT_COMMAND, args
    else:
        print(f"{PROG}: unknown command '{command}'\n", file=sys.stderr)
        print(USAGE, end="", file=sys.stderr)
        return 2

    # Imported here so --help, --version, and addon-path stay fast.
    from mitmproxy.tools import main as mitmproxy_main

    run_tool = getattr(mitmproxy_main, TOOL_ENTRY_POINTS[command])
    return run_tool(["-s", str(ADDON_SCRIPT), *tool_args]) or 0


def _version() -> str:
    from mitmproxy.version import VERSION as mitmproxy_version

    return f"{PROG} {metadata.version(PROG)} (mitmproxy {mitmproxy_version})"
