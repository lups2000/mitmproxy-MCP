"""Script entry point for mitmproxy's -s option.

mitmproxy loads -s scripts by file path and puts the script's folder on sys.path.
This file lives in its own folder so the package's internal modules (config,
server, tools, ...) don't become importable as top-level names.
"""

from mitmproxy_mcp_addon.addon import addons

__all__ = ["addons"]
