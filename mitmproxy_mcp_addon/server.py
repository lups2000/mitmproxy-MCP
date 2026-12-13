from mcp.server.fastmcp import FastMCP

from .tools import register_flow_control_tools
from .tools import register_flow_mark_tools
from .tools import register_flow_read_tools
from .tools import register_flow_transfer_tools
from .tools import register_option_tools

SUPPORTED_TRANSPORTS = {"sse", "streamable-http"}


mcp = FastMCP(
    "mitmproxy-mcp",
    instructions="Inspect HTTP flows captured from mitmproxy.",
    # Host and port come from the mcp_host and mcp_port mitmproxy options when the
    # addon starts; FastMCP's defaults (127.0.0.1:8000) match those options.
)

register_flow_read_tools(mcp)
register_flow_mark_tools(mcp)
register_flow_control_tools(mcp)
register_flow_transfer_tools(mcp)
register_option_tools(mcp)


async def run_transport_async(transport: str) -> None:
    _validate_transport(transport)

    if transport == "streamable-http":
        await mcp.run_streamable_http_async()
    else:
        await mcp.run_sse_async()


def _validate_transport(transport: str) -> None:
    if transport not in SUPPORTED_TRANSPORTS:
        supported = ", ".join(sorted(SUPPORTED_TRANSPORTS))
        raise ValueError(f"Unsupported MCP transport '{transport}'. Supported transports: {supported}")
