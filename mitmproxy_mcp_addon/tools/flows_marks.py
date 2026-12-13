from mcp.server.fastmcp import FastMCP

from ..controllers import mitmproxy_controller
from ..markers import normalize_marker


def register_flow_mark_tools(mcp: FastMCP) -> None:
    @mcp.tool()
    def mark_flow(flow_id: str, marker: str = "red") -> dict:
        """Set a mitmproxy marker on one real flow.

        This changes real mitmproxy state and the result is reflected in the mitmproxy
        UI and in the MCP read tools.
        Use this when you want to visually classify or keep track of a flow.
        flow_id must be a mitmproxy flow id. marker accepts color names red,
        orange, yellow, green, blue, purple, brown, or mitmproxy marker strings
        such as :red_circle: and :large_blue_circle:.
        Use comment_flow if you want explanatory text rather than a visual marker.
        """
        normalized_marker = normalize_marker(marker)
        return mitmproxy_controller.set_flow_marker(flow_id, normalized_marker)

    @mcp.tool()
    def unmark_flow(flow_id: str) -> dict | None:
        """Remove the mitmproxy marker from one real flow.

        This changes real mitmproxy state and removes the marker from the mitmproxy UI
        and from the MCP read projection.
        Use this when a previously marked flow should no longer stand out.
        flow_id must be a mitmproxy flow id returned by a flow-listing tool.
        """
        return mitmproxy_controller.set_flow_marker(flow_id, "")

    @mcp.tool()
    def comment_flow(flow_id: str, comment: str) -> dict:
        """Set or replace the mitmproxy comment on one real flow.

        This changes real mitmproxy state and is reflected in the mitmproxy UI and in
        the MCP read tools.
        Use this when you want to attach human- or agent-readable notes to a flow.
        flow_id must be a mitmproxy flow id. Pass an empty string to clear the
        existing comment.
        Use mark_flow if you want lightweight visual categorization instead.
        """
        return mitmproxy_controller.set_flow_comment(flow_id, comment)

    @mcp.tool()
    def mark_flows(flow_filter: str, marker: str = "red") -> dict:
        """Set a mitmproxy marker on every flow matching a filter, in one call.

        This changes real mitmproxy state and is reflected in the mitmproxy UI.
        flow_filter uses the same mitmproxy filter syntax as list_captured_flows,
        for example "~u example" or "~d example.com & ~c 500". marker accepts the same
        values as mark_flow; an empty string removes markers.
        Returns how many flows were marked. Use get_flow_count with the same filter
        first if you want to check the scope.
        """
        normalized_marker = normalize_marker(marker) if marker else ""
        return mitmproxy_controller.mark_flows(flow_filter, normalized_marker)

    @mcp.tool()
    def comment_flows(flow_filter: str, comment: str) -> dict:
        """Set or replace the mitmproxy comment on every flow matching a filter.

        This changes real mitmproxy state and is reflected in the mitmproxy UI.
        flow_filter uses the same mitmproxy filter syntax as list_captured_flows.
        Pass an empty comment to clear comments. Returns how many flows were changed.
        """
        return mitmproxy_controller.comment_flows(flow_filter, comment)
