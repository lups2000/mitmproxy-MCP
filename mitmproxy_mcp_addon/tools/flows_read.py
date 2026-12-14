from typing import Literal

from mcp.server.fastmcp import FastMCP

from ..bodies import DEFAULT_PAGE_CHARS
from ..bodies import build_body_page
from ..controllers import mitmproxy_controller
from ..store import SortField
from ..store import flow_projection_store


def register_flow_read_tools(mcp: FastMCP) -> None:
    @mcp.tool()
    def list_captured_flows(
        limit: int = 20,
        offset: int = 0,
        flow_filter: str | None = None,
        error_only: bool = False,
        host: str | None = None,
        method: str | None = None,
        status_code: int | None = None,
        path_contains: str | None = None,
        sort_by: SortField | None = None,
        descending: bool = False,
    ) -> list[dict]:
        """List redacted summaries of flows currently present in mitmproxy's view.

        This reads from the MCP flow projection, which mirrors mitmproxy's current
        HTTP flow state without exposing raw unredacted objects.
        Use this for browsing traffic before calling get_captured_flow or a
        state-changing flow tool.
        flow_filter is a mitmproxy filter expression, the same syntax as the mitmproxy
        UI's search, and is the most flexible way to find flows:
        ~u text (anywhere in the URL, domain included), ~d example.com (domain and
        subdomains), ~c 404 (status code), ~m POST, ~t json (content type),
        ~h text / ~hq / ~hs (headers), ~b text / ~bq / ~bs (bodies), ~e (errors),
        ~marked. Combine with & (and), | (or), ! (not), and parentheses, for example
        "~d example.com & ~c 500" or "~u login | ~u auth". Values are regular
        expressions; quote values that contain spaces.
        All filters are combined with AND semantics. host is the domain as shown in the
        mitmproxy UI and must match exactly. path_contains matches the URL path without the
        query string. error_only includes HTTP 4xx/5xx responses and mitmproxy
        transport errors.
        Flows are listed in arrival order unless sort_by is set; use descending=true for
        the slowest or largest first. Flows without a value come last. limit and offset
        apply after sorting. response_transfer_size is the size sent over the network,
        as shown in the mitmproxy UI; response_body_size is the size after decompression.
        """
        return flow_projection_store.list_flows(
            limit=limit,
            offset=offset,
            sort_by=sort_by,
            descending=descending,
            flow_ids=_matching_flow_ids(flow_filter),
            marked=None,
            error_only=error_only,
            host=host,
            method=method,
            status_code=status_code,
            path_contains=path_contains,
        )

    @mcp.tool()
    def get_captured_flow(flow_id: str) -> dict | None:
        """Get one redacted flow detail by mitmproxy flow id.

        This reads from the MCP flow projection and returns detailed request,
        response, marker, comment, interception, and error information for one flow.
        Use this after list_captured_flows when you need more detail before acting.
        Body previews are cut short; use get_flow_body to read a whole body.
        flow_id must be a mitmproxy flow id returned by list_captured_flows,
        list_marked_flows, get_intercepted_flows, or another flow tool result.
        """
        return flow_projection_store.get_flow(flow_id)

    @mcp.tool()
    def get_flow_body(
        flow_id: str,
        side: Literal["request", "response"] = "response",
        offset: int = 0,
        max_chars: int = DEFAULT_PAGE_CHARS,
        pretty: bool = False,
    ) -> dict:
        """Read the full, decompressed body of one flow's request or response.

        get_captured_flow only includes a short preview; use this to read the whole body.
        Secret fields in JSON and form bodies are redacted, as in the previews.
        Long bodies come in pages of up to max_chars characters (at most 100000): while
        has_more is true, call again with offset set to next_offset. pretty=true indents
        JSON so it's easier to read. Binary bodies such as images return only their
        content type and size. If the body isn't available, for example because there's
        no response yet, available is false and reason explains why.
        """
        source = mitmproxy_controller.get_body_source(flow_id, side)
        return build_body_page(source, offset, max_chars, pretty)

    @mcp.tool()
    def get_flow_count(
        flow_filter: str | None = None,
        marked: bool | None = None,
        error_only: bool = False,
        host: str | None = None,
        method: str | None = None,
        status_code: int | None = None,
        path_contains: str | None = None,
    ) -> dict[str, int]:
        """Count flows currently present in mitmproxy's view.

        This reads from the MCP flow projection and does not modify mitmproxy state.
        Use this before listing when you want result size, pagination planning,
        or a cheap existence check.
        It supports the same filters as list_captured_flows, including flow_filter,
        and those filters are combined with AND semantics.
        """
        return {
            "count": flow_projection_store.get_flow_count(
                flow_ids=_matching_flow_ids(flow_filter),
                marked=marked,
                error_only=error_only,
                host=host,
                method=method,
                status_code=status_code,
                path_contains=path_contains,
            )
        }

    @mcp.tool()
    def diff_flows(left_flow_id: str, right_flow_id: str) -> dict:
        """Compare two flows using the redacted MCP flow projection.

        This reads from the MCP flow projection and does not modify mitmproxy state.
        Use this when you want to understand how two captured flows differ across
        request, response, marker, comment, interception, and error fields.
        left_flow_id and right_flow_id must be mitmproxy flow ids returned by
        flow-listing tools. The comparison uses redacted MCP-visible data, not raw
        unredacted flow objects.
        """
        return flow_projection_store.diff_flows(left_flow_id, right_flow_id)

    @mcp.tool()
    def list_marked_flows(limit: int = 20, offset: int = 0) -> list[dict]:
        """List redacted summaries for flows with any mitmproxy marker set.

        This reads from the MCP flow projection and reflects the real marker state
        currently visible in the mitmproxy UI.
        Use this after mark_flow when you want to review the current marked subset.
        limit and offset are for pagination.
        """
        return flow_projection_store.list_flows(limit=limit, offset=offset, marked=True, error_only=False)

    @mcp.tool()
    def get_intercepted_flows(limit: int = 20, offset: int = 0) -> list[dict]:
        """List redacted summaries for flows that are currently intercepted.

        This reads from the MCP flow projection and reflects real mitmproxy
        interception state.
        Use this before resume_flow, resume_all, or kill_flow when you need to
        inspect the flows that are currently paused.
        limit and offset are for pagination.
        """
        return flow_projection_store.list_flows(
            limit=limit,
            offset=offset,
            marked=None,
            intercepted=True,
            error_only=False,
        )


def _matching_flow_ids(flow_filter: str | None) -> list[str] | None:
    return mitmproxy_controller.resolve_flow_ids(flow_filter) if flow_filter else None
