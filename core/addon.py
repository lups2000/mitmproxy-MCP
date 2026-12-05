from __future__ import annotations

import asyncio
from itertools import islice
import logging
import threading

from mitmproxy import ctx
from mitmproxy import http
from mitmproxy.addons import view as view_addon

from .controllers import mitmproxy_controller
from .server import mcp
from .server import run_transport_async
from .server import SUPPORTED_TRANSPORTS

from .store import flow_projection_store


logger = logging.getLogger(__name__)

# Marks a view this addon created itself. Stored on the view instead of the addon
# because mitmproxy creates a new addon instance whenever the script is reloaded.
_OWNED_VIEW_ATTR = "_mitmproxy_mcp_owned"


class MCPFlowCaptureAddon:
    def __init__(self) -> None:
        self._mcp_thread: threading.Thread | None = None
        self._view = None

    def load(self, loader) -> None:
        loader.add_option("mcp_host", str, "127.0.0.1", "Host for the embedded MCP server.")
        loader.add_option("mcp_port", int, 8000, "Port for the embedded MCP server.")
        loader.add_option(
            "mcp_transport",
            str,
            "streamable-http",
            "Transport for the embedded MCP server.",
            choices=sorted(SUPPORTED_TRANSPORTS),
        )
        self._ensure_view(loader.master)

    def _ensure_view(self, master) -> None:
        """Add mitmproxy's view addon when the host tool doesn't provide one.

        mitmweb and the console UI load a view, but mitmdump doesn't, because it is
        designed to stream flows without keeping them. The MCP read model and flow
        commands such as view.flows.resolve need a view, so add one here. That view is
        kept to the newest max_flows flows so a long-running mitmdump has flat memory.
        """
        if master.addons.get("view") is not None:
            return
        owned_view = view_addon.View()
        setattr(owned_view, _OWNED_VIEW_ATTR, True)
        master.addons.add(owned_view)
        logger.info(
            "No flow view found (mitmdump), so mitmproxy-mcp added one that keeps the newest %s flows.",
            flow_projection_store.max_flows,
        )

    def running(self) -> None:
        if self._mcp_thread is not None:
            return

        transport = ctx.options.mcp_transport
        mitmproxy_controller.attach_master(ctx.master)
        self._connect_view_signals()
        self._sync_from_mitmproxy_view()
        mcp.settings.host = ctx.options.mcp_host
        mcp.settings.port = ctx.options.mcp_port

        self._mcp_thread = threading.Thread(
            target=self._run_mcp_server,
            args=(transport,),
            name="mitmproxy-mcp-server",
            daemon=True,
        )
        self._mcp_thread.start()

        logger.info("MCP server started on %s:%s via %s", ctx.options.mcp_host, ctx.options.mcp_port, transport)

    def _run_mcp_server(self, transport: str) -> None:
        asyncio.run(run_transport_async(transport))

    def done(self) -> None:
        self._disconnect_view_signals()
        mitmproxy_controller.detach_master()

    def _connect_view_signals(self) -> None:
        view = ctx.master.addons.get("view")
        if view is None or view is self._view:
            return

        self._view = view
        view.sig_view_add.connect(self._handle_view_add)
        view.sig_view_update.connect(self._handle_view_update)
        view.sig_view_remove.connect(self._handle_view_remove)
        view.sig_view_refresh.connect(self._handle_view_refresh)
        view.sig_store_remove.connect(self._handle_store_remove)
        view.sig_store_refresh.connect(self._handle_store_refresh)

    def _disconnect_view_signals(self) -> None:
        if self._view is None:
            return

        self._view.sig_view_add.disconnect(self._handle_view_add)
        self._view.sig_view_update.disconnect(self._handle_view_update)
        self._view.sig_view_remove.disconnect(self._handle_view_remove)
        self._view.sig_view_refresh.disconnect(self._handle_view_refresh)
        self._view.sig_store_remove.disconnect(self._handle_store_remove)
        self._view.sig_store_refresh.disconnect(self._handle_store_refresh)
        self._view = None

    def _sync_from_mitmproxy_view(self) -> None:
        if self._view is None:
            flow_projection_store.replace_from_mitmproxy_flows([])
            return

        http_flows = [flow for flow in self._view._store.values() if isinstance(flow, http.HTTPFlow)]
        flow_projection_store.replace_from_mitmproxy_flows(http_flows)

    def _handle_view_add(self, flow) -> None:
        if isinstance(flow, http.HTTPFlow):
            flow_projection_store.add_from_mitmproxy_flow(flow)
        self._trim_owned_view()

    def _trim_owned_view(self) -> None:
        # Only trim a view this addon created; mitmweb and the console UI manage their own.
        view = self._view
        if view is None or not getattr(view, _OWNED_VIEW_ATTR, False):
            return
        excess = view.store_count() - flow_projection_store.max_flows
        if excess <= 0:
            return
        # Oldest first. Skip killable flows, because view.remove kills them and that
        # would abort an in-progress or intercepted request.
        removable = islice((flow for flow in view._store.values() if not flow.killable), excess)
        flows_to_remove = list(removable)
        if flows_to_remove:
            view.remove(flows_to_remove)

    def _handle_view_update(self, flow) -> None:
        if isinstance(flow, http.HTTPFlow):
            flow_projection_store.add_from_mitmproxy_flow(flow)

    def _handle_view_remove(self, flow, index) -> None:
        flow_projection_store.remove_flow(flow.id)

    def _handle_view_refresh(self) -> None:
        self._sync_from_mitmproxy_view()

    def _handle_store_remove(self, flow) -> None:
        flow_projection_store.remove_flow(flow.id)

    def _handle_store_refresh(self) -> None:
        self._sync_from_mitmproxy_view()


addons = [MCPFlowCaptureAddon()]
