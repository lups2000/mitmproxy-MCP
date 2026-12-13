from dataclasses import replace

import pytest
from mitmproxy.addons import view
from mitmproxy.test import taddons
from mitmproxy.test import tflow

import mitmproxy_mcp_addon.addon as addon_module
from mitmproxy_mcp_addon.addon import MCPFlowCaptureAddon
from mitmproxy_mcp_addon.config import Settings
from mitmproxy_mcp_addon.controllers import mitmproxy_controller
from mitmproxy_mcp_addon.store import flow_projection_store


@pytest.fixture
def small_store(monkeypatch):
    # MITMPROXY_MCP_MAX_FLOWS=2; the addon decides at start whether it applies.
    monkeypatch.setattr(addon_module, "settings", replace(addon_module.settings, max_flows=2))
    monkeypatch.setattr(flow_projection_store, "max_flows", None)
    flow_projection_store.replace_from_mitmproxy_flows([])
    yield flow_projection_store
    flow_projection_store.replace_from_mitmproxy_flows([])


def _start(addon, monkeypatch):
    # Start the addon without launching the real MCP server thread.
    monkeypatch.setattr(addon, "_run_mcp_server", lambda transport: None)
    monkeypatch.setattr("mitmproxy_mcp_addon.addon.threading.Thread.start", lambda self: None)
    addon.running()


def test_addon_adds_view_when_host_has_none(monkeypatch, small_store):
    # Like mitmdump: no view addon before the MCP addon is loaded.
    addon = MCPFlowCaptureAddon()
    with taddons.context(addon) as tctx:
        added_view = tctx.master.addons.get("view")
        assert added_view is not None

        _start(addon, monkeypatch)
        flow = tflow.tflow(resp=True, live=False)
        added_view.add([flow])

        assert small_store.get_flow(flow.id) is not None
        assert tctx.master.commands.call("view.flows.resolve", "@all") == [flow]
        addon.done()
    mitmproxy_controller.detach_master()


def test_added_view_keeps_only_newest_flows(monkeypatch, small_store):
    addon = MCPFlowCaptureAddon()
    with taddons.context(addon) as tctx:
        added_view = tctx.master.addons.get("view")
        _start(addon, monkeypatch)

        assert small_store.max_flows == 2
        flows = [tflow.tflow(resp=True, live=False) for _ in range(4)]
        for flow in flows:
            added_view.add([flow])

        assert [f.id for f in added_view._store.values()] == [flows[2].id, flows[3].id]
        assert small_store.get_flow_count() == 2
        assert small_store.get_flow(flows[0].id) is None
        addon.done()
    mitmproxy_controller.detach_master()


def test_added_view_trimming_never_kills_live_flows(monkeypatch, small_store):
    addon = MCPFlowCaptureAddon()
    with taddons.context(addon) as tctx:
        added_view = tctx.master.addons.get("view")
        _start(addon, monkeypatch)

        live_flow = tflow.tflow(live=True)
        added_view.add([live_flow])
        completed = [tflow.tflow(resp=True, live=False) for _ in range(3)]
        for flow in completed:
            added_view.add([flow])

        remaining_ids = list(added_view._store)
        assert live_flow.id in remaining_ids
        assert live_flow.error is None
        assert remaining_ids == [live_flow.id, completed[2].id]
        addon.done()
    mitmproxy_controller.detach_master()


def test_host_view_is_reused_and_agent_sees_every_flow(monkeypatch, small_store):
    # Like mitmweb: the host tool provides the view and keeps every flow, so the
    # MCP limit doesn't apply and the read tools match what the human sees.
    host_view = view.View()
    addon = MCPFlowCaptureAddon()
    with taddons.context(host_view, addon) as tctx:
        assert tctx.master.addons.get("view") is host_view
        _start(addon, monkeypatch)

        flows = [tflow.tflow(resp=True, live=False) for _ in range(4)]
        for flow in flows:
            host_view.add([flow])

        assert host_view.store_count() == 4
        assert small_store.max_flows is None
        assert small_store.get_flow_count() == 4
        assert small_store.get_flow(flows[0].id) is not None
        addon.done()
    mitmproxy_controller.detach_master()


@pytest.fixture
def default_settings(monkeypatch):
    # The built-in defaults, unaffected by any MITMPROXY_MCP_* variables in the environment.
    monkeypatch.setattr(addon_module, "settings", Settings())
    monkeypatch.setattr(flow_projection_store, "max_flows", None)
    flow_projection_store.replace_from_mitmproxy_flows([])
    yield
    flow_projection_store.replace_from_mitmproxy_flows([])


def test_mitmweb_agent_sees_all_2000_flows_with_default_settings(monkeypatch, default_settings):
    host_view = view.View()
    addon = MCPFlowCaptureAddon()
    with taddons.context(host_view, addon):
        _start(addon, monkeypatch)

        flows = [tflow.tflow(resp=True, live=False) for _ in range(2000)]
        for flow in flows:
            host_view.add([flow])

        assert host_view.store_count() == 2000
        assert flow_projection_store.get_flow_count() == 2000
        assert flow_projection_store.get_flow(flows[0].id) is not None
        addon.done()
    mitmproxy_controller.detach_master()


def test_mitmdump_keeps_newest_5000_of_6000_flows_with_default_settings(monkeypatch, default_settings):
    addon = MCPFlowCaptureAddon()
    with taddons.context(addon) as tctx:
        added_view = tctx.master.addons.get("view")
        _start(addon, monkeypatch)

        flows = [tflow.tflow(resp=True, live=False) for _ in range(6000)]
        for flow in flows:
            added_view.add([flow])

        assert added_view.store_count() == 5000
        assert flow_projection_store.get_flow_count() == 5000
        assert flow_projection_store.get_flow(flows[999].id) is None
        assert flow_projection_store.get_flow(flows[1000].id) is not None
        addon.done()
    mitmproxy_controller.detach_master()
