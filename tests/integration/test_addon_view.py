import pytest
from mitmproxy.addons import view
from mitmproxy.test import taddons
from mitmproxy.test import tflow

from core.addon import MCPFlowCaptureAddon
from core.controllers import mitmproxy_controller
from core.store import flow_projection_store


@pytest.fixture
def small_store(monkeypatch):
    monkeypatch.setattr(flow_projection_store, "max_flows", 2)
    flow_projection_store.replace_from_mitmproxy_flows([])
    yield flow_projection_store
    flow_projection_store.replace_from_mitmproxy_flows([])


def _start(addon, monkeypatch):
    # Start the addon without launching the real MCP server thread.
    monkeypatch.setattr(addon, "_run_mcp_server", lambda transport: None)
    monkeypatch.setattr("core.addon.threading.Thread.start", lambda self: None)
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


def test_host_view_is_reused_and_not_trimmed(monkeypatch, small_store):
    # Like mitmweb: the host tool provides the view and owns its memory behaviour.
    host_view = view.View()
    addon = MCPFlowCaptureAddon()
    with taddons.context(host_view, addon) as tctx:
        assert tctx.master.addons.get("view") is host_view
        _start(addon, monkeypatch)

        for _ in range(4):
            host_view.add([tflow.tflow(resp=True, live=False)])

        assert host_view.store_count() == 4
        addon.done()
    mitmproxy_controller.detach_master()
