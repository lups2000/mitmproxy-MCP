import pytest
from mitmproxy.test import tflow

from tests.helpers import make_http_flow
from tests.helpers import make_local_mode_flow


@pytest.fixture
def flows(addon_env):
    created = {
        "www": make_http_flow(url="https://www.example.com/home"),
        "shop": make_http_flow(url="https://shop.example.com/cart", status_code=500, reason="Server Error"),
        "other": make_http_flow(url="https://example.org/shop?item=1"),
    }
    addon_env.view.add(list(created.values()))
    return created


def _ids(results):
    return {result["id"] for result in results}


def test_filter_matches_text_anywhere_in_url(mcp_tools, flows):
    results = mcp_tools["list_captured_flows"](flow_filter="~u shop")

    assert _ids(results) == {flows["shop"].id, flows["other"].id}


def test_filter_combines_domain_and_status(mcp_tools, flows):
    assert _ids(mcp_tools["list_captured_flows"](flow_filter="~d example.com")) == {flows["www"].id, flows["shop"].id}
    assert _ids(mcp_tools["list_captured_flows"](flow_filter="~d example.com & ~c 500")) == {flows["shop"].id}
    assert mcp_tools["get_flow_count"](flow_filter="~d example.com & !~c 500") == {"count": 1}


def test_filter_and_other_arguments_are_combined(mcp_tools, flows):
    results = mcp_tools["list_captured_flows"](flow_filter="~u shop", host="example.org")

    assert _ids(results) == {flows["other"].id}


def test_invalid_filter_explains_the_syntax(mcp_tools, flows):
    with pytest.raises(ValueError, match="mitmproxy filter syntax"):
        mcp_tools["list_captured_flows"](flow_filter="~nope")


def test_mark_flows_marks_every_match(mcp_tools, flows):
    result = mcp_tools["mark_flows"]("~u shop", "red")

    assert result["marked_count"] == 2
    assert _ids(mcp_tools["list_marked_flows"]()) == {flows["shop"].id, flows["other"].id}
    assert flows["www"].marked == ""

    assert mcp_tools["mark_flows"]("~u shop", "")["marked_count"] == 2
    assert mcp_tools["list_marked_flows"]() == []


def test_comment_flows_comments_every_match(mcp_tools, flows):
    result = mcp_tools["comment_flows"]("~d example.com", "checked")

    assert result["commented_count"] == 2
    assert flows["www"].comment == "checked"
    assert flows["shop"].comment == "checked"
    assert flows["other"].comment == ""


def test_bulk_actions_with_no_match_change_nothing(mcp_tools, flows):
    assert mcp_tools["mark_flows"]("~u nothing-matches", "red")["marked_count"] == 0
    assert mcp_tools["get_flow_count"]() == {"count": 3}


def test_filter_matches_domain_of_local_mode_flows(addon_env, mcp_tools):
    # The case that failed before: request.host is an IP, so only the domain can match.
    flow = make_local_mode_flow(authority=b"www.example.com")
    addon_env.view.add([flow])

    assert _ids(mcp_tools["list_captured_flows"](flow_filter="~u example")) == {flow.id}
    assert _ids(mcp_tools["list_captured_flows"](flow_filter="~d example.com")) == {flow.id}
    assert mcp_tools["mark_flows"]("~u example", "red")["marked_count"] == 1


def test_filters_ignore_non_http_flows(addon_env, mcp_tools, flows):
    dns_flow = tflow.tdnsflow()
    addon_env.view.add([dns_flow])

    assert mcp_tools["get_flow_count"](flow_filter="!~u nothing-matches") == {"count": 3}
    assert mcp_tools["mark_flows"]("!~u nothing-matches", "red")["marked_count"] == 3
    assert dns_flow.marked == ""


def test_filter_results_are_paginated(mcp_tools, flows):
    first = mcp_tools["list_captured_flows"](flow_filter="~u shop", limit=1)
    second = mcp_tools["list_captured_flows"](flow_filter="~u shop", limit=1, offset=1)

    assert len(first) == len(second) == 1
    assert _ids(first) | _ids(second) == {flows["shop"].id, flows["other"].id}


@pytest.mark.parametrize("flow_filter", ["", "~u ("])
def test_bulk_actions_reject_empty_or_invalid_filters(mcp_tools, flows, flow_filter):
    with pytest.raises(ValueError, match="mitmproxy filter syntax"):
        mcp_tools["mark_flows"](flow_filter, "red")
    with pytest.raises(ValueError, match="mitmproxy filter syntax"):
        mcp_tools["comment_flows"](flow_filter, "x")
    assert mcp_tools["list_marked_flows"]() == []


def test_mark_flows_rejects_unknown_marker(mcp_tools, flows):
    with pytest.raises(ValueError, match="Unsupported marker"):
        mcp_tools["mark_flows"]("~u shop", "pink")
    assert mcp_tools["list_marked_flows"]() == []
