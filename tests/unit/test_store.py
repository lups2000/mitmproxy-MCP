import json

import pytest
from mitmproxy import http

import mitmproxy_mcp_addon.store as store_module
from mitmproxy_mcp_addon.store import FlowProjectionStore, _preview_bytes
from tests.helpers import make_http_flow


def test_preview_bytes_handles_none():
    assert _preview_bytes(None) == ""


def test_preview_bytes_limits_bytes():
    assert _preview_bytes(b"abcdef", limit=3) == "abc"


def test_add_and_get_flow(sample_flow):
    store = FlowProjectionStore(max_flows=10)
    detail = store.add_from_mitmproxy_flow(sample_flow)
    fetched = store.get_flow(detail.id)
    assert fetched is not None
    assert fetched["host"] == "example.com"
    assert fetched["request_headers"]["Authorization"] == "[REDACTED]"
    assert fetched["query"].endswith("token=[REDACTED]")


def test_replace_existing_flow_preserves_single_entry(sample_flow):
    store = FlowProjectionStore(max_flows=10)
    store.add_from_mitmproxy_flow(sample_flow)
    sample_flow.comment = "updated"
    store.add_from_mitmproxy_flow(sample_flow)
    flows = store.list_flows()
    assert len(flows) == 1
    assert flows[0]["comment"] == "updated"


def test_max_flows_evicts_oldest():
    store = FlowProjectionStore(max_flows=2)
    first = make_http_flow(url="https://a.example.com/a")
    second = make_http_flow(url="https://b.example.com/b")
    third = make_http_flow(url="https://c.example.com/c")
    store.add_from_mitmproxy_flow(first)
    store.add_from_mitmproxy_flow(second)
    store.add_from_mitmproxy_flow(third)
    flows = store.list_flows(limit=10)
    hosts = [flow["host"] for flow in flows]
    assert "a.example.com" not in hosts
    assert hosts == ["b.example.com", "c.example.com"]


def test_list_flows_filters(sample_flow):
    store = FlowProjectionStore(max_flows=10)
    flow1 = sample_flow
    flow2 = make_http_flow(url="http://other.test/err", method="POST", status_code=500, marked=":red_circle:", intercepted=True)
    store.add_from_mitmproxy_flow(flow1)
    store.add_from_mitmproxy_flow(flow2)

    assert len(store.list_flows(marked=True)) == 1
    assert len(store.list_flows(intercepted=True)) == 1
    assert len(store.list_flows(error_only=True)) == 1
    assert len(store.list_flows(host="example.com")) == 1
    assert len(store.list_flows(method="post")) == 1
    assert len(store.list_flows(status_code=500)) == 1
    assert len(store.list_flows(path_contains="err")) == 1


def test_pagination(sample_flow):
    store = FlowProjectionStore(max_flows=10)
    store.add_from_mitmproxy_flow(sample_flow)
    store.add_from_mitmproxy_flow(make_http_flow(url="https://two.example.com/two"))
    paged = store.list_flows(limit=1, offset=1)
    assert len(paged) == 1
    assert paged[0]["host"] == "two.example.com"


def test_get_flow_count(sample_flow):
    store = FlowProjectionStore(max_flows=10)
    store.add_from_mitmproxy_flow(sample_flow)
    assert store.get_flow_count() == 1


def test_diff_flows_reports_changed_fields(sample_flow):
    store = FlowProjectionStore(max_flows=10)
    left = sample_flow
    right = make_http_flow(
        url="https://example.com/other?foo=1&token=secret",
        method="POST",
        status_code=500,
        reason="Server Error",
        marked=":red_circle:",
        comment="changed",
        intercepted=True,
        error_message="boom",
    )
    store.add_from_mitmproxy_flow(left)
    store.add_from_mitmproxy_flow(right)

    result = store.diff_flows(left.id, right.id)

    assert result["left_flow_id"] == left.id
    assert result["right_flow_id"] == right.id
    assert result["different"] is True
    assert result["differences"]["method"] == {"left": "GET", "right": "POST"}
    assert result["differences"]["status_code"] == {"left": 200, "right": 500}
    assert result["differences"]["comment"] == {"left": "", "right": "changed"}


def test_diff_flows_rejects_unknown_ids(sample_flow):
    store = FlowProjectionStore(max_flows=10)
    detail = store.add_from_mitmproxy_flow(sample_flow)

    try:
        store.diff_flows(detail.id, "missing-id")
    except ValueError as exc:
        assert "Unknown flow_id" in str(exc)
    else:
        raise AssertionError("Expected ValueError")


def test_remove_flow_and_missing_get(sample_flow):
    store = FlowProjectionStore(max_flows=10)
    detail = store.add_from_mitmproxy_flow(sample_flow)
    store.remove_flow(detail.id)
    assert store.get_flow(detail.id) is None


def test_replace_from_mitmproxy_flows_truncates():
    store = FlowProjectionStore(max_flows=2)
    store.replace_from_mitmproxy_flows(
        [
            make_http_flow(url="https://one.example.com/1"),
            make_http_flow(url="https://two.example.com/2"),
            make_http_flow(url="https://three.example.com/3"),
        ]
    )
    flows = store.list_flows(limit=10)
    assert [flow["host"] for flow in flows] == ["two.example.com", "three.example.com"]


def test_build_redacted_url_non_default_port(sample_flow):
    store = FlowProjectionStore(max_flows=10)
    sample_flow.request.port = 8443
    detail = store.add_from_mitmproxy_flow(sample_flow)
    assert ":8443" in detail.url


def test_store_without_limit_keeps_every_flow():
    store = FlowProjectionStore()
    flows = [make_http_flow() for _ in range(2000)]
    for flow in flows:
        store.add_from_mitmproxy_flow(flow)

    assert store.get_flow_count() == 2000

    store.replace_from_mitmproxy_flows(flows)
    assert store.get_flow_count() == 2000



def _request_preview(flow) -> str:
    store = FlowProjectionStore()
    store.add_from_mitmproxy_flow(flow)
    return store.get_flow(flow.id)["request_body_preview"]


def test_flow_preview_does_not_leak_password_from_long_json_body():
    body = json.dumps({"user": {"name": "alice", "password": "hunter2"}, "items": list(range(200))}).encode()
    preview = _request_preview(make_http_flow(request_body=body))

    assert len(body) > 200
    assert "hunter2" not in preview
    assert len(preview) <= 200


def test_flow_preview_does_not_leak_password_from_form_body():
    preview = _request_preview(make_http_flow(request_body=b"username=alice&password=hunter2"))

    assert "hunter2" not in preview
    assert preview.startswith("username=alice&password=")


def test_flow_preview_of_very_large_body_is_redacted_without_parsing_it(monkeypatch):
    # Bodies above the size limit are only decoded as far as the preview needs.
    monkeypatch.setattr(store_module, "MAX_BODY_BYTES_TO_PARSE", 100)
    body = json.dumps({"password": "hunter2", "items": list(range(500))}).encode()

    assert "hunter2" not in _request_preview(make_http_flow(request_body=body))


def _local_mode_flow(http_version: bytes, authority: bytes, host_header: str | None):
    # request.host is the IP; the domain is in the Host header or HTTP/2 authority.
    flow = make_http_flow()
    headers = http.Headers(host=host_header) if host_header else http.Headers()
    flow.request = http.Request(
        host="203.0.113.10",
        port=443,
        method=b"GET",
        scheme=b"https",
        authority=authority,
        path=b"/news?token=secret",
        http_version=http_version,
        headers=headers,
        content=b"",
        trailers=None,
        timestamp_start=1.0,
        timestamp_end=2.0,
    )
    flow.server_conn.peername = ("203.0.113.10", 443)
    return flow


@pytest.mark.parametrize(
    ("http_version", "authority", "host_header"),
    [
        (b"HTTP/2.0", b"www.example.com", None),
        (b"HTTP/1.1", b"", "www.example.com"),
    ],
)
def test_local_mode_flow_shows_domain_not_ip(http_version, authority, host_header):
    store = FlowProjectionStore()
    flow = _local_mode_flow(http_version, authority, host_header)
    store.add_from_mitmproxy_flow(flow)

    detail = store.get_flow(flow.id)
    assert detail["host"] == "www.example.com"
    assert detail["url"] == "https://www.example.com/news?token=[REDACTED]"
    assert detail["server_address"] == "203.0.113.10:443"
    assert store.list_flows(host="www.example.com")[0]["id"] == flow.id
    assert store.list_flows()[0]["url"].startswith("https://www.example.com/")


def test_server_address_formats_ipv6_with_brackets():
    store = FlowProjectionStore()
    flow = _local_mode_flow(b"HTTP/2.0", b"api.example.com", None)
    flow.server_conn.peername = ("2001:db8::1", 443, 0, 0)
    store.add_from_mitmproxy_flow(flow)

    assert store.get_flow(flow.id)["server_address"] == "[2001:db8::1]:443"


def test_query_secrets_dont_leak_through_path_or_url():
    store = FlowProjectionStore()
    flow = make_http_flow(url="https://example.com/login?user=alice&token=abc123")
    store.add_from_mitmproxy_flow(flow)

    for result in (store.get_flow(flow.id), store.list_flows()[0]):
        assert result["path"] == "/login"
        assert result["query"] == "user=alice&token=[REDACTED]"
        assert result["url"] == "https://example.com/login?user=alice&token=[REDACTED]"
        assert "abc123" not in json.dumps(result)
