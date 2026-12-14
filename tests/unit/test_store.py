import gzip
import json

import pytest

import mitmproxy_mcp_addon.store as store_module
from mitmproxy_mcp_addon.store import FlowProjectionStore, _preview_bytes
from tests.helpers import make_http_flow
from tests.helpers import make_local_mode_flow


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



@pytest.mark.parametrize(
    ("http_version", "authority", "host_header"),
    [
        (b"HTTP/2.0", b"www.example.com", None),
        (b"HTTP/1.1", b"", "www.example.com"),
    ],
)
def test_local_mode_flow_shows_domain_not_ip(http_version, authority, host_header):
    store = FlowProjectionStore()
    flow = make_local_mode_flow(http_version, authority, host_header)
    store.add_from_mitmproxy_flow(flow)

    detail = store.get_flow(flow.id)
    assert detail["host"] == "www.example.com"
    assert detail["url"] == "https://www.example.com/news?token=[REDACTED]"
    assert detail["server_address"] == "203.0.113.10:443"
    assert store.list_flows(host="www.example.com")[0]["id"] == flow.id
    assert store.list_flows()[0]["url"].startswith("https://www.example.com/")


def test_server_address_formats_ipv6_with_brackets():
    store = FlowProjectionStore()
    flow = make_local_mode_flow(b"HTTP/2.0", b"api.example.com", None)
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


def _timed_flow(start: float, end: float | None):
    flow = make_http_flow(status_code=200 if end is not None else None)
    flow.request.timestamp_start = start
    if end is not None:
        flow.response.timestamp_end = end
    return flow


def test_timestamp_is_when_the_request_started():
    store = FlowProjectionStore()
    flow = _timed_flow(start=1_779_129_697.25, end=1_779_129_699.5)
    store.add_from_mitmproxy_flow(flow)

    for result in (store.get_flow(flow.id), store.list_flows()[0]):
        assert result["timestamp"] == "2026-05-18T18:41:37.250000+00:00"
        assert result["duration_ms"] == 2250


def test_timestamp_and_position_dont_change_when_a_flow_is_updated():
    store = FlowProjectionStore()
    first = _timed_flow(start=1_000.0, end=1_001.0)
    second = _timed_flow(start=2_000.0, end=2_001.0)
    store.add_from_mitmproxy_flow(first)
    store.add_from_mitmproxy_flow(second)
    before = store.get_flow(first.id)["timestamp"]

    first.comment = "checked"
    store.add_from_mitmproxy_flow(first)

    assert store.get_flow(first.id)["timestamp"] == before
    assert [flow["id"] for flow in store.list_flows()] == [first.id, second.id]


def test_duration_is_empty_without_a_finished_response():
    store = FlowProjectionStore()
    pending = _timed_flow(start=1_000.0, end=None)
    store.add_from_mitmproxy_flow(pending)

    assert store.get_flow(pending.id)["duration_ms"] is None


@pytest.fixture
def sortable_store():
    store = FlowProjectionStore()
    flows = {
        "fast": _timed_flow(start=1_000.0, end=1_000.1),
        "slow": _timed_flow(start=2_000.0, end=2_003.0),
        "pending": _timed_flow(start=3_000.0, end=None),
        "medium": _timed_flow(start=4_000.0, end=4_001.0),
    }
    flows["slow"].response.content = b"x" * 500
    for flow in flows.values():
        store.add_from_mitmproxy_flow(flow)
    names = {flow.id: name for name, flow in flows.items()}
    return store, lambda results: [names[result["id"]] for result in results]


def test_sort_by_duration_puts_flows_without_duration_last(sortable_store):
    store, names = sortable_store

    assert names(store.list_flows(sort_by="duration_ms", descending=True)) == ["slow", "medium", "fast", "pending"]
    assert names(store.list_flows(sort_by="duration_ms")) == ["fast", "medium", "slow", "pending"]


def test_sort_by_size_and_timestamp(sortable_store):
    store, names = sortable_store

    assert names(store.list_flows(sort_by="response_body_size", descending=True))[0] == "slow"
    assert names(store.list_flows(sort_by="timestamp", descending=True)) == ["medium", "pending", "slow", "fast"]


def test_sorting_happens_before_pagination(sortable_store):
    store, names = sortable_store

    assert names(store.list_flows(sort_by="duration_ms", descending=True, limit=1, offset=1)) == ["medium"]


def test_unknown_sort_field_is_rejected(sortable_store):
    store, _ = sortable_store

    with pytest.raises(ValueError, match="sort_by"):
        store.list_flows(sort_by="host")


def _gzip_flow(content: bytes):
    flow = make_http_flow(response_body=b"")
    flow.response.headers["content-encoding"] = "gzip"
    flow.response.raw_content = gzip.compress(content)
    return flow


def test_transfer_size_is_the_compressed_size():
    store = FlowProjectionStore()
    content = b"a" * 10_000
    flow = _gzip_flow(content)
    store.add_from_mitmproxy_flow(flow)

    for result in (store.get_flow(flow.id), store.list_flows()[0]):
        assert result["response_body_size"] == len(content)
        assert result["response_transfer_size"] == len(flow.response.raw_content)
        assert result["response_transfer_size"] < result["response_body_size"]


def test_sort_by_transfer_size():
    store = FlowProjectionStore()
    compressible = _gzip_flow(b"a" * 100_000)
    incompressible = make_http_flow(response_body=bytes(range(256)) * 40)
    store.add_from_mitmproxy_flow(compressible)
    store.add_from_mitmproxy_flow(incompressible)

    by_body = store.list_flows(sort_by="response_body_size", descending=True)
    by_transfer = store.list_flows(sort_by="response_transfer_size", descending=True)
    assert by_body[0]["id"] == compressible.id
    assert by_transfer[0]["id"] == incompressible.id


def test_broken_compression_doesnt_break_the_flow():
    store = FlowProjectionStore()
    flow = make_http_flow(response_body=b"")
    flow.response.headers["content-encoding"] = "gzip"
    flow.response.raw_content = b"not gzip data"
    store.add_from_mitmproxy_flow(flow)

    assert store.get_flow(flow.id)["response_transfer_size"] == len(b"not gzip data")
