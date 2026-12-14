import gzip
import json

import pytest
from mitmproxy import flow as mitm_flow

from mitmproxy_mcp_addon import bodies
from mitmproxy_mcp_addon import privacy
from mitmproxy_mcp_addon.bodies import build_body_page
from mitmproxy_mcp_addon.bodies import read_body
from tests.helpers import make_http_flow


def _page(flow, side="response", offset=0, max_chars=bodies.DEFAULT_PAGE_CHARS, pretty=False):
    return build_body_page(read_body(flow, side), offset, max_chars, pretty)


def _all_pages(flow, max_chars):
    pages, offset = [], 0
    while offset is not None:
        page = _page(flow, offset=offset, max_chars=max_chars)
        pages.append(page)
        offset = page["next_offset"]
    return pages


def _json_flow(payload, **headers):
    flow = make_http_flow(response_body=json.dumps(payload).encode())
    for name, value in headers.items():
        flow.response.headers[name.replace("_", "-")] = value
    return flow


def test_whole_json_body_is_returned_redacted():
    payload = {"user": {"name": "alice", "token": "hunter2"}, "items": list(range(500))}
    page = _page(_json_flow(payload))

    assert page["available"] is True
    assert page["redacted"] is True
    assert page["has_more"] is False
    assert "hunter2" not in page["text"]
    assert json.loads(page["text"])["items"] == list(range(500))


def test_pretty_indents_json():
    page = _page(_json_flow({"a": {"b": 1}}), pretty=True)

    assert page["text"] == '{\n  "a": {\n    "b": 1\n  }\n}'


def test_pages_cover_the_whole_body_and_never_leak_secrets():
    # The secret sits across a page boundary; redaction runs on the whole body first.
    flow = _json_flow({"padding": "x" * 20, "password": "hunter2", "more": "y" * 40})
    pages = _all_pages(flow, max_chars=30)

    assert len(pages) > 2
    assert all(page["has_more"] for page in pages[:-1])
    assert pages[-1]["has_more"] is False and pages[-1]["next_offset"] is None
    full_text = "".join(page["text"] for page in pages)
    assert len(full_text) == pages[0]["total_chars"]
    assert "hunter2" not in full_text
    assert json.loads(full_text)["more"] == "y" * 40


def test_offset_past_the_end_returns_an_empty_page():
    page = _page(_json_flow({"a": 1}), offset=1_000)

    assert page["text"] == ""
    assert page["has_more"] is False


def test_page_size_is_capped(monkeypatch):
    monkeypatch.setattr(bodies, "MAX_PAGE_CHARS", 5)
    page = _page(_json_flow({"a": "b" * 20}), max_chars=1_000_000)

    assert page["returned_chars"] == 5


def test_compressed_body_is_decompressed():
    flow = make_http_flow(response_body=b"")
    flow.response.headers["content-type"] = "text/plain"
    flow.response.headers["content-encoding"] = "gzip"
    flow.response.raw_content = gzip.compress(b"hello from gzip")
    page = _page(flow)

    assert page["text"] == "hello from gzip"
    assert page["content_encoding"] == "gzip"
    assert page["body_size"] == len(b"hello from gzip")
    assert page["transfer_size"] == len(flow.response.raw_content)


def test_broken_compression_falls_back_to_the_raw_body():
    flow = make_http_flow(response_body=b"")
    flow.response.headers["content-type"] = "text/plain"
    flow.response.headers["content-encoding"] = "gzip"
    flow.response.raw_content = b"not gzip"

    assert _page(flow)["text"] == "not gzip"


def test_unknown_charset_falls_back_to_utf8():
    flow = make_http_flow(response_body="caffè".encode())
    flow.response.headers["content-type"] = "text/plain; charset=made-up"

    assert _page(flow)["text"] == "caffè"


def test_charset_from_content_type_is_used():
    flow = make_http_flow(response_body="caffè".encode("iso-8859-1"))
    flow.response.headers["content-type"] = "text/plain; charset=iso-8859-1"

    assert _page(flow)["text"] == "caffè"


def test_invalid_utf8_is_replaced_instead_of_failing():
    flow = make_http_flow(response_body=b'{"a": "\xff"}')
    text = _page(flow)["text"]

    assert "\ufffd" in text
    text.encode("utf-8")


@pytest.mark.parametrize(
    ("content_type", "data"),
    [
        ("image/png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 20),
        ("", b"\x00\x01\x02binary"),
        ("application/octet-stream", b"\x00" * 10),
    ],
)
def test_binary_bodies_return_only_metadata(content_type, data):
    flow = make_http_flow(response_body=data)
    flow.response.headers["content-type"] = content_type
    page = _page(flow)

    assert page["binary"] is True
    assert page["text"] is None
    assert page["body_size"] == len(data)


def test_request_body_can_be_read():
    flow = make_http_flow(request_body=b"username=alice&password=hunter2")
    flow.request.headers["content-type"] = "application/x-www-form-urlencoded"

    assert _page(flow, side="request")["text"] == f"username=alice&password={privacy.REDACTED_VALUE}"


def test_empty_body_is_an_empty_page():
    page = _page(make_http_flow(), side="request")

    assert page["available"] is True
    assert page["text"] == ""
    assert page["total_chars"] == 0


def test_missing_response_explains_why():
    pending = make_http_flow(status_code=None)
    failed = make_http_flow(status_code=None)
    failed.error = mitm_flow.Error("connection refused")

    assert _page(pending) == {"flow_id": pending.id, "side": "response", "available": False, "reason": "No response yet."}
    assert _page(failed)["reason"] == "No response: connection refused"


def test_body_that_mitmproxy_didnt_keep_explains_why():
    flow = make_http_flow()
    flow.response.raw_content = None
    page = _page(flow)

    assert page["available"] is False
    assert "streamed" in page["reason"]


def test_unknown_side_is_rejected():
    with pytest.raises(ValueError, match="side"):
        read_body(make_http_flow(), "headers")


def test_redaction_can_be_turned_off(monkeypatch):
    monkeypatch.setattr(privacy, "settings", type("S", (), {"redaction_enabled": False, "redact_body_previews": True})())
    page = _page(_json_flow({"password": "hunter2"}))

    assert page["redacted"] is False
    assert "hunter2" in page["text"]
