import json

import pytest

from tests.helpers import make_http_flow


def test_tool_reads_the_body_of_a_real_flow(addon_env, mcp_tools):
    body = {"token": "hunter2", "items": list(range(2_000))}
    flow = make_http_flow(response_body=json.dumps(body).encode())
    addon_env.view.add([flow])

    preview = mcp_tools["get_captured_flow"](flow.id)["response_body_preview"]
    page = mcp_tools["get_flow_body"](flow.id)

    assert len(preview) <= 200
    assert page["total_chars"] > 10_000
    assert json.loads(page["text"])["items"] == list(range(2_000))
    assert "hunter2" not in page["text"]


def test_tool_rejects_unknown_flow(addon_env, mcp_tools):
    with pytest.raises(ValueError, match="Unknown flow_id"):
        mcp_tools["get_flow_body"]("does-not-exist")
