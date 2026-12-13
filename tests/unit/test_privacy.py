import json

import pytest

from mitmproxy_mcp_addon import privacy


def test_redact_headers_sensitive_values(monkeypatch):
    monkeypatch.setattr(privacy, "settings", type("S", (), {"redaction_enabled": True, "redact_headers": True})())
    headers = {"Authorization": "secret", "X-Test": "ok"}
    assert privacy.redact_headers(headers) == {"Authorization": privacy.REDACTED_VALUE, "X-Test": "ok"}


def test_redact_headers_disabled(monkeypatch):
    monkeypatch.setattr(privacy, "settings", type("S", (), {"redaction_enabled": False, "redact_headers": True})())
    headers = {"Authorization": "secret"}
    assert privacy.redact_headers(headers) is headers


def test_redact_query_items(monkeypatch):
    monkeypatch.setattr(privacy, "settings", type("S", (), {"redaction_enabled": True, "redact_query_params": True})())
    assert privacy.redact_query_items([("token", "abc"), ("page", "1")]) == [
        ("token", privacy.REDACTED_VALUE),
        ("page", "1"),
    ]


def test_redact_query_items_disabled(monkeypatch):
    monkeypatch.setattr(privacy, "settings", type("S", (), {"redaction_enabled": True, "redact_query_params": False})())
    items = [("token", "abc")]
    assert privacy.redact_query_items(items) is items


def test_redact_body_preview_empty(monkeypatch):
    monkeypatch.setattr(
        privacy,
        "settings",
        type("S", (), {"redaction_enabled": True, "redact_body_previews": True})(),
    )
    assert privacy.redact_body_preview("") == ""


def test_redact_body_preview_non_json(monkeypatch):
    monkeypatch.setattr(
        privacy,
        "settings",
        type("S", (), {"redaction_enabled": True, "redact_body_previews": True})(),
    )
    assert privacy.redact_body_preview("not-json") == "not-json"


def test_redact_body_preview_json(monkeypatch):
    monkeypatch.setattr(
        privacy,
        "settings",
        type("S", (), {"redaction_enabled": True, "redact_body_previews": True})(),
    )
    payload = '{"password":"secret","nested":{"token":"abc","safe":"ok"},"items":[{"apikey":"x"}]}'
    redacted = json.loads(privacy.redact_body_preview(payload))
    assert redacted["password"] == privacy.REDACTED_VALUE
    assert redacted["nested"]["token"] == privacy.REDACTED_VALUE
    assert redacted["nested"]["safe"] == "ok"
    assert redacted["items"][0]["apikey"] == privacy.REDACTED_VALUE


def test_redact_body_preview_disabled(monkeypatch):
    monkeypatch.setattr(
        privacy,
        "settings",
        type("S", (), {"redaction_enabled": False, "redact_body_previews": True})(),
    )
    payload = '{"password":"secret"}'
    assert privacy.redact_body_preview(payload) == payload


@pytest.fixture
def body_redaction_on(monkeypatch):
    monkeypatch.setattr(
        privacy,
        "settings",
        type("S", (), {"redaction_enabled": True, "redact_body_previews": True})(),
    )


def _long_login_json() -> str:
    # The password appears early, and the body is far longer than a 200-character preview.
    return json.dumps({"user": {"id": 42, "name": "alice", "password": "hunter2"}, "items": list(range(200))})


def test_preview_of_long_json_is_redacted_before_cutting(body_redaction_on):
    preview = privacy.redact_body_preview(_long_login_json(), limit=200)

    assert len(preview) <= 200
    assert "hunter2" not in preview
    assert privacy.REDACTED_VALUE in preview


@pytest.mark.parametrize(
    "cut_preview",
    [
        # The value is cut off mid-string.
        '{"session": {"id": 1}, "password": "hunt',
        # Nested inside a field that isn't sensitive, and the object never closes.
        '{"user": {"name": "alice", "password": "hunter2", "roles": ["adm',
        # A sensitive field whose value is an object that is cut off.
        '{"token": {"value": "hunter2", "exp',
        # JSON lines, which don't parse as one JSON document.
        '{"password": "hunter2"}\n{"password": "hunter2"}',
    ],
)
def test_preview_that_isnt_valid_json_is_still_redacted(body_redaction_on, cut_preview):
    preview = privacy.redact_body_preview(cut_preview)

    assert "hunter2" not in preview
    assert "hunt" not in preview
    assert privacy.REDACTED_VALUE in preview


def test_form_body_is_redacted(body_redaction_on):
    preview = privacy.redact_body_preview("username=alice&Password=hunter2&remember=1")

    assert preview == f"username=alice&Password={privacy.REDACTED_VALUE}&remember=1"


def test_preview_without_secrets_is_unchanged(body_redaction_on):
    text = '{"monkey": "banana", "keys": 3'
    assert privacy.redact_body_preview(text) == text
