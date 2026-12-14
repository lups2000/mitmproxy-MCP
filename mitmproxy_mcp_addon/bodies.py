from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from mitmproxy import http
from mitmproxy.net import encoding
from mitmproxy.net.http.headers import infer_content_encoding

from .privacy import body_redaction_enabled
from .privacy import redact_body

DEFAULT_PAGE_CHARS = 20_000
MAX_PAGE_CHARS = 100_000

_TEXT_MEDIA_HINTS = ("json", "xml", "javascript", "ecmascript", "html", "css", "csv", "yaml", "graphql", "form-urlencoded")
_BINARY_MEDIA_PREFIXES = ("image/", "audio/", "video/", "font/")


@dataclass
class BodySource:
    flow_id: str
    side: str
    content_type: str = ""
    content_encoding: str = ""
    raw: bytes = b""
    unavailable_reason: str | None = None


def read_body(flow: http.HTTPFlow, side: str) -> BodySource:
    """Collect what build_body_page needs. Cheap, because it runs on mitmproxy's event loop."""
    if side not in ("request", "response"):
        raise ValueError(f"Unsupported side {side!r}. Use 'request' or 'response'.")
    source = BodySource(flow_id=flow.id, side=side)
    message = flow.request if side == "request" else flow.response
    if message is None:
        source.unavailable_reason = f"No response: {flow.error.msg}" if flow.error else "No response yet."
    elif message.raw_content is None:
        source.unavailable_reason = "mitmproxy didn't keep this body, for example because it was streamed."
    else:
        source.content_type = message.headers.get("content-type", "")
        source.content_encoding = message.headers.get("content-encoding", "")
        source.raw = message.raw_content
    return source


def build_body_page(source: BodySource, offset: int, max_chars: int, pretty: bool) -> dict[str, Any]:
    result: dict[str, Any] = {"flow_id": source.flow_id, "side": source.side}
    if source.unavailable_reason is not None:
        return {**result, "available": False, "reason": source.unavailable_reason}

    data = _decompress(source.raw, source.content_encoding)
    result.update(
        available=True,
        content_type=source.content_type,
        content_encoding=source.content_encoding or None,
        body_size=len(data),
        transfer_size=len(source.raw),
    )
    if not looks_like_text(source.content_type, data):
        return {**result, "binary": True, "text": None, "reason": "Binary body; its content isn't returned."}

    full_text = redact_body(_decode(source.content_type, data), pretty=pretty)
    offset = max(0, offset)
    max_chars = max(1, min(max_chars, MAX_PAGE_CHARS))
    page = full_text[offset : offset + max_chars]
    end = offset + len(page)
    has_more = end < len(full_text)
    return {
        **result,
        "binary": False,
        "redacted": body_redaction_enabled(),
        "total_chars": len(full_text),
        "offset": offset,
        "returned_chars": len(page),
        "has_more": has_more,
        "next_offset": end if has_more else None,
        "text": page,
    }


def looks_like_text(content_type: str, data: bytes) -> bool:
    media_type = content_type.split(";", 1)[0].strip().lower()
    if media_type.startswith("text/") or any(hint in media_type for hint in _TEXT_MEDIA_HINTS):
        return True
    if media_type.startswith(_BINARY_MEDIA_PREFIXES):
        return False

    sample = data[:4096]
    if b"\x00" in sample:
        return False
    return sample.decode("utf-8", "replace").count("\ufffd") <= len(sample) // 100


def _decompress(raw: bytes, content_encoding: str) -> bytes:
    # Same as mitmproxy's get_content(strict=False): fall back to the raw bytes.
    if not content_encoding:
        return raw
    try:
        decoded = encoding.decode(raw, content_encoding)
    except ValueError:
        return raw
    return decoded if isinstance(decoded, bytes) else raw


def _decode(content_type: str, data: bytes) -> str:
    try:
        return data.decode(infer_content_encoding(content_type, data), "replace")
    except LookupError:
        return data.decode("utf-8", "replace")
