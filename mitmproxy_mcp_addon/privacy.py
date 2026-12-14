import json
import re
from urllib.parse import unquote_plus

from .config import settings


SENSITIVE_HEADER_NAMES = {
    "authorization",
    "cookie",
    "set-cookie",
    "proxy-authorization",
    "x-api-key",
    "api-key",
}

SENSITIVE_QUERY_PARAM_NAMES = {
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "key",
    "password",
    "secret",
    "session",
    "sessionid",
}

REDACTED_VALUE = "[REDACTED]"
SENSITIVE_BODY_FIELD_NAMES = {
    "password",
    "token",
    "access_token",
    "refresh_token",
    "secret",
    "api_key",
    "apikey",
    "key",
    "session",
    "sessionid",
}


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    if not settings.redaction_enabled or not settings.redact_headers:
        return headers

    return {
        name: (REDACTED_VALUE if name.lower() in SENSITIVE_HEADER_NAMES else value)
        for name, value in headers.items()
    }


def redact_query_items(items: list[tuple[str, str]]) -> list[tuple[str, str]]:
    if not settings.redaction_enabled or not settings.redact_query_params:
        return items

    return [
        (name, REDACTED_VALUE if name.lower() in SENSITIVE_QUERY_PARAM_NAMES else value)
        for name, value in items
    ]


def redact_body_preview(text: str, limit: int | None = None) -> str:
    """Redact secret fields in a body, then cut it to limit characters.

    Redaction has to run before cutting: a JSON body cut in the middle is no longer
    valid JSON, and a parser would fail and let its secrets through.
    """
    if not settings.redaction_enabled or not settings.redact_body_previews:
        return text[:limit]

    if not text:
        return text

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        # Not a complete JSON document: form bodies, JSON lines, or a body that was
        # already cut because it was too large to parse.
        return _redact_text(text[:limit])

    redacted = _redact_json_value(parsed)
    return json.dumps(redacted, ensure_ascii=True)[:limit]


def body_redaction_enabled() -> bool:
    return settings.redaction_enabled and settings.redact_body_previews


def redact_body(text: str, pretty: bool = False) -> str:
    """Redact secret fields in a whole body. pretty indents JSON bodies."""
    redact = body_redaction_enabled()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return _redact_text(text) if redact else text

    if redact:
        parsed = _redact_json_value(parsed)
    elif not pretty:
        return text
    return json.dumps(parsed, ensure_ascii=False, indent=2 if pretty else None)


# A JSON object key followed by its colon, such as `"password": `.
_JSON_KEY_PATTERN = re.compile(r'"((?:[^"\\]|\\.){1,100})"\s*:\s*')
# A form field at the start of the text or after "&", such as `password=hunter2`.
_FORM_FIELD_PATTERN = re.compile(r"(^|&)([^=&\s]+)=([^&\s]*)")


def _redact_text(text: str) -> str:
    """Redact secret fields in text that may be partial or invalid JSON, or form data."""
    return _redact_form_fields(_redact_json_like_fields(text))


def _redact_json_like_fields(text: str) -> str:
    parts: list[str] = []
    position = 0
    for match in _JSON_KEY_PATTERN.finditer(text):
        # Skip keys inside a value that was already redacted.
        if match.start() < position or match.group(1).lower() not in SENSITIVE_BODY_FIELD_NAMES:
            continue
        parts.append(text[position : match.end()])
        parts.append(f'"{REDACTED_VALUE}"')
        position = _json_value_end(text, match.end())
    parts.append(text[position:])
    return "".join(parts)


def _json_value_end(text: str, start: int) -> int:
    """Return where the JSON value starting at start ends, or the end of text if it was cut off."""
    if start >= len(text):
        return start

    opening = text[start]
    if opening == '"':
        index = start + 1
        while index < len(text):
            if text[index] == "\\":
                index += 2
            elif text[index] == '"':
                return index + 1
            else:
                index += 1
        return len(text)

    if opening in "{[":
        depth = 0
        in_string = False
        index = start
        while index < len(text):
            char = text[index]
            if in_string:
                if char == "\\":
                    index += 1
                elif char == '"':
                    in_string = False
            elif char == '"':
                in_string = True
            elif char in "{[":
                depth += 1
            elif char in "}]":
                depth -= 1
                if depth == 0:
                    return index + 1
            index += 1
        return len(text)

    # A number, true, false, or null: it ends at the next separator.
    index = start
    while index < len(text) and text[index] not in ",}] \t\r\n":
        index += 1
    return index


def _redact_form_fields(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        separator, name, value = match.groups()
        if unquote_plus(name).lower() in SENSITIVE_BODY_FIELD_NAMES:
            value = REDACTED_VALUE
        return f"{separator}{name}={value}"

    return _FORM_FIELD_PATTERN.sub(replace, text)


def _redact_json_value(value):
    if isinstance(value, dict):
        return {
            key: (REDACTED_VALUE if key.lower() in SENSITIVE_BODY_FIELD_NAMES else _redact_json_value(inner_value))
            for key, inner_value in value.items()
        }

    if isinstance(value, list):
        return [_redact_json_value(item) for item in value]

    return value
