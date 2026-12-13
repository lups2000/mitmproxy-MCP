import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    # Only limits mitmdump, where this addon creates and owns the flow view.
    max_flows: int = 5_000
    body_preview_limit: int = 200
    redaction_enabled: bool = True
    redact_headers: bool = True
    redact_query_params: bool = True
    redact_body_previews: bool = True


def load_settings() -> Settings:
    return Settings(
        max_flows=_get_int("MITMPROXY_MCP_MAX_FLOWS", 5_000),
        body_preview_limit=_get_int("MITMPROXY_MCP_BODY_PREVIEW_LIMIT", 200),
        redaction_enabled=_get_bool("MITMPROXY_MCP_REDACTION_ENABLED", True),
        redact_headers=_get_bool("MITMPROXY_MCP_REDACT_HEADERS", True),
        redact_query_params=_get_bool("MITMPROXY_MCP_REDACT_QUERY_PARAMS", True),
        redact_body_previews=_get_bool("MITMPROXY_MCP_REDACT_BODY_PREVIEWS", True),
    )


def _get_str(name: str, default: str) -> str:
    return os.getenv(name, default)


def _get_int(name: str, default: int) -> int:
    value = os.getenv(name)
    if value is None:
        return default
    return int(value)


def _get_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default

    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False

    raise ValueError(f"Invalid boolean value for {name}: {value}")


settings = load_settings()
