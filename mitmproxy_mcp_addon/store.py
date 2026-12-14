from __future__ import annotations

from collections import OrderedDict
from collections.abc import Collection
from dataclasses import asdict
from datetime import UTC, datetime
import threading
from typing import Any
from typing import Literal
from typing import get_args

from mitmproxy import http

from .config import settings
from .models import FlowDetail
from .models import FlowSummary
from .privacy import redact_body_preview
from .privacy import redact_headers
from .privacy import redact_query_items


SortField = Literal["timestamp", "duration_ms", "request_body_size", "response_body_size", "response_transfer_size"]
SORT_FIELDS: tuple[str, ...] = get_args(SortField)


class FlowProjectionStore:
    def __init__(self, max_flows: int | None = None) -> None:
        # None keeps every flow, so the store matches mitmproxy's view. The addon
        # sets a limit only when it created the view itself (mitmdump).
        self.max_flows = max_flows
        self._lock = threading.RLock()
        self._flows: OrderedDict[str, FlowDetail] = OrderedDict()

    def add_from_mitmproxy_flow(self, flow: http.HTTPFlow) -> FlowDetail:
        flow_detail = self._normalize_flow(flow)

        with self._lock:
            # Updating a key keeps its position, so flows stay in arrival order.
            self._flows[flow_detail.id] = flow_detail

            if self.max_flows is not None and len(self._flows) > self.max_flows:
                self._flows.popitem(last=False)

            return flow_detail

    def list_flows(
        self,
        limit: int = 20,
        offset: int = 0,
        marked: bool | None = None,
        intercepted: bool | None = None,
        error_only: bool = False,
        host: str | None = None,
        method: str | None = None,
        status_code: int | None = None,
        path_contains: str | None = None,
        flow_ids: Collection[str] | None = None,
        sort_by: str | None = None,
        descending: bool = False,
    ) -> list[dict[str, Any]]:
        if sort_by is not None and sort_by not in SORT_FIELDS:
            raise ValueError(f"Unsupported sort_by {sort_by!r}. Supported values: {', '.join(SORT_FIELDS)}.")
        with self._lock:
            matching_flows = self._filter_flows(
                marked=marked,
                intercepted=intercepted,
                error_only=error_only,
                host=host,
                method=method,
                status_code=status_code,
                path_contains=path_contains,
                flow_ids=flow_ids,
            )
        if sort_by is not None:
            matching_flows = _sorted_flows(matching_flows, sort_by, descending)
        paginated_flows = matching_flows[offset : offset + limit]
        return [asdict(self._to_summary(flow)) for flow in paginated_flows]

    def get_flow(self, flow_id: str) -> dict[str, Any] | None:
        with self._lock:
            flow = self._flows.get(flow_id)
            return asdict(flow) if flow else None

    def diff_flows(self, left_flow_id: str, right_flow_id: str) -> dict[str, Any]:
        with self._lock:
            left_flow = self._flows.get(left_flow_id)
            right_flow = self._flows.get(right_flow_id)

            if left_flow is None:
                raise ValueError(f"Unknown flow_id: {left_flow_id}")

            if right_flow is None:
                raise ValueError(f"Unknown flow_id: {right_flow_id}")

            left_data = asdict(left_flow)
            right_data = asdict(right_flow)
            differing_fields: dict[str, dict[str, Any]] = {}

            for field_name, left_value in left_data.items():
                right_value = right_data[field_name]
                if left_value != right_value:
                    differing_fields[field_name] = {
                        "left": left_value,
                        "right": right_value,
                    }

            return {
                "left_flow_id": left_flow_id,
                "right_flow_id": right_flow_id,
                "different": bool(differing_fields),
                "differences": differing_fields,
            }

    def get_flow_count(
        self,
        marked: bool | None = None,
        intercepted: bool | None = None,
        error_only: bool = False,
        host: str | None = None,
        method: str | None = None,
        status_code: int | None = None,
        path_contains: str | None = None,
        flow_ids: Collection[str] | None = None,
    ) -> int:
        with self._lock:
            return len(
                self._filter_flows(
                    marked=marked,
                    intercepted=intercepted,
                    error_only=error_only,
                    host=host,
                    method=method,
                    status_code=status_code,
                    path_contains=path_contains,
                    flow_ids=flow_ids,
                )
            )

    def remove_flow(self, flow_id: str) -> None:
        with self._lock:
            self._flows.pop(flow_id, None)

    def replace_from_mitmproxy_flows(self, flows: list[http.HTTPFlow]) -> None:
        normalized_flows = [self._normalize_flow(flow) for flow in flows]

        with self._lock:
            self._flows.clear()

            kept_flows = normalized_flows if self.max_flows is None else normalized_flows[-self.max_flows :]
            for flow_detail in kept_flows:
                self._flows[flow_detail.id] = flow_detail

    def _filter_flows(
        self,
        marked: bool | None = None,
        intercepted: bool | None = None,
        error_only: bool = False,
        host: str | None = None,
        method: str | None = None,
        status_code: int | None = None,
        path_contains: str | None = None,
        flow_ids: Collection[str] | None = None,
    ) -> list[FlowDetail]:
        normalized_method = method.upper() if method is not None else None
        allowed_ids = set(flow_ids) if flow_ids is not None else None
        matching_flows: list[FlowDetail] = []

        for flow in self._flows.values():
            if allowed_ids is not None and flow.id not in allowed_ids:
                continue
            if marked is not None and flow.marked != marked:
                continue

            if intercepted is not None and flow.intercepted != intercepted:
                continue

            if error_only:
                has_http_error = flow.status_code is not None and flow.status_code >= 400
                has_transport_error = flow.has_error
                if not has_http_error and not has_transport_error:
                    continue

            if host is not None and flow.host != host:
                continue

            if normalized_method is not None and flow.method.upper() != normalized_method:
                continue

            if status_code is not None and flow.status_code != status_code:
                continue

            if path_contains is not None and path_contains not in flow.path:
                continue

            matching_flows.append(flow)

        return matching_flows

    def _normalize_flow(self, flow: http.HTTPFlow) -> FlowDetail:
        response = flow.response
        redacted_request_headers = redact_headers(dict(flow.request.headers))
        redacted_response_headers = redact_headers(dict(response.headers) if response else {})
        redacted_query_items = redact_query_items(list(flow.request.query.items(multi=True)))
        redacted_query = "&".join(f"{name}={value}" for name, value in redacted_query_items)
        # request.host is the server's IP in local, transparent, and WireGuard mode.
        host = flow.request.pretty_host
        # request.path includes the query string, which may only appear redacted.
        path = flow.request.path.split("?", 1)[0]
        redacted_url = self._build_redacted_url(flow, host, path, redacted_query)
        # strict=False returns the raw body instead of raising when decompression fails.
        request_content = flow.request.get_content(strict=False) or b""
        response_content = (response.get_content(strict=False) or b"") if response else b""
        request_body_preview = _preview_bytes(request_content)
        response_body_preview = _preview_bytes(response_content)

        return FlowDetail(
            id=flow.id,
            timestamp=datetime.fromtimestamp(flow.request.timestamp_start, UTC).isoformat(),
            duration_ms=_duration_ms(flow),
            method=flow.request.method,
            url=redacted_url,
            scheme=flow.request.scheme,
            host=host,
            port=flow.request.port,
            server_address=_server_address(flow),
            path=path,
            query=redacted_query,
            http_version=flow.request.http_version,
            status_code=response.status_code if response else None,
            response_reason=response.reason if response else None,
            has_error=flow.error is not None,
            error_message=flow.error.msg if flow.error is not None else None,
            intercepted=flow.intercepted,
            request_content_type=redacted_request_headers.get("content-type", ""),
            response_content_type=redacted_response_headers.get("content-type", ""),
            request_body_size=len(request_content),
            response_body_size=len(response_content),
            response_transfer_size=len(response.raw_content or b"") if response else 0,
            request_headers=redacted_request_headers,
            response_headers=redacted_response_headers,
            request_body_preview=request_body_preview,
            response_body_preview=response_body_preview,
            marked=bool(flow.marked),
            marker=flow.marked or None,
            comment=flow.comment,
        )

    def _to_summary(self, flow: FlowDetail) -> FlowSummary:
        return FlowSummary(
            id=flow.id,
            timestamp=flow.timestamp,
            duration_ms=flow.duration_ms,
            method=flow.method,
            host=flow.host,
            path=flow.path,
            query=flow.query,
            url=flow.url,
            status_code=flow.status_code,
            response_reason=flow.response_reason,
            has_error=flow.has_error,
            error_message=flow.error_message,
            intercepted=flow.intercepted,
            request_content_type=flow.request_content_type,
            response_content_type=flow.response_content_type,
            request_body_size=flow.request_body_size,
            response_body_size=flow.response_body_size,
            response_transfer_size=flow.response_transfer_size,
            marked=flow.marked,
            marker=flow.marker,
            comment=flow.comment,
        )

    def _build_redacted_url(self, flow: http.HTTPFlow, host: str, path: str, redacted_query: str) -> str:
        default_port = 443 if flow.request.scheme == "https" else 80
        port_part = "" if flow.request.port == default_port else f":{flow.request.port}"
        host_part = f"[{host}]" if ":" in host else host
        query_part = f"?{redacted_query}" if redacted_query else ""
        return f"{flow.request.scheme}://{host_part}{port_part}{path}{query_part}"


def _sorted_flows(flows: list[FlowDetail], sort_by: str, descending: bool) -> list[FlowDetail]:
    with_value = [flow for flow in flows if getattr(flow, sort_by) is not None]
    without_value = [flow for flow in flows if getattr(flow, sort_by) is None]
    with_value.sort(key=lambda flow: getattr(flow, sort_by), reverse=descending)
    return with_value + without_value


def _duration_ms(flow: http.HTTPFlow) -> int | None:
    if not flow.response or not flow.response.timestamp_end:
        return None
    return round((flow.response.timestamp_end - flow.request.timestamp_start) * 1000)


def _server_address(flow: http.HTTPFlow) -> str | None:
    peername = flow.server_conn.peername
    if not peername:
        return None
    ip, port = peername[0], peername[1]
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


flow_projection_store = FlowProjectionStore()


# Bodies up to this size are parsed whole for redaction. Previews are rebuilt on every
# flow update on mitmproxy's event loop, so larger bodies are only decoded as far as
# the preview needs, and their preview is redacted as text.
MAX_BODY_BYTES_TO_PARSE = 1_000_000


def _preview_bytes(data: bytes | None, limit: int = settings.body_preview_limit) -> str:
    """Return the redacted start of a body, at most limit characters long."""
    if not data:
        return ""

    if len(data) > MAX_BODY_BYTES_TO_PARSE:
        # UTF-8 uses at most 4 bytes per character.
        data = data[: limit * 4]
    return redact_body_preview(data.decode("utf-8", errors="replace"), limit)
