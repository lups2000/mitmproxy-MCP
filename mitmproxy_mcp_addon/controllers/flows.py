from __future__ import annotations

from collections.abc import Callable
from collections.abc import Sequence
from concurrent.futures import Future
from typing import Any
from typing import TypeVar
from typing import cast

from mitmproxy import exceptions
from mitmproxy import flow as mitm_flow
from mitmproxy import http
from mitmproxy.master import Master

from ..bodies import BodySource
from ..bodies import read_body

T = TypeVar("T")


class FlowController:
    def replay_flow(self, flow_id: str) -> dict[str, Any]:
        master = self._require_master()
        result: Future[dict[str, Any]] = Future()

        def _enqueue_replay() -> None:
            try:
                flow = self._resolve_http_flow(master, flow_id)
                master.commands.call("replay.client", [flow])
                result.set_result(
                    {
                        "flow_id": flow.id,
                        "queued": True,
                    }
                )
            except Exception as exc:
                result.set_exception(exc)

        master.event_loop.call_soon_threadsafe(_enqueue_replay)
        return result.result(timeout=5)

    def set_flow_marker(self, flow_id: str, marker: str) -> dict[str, Any]:
        master = self._require_master()
        result: Future[dict[str, Any]] = Future()

        def _set_mark() -> None:
            try:
                flow = self._resolve_http_flow(master, flow_id)
                master.commands.call("flow.mark", [flow], marker)
                result.set_result(
                    {
                        "flow_id": flow.id,
                        "marked": bool(flow.marked),
                        "marker": flow.marked or None,
                    }
                )
            except Exception as exc:
                result.set_exception(exc)

        master.event_loop.call_soon_threadsafe(_set_mark)
        return result.result(timeout=5)

    def set_flow_comment(self, flow_id: str, comment: str) -> dict[str, Any]:
        master = self._require_master()
        result: Future[dict[str, Any]] = Future()

        def _set_comment() -> None:
            try:
                flow = self._resolve_http_flow(master, flow_id)
                master.commands.call("flow.comment", [flow], comment)
                result.set_result(
                    {
                        "flow_id": flow.id,
                        "comment": flow.comment,
                    }
                )
            except Exception as exc:
                result.set_exception(exc)

        master.event_loop.call_soon_threadsafe(_set_comment)
        return result.result(timeout=5)

    def set_intercept(self, flow_filter: str, active: bool = True) -> dict[str, Any]:
        master = self._require_master()
        result: Future[dict[str, Any]] = Future()

        def _set_intercept() -> None:
            try:
                if active:
                    master.commands.call("set", "intercept", flow_filter)
                    master.commands.call("set", "intercept_active", "true")
                else:
                    master.commands.call("set", "intercept_active", "false")
                    master.commands.call("set", "intercept")

                result.set_result(
                    {
                        "active": bool(master.options.intercept_active),
                        "filter": master.options.intercept,
                    }
                )
            except Exception as exc:
                result.set_exception(exc)

        master.event_loop.call_soon_threadsafe(_set_intercept)
        return result.result(timeout=5)

    def resume_flow(self, flow_id: str) -> dict[str, Any]:
        master = self._require_master()
        result: Future[dict[str, Any]] = Future()

        def _resume_flow() -> None:
            try:
                flow = self._resolve_http_flow(master, flow_id)
                was_intercepted = flow.intercepted
                master.commands.call("flow.resume", [flow])
                result.set_result(
                    {
                        "flow_id": flow.id,
                        "resumed": was_intercepted and not flow.intercepted,
                        "intercepted": flow.intercepted,
                    }
                )
            except Exception as exc:
                result.set_exception(exc)

        master.event_loop.call_soon_threadsafe(_resume_flow)
        return result.result(timeout=5)

    def resume_all_flows(self) -> dict[str, int]:
        master = self._require_master()
        result: Future[dict[str, int]] = Future()

        def _resume_all_flows() -> None:
            try:
                flows = self._resolve_http_flows(master, "@all")
                intercepted_flows = [flow for flow in flows if flow.intercepted]
                master.commands.call("flow.resume", intercepted_flows)
                resumed_count = sum(1 for flow in intercepted_flows if not flow.intercepted)
                result.set_result({"resumed_count": resumed_count})
            except Exception as exc:
                result.set_exception(exc)

        master.event_loop.call_soon_threadsafe(_resume_all_flows)
        return result.result(timeout=5)

    def kill_flow(self, flow_id: str) -> dict[str, Any]:
        master = self._require_master()
        result: Future[dict[str, Any]] = Future()

        def _kill_flow() -> None:
            try:
                flow = self._resolve_http_flow(master, flow_id)
                was_intercepted = flow.intercepted
                master.commands.call("flow.kill", [flow])
                result.set_result(
                    {
                        "flow_id": flow.id,
                        "killed": was_intercepted and flow.error is not None,
                        "intercepted": flow.intercepted,
                        "error_message": flow.error.msg if flow.error is not None else None,
                    }
                )
            except Exception as exc:
                result.set_exception(exc)

        master.event_loop.call_soon_threadsafe(_kill_flow)
        return result.result(timeout=5)

    def revert_flow(self, flow_id: str) -> dict[str, Any]:
        master = self._require_master()
        result: Future[dict[str, Any]] = Future()

        def _revert_flow() -> None:
            try:
                flow = self._resolve_http_flow(master, flow_id)
                was_modified = flow.modified()
                master.commands.call("flow.revert", [flow])
                result.set_result(
                    {
                        "flow_id": flow.id,
                        "reverted": was_modified and not flow.modified(),
                    }
                )
            except Exception as exc:
                result.set_exception(exc)

        master.event_loop.call_soon_threadsafe(_revert_flow)
        return result.result(timeout=5)

    def clear_flows(self) -> dict[str, int]:
        master = self._require_master()
        result: Future[dict[str, int]] = Future()

        def _clear_flows() -> None:
            try:
                flows = cast(Sequence[mitm_flow.Flow], master.commands.call("view.flows.resolve", "@all"))
                deleted_count = sum(1 for flow in flows if isinstance(flow, http.HTTPFlow))
                master.commands.call("view.clear")
                result.set_result({"deleted_count": deleted_count})
            except Exception as exc:
                result.set_exception(exc)

        master.event_loop.call_soon_threadsafe(_clear_flows)
        return result.result(timeout=5)

    def delete_flow(self, flow_id: str) -> dict[str, Any]:
        master = self._require_master()
        result: Future[dict[str, Any]] = Future()

        def _delete_flow() -> None:
            try:
                flow = self._resolve_http_flow(master, flow_id)
                master.commands.call("view.flows.remove", [flow])
                result.set_result({"flow_id": flow_id, "deleted": True})
            except Exception as exc:
                result.set_exception(exc)

        master.event_loop.call_soon_threadsafe(_delete_flow)
        return result.result(timeout=5)

    def duplicate_flow(self, flow_id: str) -> dict[str, Any]:
        master = self._require_master()
        result: Future[dict[str, Any]] = Future()

        def _duplicate_flow() -> None:
            try:
                before_flow_ids = {flow.id for flow in self._resolve_http_flows(master, "@all")}
                flow = self._resolve_http_flow(master, flow_id)
                master.commands.call("view.flows.duplicate", [flow])
                after_flows = self._resolve_http_flows(master, "@all")
                duplicated_flow_ids = [flow.id for flow in after_flows if flow.id not in before_flow_ids]
                duplicated_flow_id = duplicated_flow_ids[0] if duplicated_flow_ids else None
                result.set_result(
                    {
                        "source_flow_id": flow_id,
                        "duplicated_flow_id": duplicated_flow_id,
                        "duplicated": duplicated_flow_id is not None,
                    }
                )
            except Exception as exc:
                result.set_exception(exc)

        master.event_loop.call_soon_threadsafe(_duplicate_flow)
        return result.result(timeout=5)

    def get_body_source(self, flow_id: str, side: str) -> BodySource:
        master = self._require_master()
        result: Future[BodySource] = Future()

        def _read_body() -> None:
            try:
                result.set_result(read_body(self._resolve_http_flow(master, flow_id), side))
            except Exception as exc:
                result.set_exception(exc)

        master.event_loop.call_soon_threadsafe(_read_body)
        return result.result(timeout=5)

    def resolve_flow_ids(self, flow_filter: str) -> list[str]:
        return self._run_with_filtered_flows(flow_filter, lambda master, flows: [flow.id for flow in flows])

    def mark_flows(self, flow_filter: str, marker: str) -> dict[str, Any]:
        def _mark(master: Master, flows: list[http.HTTPFlow]) -> dict[str, Any]:
            if flows:
                master.commands.call("flow.mark", flows, marker)
            return {"filter": flow_filter, "marker": marker or None, "marked_count": len(flows)}

        return self._run_with_filtered_flows(flow_filter, _mark)

    def comment_flows(self, flow_filter: str, comment: str) -> dict[str, Any]:
        def _comment(master: Master, flows: list[http.HTTPFlow]) -> dict[str, Any]:
            if flows:
                master.commands.call("flow.comment", flows, comment)
            return {"filter": flow_filter, "comment": comment, "commented_count": len(flows)}

        return self._run_with_filtered_flows(flow_filter, _comment)

    def _run_with_filtered_flows(self, flow_filter: str, action: Callable[[Master, list[http.HTTPFlow]], T]) -> T:
        master = self._require_master()
        result: Future[T] = Future()

        def _run() -> None:
            try:
                try:
                    flows = self._resolve_http_flows(master, flow_filter)
                except exceptions.CommandError as exc:
                    raise ValueError(
                        f"{exc}. Use mitmproxy filter syntax, for example "
                        "'~u example', '~d example.com & ~c 404', or '@marked'."
                    ) from exc
                result.set_result(action(master, flows))
            except Exception as exc:
                result.set_exception(exc)

        master.event_loop.call_soon_threadsafe(_run)
        # Body filters such as ~bs can be slow on large sessions.
        return result.result(timeout=30)

    def _resolve_http_flow(self, master: Master, flow_id: str) -> http.HTTPFlow:
        flows = self._resolve_http_flows(master, f"@{flow_id}")
        if not flows:
            raise ValueError(f"Unknown flow_id: {flow_id}")

        return flows[0]

    def _resolve_http_flows(self, master: Master, flow_spec: str) -> list[http.HTTPFlow]:
        flows = cast(Sequence[mitm_flow.Flow], master.commands.call("view.flows.resolve", flow_spec))
        return [flow for flow in flows if isinstance(flow, http.HTTPFlow)]
