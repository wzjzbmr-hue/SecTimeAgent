from __future__ import annotations

from dataclasses import dataclass
from typing import Any
import logging
import os
import threading

from pydantic import TypeAdapter
import requests
from requests.adapters import HTTPAdapter

from cairn.server.models import ProjectDetail, ProjectSummary, Settings

LOG = logging.getLogger(__name__)


class ProtocolError(RuntimeError):
    def __init__(self, message: str, status_code: int, response_text: str = ""):
        super().__init__(message)
        self.status_code = status_code
        self.response_text = response_text


@dataclass(slots=True)
class ApiResult:
    status_code: int
    data: Any | None = None
    text: str = ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 300


class CairnClient:
    def __init__(self, base_url: str, timeout: float = 10.0, admin_token: str | None = None):
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._admin_token = (admin_token if admin_token is not None else os.environ.get("CAIRN_ADMIN_TOKEN", "")).strip() or None
        self._summary_adapter = TypeAdapter(list[ProjectSummary])
        self._local = threading.local()
        self._sessions: dict[int, requests.Session] = {}
        self._sessions_lock = threading.Lock()

    def close(self) -> None:
        with self._sessions_lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for session in sessions:
            session.close()

    def list_projects(self) -> list[ProjectSummary]:
        response = self._session().get(self._url("/projects"), timeout=self._timeout)
        response.raise_for_status()
        return self._summary_adapter.validate_python(response.json())

    def get_project(self, project_id: str) -> ProjectDetail:
        response = self._session().get(self._url(f"/projects/{project_id}"), timeout=self._timeout)
        response.raise_for_status()
        return ProjectDetail.model_validate(response.json())

    def get_settings(self) -> Settings:
        response = self._session().get(self._url("/settings"), timeout=self._timeout)
        response.raise_for_status()
        return Settings.model_validate(response.json())

    def export_project(self, project_id: str) -> str:
        response = self._session().get(
            self._url(f"/projects/{project_id}/export"),
            params={"format": "yaml"},
            timeout=self._timeout,
        )
        response.raise_for_status()
        return response.text

    def heartbeat(self, project_id: str, intent_id: str, worker: str) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/intents/{intent_id}/heartbeat",
            json={"worker": worker},
        )

    def claim_reason(self, project_id: str, worker: str, trigger: str) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/reason/claim",
            json={"worker": worker, "trigger": trigger},
        )

    def reason_heartbeat(self, project_id: str, worker: str) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/reason/heartbeat",
            json={"worker": worker},
        )

    def release_reason(self, project_id: str, worker: str) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/reason/release",
            json={"worker": worker},
        )

    def release(self, project_id: str, intent_id: str, worker: str) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/intents/{intent_id}/release",
            json={"worker": worker},
        )

    def conclude(self, project_id: str, intent_id: str, worker: str, description: str) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/intents/{intent_id}/conclude",
            json={"worker": worker, "description": description},
        )

    def complete(self, project_id: str, from_ids: list[str], description: str, worker: str) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/complete",
            json={"from": from_ids, "description": description, "worker": worker},
        )

    def create_intent(
        self, project_id: str, from_ids: list[str], description: str, creator: str, *, priority: int = 0
    ) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/intents",
            {
                "from": from_ids,
                "description": description,
                "creator": creator,
                "worker": None,
                "priority": priority,
            },
        )

    def deprecate_intent(self, project_id: str, intent_id: str, reason: str | None = None, creator: str | None = None) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/intents/{intent_id}/deprecate",
            json={"reason": reason, "creator": creator},
        )

    def update_intent_priority(self, project_id: str, intent_id: str, priority: int) -> ApiResult:
        return self._request_json(
            "PATCH",
            f"/projects/{project_id}/intents/{intent_id}/priority",
            json={"priority": priority},
        )

    # --- Phase 2: findings, mid-run facts, sub goals --------------------------------------

    def create_finding(
        self, project_id: str, kind: str, summary: str, *, artifact_path: str | None = None, creator: str = "worker"
    ) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/findings",
            json={"kind": kind, "summary": summary, "artifact_path": artifact_path, "creator": creator},
        )

    def flag_accepted(self, project_id: str, description: str) -> ApiResult:
        return self._request_json("POST", f"/projects/{project_id}/findings/flag-accepted", json={"description": description})

    def create_fact(self, project_id: str, description: str) -> ApiResult:
        return self._request_json("POST", f"/projects/{project_id}/facts", json={"description": description})

    def list_findings(self, project_id: str) -> ApiResult:
        return self._request_json("GET", f"/projects/{project_id}/findings", json={})

    def create_sub_goal(self, project_id: str, title: str, creator: str = "reason") -> ApiResult:
        return self._request_json("POST", f"/projects/{project_id}/sub_goals", json={"title": title, "creator": creator})

    def update_sub_goal(self, project_id: str, sub_goal_id: str, status: str) -> ApiResult:
        return self._request_json(
            "PATCH", f"/projects/{project_id}/sub_goals/{sub_goal_id}", json={"status": status}
        )

    def create_project(
        self,
        *,
        title: str,
        origin: str,
        goal: str,
        bootstrap_enabled: bool = True,
        hints: list[dict[str, str]] | None = None,
    ) -> ApiResult:
        payload: dict[str, Any] = {
            "title": title,
            "origin": origin,
            "goal": goal,
            "bootstrap_enabled": bootstrap_enabled,
        }
        if hints:
            payload["hints"] = hints
        return self._request_json("POST", "/projects", json=payload)

    def update_project_status(self, project_id: str, status: str) -> ApiResult:
        return self._request_json("PUT", f"/projects/{project_id}/status", json={"status": status})

    def stop_project(self, project_id: str) -> ApiResult:
        return self.update_project_status(project_id, "stopped")

    def reopen_project(self, project_id: str, description: str, creator: str = "orchestrator") -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/reopen",
            json={"description": description, "creator": creator},
        )

    def add_hint(self, project_id: str, content: str, creator: str = "orchestrator") -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/hints",
            json={"content": content, "creator": creator},
        )

    def _request_json(self, method: str, path: str, json: dict[str, Any]) -> ApiResult:
        try:
            response = self._session().request(
                method,
                self._url(path),
                json=json,
                timeout=self._timeout,
            )
        except requests.RequestException as exc:
            LOG.warning("request failed method=%s path=%s error=%s", method, path, exc)
            return ApiResult(status_code=0, text=str(exc))
        data: Any | None = None
        if response.headers.get("content-type", "").startswith("application/json"):
            data = response.json()
        return ApiResult(status_code=response.status_code, data=data, text=response.text)

    def _url(self, path: str) -> str:
        return f"{self._base_url}{path}"

    def _session(self) -> requests.Session:
        session = getattr(self._local, "session", None)
        if session is not None:
            return session

        session = requests.Session()
        if self._admin_token:
            session.headers["Authorization"] = f"Bearer {self._admin_token}"
        # Engine compatibility (reference runs only): Rabbit / Cairn-Y authenticates machine
        # clients with this header instead of a Bearer token. Unset everywhere else.
        internal_token = os.environ.get("CAIRN_CLIENT_INTERNAL_TOKEN", "").strip()
        if internal_token:
            session.headers["X-Cairn-Internal-Token"] = internal_token
        adapter = HTTPAdapter(pool_connections=64, pool_maxsize=64, pool_block=False)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        self._local.session = session
        with self._sessions_lock:
            self._sessions[threading.get_ident()] = session
        return session
