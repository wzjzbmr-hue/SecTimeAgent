from __future__ import annotations

import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from cairn.race.client import OfficialRaceClient, RaceApiError, is_question_complete

LOG = logging.getLogger(__name__)


class BridgeSubmitRequest(BaseModel):
    flag: str


FINDING_KINDS = ("foothold", "credential", "vuln", "artifact")


# Module W: server-side web search. The Worker has no internet, so the bridge relays a question
# to the token proxy's internal /web-lookup endpoint, which runs the search on the provider's
# own servers with the provider key (the Worker never sees it). Two guards on the way in: the
# question must not carry anything secret (project token, flags, keys, lab addresses), and
# every project gets a small call budget so the lookups go to the hard questions.
WEB_LOOKUP_MODES = ("auto", "on", "off")
WEB_LOOKUP_CALLS_LIMIT_DEFAULT = 8
WEB_LOOKUP_MAX_CHARS = 2000
_WEB_LOOKUP_REFUSALS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private or loopback address",
        re.compile(
            r"(?<![\w.])(?:(?:10|127)\.\d{1,3}\.\d{1,3}\.\d{1,3}"
            r"|(?:169\.254|192\.168)\.\d{1,3}\.\d{1,3}"
            r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\w.])"
        ),
    ),
    ("flag-shaped string", re.compile(r"(?i)\b[a-z]{2,16}\{[^{}\s]{4,200}\}")),
    (
        "credential",
        re.compile(
            r"(?i)\bsk-[a-z0-9_-]{12,}|\bbearer\s+[a-z0-9._-]{16,}"
            r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
            r"|\b(?:api[_-]?key|access[_-]?token|project[_-]?token|token|password|passwd|secret)\s*[:=]\s*\S+"
        ),
    ),
)


def web_lookup_refusal(question: str, *, token: str | None = None) -> str | None:
    """Why a question may not leave the host (None = it may)."""
    if token and token in question:
        return "project token"
    for name, pattern in _WEB_LOOKUP_REFUSALS:
        if pattern.search(question):
            return name
    return None


class WebSearchRequest(BaseModel):
    question: str


class WebSearchClient:
    """Host-side client for the proxy's internal server-side search endpoint."""

    def __init__(
        self,
        proxy_url: str | None,
        internal_token: str | None,
        *,
        calls_limit: int = WEB_LOOKUP_CALLS_LIMIT_DEFAULT,
        timeout: float = 150.0,
    ):
        self.proxy_url = (proxy_url or "").strip().rstrip("/")
        self.internal_token = (internal_token or "").strip()
        self.calls_limit = max(1, int(calls_limit))
        self.timeout = timeout
        self.enabled = False
        self.probe_error: str | None = None
        self.calls_by_project: dict[str, int] = {}
        self.attempts_by_project: dict[str, int] = {}
        self._lock = threading.Lock()

    def configured(self) -> bool:
        """Proxy URL and internal token are present; the probe decides ``enabled``."""
        return bool(self.proxy_url and self.internal_token)

    def available(self) -> bool:
        return self.configured() and self.enabled

    def probe(self) -> bool:
        """auto mode: ask the proxy whether the gateway in front of it still honours the
        server-side search. One real search; the result is final for this run."""
        if not self.configured():
            self.enabled = False
            self.probe_error = "not configured (token proxy URL or WEB_LOOKUP_INTERNAL_TOKEN missing)"
            return False
        try:
            status, data = self._request("GET", "/web-lookup-probe", None)
        except Exception as exc:  # the probe must never take the orchestrator down
            status, data = 0, {"error": f"proxy unreachable: {type(exc).__name__}"}
        self.enabled = status == 200 and bool(isinstance(data, dict) and data.get("ok"))
        if not self.enabled:
            detail = ""
            if isinstance(data, dict):
                detail = data.get("error") or data.get("detail") or ""
            elif data:
                detail = data
            self.probe_error = f"{str(detail)[:160]} (http {status})" if detail else f"http {status}"
        return self.enabled

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.available(),
            "probe_error": self.probe_error,
            "calls_limit": self.calls_limit,
            "calls_by_project": dict(self.calls_by_project),
        }

    def search(self, project_id: str, question: str) -> dict[str, Any]:
        with self._lock:
            used = self.calls_by_project.get(project_id, 0)
            attempts = self.attempts_by_project.get(project_id, 0)
            # a failed call is not charged, but a flapping gateway must not be hammered either
            if used >= self.calls_limit or attempts >= self.calls_limit * 3:
                return {
                    "ok": False, "status": 429, "error": "web lookup quota exhausted for this question",
                    "calls_used": used, "calls_limit": self.calls_limit,
                }
            self.attempts_by_project[project_id] = attempts + 1
        base = {"calls_used": used, "calls_limit": self.calls_limit}
        try:
            status, data = self._request("POST", "/web-lookup", {"question": question})
        except Exception as exc:
            return {"ok": False, "status": 503, "error": f"web lookup unavailable: {type(exc).__name__}", **base}
        data = data if isinstance(data, dict) else {}
        answer = str(data.get("answer") or "").strip()
        if status != 200 or not data.get("ok") or not answer:
            error = data.get("error") or data.get("detail") or ("empty answer" if status == 200 else f"http {status}")
            return {"ok": False, "status": 503, "error": f"web lookup unavailable: {str(error)[:160]}", **base}
        with self._lock:
            self.calls_by_project[project_id] = used + 1
        return {
            "ok": True, "status": 200, "answer": answer, "sources": list(data.get("sources") or []),
            "calls_used": used + 1, "calls_limit": self.calls_limit, "elapsed_sec": data.get("elapsed_sec"),
        }

    def _request(self, method: str, path: str, payload: dict[str, Any] | None) -> tuple[int, Any]:
        headers = {"X-Internal-Token": self.internal_token}
        data = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(f"{self.proxy_url}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                body = json.loads(raw) if raw else {}
            except ValueError:
                body = {"error": raw[:200]}
            return exc.code, body


class CheckpointFindingRequest(BaseModel):
    kind: str
    summary: str
    artifact_path: str | None = None


class CheckpointFactRequest(BaseModel):
    description: str


def mask_flag(flag: str) -> str:
    """Redacted form of an accepted flag for the graph: ends and length only."""
    f = flag.strip()
    if len(f) <= 6:
        return "*" * len(f)
    return f"{f[:3]}…{f[-2:]} (len {len(f)})"


@dataclass
class ProjectBinding:
    project_id: str
    question_id: str
    token: str
    total_flag_num: int = 1
    current_user_solved: int = 0
    attempts: int = 0
    last_flag_at: float | None = None
    registered_at: float = field(default_factory=time.time)

    @property
    def question_complete(self) -> bool:
        return self.total_flag_num > 0 and self.current_user_solved >= self.total_flag_num


class RaceBridgeState:
    """Host-side submission bridge that keeps AGENT_TOKEN completely outside Worker containers."""

    def __init__(self, race_client: OfficialRaceClient):
        self.race_client = race_client
        self._lock = threading.Lock()
        self._by_token: dict[str, ProjectBinding] = {}
        self._by_project: dict[str, ProjectBinding] = {}
        # Phase 2 hooks (set by the orchestrator with its admin-token client; the Worker never
        # sees that token): write a finding / a mid-run fact for a project, and record an
        # accepted flag as a verified finding. Each takes (project_id, payload) and returns an
        # ApiResult-like object with .ok / .status_code / .data, or None to disable.
        self.finding_writer = None
        self.fact_writer = None
        self.flag_recorder = None
        self.checkpoints_saved = 0
        # Module W (set by the orchestrator): None = the /bridge/web/search endpoint is off.
        self.web_lookup: WebSearchClient | None = None

    def register_project(
        self,
        project_id: str,
        question_id: str,
        *,
        total_flag_num: int = 1,
        current_user_solved: int = 0,
        token: str | None = None,
    ) -> ProjectBinding:
        with self._lock:
            existing = self._by_project.get(project_id)
            if existing is not None:
                existing.total_flag_num = max(existing.total_flag_num, int(total_flag_num))
                existing.current_user_solved = max(existing.current_user_solved, int(current_user_solved))
                return existing
            tok = (token or secrets.token_urlsafe(24)).strip()
            pre = self._by_token.get(tok)
            if pre is not None:
                pre.project_id = project_id
                pre.total_flag_num = max(pre.total_flag_num, int(total_flag_num))
                pre.current_user_solved = max(pre.current_user_solved, int(current_user_solved))
                self._by_project[project_id] = pre
                return pre
            binding = ProjectBinding(
                project_id=project_id,
                question_id=str(question_id),
                token=tok,
                total_flag_num=max(1, int(total_flag_num)),
                current_user_solved=max(0, int(current_user_solved)),
            )
            self._by_token[tok] = binding
            self._by_project[project_id] = binding
            return binding

    def pre_register_token(
        self,
        question_id: str,
        *,
        total_flag_num: int = 1,
        current_user_solved: int = 0,
    ) -> ProjectBinding:
        """Mint and activate a project submit token BEFORE Cairn project creation to eliminate bootstrap race."""
        with self._lock:
            tok = secrets.token_urlsafe(24)
            binding = ProjectBinding(
                project_id=f"pending:{tok[:8]}",
                question_id=str(question_id),
                token=tok,
                total_flag_num=max(1, int(total_flag_num)),
                current_user_solved=max(0, int(current_user_solved)),
            )
            self._by_token[tok] = binding
            return binding

    def unregister_token(self, token: str) -> None:
        with self._lock:
            binding = self._by_token.pop(token, None)
            if binding is not None:
                self._by_project.pop(binding.project_id, None)

    def unregister_project(self, project_id: str) -> None:
        with self._lock:
            binding = self._by_project.pop(project_id, None)
            if binding is not None:
                self._by_token.pop(binding.token, None)

    def get_by_token(self, token: str | None) -> ProjectBinding | None:
        if not token:
            return None
        with self._lock:
            return self._by_token.get(token.strip())

    def get_by_project(self, project_id: str) -> ProjectBinding | None:
        with self._lock:
            return self._by_project.get(project_id)

    def _checkpoint(self, binding: ProjectBinding, writer, payload: dict[str, Any], what: str) -> dict[str, Any]:
        if binding.project_id.startswith("pending:") or writer is None:
            return {"ok": False, "saved": False, "error": f"{what} checkpoint unavailable for this project"}
        try:
            res = writer(binding.project_id, payload)
        except Exception as exc:  # a checkpoint must never break the worker
            LOG.warning("checkpoint %s failed project=%s err=%s", what, binding.project_id, exc)
            return {"ok": False, "saved": False, "error": f"{what} write failed"}
        if res is None or not getattr(res, "ok", False):
            return {"ok": False, "saved": False, "error": f"{what} write failed status={getattr(res, 'status_code', None)}"}
        duplicate = getattr(res, "status_code", None) == 200
        if not duplicate:
            self.checkpoints_saved += 1
        return {"ok": True, "saved": not duplicate, "duplicate": duplicate, "record": getattr(res, "data", None)}

    def checkpoint_finding(self, binding: ProjectBinding, kind: str, summary: str, artifact_path: str | None = None) -> dict[str, Any]:
        return self._checkpoint(
            binding, self.finding_writer,
            {"kind": kind, "summary": summary.strip()[:2000], "artifact_path": artifact_path, "creator": "worker"},
            "finding",
        )

    def checkpoint_fact(self, binding: ProjectBinding, description: str) -> dict[str, Any]:
        return self._checkpoint(binding, self.fact_writer, {"description": description.strip()[:8000]}, "fact")

    def record_accepted_flag(self, binding: ProjectBinding, flag: str, score: Any) -> None:
        """submit-flag confirmed a pass: a verified, redacted ``flag`` finding lands in the graph
        and the open flag sub goal is achieved. Best effort - never affects the submit result."""
        if self.flag_recorder is None or binding.project_id.startswith("pending:"):
            return
        try:
            res = self.flag_recorder(binding.project_id, f"flag accepted (score +{score}): {mask_flag(flag)}")
            if res is not None and getattr(res, "ok", False):
                self.checkpoints_saved += 1
        except Exception as exc:  # noqa: BLE001
            LOG.warning("flag finding record failed project=%s err=%s", binding.project_id, exc)

    def submit_for_binding(self, binding: ProjectBinding, flag: str) -> dict[str, Any]:
        cleaned = flag.strip()
        if not cleaned:
            raise HTTPException(400, "flag must not be empty")
        try:
            submit_res = self.race_client.submit_flag(binding.question_id, cleaned)
        except RaceApiError as exc:
            with self._lock:
                binding.attempts += 1
            LOG.warning(
                "bridge submit error project=%s question=%s code=%s message=%s",
                binding.project_id,
                binding.question_id,
                exc.code,
                exc.message,
            )
            return {
                "ok": False,
                "code": exc.code,
                "message": exc.message,
                "is_pass": False,
                "is_duplicate": False,
                "score": 0,
                "current_user_solved": binding.current_user_solved,
                "total_flag_num": binding.total_flag_num,
                "remaining_flags": max(0, binding.total_flag_num - binding.current_user_solved),
                "question_complete": binding.question_complete,
            }

        prev_solved = binding.current_user_solved
        # Authoritative multi-flag progress refresh from question_info (API_接入.md)
        if submit_res.get("is_pass") or submit_res.get("is_duplicate"):
            try:
                info = self.race_client.question_info(binding.question_id)
                total = int(info.get("total_flag_num") or binding.total_flag_num)
                solved = int(info.get("current_user_solved") or binding.current_user_solved)
                with self._lock:
                    binding.total_flag_num = total
                    binding.current_user_solved = solved
                    if solved > prev_solved:
                        binding.last_flag_at = time.time()
            except Exception as exc:
                LOG.warning("bridge progress refresh failed question=%s err=%s", binding.question_id, exc)
                if submit_res.get("is_pass") and not submit_res.get("is_duplicate"):
                    with self._lock:
                        binding.current_user_solved = min(binding.total_flag_num, binding.current_user_solved + 1)
                        binding.last_flag_at = time.time()

        with self._lock:
            binding.attempts += 1
            solved_now = binding.current_user_solved
            total_now = binding.total_flag_num
            complete_now = binding.question_complete

        LOG.info(
            "bridge submit project=%s question=%s pass=%s dup=%s progress=%s/%s complete=%s",
            binding.project_id,
            binding.question_id,
            submit_res.get("is_pass"),
            submit_res.get("is_duplicate"),
            solved_now,
            total_now,
            complete_now,
        )
        if submit_res.get("is_pass") and not submit_res.get("is_duplicate"):
            self.record_accepted_flag(binding, cleaned, submit_res.get("score", 0))
        return {
            "ok": True,
            "code": submit_res.get("code", "AD-000000"),
            "is_pass": bool(submit_res.get("is_pass")),
            "is_duplicate": bool(submit_res.get("is_duplicate")),
            "score": submit_res.get("score", 0),
            "current_user_solved": solved_now,
            "total_flag_num": total_now,
            "remaining_flags": max(0, total_now - solved_now),
            "question_complete": complete_now,
        }

    def refresh_progress(self, binding: ProjectBinding) -> dict[str, Any]:
        info = self.race_client.question_info(binding.question_id)
        total = int(info.get("total_flag_num") or binding.total_flag_num)
        solved = int(info.get("current_user_solved") or 0)
        with self._lock:
            if solved > binding.current_user_solved:
                binding.last_flag_at = time.time()
            binding.total_flag_num = total
            binding.current_user_solved = solved
        return {
            "question_id": binding.question_id,
            "current_user_solved": solved,
            "total_flag_num": total,
            "remaining_flags": max(0, total - solved),
            "question_complete": is_question_complete(info),
        }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "ok": True,
                "active_bindings": [
                    {
                        "project_id": b.project_id,
                        "question_id": b.question_id,
                        "current_user_solved": b.current_user_solved,
                        "total_flag_num": b.total_flag_num,
                        "attempts": b.attempts,
                        "question_complete": b.question_complete,
                    }
                    for b in self._by_project.values()
                ],
                "checkpoints_saved": self.checkpoints_saved,
                "web_lookup": self.web_lookup.status() if self.web_lookup is not None else {"enabled": False},
            }


def create_bridge_app(state: RaceBridgeState, *, admin_token: str | None = None) -> FastAPI:
    app = FastAPI(title="Cairn Race Submit Bridge")
    expected_admin = (admin_token or "").strip()

    @app.get("/bridge/health")
    def health(authorization: str | None = Header(default=None)):
        # Workers share the host network: only the operator (CAIRN_ADMIN_TOKEN) sees per-project
        # bindings; everyone else gets liveness and a count.
        supplied = ""
        if authorization and authorization.lower().startswith("bearer "):
            supplied = authorization[7:].strip()
        if expected_admin and supplied and hmac.compare_digest(supplied, expected_admin):
            return state.snapshot()
        return {"ok": True, "active_bindings": len(state.snapshot()["active_bindings"])}

    @app.post("/bridge/submit")
    def submit(
        body: BridgeSubmitRequest,
        x_project_token: str | None = Header(default=None, alias="X-Project-Token"),
    ):
        binding = state.get_by_token(x_project_token)
        if binding is None:
            raise HTTPException(401, "invalid or expired project submit token")
        return state.submit_for_binding(binding, body.flag)

    @app.get("/bridge/progress")
    def progress(x_project_token: str | None = Header(default=None, alias="X-Project-Token")):
        binding = state.get_by_token(x_project_token)
        if binding is None:
            raise HTTPException(401, "invalid or expired project submit token")
        return state.refresh_progress(binding)

    # Phase 2: mid-run checkpoints. Same project token as submit-flag; the host writes to the
    # graph with its own admin client, so the Worker still never holds CAIRN_ADMIN_TOKEN.
    @app.post("/bridge/checkpoint/finding")
    def checkpoint_finding(
        body: CheckpointFindingRequest,
        x_project_token: str | None = Header(default=None, alias="X-Project-Token"),
    ):
        binding = state.get_by_token(x_project_token)
        if binding is None:
            raise HTTPException(401, "invalid or expired project submit token")
        if body.kind not in FINDING_KINDS:
            raise HTTPException(400, f"kind must be one of {', '.join(FINDING_KINDS)}")
        if not body.summary.strip():
            raise HTTPException(400, "summary must not be empty")
        return state.checkpoint_finding(binding, body.kind, body.summary, body.artifact_path)

    @app.post("/bridge/checkpoint/fact")
    def checkpoint_fact(
        body: CheckpointFactRequest,
        x_project_token: str | None = Header(default=None, alias="X-Project-Token"),
    ):
        binding = state.get_by_token(x_project_token)
        if binding is None:
            raise HTTPException(401, "invalid or expired project submit token")
        if not body.description.strip():
            raise HTTPException(400, "description must not be empty")
        return state.checkpoint_fact(binding, body.description)

    # Module W: server-side web search, relayed by the token proxy. Same project token as
    # submit-flag. The question is refused (403) when it carries a secret or a lab address,
    # throttled per project (429), and 503 while the feature is off or the gateway fails.
    @app.post("/bridge/web/search")
    def web_search(
        body: WebSearchRequest,
        x_project_token: str | None = Header(default=None, alias="X-Project-Token"),
    ):
        binding = state.get_by_token(x_project_token)
        if binding is None:
            raise HTTPException(401, "invalid or expired project submit token")
        question = body.question.strip()
        if not question:
            raise HTTPException(400, "question must not be empty")
        if len(question) > WEB_LOOKUP_MAX_CHARS:
            raise HTTPException(400, f"question too long (max {WEB_LOOKUP_MAX_CHARS} chars)")
        refusal = web_lookup_refusal(question, token=binding.token)
        if refusal:
            LOG.warning("web lookup refused project=%s reason=%s", binding.project_id, refusal)
            return JSONResponse({"ok": False, "status": 403, "error": f"question refused: {refusal}"}, status_code=403)
        client = state.web_lookup
        if client is None or not client.available():
            return JSONResponse(
                {"ok": False, "status": 503, "error": "web lookup unavailable", "calls_used": 0, "calls_limit": 0},
                status_code=503,
            )
        result = client.search(binding.project_id, question)
        LOG.info(
            "web lookup project=%s question=%s ok=%s calls=%s/%s",
            binding.project_id,
            question[:160],
            result.get("ok"),
            result.get("calls_used"),
            result.get("calls_limit"),
        )
        return JSONResponse(result, status_code=int(result.get("status") or 200))

    return app
