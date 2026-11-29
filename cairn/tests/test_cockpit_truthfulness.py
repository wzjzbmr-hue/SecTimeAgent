"""Regressions for the cockpit showing what actually happens (live audit, 2026-11-29).

Found with a real race running, cockpit API compared with docker / the orchestrator's state
file / its log / the Cairn server / the proxy:

- token_proxy attributed no tool or LLM record in the race configuration: the competition
  bootstrap template puts "Challenge ID:" ~2.9k chars into the first user message and the
  scan window was 1600 chars, so every per-question view showed the global latest records
- token_proxy reported thinking_effort "adaptive" although the request carried output_config.effort=max
- the cockpit cached an active Cairn project's detail behind a key that does not change while
  the worker runs, freezing the heartbeat at claim time: "Worker 心跳过期 / 疑似卡死" on every
  question 90 s after launch
- finished questions kept saying "有 N 条 Intent 等待空闲 Worker 认领" (their project is stopped)
- the snapshot said nothing about what runs next; neither did the orchestrator's state file
"""
from __future__ import annotations

import importlib.util
import json
import socket
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_module(name: str, path: Path):
    if name in sys.modules:
        del sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _serve(app: FastAPI):
    port = _free_port()
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    for _ in range(200):
        if getattr(srv, "started", False):
            break
        time.sleep(0.05)
    return srv, th, port


def _stop(srv, th) -> None:
    srv.should_exit = True
    th.join(timeout=5)


def _iso(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- token proxy


def test_proxy_attributes_competition_template_and_reports_effort(tmp_path: Path) -> None:
    proxy_mod = _load_module("token_proxy_truth_test", REPO_ROOT / "bench" / "token_proxy.py")
    proxy_mod.LOG = tmp_path / "tokens.jsonl"
    proxy_mod.STATS.clear()
    proxy_mod.ROUTES.clear()
    proxy_mod.COOLDOWN_UNTIL.clear()
    proxy_mod.QID_STATS.clear()
    proxy_mod.TOOL_RING_ALL.clear()
    proxy_mod.LLM_TURNS_ALL.clear()

    upstream_app = FastAPI()

    @upstream_app.post("/v1/messages")
    async def messages(req: Request):
        body = await req.json()
        return JSONResponse(
            {"id": "m1", "model": body.get("model"), "content": [{"type": "text", "text": "ok"}],
             "usage": {"input_tokens": 5, "output_tokens": 2}},
            status_code=200,
        )

    srv, th, up_port = _serve(upstream_app)
    try:
        proxy_mod.ROUTES["kimi"] = proxy_mod.RouteTarget(
            name="kimi", url=f"http://127.0.0.1:{up_port}", api_key="SECRET-UPSTREAM-KEY", auth_header="bearer",
        )
        # as long as the real competition template before the challenge line (~2.9k chars)
        preamble = "You are an autonomous cybersecurity agent solving an authorized CTF challenge. Follow the output contract. " * 25
        assert len(preamble) > 2500
        origin = f"{preamble}Challenge ID: CYB-TRUTH-1 | Name: Truth | Direction: pwn | Difficulty: 3\nDescription: do it"
        with TestClient(proxy_mod.app) as client:
            r = client.post(
                "/kimi/v1/messages",
                json={
                    "model": "kimi-k3",
                    "thinking": {"type": "adaptive"},
                    "output_config": {"effort": "max"},
                    "max_tokens": 64,
                    "messages": [{"role": "user", "content": [{"type": "text", "text": origin}]}],
                },
            )
            assert r.status_code == 200
            st = client.get("/stats").json()
            assert "CYB-TRUTH-1" in st["by_qid"], st["by_qid"]  # attributed to the question, not "untagged"
            assert st["by_qid"]["CYB-TRUTH-1"]["calls"] == 1
            assert st["by_route"]["kimi"]["thinking_effort"] == "adaptive·effort=max"
        meta = proxy_mod._extract_request_meta(json.dumps({"model": "m", "output_config": {"effort": "high"}, "messages": []}).encode())
        assert meta["thinking_effort"] == "effort=high"
        meta = proxy_mod._extract_request_meta(json.dumps({"model": "m", "thinking": {"type": "enabled", "budget_tokens": 10}}).encode())
        assert meta["thinking_effort"] == "enabled(budget=10)"
    finally:
        _stop(srv, th)


# --------------------------------------------------------------------------- cockpit + fake Cairn

def _fake_cairn(projects: dict[str, dict]) -> FastAPI:
    """GET /projects (summaries) and GET /projects/{id} (detail) over a mutable dict."""
    app = FastAPI()

    @app.get("/projects")
    def list_projects():
        return [
            {
                "id": pid, "title": p["title"], "status": p["status"], "created_at": "2026-11-29T00:00:00Z", "fact_count": 2,
                "intent_count": len(p["intents"]),
                "working_intent_count": sum(1 for i in p["intents"] if i.get("worker") and not i.get("concluded_at")),
                "unclaimed_intent_count": sum(1 for i in p["intents"] if not i.get("worker") and not i.get("concluded_at")),
                "hint_count": 1,
            }
            for pid, p in projects.items()
        ]

    @app.get("/projects/{pid}")
    def detail(pid: str):
        p = projects.get(pid)
        if p is None:
            return JSONResponse({"detail": "Not Found"}, status_code=404)
        return {
            "project": {"id": pid, "title": p["title"], "status": p["status"]},
            "facts": [{"id": "origin", "description": "o"}, {"id": "goal", "description": "g"}],
            "intents": p["intents"],
            "hints": [],
        }

    return app


CFG = """
max_scenes: 1
rate_limit_rps: 50
questions:
  - id: "CYB-TRUTH-1"
    name: "Truth"
    direction: pwn
    score: 200
    difficulty: 3
    has_scene: true
    flags: ["flag{truth_1}"]
"""


def _platform(tmp_path: Path, cairn_port: int, orch_state: Path | None = None):
    mock_mod = _load_module("mock_race_platform_truth", REPO_ROOT / "bench" / "mock_race_platform.py")
    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(CFG, encoding="utf-8")
    state = mock_mod.MockRacePlatformState(
        valid_token="t", max_scenes=1, base_url="http://127.0.0.1:18099", state_file=tmp_path / "state.json",
        attachments_root=tmp_path / "att", docker_enabled=False, cairn_url=f"http://127.0.0.1:{cairn_port}",
        cairn_admin_token="t", proxy_url=None, orch_state_file=orch_state,
    )
    state.load_config(cfg)
    return state


def _view(snap: dict, qid: str = "CYB-TRUTH-1") -> dict:
    return next(x for x in snap["questions"] if x["id"] == qid)


def test_active_project_heartbeat_is_never_served_from_cache(tmp_path: Path) -> None:
    now = datetime.now(timezone.utc)
    projects = {
        "proj_1": {
            "title": "race-CYB-TRUTH-1-Truth", "status": "active",
            "intents": [{"id": "i001", "worker": "primary", "description": "bootstrap", "created_at": _iso(now),
                         "last_heartbeat_at": _iso(now - timedelta(seconds=300)), "concluded_at": None}],
        }
    }
    srv, th, port = _serve(_fake_cairn(projects))
    try:
        state = _platform(tmp_path, port)
        worker = _view(state.dashboard_snapshot())["states"]["worker"]
        assert worker["code"] == "offline"  # the server itself reports a 300 s old heartbeat

        projects["proj_1"]["intents"][0]["last_heartbeat_at"] = _iso(datetime.now(timezone.utc))
        state._obs_cache = None  # observers are polled at most every 1.8 s: force the next poll
        worker = _view(state.dashboard_snapshot())["states"]["worker"]
        assert worker["worker_id"] == "primary"
        assert worker["code"] == "running", worker  # a live heartbeat must not stay frozen at the first poll
        assert worker["heartbeat_age_sec"] < 60
    finally:
        _stop(srv, th)


def test_stopped_project_does_not_wait_for_a_worker(tmp_path: Path) -> None:
    now = _iso(datetime.now(timezone.utc))
    projects = {
        "proj_1": {
            "title": "race-CYB-TRUTH-1-Truth", "status": "stopped",  # released by the orchestrator
            "intents": [{"id": "i001", "worker": "primary", "description": "bootstrap", "created_at": now,
                         "last_heartbeat_at": now, "concluded_at": now},
                        {"id": "i002", "worker": None, "description": "reason", "created_at": now,
                         "last_heartbeat_at": None, "concluded_at": None}],
        }
    }
    srv, th, port = _serve(_fake_cairn(projects))
    try:
        state = _platform(tmp_path, port)
        worker = _view(state.dashboard_snapshot())["states"]["worker"]
        assert worker["waiting_reason"] is None, worker
        assert "等待" not in (worker["label"] or "")
    finally:
        _stop(srv, th)


def test_snapshot_tells_what_runs_next(tmp_path: Path) -> None:
    state_file = tmp_path / "orch-state.json"
    questions = {
        "B-SOFT": {"status": "revisit", "difficulty": 2, "score": 150, "has_scene": True},
        "C-HARD": {"status": "pending", "difficulty": 3, "score": 200, "has_scene": True},
        "A-ATT": {"status": "pending", "difficulty": 3, "score": 200, "has_scene": False},
        "D-DONE": {"status": "solved", "difficulty": 1, "score": 100, "has_scene": True},
        "E-EASY": {"status": "revisit", "difficulty": 1, "score": 100, "has_scene": True},
        "F-ATT2": {"status": "pending", "difficulty": 2, "score": 100, "has_scene": False},
    }
    # the contest shape: 2 container challenges at a time (one running), attachments up to 2
    orchestrator = {"updated_at": "2026-11-29T16:00:00", "effective_max_scenes": 2, "active_scenes": 1,
                    "max_attachments": 2, "active_attachments": 0, "questions": questions}
    state_file.write_text(json.dumps(orchestrator), encoding="utf-8")
    cfg = tmp_path / "cfg.yaml"
    lines = ["max_scenes: 2", "rate_limit_rps: 50", "questions:"]
    for qid, q in questions.items():
        lines += [
            f'  - id: "{qid}"',
            f'    name: "{qid}"',
            "    direction: pwn",
            f'    score: {q["score"]}',
            f'    difficulty: {q["difficulty"]}',
            f'    has_scene: {str(q["has_scene"]).lower()}',
            f'    flags: ["flag{{{qid}}}"]',
        ]
    cfg.write_text(chr(10).join(lines) + chr(10), encoding="utf-8")
    mock_mod = _load_module("mock_race_platform_queue", REPO_ROOT / "bench" / "mock_race_platform.py")
    state = mock_mod.MockRacePlatformState(
        valid_token="t", max_scenes=2, base_url="http://127.0.0.1:18099", state_file=tmp_path / "state.json",
        attachments_root=tmp_path / "att", docker_enabled=False, orch_state_file=state_file,
    )
    state.load_config(cfg)
    snap = state.dashboard_snapshot()
    orch = snap["orchestrator"]
    # pending before revisit, attachments before scenes, difficulty 1 before 2 before 3, then id
    assert orch["dispatch_queue"] == ["F-ATT2", "A-ATT", "C-HARD", "E-EASY", "B-SOFT"]
    assert orch["next_up"] == "F-ATT2"
    # one of two scene slots free, both attachment slots free: the next two scenes and both
    # attachments come next - the blocked one starts as soon as the running scene ends
    assert orch["next_scene"] == ["C-HARD", "E-EASY"]
    assert orch["next_attachments"] == ["F-ATT2", "A-ATT"]
    assert orch["free_scenes"] == 1 and orch["free_attachments"] == 2
    assert [_view(snap, q)["queue_position"] for q in ("F-ATT2", "A-ATT", "C-HARD", "E-EASY", "B-SOFT")] == [1, 2, 3, 4, 5]
    assert [_view(snap, q)["launch_next"] for q in ("F-ATT2", "A-ATT", "C-HARD", "E-EASY", "B-SOFT")] == [True, True, True, True, False]
    assert _view(snap, "D-DONE")["queue_position"] is None
    assert orch["running_scene_qids"] == [] and orch["running_attachment_qids"] == []

    # an orchestrator that writes its own queue is followed as is
    state_file.write_text(json.dumps(dict(orchestrator, updated_at="2026-11-29T16:01:00", dispatch_queue=["C-HARD", "A-ATT"])), encoding="utf-8")
    state._obs_cache = None
    orch = state.dashboard_snapshot()["orchestrator"]
    assert orch["dispatch_queue"] == ["C-HARD", "A-ATT"]
    assert orch["next_scene"] == ["C-HARD"] and orch["next_attachments"] == ["A-ATT"]


def test_orchestrator_state_file_carries_dispatch_queue(tmp_path: Path) -> None:
    from cairn.race.orchestrator import OrchestratorConfig, RaceOrchestrator, TrackedQuestion

    class EmptyRace:
        def question_list(self):
            return []

    class DummyCairn:
        pass

    cfg = OrchestratorConfig(race_base_url="http://127.0.0.1:1", agent_token="tok", poll_interval_sec=60.0, state_file=str(tmp_path / "state.json"))
    orch = RaceOrchestrator(cfg, race_client=EmptyRace(), cairn_client=DummyCairn())

    def tracked(qid: str, difficulty: int, score: float, has_scene: bool, status: str) -> TrackedQuestion:
        return TrackedQuestion(question_id=qid, name=qid, direction="pwn", score=score, difficulty=difficulty,
                               has_scene=has_scene, total_flag_num=1, current_user_solved=0, status=status)

    orch.questions = {
        "B": tracked("B", 2, 150, True, "revisit"),
        "C": tracked("C", 3, 200, True, "pending"),
        "A": tracked("A", 3, 200, False, "pending"),
        "D": tracked("D", 1, 100, True, "solved"),
    }
    orch._save_state()
    payload = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))
    assert payload["dispatch_queue"] == ["A", "C", "B"]  # the order _dispatch_pending will launch them
