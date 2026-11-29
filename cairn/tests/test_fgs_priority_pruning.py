"""Phase 1 (FGS): intent priority, deprecate pruning with preemption, per-question token breaker.

The white paper's L1 list for Phase 1:
  (1) an old SQLite database gets the new intent columns in place
  (2) dispatch order is (-priority, created_at) with FIFO inside a priority; the server exposes
      priority / deprecate and its counts and export tell deprecated intents apart
  (3) a running explore task is cancelled once its intent is deprecated; the completed-container
      grace period (PR #2) is untouched
  (4) a pre-FGS reason payload still validates; the new optional keys are parsed leniently
  (5) the orchestrator's token breaker reads the proxy with X-Telemetry-Token, counts tokens since
      the last NEW flag and suspends the run over the limit
  (6) the cockpit renders intents carrying the new fields (worker state + DAG)
"""
from __future__ import annotations

import json
import sqlite3
from concurrent.futures import Future
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from cairn.dispatcher.contracts import (
    extract_intent_management,
    intent_priority_of,
    is_open_intent,
    validate_reason_payload,
)
from cairn.dispatcher.models import RunningTask
from cairn.dispatcher.runtime.cancellation import TaskCancellation
from cairn.dispatcher.scheduler.loop import DispatcherLoop, intent_dispatch_key
from cairn.race import orchestrator as orch_mod
from cairn.server import db
from cairn.server.app import app
from cairn.server.models import Intent

from test_race_orchestrator_lifecycle import FakeCairn, FakeClock, FakeRace, item, make_orch

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_module(name: str, path: Path):
    import importlib.util

    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _intent(iid: str, *, priority: int = 0, status: str = "open", created: str = "2026-01-01T00:00:00Z", **kw) -> Intent:
    return Intent(id=iid, from_=["f001"], description=f"intent {iid}", creator="reasoner", created_at=created, priority=priority, status=status, **kw)


# --- (1) migration -------------------------------------------------------------------------


def test_old_database_gets_intent_columns_in_place(tmp_path: Path, monkeypatch) -> None:
    old_schema = (
        db.SCHEMA.replace("    priority INTEGER NOT NULL DEFAULT 0,\n", "")
        .replace("    status TEXT NOT NULL DEFAULT 'open',\n", "")
        .replace("    deprecated_reason TEXT,\n", "")
    )
    assert "priority" not in old_schema and "deprecated_reason" not in old_schema
    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    conn.executescript(old_schema)
    conn.execute("INSERT INTO projects (id, title, status, bootstrap_enabled, created_at) VALUES ('p1', 't', 'active', 1, '2026-01-01T00:00:00Z')")
    conn.execute(
        "INSERT INTO intents (id, project_id, to_fact_id, description, creator, worker, last_heartbeat_at, created_at, concluded_at) "
        "VALUES ('i001', 'p1', 'f001', 'done', 'r', 'w', NULL, '2026-01-01T00:00:01Z', '2026-01-01T00:00:05Z')"
    )
    conn.execute(
        "INSERT INTO intents (id, project_id, to_fact_id, description, creator, worker, last_heartbeat_at, created_at, concluded_at) "
        "VALUES ('i002', 'p1', NULL, 'open', 'r', NULL, NULL, '2026-01-01T00:00:02Z', NULL)"
    )
    conn.commit()
    conn.close()

    monkeypatch.setattr(db, "_db_path", None)
    db.configure(path)
    with db.get_conn() as c:
        columns = {row["name"] for row in c.execute("PRAGMA table_info(intents)")}
        rows = {row["id"]: row for row in c.execute("SELECT * FROM intents")}
    assert {"priority", "status", "deprecated_reason"} <= columns
    assert rows["i001"]["status"] == "concluded"  # existing rows keep their meaning
    assert rows["i002"]["status"] == "open"
    assert rows["i001"]["priority"] == 0 and rows["i001"]["deprecated_reason"] is None

    monkeypatch.setattr(db, "_db_path", None)  # configure() runs again on every start: idempotent
    db.configure(path)
    with db.get_conn() as c:
        assert len(c.execute("SELECT * FROM intents").fetchall()) == 2


# --- (2) order + server API ----------------------------------------------------------------


def test_dispatch_order_is_priority_then_fifo() -> None:
    a = _intent("a", created="2026-01-01T00:00:01Z")
    b = _intent("b", priority=5, created="2026-01-01T00:00:02Z")
    c = _intent("c", priority=5, created="2026-01-01T00:00:03Z")
    d = _intent("d", priority=-1, created="2026-01-01T00:00:00Z")
    fgs = sorted([a, b, c, d], key=lambda i: intent_dispatch_key(i, True))
    fifo = sorted([a, b, c, d], key=lambda i: intent_dispatch_key(i, False))
    assert [i.id for i in fgs] == ["b", "c", "a", "d"]  # higher priority first, FIFO within it
    assert [i.id for i in fifo] == ["d", "a", "b", "c"]  # switch off: the original order
    assert is_open_intent(a) and not is_open_intent(_intent("x", status="deprecated"))


@pytest.fixture
def client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.setattr(db, "_db_path", None)
    db.configure(tmp_path / "cairn.db")
    with TestClient(app) as test_client:
        yield test_client


def _project(client: TestClient) -> str:
    r = client.post("/projects", json={"title": "t", "origin": "o", "goal": "g"})
    assert r.status_code == 201
    return r.json()["project"]["id"]


def test_priority_deprecate_api_counts_and_export(client: TestClient, tmp_path: Path) -> None:
    pid = _project(client)
    for iid, body in (
        ("i001", {"from": ["origin"], "description": "a", "creator": "r"}),
        ("i002", {"from": ["origin"], "description": "b", "creator": "r", "priority": 7}),
        ("i003", {"from": ["origin"], "description": "x" * 400, "creator": "r"}),
    ):
        r = client.post(f"/projects/{pid}/intents", json=body)
        assert r.status_code == 201, r.text
    detail = client.get(f"/projects/{pid}").json()
    by_id = {i["id"]: i for i in detail["intents"]}
    assert by_id["i002"]["priority"] == 7 and by_id["i001"]["priority"] == 0
    assert all(i["status"] == "open" for i in detail["intents"])

    # reprioritize
    r = client.patch(f"/projects/{pid}/intents/i001/priority", json={"priority": 9})
    assert r.status_code == 200 and r.json()["priority"] == 9
    assert client.patch(f"/projects/{pid}/intents/i001/priority", json={"priority": 10001}).status_code == 422

    # deprecate is idempotent and releases the claim
    assert client.post(f"/projects/{pid}/intents/i003/heartbeat", json={"worker": "w"}).status_code == 200
    r = client.post(f"/projects/{pid}/intents/i003/deprecate", json={"reason": "dead end: no SMB"})
    assert r.status_code == 200
    assert r.json()["status"] == "deprecated" and r.json()["worker"] is None and r.json()["deprecated_reason"] == "dead end: no SMB"
    r2 = client.post(f"/projects/{pid}/intents/i003/deprecate", json={})
    assert r2.status_code == 200 and r2.json()["status"] == "deprecated"
    # a deprecated intent cannot be claimed or kept alive, but a late result may still be concluded
    assert client.post(f"/projects/{pid}/intents/i003/heartbeat", json={"worker": "w"}).status_code == 409
    r = client.post(f"/projects/{pid}/intents/i003/conclude", json={"worker": "w", "description": "late fact"})
    assert r.status_code == 200 and r.json()["intent"]["status"] == "concluded"
    assert client.post(f"/projects/{pid}/intents/i003/deprecate", json={}).status_code == 409  # concluded: nothing to prune

    # counts ignore deprecated intents (they are not "waiting for a worker")
    client.post(f"/projects/{pid}/intents/i004/deprecate", json={})  # unknown id
    client.post(f"/projects/{pid}/intents", json={"from": ["origin"], "description": "c", "creator": "r"})
    client.post(f"/projects/{pid}/intents/i004/deprecate", json={})
    summary = next(p for p in client.get("/projects").json() if p["id"] == pid)
    assert summary["intent_count"] == 4
    assert summary["working_intent_count"] + summary["unclaimed_intent_count"] == 2  # i001 + i002, not the deprecated i004

    # export: open intents carry their id and priority, deprecated ones a one-line trace
    data = yaml.safe_load(client.get(f"/projects/{pid}/export").text)
    exported = {i["id"]: i for i in data["intents"]}
    assert exported["i001"]["priority"] == 9 and exported["i002"]["priority"] == 7
    assert "priority" not in exported["i002"] or exported["i002"]["priority"] == 7
    dep = exported["i004"]
    assert dep["status"] == "deprecated" and set(dep) == {"id", "status", "description", "deprecated_reason"} and len(dep["description"]) <= 160


# --- (3) preemption ------------------------------------------------------------------------


def _loop(fgs: bool) -> DispatcherLoop:
    loop = DispatcherLoop.__new__(DispatcherLoop)
    loop.config = SimpleNamespace(runtime=SimpleNamespace(fgs_scheduling_enabled=fgs))
    loop.futures = {}
    return loop


def _running(pid: str, intent_id: str | None) -> RunningTask:
    return RunningTask(pid, "explore", "w1", TaskCancellation(), intent_id=intent_id)


def test_deprecated_intent_cancels_its_running_explore_task_at_once() -> None:
    loop = _loop(fgs=True)
    task = _running("p1", "i002")
    other = _running("p1", "i003")
    bootstrap = RunningTask("p1", "bootstrap", "w1", TaskCancellation(), intent_id=None)
    loop.futures = {Future(): task, Future(): other, Future(): bootstrap}
    loop.client = SimpleNamespace(
        get_project=lambda pid: SimpleNamespace(
            project=SimpleNamespace(status="active"),
            intents=[_intent("i001"), _intent("i002", status="deprecated"), _intent("i003")],
        )
    )
    loop._cancel_deprecated_tasks()
    assert task.cancellation.reason == "intent_deprecated"
    assert other.cancellation.reason is None  # only the deprecated intent's task
    assert bootstrap.cancellation.reason is None
    loop._cancel_deprecated_tasks()  # idempotent: already cancelled


def test_preemption_respects_the_switch_and_project_state() -> None:
    loop = _loop(fgs=False)  # switch off: never touches the server, nothing cancelled
    task = _running("p1", "i002")
    loop.futures = {Future(): task}
    loop.client = SimpleNamespace(get_project=lambda pid: pytest.fail("must not query the server when FGS is off"))
    loop._cancel_deprecated_tasks()
    assert task.cancellation.reason is None

    loop = _loop(fgs=True)  # a stopped project is _cancel_inactive_tasks' business
    task = _running("p1", "i002")
    loop.futures = {Future(): task}
    loop.client = SimpleNamespace(
        get_project=lambda pid: SimpleNamespace(project=SimpleNamespace(status="stopped"), intents=[_intent("i002", status="deprecated")])
    )
    loop._cancel_deprecated_tasks()
    assert task.cancellation.reason is None

    loop = _loop(fgs=True)  # an unreachable server is logged, never fatal
    task = _running("p1", "i002")
    loop.futures = {Future(): task}
    loop.client = SimpleNamespace(get_project=lambda pid: (_ for _ in ()).throw(RuntimeError("down")))
    with pytest.raises(RuntimeError):
        loop._cancel_deprecated_tasks()


# --- (4) reason contract --------------------------------------------------------------------


def test_pre_fgs_reason_payload_still_validates_and_new_keys_parse_leniently() -> None:
    kind, data = validate_reason_payload(
        {"accepted": True, "data": {"intents": [{"from": ["f001"], "description": "x"}]}}, open_intents_empty=True, max_intents=2
    )
    assert kind == "intents" and data == [{"from": ["f001"], "description": "x"}]
    assert extract_intent_management({"accepted": True, "data": {"intents": []}}) == {"deprecate_intents": [], "reprioritize_intents": []}
    assert extract_intent_management({"accepted": False}) == {"deprecate_intents": [], "reprioritize_intents": []}

    # management keys next to new intents, or on their own
    kind, data = validate_reason_payload(
        {"accepted": True, "data": {"intents": [{"from": ["f001"], "description": "x", "priority": 7}], "deprecate_intents": ["i003"]}},
        open_intents_empty=True,
        max_intents=2,
    )
    assert kind == "intents" and data[0]["priority"] == 7
    kind, _ = validate_reason_payload({"deprecate_intents": ["i003"]}, open_intents_empty=False, max_intents=2)
    assert kind == "noop"
    kind, _ = validate_reason_payload({"accepted": True, "data": {"reprioritize_intents": [{"id": "i004", "priority": 5}]}}, open_intents_empty=False, max_intents=2)
    assert kind == "noop"
    with pytest.raises(ValueError):  # management alone is not enough when there is nothing open
        validate_reason_payload({"deprecate_intents": ["i003"]}, open_intents_empty=True, max_intents=2)

    management = extract_intent_management(
        {
            "accepted": True,
            "data": {
                "intents": [{"from": ["f001"], "description": "x"}],
                "deprecate_intents": ["i003", "", 5, None],
                "reprioritize_intents": [
                    {"id": "i004", "priority": 5},
                    {"id": "", "priority": 1},
                    {"id": "i009", "priority": "high"},
                    {"id": "i010", "priority": 99999},
                    {"id": "i011", "priority": True},
                ],
            },
        }
    )
    assert management == {"deprecate_intents": ["i003"], "reprioritize_intents": [{"id": "i004", "priority": 5}, {"id": "i010", "priority": 1000}]}
    assert intent_priority_of({"priority": 7}) == 7
    assert intent_priority_of({}) == 0 and intent_priority_of({"priority": "7"}) == 0 and intent_priority_of({"priority": True}) == 0
    assert intent_priority_of({"priority": -5000}) == -1000


# --- (5) token breaker ----------------------------------------------------------------------


@pytest.fixture
def clock(monkeypatch) -> FakeClock:
    fake = FakeClock()
    monkeypatch.setattr(orch_mod.time, "monotonic", fake)
    return fake


def test_token_breaker_counts_tokens_since_last_new_flag(tmp_path: Path, clock: FakeClock, monkeypatch) -> None:
    race = FakeRace([item("q1", flags=2)])
    cairn = FakeCairn()
    orch = make_orch(
        tmp_path, race, cairn,
        token_proxy_url="http://proxy.invalid", proxy_telemetry_token="telemetry-secret", max_tokens_without_flag=1000,
    )
    tokens = {"q1": 5000}  # the question already burned 5000 in an earlier run
    seen: dict[str, Any] = {}

    def fake_get(url: str, headers=None, timeout=None):
        seen["url"] = url
        seen["headers"] = dict(headers or {})
        half = tokens["q1"] // 2
        return SimpleNamespace(status_code=200, json=lambda: {"by_qid": {"q1": {"input": half, "cache_read": 0, "output": half}}})

    monkeypatch.setattr(orch_mod.requests, "get", fake_get)
    orch.tick()  # launch: the baseline is the question's cumulative reading at that moment
    q = orch.questions["q1"]
    assert q.status == "running" and q.tokens_at_last_flag == 5000
    assert seen["url"] == "http://proxy.invalid/stats" and seen["headers"] == {"X-Telemetry-Token": "telemetry-secret"}

    tokens["q1"] = 5500
    clock.advance(3)  # a real tick; the proxy reading is cached for 2 s
    orch.tick()
    assert q.status == "running"  # 500 since launch, under the 1000 limit

    q.current_user_solved = 1  # a new flag landed: the count starts again from here
    tokens["q1"] = 6400
    clock.advance(3)
    orch.tick()
    assert q.status == "running" and q.tokens_at_last_flag == 6400  # 0 since the flag, not 1400

    tokens["q1"] = 7500
    clock.advance(3)
    orch.tick()
    assert any("token_no_new_flag(1100/1000)" in d["reason"] for d in orch.decisions)
    assert "p1" in cairn.stopped  # the run's project was stopped ...
    assert "q1" in race.stops  # ... and its scene released; the question itself may relaunch at once


def test_token_breaker_is_off_by_default_and_survives_proxy_errors(tmp_path: Path, clock: FakeClock, monkeypatch) -> None:
    race = FakeRace([item("q1")])
    orch = make_orch(tmp_path, race, FakeCairn())  # no token_proxy_url, limit 0
    monkeypatch.setattr(orch_mod.requests, "get", lambda *a, **k: pytest.fail("the proxy must not be polled when the breaker is off"))
    orch.tick()
    clock.advance(10)
    orch.tick()
    assert orch.questions["q1"].status == "running"

    orch2 = make_orch(tmp_path, FakeRace([item("q2")]), FakeCairn(), token_proxy_url="http://proxy.invalid", max_tokens_without_flag=10)
    monkeypatch.setattr(orch_mod.requests, "get", lambda *a, **k: SimpleNamespace(status_code=401, json=lambda: {}))
    orch2.tick()
    clock.advance(10)
    orch2.tick()  # 401: the breaker disables itself instead of suspending or crashing
    assert orch2.questions["q2"].status == "running"
    assert getattr(orch2, "_proxy_tokens_disabled", False) is True

    orch3 = make_orch(tmp_path, FakeRace([item("q3")]), FakeCairn(), token_proxy_url="http://proxy.invalid", max_tokens_without_flag=10)
    monkeypatch.setattr(orch_mod.requests, "get", lambda *a, **k: (_ for _ in ()).throw(ConnectionError("down")))
    orch3.tick()
    clock.advance(10)
    orch3.tick()
    assert orch3.questions["q3"].status == "running"


def test_reason_task_applies_management_before_creating_intents() -> None:
    from cairn.dispatcher.tasks.reason import apply_intent_management
    from cairn.dispatcher.protocol.client import ApiResult

    calls: list[tuple] = []

    class Client:
        def update_intent_priority(self, pid, iid, priority):
            calls.append(("priority", iid, priority))
            return ApiResult(status_code=200, data={})

        def deprecate_intent(self, pid, iid, reason=None, creator=None):
            calls.append(("deprecate", iid, reason))
            return ApiResult(status_code=409 if iid == "gone" else 200, data={})

    applied = apply_intent_management(Client(), "p1", "w1", {"deprecate_intents": ["i003", "gone"], "reprioritize_intents": [{"id": "i004", "priority": 5}]})
    assert applied == {"deprecated": 1, "reprioritized": 1}
    assert calls == [("priority", "i004", 5), ("deprecate", "i003", "deprecated by reason"), ("deprecate", "gone", "deprecated by reason")]


# --- (6) cockpit ----------------------------------------------------------------------------


def test_cockpit_ignores_deprecated_intents_in_worker_state() -> None:
    cockpit_models = _load_module("cockpit_models_fgs", REPO_ROOT / "bench" / "cockpit_models.py")

    base = dict(visible=True, raw_scene_status=1, ever_started=True, last_stop_reason=None, last_stopped_at=None,
                orch_q={"status": "running"}, verdict={"complete": False, "solved": 0, "total": 1}, active_attempt=None)
    q = {"has_scene": True}
    only_deprecated = {"status": "active", "fact_count": 2, "reason": None,
                       "active_intents": [{"id": "i002", "worker": None, "status": "deprecated", "concluded_at": None}]}
    states = cockpit_models.compute_four_states(q=q, cairn_q=only_deprecated, **base)
    assert "Intent 等待" not in (states["worker"]["waiting_reason"] or "")  # a pruned intent is not "waiting for a worker"
    with_live = dict(only_deprecated, active_intents=only_deprecated["active_intents"] + [{"id": "i003", "worker": None, "status": "open", "concluded_at": None}])
    states = cockpit_models.compute_four_states(q=q, cairn_q=with_live, **base)
    assert states["worker"]["waiting_reason"] == "有 1 条 Intent 等待空闲 Worker 认领"


def test_cockpit_dag_renders_priority_and_deprecated_intents(tmp_path: Path, monkeypatch) -> None:
    mock_mod = _load_module("mock_race_platform_fgs", REPO_ROOT / "bench" / "mock_race_platform.py")
    cockpit_models = _load_module("cockpit_models_fgs2", REPO_ROOT / "bench" / "cockpit_models.py")
    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(
        "max_scenes: 1\nrate_limit_rps: 50\nquestions:\n  - id: \"Q1\"\n    name: \"q\"\n    direction: web\n    score: 100\n    difficulty: 1\n    has_scene: true\n    flags: [\"flag{a}\"]\n",
        encoding="utf-8",
    )
    state_file = tmp_path / "orch.json"
    state_file.write_text(json.dumps({"updated_at": "x", "questions": {"Q1": {"status": "running", "project_id": "p1", "difficulty": 1, "score": 100, "has_scene": True}}}), encoding="utf-8")
    state = mock_mod.MockRacePlatformState(
        valid_token="t", max_scenes=1, base_url="http://127.0.0.1:18099", state_file=tmp_path / "s.json",
        attachments_root=tmp_path / "a", docker_enabled=False, cairn_url="http://cairn.invalid", cairn_admin_token="t", orch_state_file=state_file,
    )
    state.load_config(cfg)
    detail = {
        "project": {"id": "p1", "title": "race-Q1-q", "status": "active"},
        "facts": [{"id": "origin", "description": "o"}, {"id": "goal", "description": "g"}],
        "intents": [
            {"id": "i001", "from": ["origin"], "description": "first", "worker": "w", "status": "open", "priority": 5},
            {"id": "i002", "from": ["f001"], "description": "dead end", "worker": None, "status": "deprecated", "deprecated_reason": "no SMB"},
        ],
        "hints": [],
    }

    class Resp:
        def __init__(self, payload, status_code=200):
            self._payload, self.status_code = payload, status_code

        def json(self):
            return self._payload

    def fake_get(url, headers=None, timeout=None, **kw):
        if url.endswith("/projects"):
            return Resp([{"id": "p1", "title": "race-Q1-q", "status": "active", "fact_count": 2, "intent_count": 2, "working_intent_count": 1, "unclaimed_intent_count": 0, "hint_count": 0}])
        return Resp(detail)

    monkeypatch.setattr(mock_mod.requests, "get", fake_get)
    dag = state.get_challenge_dag("Q1")
    assert dag["status"] == "ok", dag
    nodes = {n["id"]: n for n in dag["nodes"]}
    assert nodes["i001"]["status"] == "working" and nodes["i001"]["label"].startswith("[P+5] first")
    assert nodes["i002"]["status"] == "deprecated" and nodes["i002"]["deprecated_reason"] == "no SMB"
    assert dag["stats"]["working"] == 1 and dag["stats"].get("deprecated", 0) == 0
