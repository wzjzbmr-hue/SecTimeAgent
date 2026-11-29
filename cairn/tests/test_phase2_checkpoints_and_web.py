"""FGS Phase 2 (findings, sub goals, mid-run checkpoints, layered graph) and Module W
(server-side web search for Workers). In-process fakes only: no network, no model calls, no keys.
"""

from __future__ import annotations

import importlib.util
import json
import os
import socket
import sqlite3
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from cairn.dispatcher import contracts
from cairn.dispatcher.graph_view import RECENT_FULL_FACTS, build_layered_view, compact_threshold
from cairn.dispatcher.protocol.client import ApiResult
from cairn.dispatcher.tasks import reason as reason_task
from cairn.dispatcher.tasks.common import write_graph_snapshot_reference
from cairn.race.bridge import (
    RaceBridgeState,
    WebSearchClient,
    create_bridge_app,
    mask_flag,
    web_lookup_refusal,
)
from cairn.race.client import OfficialRaceClient
from cairn.race.orchestrator import OrchestratorConfig, RaceOrchestrator
from cairn.server import db
from cairn.server.app import app

REPO_ROOT = Path(__file__).resolve().parents[2]
BIN = REPO_ROOT / "worker" / "deployed-rootfs" / "usr" / "local" / "bin"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _load_proxy(name: str):
    return _load_module(name, REPO_ROOT / "bench" / "token_proxy.py")


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _cli_env(bridge: str, token: str = "proj-token") -> dict[str, str]:
    return dict(os.environ, CAIRN_BRIDGE_URL=bridge, CAIRN_PROJECT_TOKEN=token, NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")


# --- Phase 2 / server: findings, facts, sub goals ------------------------------------------


@pytest.fixture
def client(tmp_path, monkeypatch) -> TestClient:
    monkeypatch.setattr(db, "_db_path", None)
    db.configure(tmp_path / "cairn.db")
    with TestClient(app) as test_client:
        yield test_client


def _project(client: TestClient) -> str:
    r = client.post("/projects", json={"title": "t", "origin": "o", "goal": "all flags"})
    assert r.status_code == 201
    return r.json()["project"]["id"]


def test_findings_are_idempotent_and_listed_verified_first(client: TestClient) -> None:
    pid = _project(client)
    first = client.post(f"/projects/{pid}/findings", json={"kind": "foothold", "summary": "www-data shell via SQLi"})
    assert first.status_code == 201
    assert first.json()["id"] == "fd001" and first.json()["verified"] is False and first.json()["creator"] == "worker"

    again = client.post(f"/projects/{pid}/findings", json={"kind": "foothold", "summary": "www-data shell via SQLi"})
    assert again.status_code == 200 and again.headers.get("X-Duplicate") == "1"
    assert again.json()["id"] == "fd001"

    client.post(f"/projects/{pid}/findings", json={"kind": "credential", "summary": "admin:changeme", "artifact_path": "/tmp/loot.txt"})
    client.post(f"/projects/{pid}/findings/flag-accepted", json={"description": "flag accepted (score +100): fla…} (len 9)"})

    listed = client.get(f"/projects/{pid}/findings").json()
    assert [f["kind"] for f in listed] == ["flag", "foothold", "credential"], "verified findings first"
    assert listed[1]["id"] == "fd001" and listed[2]["artifact_path"] == "/tmp/loot.txt"

    assert client.post(f"/projects/{pid}/findings", json={"kind": "bogus", "summary": "x"}).status_code == 422
    assert client.post(f"/projects/{pid}/findings", json={"kind": "vuln", "summary": "   "}).status_code == 422
    assert client.get("/projects/nope/findings").status_code == 404


def test_mid_run_facts_and_sub_goals(client: TestClient) -> None:
    pid = _project(client)
    fact = client.post(f"/projects/{pid}/facts", json={"description": "port 8080 runs Tomcat 9.0.31"})
    assert fact.status_code == 201 and fact.json() == {"id": "f001", "description": "port 8080 runs Tomcat 9.0.31"}
    assert client.post(f"/projects/{pid}/facts", json={"description": ""}).status_code == 422

    goal = client.post(f"/projects/{pid}/sub_goals", json={"title": "Get the web flag"})
    assert goal.status_code == 201 and goal.json()["id"] == "sg001" and goal.json()["status"] == "open"
    client.post(f"/projects/{pid}/sub_goals", json={"title": "Escalate to root"})

    updated = client.patch(f"/projects/{pid}/sub_goals/sg002", json={"status": "dropped", "title": "Not needed"})
    assert updated.status_code == 200 and updated.json()["status"] == "dropped" and updated.json()["title"] == "Not needed"
    assert client.patch(f"/projects/{pid}/sub_goals/sg001", json={"status": "done"}).status_code == 422
    assert client.patch(f"/projects/{pid}/sub_goals/sg999", json={"status": "open"}).status_code == 404

    exported = client.get(f"/projects/{pid}/export?format=yaml").text
    assert "findings:" not in exported and "sub_goals:" in exported and "f001" in exported

    # a stopped project accepts no new state (the race is over for it)
    client.put(f"/projects/{pid}/status", json={"status": "stopped"})
    assert client.post(f"/projects/{pid}/facts", json={"description": "late"}).status_code == 403
    assert client.post(f"/projects/{pid}/sub_goals", json={"title": "late"}).status_code == 403
    assert client.post(f"/projects/{pid}/findings", json={"kind": "vuln", "summary": "late"}).status_code == 403


def test_accepted_flag_writes_verified_finding_and_advances_flag_sub_goal(client: TestClient) -> None:
    pid = _project(client)
    client.post(f"/projects/{pid}/sub_goals", json={"title": "Enumerate the service"})
    client.post(f"/projects/{pid}/sub_goals", json={"title": "Submit flag 1 of 2"})
    client.post(f"/projects/{pid}/sub_goals", json={"title": "Submit flag 2 of 2"})

    res = client.post(f"/projects/{pid}/findings/flag-accepted", json={"description": "flag accepted (score +100): fla…} (len 9)"})
    assert res.status_code == 201
    assert res.json()["kind"] == "flag" and res.json()["verified"] is True and res.json()["creator"] == "race_bridge"

    goals = {g["id"]: g["status"] for g in client.get(f"/projects/{pid}/sub_goals").json()}
    assert goals == {"sg001": "open", "sg002": "achieved", "sg003": "open"}

    client.post(f"/projects/{pid}/findings/flag-accepted", json={"description": "flag accepted (score +100): flb…} (len 9)"})
    goals = {g["id"]: g["status"] for g in client.get(f"/projects/{pid}/sub_goals").json()}
    assert goals == {"sg001": "open", "sg002": "achieved", "sg003": "achieved"}

    exported = yaml.safe_load(client.get(f"/projects/{pid}/export?format=yaml").text)
    assert [f["verified"] for f in exported["findings"]] == [True, True]
    assert exported["sub_goals"][0]["title"] == "Enumerate the service"
    timeline = client.get(f"/projects/{pid}/export?format=timeline")
    assert timeline.status_code == 200


def test_old_database_gets_the_phase2_tables(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "old.db"
    start = db.SCHEMA.index("CREATE TABLE IF NOT EXISTS findings (")
    end = db.SCHEMA.index(");", db.SCHEMA.index("CREATE TABLE IF NOT EXISTS sub_goals (")) + 2
    legacy = db.SCHEMA[:start] + db.SCHEMA[end:]
    assert "findings" not in legacy and "sub_goals" not in legacy
    conn = sqlite3.connect(path)
    conn.executescript(legacy)
    conn.commit()
    conn.close()

    monkeypatch.setattr(db, "_db_path", None)
    db.configure(path)
    with db.get_conn() as conn:
        tables = {row["name"] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert {"findings", "sub_goals"} <= tables


# --- Phase 2 / bridge: checkpoints and the submit-flag linkage ----------------------------


class _PassRace:
    """Fake platform: every submit passes unless flagged as a duplicate."""

    def __init__(self, *, duplicate: bool = False, solved: int = 1, total: int = 2):
        self.duplicate = duplicate
        self.solved = solved
        self.total = total
        self.submits: list[str] = []

    def question_list(self, direction: str | None = None) -> list[dict[str, Any]]:
        return []

    def submit_flag(self, question_id: str, flag: str):
        self.submits.append(flag)
        return {"is_pass": True, "is_duplicate": self.duplicate, "score": 100, "code": "AD-000000"}

    def question_info(self, question_id: str):
        return {"total_flag_num": self.total, "current_user_solved": self.solved}


class _RecordingCairn:
    """Stands in for the orchestrator's admin client (the one holding CAIRN_ADMIN_TOKEN)."""

    def __init__(self):
        self.calls: list[tuple] = []

    def create_finding(self, pid, kind, summary, *, artifact_path=None, creator="worker"):
        self.calls.append(("finding", pid, kind, summary, artifact_path, creator))
        return ApiResult(201, data={"id": f"fd{len(self.calls):03d}", "kind": kind, "summary": summary, "verified": False, "creator": creator})

    def create_fact(self, pid, description):
        self.calls.append(("fact", pid, description))
        return ApiResult(201, data={"id": "f001", "description": description})

    def flag_accepted(self, pid, description):
        self.calls.append(("flag", pid, description))
        return ApiResult(201, data={"id": "fd900", "kind": "flag", "summary": description, "verified": True})


def _make_orch(tmp_path: Path, cairn: Any, race: Any, **overrides) -> RaceOrchestrator:
    params: dict[str, Any] = {
        "race_base_url": "http://race.invalid",
        "agent_token": "team-token",
        "state_file": str(tmp_path / "orch-state.json"),
        "web_lookup": "off",
    }
    params.update(overrides)
    return RaceOrchestrator(OrchestratorConfig(**params), race_client=race, cairn_client=cairn)


def test_orchestrator_wires_checkpoints_into_the_bridge(tmp_path: Path) -> None:
    cairn = _RecordingCairn()
    orch = _make_orch(tmp_path, cairn, _PassRace())
    assert orch.bridge.finding_writer is not None and orch.bridge.fact_writer is not None and orch.bridge.flag_recorder is not None

    binding = orch.bridge.register_project("proj-1", "q1", token="tok-1")
    assert orch.bridge.checkpoint_finding(binding, "foothold", "  www-data shell  ", "/tmp/sh") == {
        "ok": True, "saved": True, "duplicate": False, "record": {"id": "fd001", "kind": "foothold", "summary": "www-data shell", "verified": False, "creator": "worker"},
    }
    assert orch.bridge.checkpoint_fact(binding, " port 8080 open ")["ok"] is True
    assert cairn.calls[:2] == [("finding", "proj-1", "foothold", "www-data shell", "/tmp/sh", "worker"), ("fact", "proj-1", "port 8080 open")]
    assert orch.bridge.checkpoints_saved == 2


def test_checkpoint_is_best_effort_and_idempotent(tmp_path: Path) -> None:
    class Flaky(_RecordingCairn):
        def create_finding(self, pid, kind, summary, *, artifact_path=None, creator="worker"):
            self.calls.append(summary)
            if summary == "boom":
                raise RuntimeError("server down")
            return ApiResult(200 if summary == "same" else 500, data={"id": "fd001"})

    orch = _make_orch(tmp_path, Flaky(), _PassRace())
    binding = orch.bridge.register_project("proj-1", "q1")
    assert orch.bridge.checkpoint_finding(binding, "vuln", "boom") == {"ok": False, "saved": False, "error": "finding write failed"}
    assert orch.bridge.checkpoint_finding(binding, "vuln", "other") == {"ok": False, "saved": False, "error": "finding write failed status=500"}
    dup = orch.bridge.checkpoint_finding(binding, "vuln", "same")
    assert dup == {"ok": True, "saved": False, "duplicate": True, "record": {"id": "fd001"}}
    assert orch.bridge.checkpoints_saved == 0

    pending = orch.bridge.pre_register_token("q9")
    assert orch.bridge.checkpoint_finding(pending, "vuln", "x") == {"ok": False, "saved": False, "error": "finding checkpoint unavailable for this project"}


def test_accepted_submit_records_a_masked_verified_flag_finding(tmp_path: Path) -> None:
    cairn = _RecordingCairn()
    race = _PassRace()
    orch = _make_orch(tmp_path, cairn, race)
    binding = orch.bridge.register_project("proj-1", "q1", total_flag_num=2)

    res = orch.bridge.submit_for_binding(binding, "flag{very_secret_value}")
    assert res["ok"] is True and res["is_pass"] is True and res["remaining_flags"] == 1
    assert len(cairn.calls) == 1 and cairn.calls[0][0] == "flag"
    assert "very_secret_value" not in cairn.calls[0][2] and "score +100" in cairn.calls[0][2]
    assert orch.bridge.checkpoints_saved == 1

    # a duplicate submit is not a new flag: nothing more is written
    race.duplicate = True
    orch.bridge.submit_for_binding(binding, "flag{very_secret_value}")
    assert len(cairn.calls) == 1

    assert mask_flag("flag{abc}") == "fla…c} (len 9)"
    assert mask_flag("abc") == "***"


def test_bridge_checkpoint_endpoints_check_the_project_token(tmp_path: Path) -> None:
    cairn = _RecordingCairn()
    orch = _make_orch(tmp_path, cairn, _PassRace())
    orch.bridge.register_project("proj-1", "q1", token="tok-1")
    with TestClient(create_bridge_app(orch.bridge, admin_token="admin-tok")) as bridge:
        for body in ({"kind": "vuln", "summary": "rce"}, {"kind": "bogus", "summary": "rce"}):
            assert bridge.post("/bridge/checkpoint/finding", json=body, headers={"X-Project-Token": "wrong"}).status_code == 401
        assert bridge.post("/bridge/checkpoint/fact", json={"description": "x"}, headers={"X-Project-Token": "wrong"}).status_code == 401

        ok = bridge.post("/bridge/checkpoint/finding", json={"kind": "vuln", "summary": "unauth rce"}, headers={"X-Project-Token": "tok-1"})
        assert ok.status_code == 200 and ok.json()["ok"] is True and ok.json()["saved"] is True
        assert bridge.post("/bridge/checkpoint/finding", json={"kind": "bogus", "summary": "x"}, headers={"X-Project-Token": "tok-1"}).status_code == 400
        assert bridge.post("/bridge/checkpoint/finding", json={"kind": "vuln", "summary": " "}, headers={"X-Project-Token": "tok-1"}).status_code == 400
        fact = bridge.post("/bridge/checkpoint/fact", json={"description": "seen"}, headers={"X-Project-Token": "tok-1"})
        assert fact.status_code == 200 and fact.json()["ok"] is True
        assert bridge.post("/bridge/checkpoint/fact", json={"description": " "}, headers={"X-Project-Token": "tok-1"}).status_code == 400
    assert [(c[0], c[3] if c[0] == "finding" else c[2]) for c in cairn.calls] == [("finding", "unauth rce"), ("fact", "seen")]

    # the Worker's view of /bridge/health never shows bindings, checkpoints or the internal token
    with TestClient(create_bridge_app(orch.bridge)) as bridge:
        public = bridge.get("/bridge/health").json()
        assert public == {"ok": True, "active_bindings": 1}


# --- Phase 2 / dispatcher: layered graph + reason keys --------------------------------------


def _big_export(facts: int = 60) -> str:
    data = {
        "project": {"title": "chal", "origin": "http://target", "goal": "all flags", "bootstrap_enabled": True},
        "hints": [{"content": "submit each flag at once", "creator": "human", "created_at": "2026-01-01 00:00:00"}],
        "facts": [{"id": "origin", "description": "o"}, {"id": "goal", "description": "g"}]
        + [{"id": f"f{i:03d}", "description": f"fact number {i} " + "x" * 300} for i in range(3, 3 + facts)],
        "intents": [
            {"id": "i001", "from": ["origin"], "to": "f003", "description": "done one", "creator": "reason", "worker": "w", "created_at": "2026-01-01 00:00:01", "concluded_at": "2026-01-01 00:00:05"},
            {"id": "i002", "from": ["f003"], "to": None, "description": "open low", "creator": "reason", "worker": None, "created_at": "2026-01-01 00:00:02", "concluded_at": None},
            {"id": "i003", "from": ["f003"], "to": None, "description": "open high", "creator": "reason", "worker": None, "created_at": "2026-01-01 00:00:03", "concluded_at": None, "priority": 5},
            {"id": "i004", "status": "deprecated", "description": "dead end", "deprecated_reason": "no service"},
        ],
        "findings": [
            {"id": "fd001", "kind": "foothold", "summary": "www-data", "verified": False, "artifact_path": None, "created_at": "2026-01-01 00:00:00"},
            {"id": "fd002", "kind": "flag", "summary": "flag accepted", "verified": True, "artifact_path": None, "created_at": "2026-01-01 00:00:00"},
        ],
        "sub_goals": [
            {"id": "sg001", "title": "Get flag 1", "status": "achieved", "updated_at": "2026-01-01 00:00:00"},
            {"id": "sg002", "title": "Get flag 2", "status": "open", "updated_at": "2026-01-01 00:00:00"},
        ],
    }
    return yaml.dump(data, allow_unicode=True, default_flow_style=False, sort_keys=False)


def test_small_graph_is_handed_over_unchanged(monkeypatch) -> None:
    monkeypatch.setenv("CAIRN_GRAPH_COMPACT_THRESHOLD", "16000")
    small = yaml.dump({"project": {"title": "t"}, "facts": [{"id": "origin", "description": "o"}]})
    assert build_layered_view(small) == (small, False)
    assert compact_threshold() == 16000
    monkeypatch.setenv("CAIRN_GRAPH_COMPACT_THRESHOLD", "0")
    assert build_layered_view(_big_export(400)) == (_big_export(400), False), "0 switches the layering off"
    assert build_layered_view("not: [valid", threshold=10) == ("not: [valid", False)


def test_large_graph_becomes_a_layered_view() -> None:
    export = _big_export(30)
    view_yaml, layered = build_layered_view(export, threshold=500)
    assert layered is True and len(view_yaml) < len(export)
    view = yaml.safe_load(view_yaml)
    assert view["_view"] == "layered" and "graph_full.yaml" in view["_note"] and "most recent" not in view["_note"]
    assert view["project"]["goal"] == "all flags" and view["hints"][0]["content"] == "submit each flag at once"
    assert [f["id"] for f in view["pinned_facts"]] == ["origin", "goal"]
    assert len(view["recent_facts"]) == RECENT_FULL_FACTS and "description" in view["recent_facts"][0]
    assert [f["id"] for f in view["older_facts"]] == [f"f{i:03d}" for i in range(3, 27)]
    assert all(len(f["summary"]) == 160 and set(f) == {"id", "summary"} for f in view["older_facts"])
    assert [i["id"] for i in view["open_intents"]] == ["i003", "i002"], "priority first, then creation order"
    assert {i["id"]: i["status"] for i in view["other_intents"]} == {"i001": "concluded", "i004": "deprecated"}
    assert [f["id"] for f in view["verified_findings"]] == ["fd002"] and [f["id"] for f in view["unverified_findings"]] == ["fd001"]
    assert [g["id"] for g in view["active_sub_goals"]] == ["sg002"] and view["other_sub_goals"] == [{"id": "sg001", "title": "Get flag 1", "status": "achieved"}]


def test_layered_view_caps_the_older_facts_and_says_so() -> None:
    export = _big_export(120)
    view = yaml.safe_load(build_layered_view(export, threshold=500)[0])
    older = view["older_facts"]
    assert len(older) == 40 and older[-1]["id"] == "f116" and older[0]["id"] == "f077"
    assert [f["id"] for f in view["recent_facts"]] == [f"f{i:03d}" for i in range(117, 123)]
    assert "the 40 most recent of 114" in view["_note"] and "graph_full.yaml" in view["_note"]
    # an export without facts beyond the pinned ones still layers cleanly
    bare = yaml.dump({"project": {"title": "t", "goal": "g"}, "facts": [{"id": "goal", "description": "g"}]})
    assert yaml.safe_load(build_layered_view(bare, threshold=10)[0])["recent_facts"] == []


class _FakeContainers:
    def __init__(self):
        self.files: dict[str, str] = {}

    def write_text_file(self, container_name: str, path: str, text: str) -> None:
        self.files[path] = text


def test_snapshot_reference_keeps_the_full_export_next_to_the_layered_view(monkeypatch) -> None:
    monkeypatch.setenv("CAIRN_GRAPH_COMPACT_THRESHOLD", "500")
    containers = _FakeContainers()
    small = yaml.dump({"project": {"title": "t"}, "facts": [{"id": "origin", "description": "o"}]})

    text = write_graph_snapshot_reference(containers, "c1", small, phase="explore")
    assert len(containers.files) == 1
    path = next(iter(containers.files))
    assert path.startswith("/tmp/cairn-prompts/explore-") and path.endswith("/graph.yaml")
    assert containers.files[path] == small
    assert "read the entire file" in text and "graph_full.yaml" not in text

    containers = _FakeContainers()
    big = _big_export()
    text = write_graph_snapshot_reference(containers, "c1", big, phase="reason_execute")
    directory = next(iter(containers.files)).rsplit("/", 1)[0]
    assert set(containers.files) == {f"{directory}/graph.yaml", f"{directory}/graph_full.yaml"}
    assert containers.files[f"{directory}/graph_full.yaml"] == big
    assert yaml.safe_load(containers.files[f"{directory}/graph.yaml"])["_view"] == "layered"
    assert "graph_full.yaml" in text and "verified findings" in text


def test_reason_payload_exposes_sub_goal_management() -> None:
    management = contracts.extract_intent_management(
        {
            "accepted": True,
            "data": {
                "intents": [{"from": ["f003"], "description": "x"}],
                "sub_goals_add": ["Get flag 1", {"title": "  Escalate to root  "}, 42, "", {"title": "   "}],
                "sub_goals_update": [{"id": "sg001", "status": "achieved"}, {"id": "sg002", "status": "nope"}, {"id": "", "status": "open"}],
            },
        }
    )
    assert management["sub_goals_add"] == ["Get flag 1", "Escalate to root"]
    assert management["sub_goals_update"] == [{"id": "sg001", "status": "achieved"}]
    assert management["deprecate_intents"] == [] and management["reprioritize_intents"] == []

    old = contracts.extract_intent_management({"accepted": True, "data": {"intents": [{"from": ["f003"], "description": "x"}]}})
    assert old == {"deprecate_intents": [], "reprioritize_intents": []}, "no sub-goal keys for an old payload"
    assert contracts.extract_intent_management({"accepted": True, "data": {"intents": [], "sub_goals_add": [42, ""]}}) == {
        "deprecate_intents": [],
        "reprioritize_intents": [],
    }
    assert "sub_goals_add" in contracts.REASON_MANAGEMENT_KEYS and contracts.SUB_GOAL_STATUSES == ("open", "achieved", "dropped")


def test_reason_task_applies_sub_goal_management() -> None:
    calls: list[tuple] = []

    class Client:
        def create_sub_goal(self, pid, title, creator=None):
            calls.append(("add", pid, title, creator))
            return ApiResult(409 if title == "clash" else 201, data={})

        def update_sub_goal(self, pid, sid, status):
            calls.append(("update", pid, sid, status))
            return ApiResult(404 if sid == "gone" else 200, data={})

    applied = reason_task.apply_intent_management(
        Client(),
        "p1",
        "reasoner-1",
        {"sub_goals_add": ["Get flag 1", "clash"], "sub_goals_update": [{"id": "sg001", "status": "achieved"}, {"id": "gone", "status": "dropped"}]},
    )
    assert applied == {"deprecated": 0, "reprioritized": 0, "sub_goals_added": 1, "sub_goals_updated": 1}
    assert calls == [("add", "p1", "Get flag 1", "reasoner-1"), ("add", "p1", "clash", "reasoner-1"), ("update", "p1", "sg001", "achieved"), ("update", "p1", "gone", "dropped")]

    # a client without the Phase 2 methods (older server) is simply skipped
    assert reason_task.apply_intent_management(object(), "p1", "w", {"sub_goals_add": ["x"], "sub_goals_update": [{"id": "s", "status": "open"}]}) == {
        "deprecated": 0,
        "reprioritized": 0,
    }


# --- Phase 2 / worker CLI: cairn-checkpoint ------------------------------------------------


class _FakeBridge(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        payload = json.loads(self.rfile.read(length) or b"{}")
        self.server.received.append((self.path, self.headers.get("X-Project-Token"), payload))
        status, body = self.server.respond(self.path, self.headers.get("X-Project-Token"), payload)
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


@pytest.fixture
def fake_bridge():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _FakeBridge)
    srv.received = []
    srv.respond = lambda path, token, payload: (200, {"ok": True, "saved": True, "duplicate": False, "record": {"id": "fd001"}})
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _run_cli(name: str, args: list[str], *, stdin: str | None = None, bridge: str, token: str = "proj-token"):
    return subprocess.run(
        [sys.executable, str(BIN / name), *args],
        input=stdin,
        capture_output=True,
        text=True,
        env=_cli_env(bridge, token),
        timeout=60,
    )


def test_checkpoint_cli_saves_findings_and_facts(fake_bridge) -> None:
    url = f"http://127.0.0.1:{fake_bridge.server_address[1]}"
    ok = _run_cli("cairn-checkpoint", ["--kind", "foothold", "www-data via SQLi", "--artifact", "/tmp/loot.txt"], bridge=url)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert json.loads(ok.stdout)["saved"] is True
    assert fake_bridge.received[-1] == ("/bridge/checkpoint/finding", "proj-token", {"kind": "foothold", "summary": "www-data via SQLi", "artifact_path": "/tmp/loot.txt"})

    from_stdin = _run_cli("cairn-checkpoint", ["--fact", "-"], stdin="  port 8080: Tomcat 9.0.31\n", bridge=url)
    assert from_stdin.returncode == 0, from_stdin.stdout + from_stdin.stderr
    assert fake_bridge.received[-1] == ("/bridge/checkpoint/fact", "proj-token", {"description": "port 8080: Tomcat 9.0.31"})


def test_checkpoint_cli_exit_codes(fake_bridge) -> None:
    dead = f"http://127.0.0.1:{_free_port()}"
    unreachable = _run_cli("cairn-checkpoint", ["--fact", "lost"], bridge=dead)
    assert unreachable.returncode == 3 and "Traceback" not in unreachable.stderr
    body = json.loads(unreachable.stdout)
    assert body == {
        "ok": False,
        "saved": False,
        "error": "bridge unreachable",
        "detail": body["detail"],
        "hint": "NOT saved. Retry shortly; keep the observation until it is saved.",
    }

    url = f"http://127.0.0.1:{fake_bridge.server_address[1]}"
    fake_bridge.respond = lambda path, token, payload: (401, {"detail": "invalid or expired project submit token"})
    rejected = _run_cli("cairn-checkpoint", ["--kind", "vuln", "rce"], bridge=url, token="wrong-token")
    assert rejected.returncode == 1 and json.loads(rejected.stdout)["detail"].startswith("invalid")

    no_token = _run_cli("cairn-checkpoint", ["--kind", "vuln", "rce"], bridge=url, token="")
    assert no_token.returncode == 2

    both = _run_cli("cairn-checkpoint", ["--kind", "vuln", "--fact", "x"], bridge=url)
    assert both.returncode == 2
    empty = _run_cli("cairn-checkpoint", ["--kind", "vuln", "   "], bridge=url)
    assert empty.returncode == 2


# --- scheduling: difficulty 4 and 5 queue behind 3 -----------------------------------------


class _ListRace(_PassRace):
    def __init__(self, items: list[dict[str, Any]]):
        super().__init__()
        self._items = items

    def question_list(self, direction: str | None = None) -> list[dict[str, Any]]:
        return [dict(i) for i in self._items]

    def question_info(self, question_id: str):
        return next((dict(i) for i in self._items if str(i["id"]) == str(question_id)), {})


def test_difficulty_four_and_five_queue_behind_three_and_take_the_hard_budget(tmp_path: Path) -> None:
    def q(qid: str, diff: int, score: float = 100) -> dict[str, Any]:
        return {"id": qid, "name": qid, "direction": "web", "score": score, "difficulty": diff, "has_scene": True, "total_flag_num": 1, "current_user_solved": 0}

    race = _ListRace([q("d5", 5), q("d4", 4), q("d3", 3), q("d0", 0), q("d2", 2), q("d1", 1)])
    orch = _make_orch(tmp_path, _RecordingCairn(), race)
    orch.poll_questions()
    order = [x.question_id for x in sorted(orch.questions.values(), key=lambda x: x.priority_key())]
    assert order == ["d1", "d0", "d2", "d3", "d4", "d5"], "4 and 5 are at least as hard as 3; unknown sits in the middle"
    assert {qid: x.budget_sec for qid, x in orch.questions.items()} == {"d1": 480, "d0": 720, "d2": 720, "d3": 1080, "d4": 1080, "d5": 1080}

    # the cockpit's fallback order (a state file without dispatch_queue) is the same key
    platform = _load_module("mock_race_platform_rank", REPO_ROOT / "bench" / "mock_race_platform.py")
    orch._save_state()
    raw = json.loads((tmp_path / "orch-state.json").read_text(encoding="utf-8"))
    assert raw["dispatch_queue"] == order
    raw.pop("dispatch_queue")
    assert platform._dispatch_queue(raw) == order
    raw["questions"]["d4"]["difficulty"] = "4"
    assert platform._dispatch_queue(raw) == ["d1", "d0", "d2", "d4", "d3", "d5"], "a non-integer difficulty counts as unknown"


# --- Module W / token proxy: internal server-side search -----------------------------------


class _FakeUpstream(BaseHTTPRequestHandler):
    """Looks like the provider's Anthropic endpoint with the web_search server tool."""

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length))
        self.server.requests.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
        if "output_config" in body and self.server.reject_effort:
            self._send(400, {"type": "error", "error": {"type": "invalid_request_error", "message": "output_config is not supported"}})
            return
        if self.server.no_search:
            content = [{"type": "text", "text": "I cannot browse."}]
        else:
            content = [
                {"type": "thinking", "thinking": "let me look"},
                {"type": "server_tool_use", "id": "srvtoolu_1", "name": "web_search", "input": {"query": "q"}},
                {
                    "type": "web_search_tool_result",
                    "tool_use_id": "srvtoolu_1",
                    "content": [
                        {"url": "https://a.example/one", "title": "A one", "encrypted_content": "opaque"},
                        {"url": "https://b.example/two", "title": "B two"},
                        {"url": "https://a.example/one", "title": "dup"},
                    ],
                },
                {"type": "text", "text": "Search results for query: q"},
                {"type": "text", "text": "The final answer."},
            ]
        self._send(200, {"content": content, "stop_reason": "end_turn", "usage": {"input_tokens": 120, "output_tokens": 45}})

    def _send(self, status: int, body: dict) -> None:
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


@pytest.fixture
def upstream():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _FakeUpstream)
    srv.requests = []
    srv.reject_effort = False
    srv.no_search = False
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    yield srv
    srv.shutdown()
    srv.server_close()


@pytest.fixture
def proxy(tmp_path: Path, monkeypatch, upstream):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    monkeypatch.setenv("PROXY_TELEMETRY_TOKEN", "telemetry-secret")
    monkeypatch.setenv("WEB_LOOKUP_ROUTE", "")
    mod = _load_proxy("token_proxy_web_lookup")
    mod.LOG = tmp_path / "tokens.jsonl"
    mod.ROUTES["kimi"] = mod.RouteTarget(
        name="kimi", url=f"http://127.0.0.1:{upstream.server_address[1]}/anthropic", api_key="provider-key", auth_header="both", model_override="kimi-k3", fallbacks=[]
    )
    mod.ROUTES["keyless"] = mod.RouteTarget(name="keyless", url="http://upstream.invalid/anthropic", api_key="")
    return mod


def test_web_lookup_endpoints_need_the_internal_token(proxy, monkeypatch, upstream) -> None:
    monkeypatch.delenv("WEB_LOOKUP_INTERNAL_TOKEN", raising=False)
    with TestClient(proxy.app) as client:
        assert client.get("/web-lookup-probe").status_code == 404, "not configured: endpoint does not exist"
        assert client.post("/web-lookup", json={"question": "q"}).status_code == 404
    monkeypatch.setenv("WEB_LOOKUP_INTERNAL_TOKEN", "internal-secret")
    with TestClient(proxy.app) as client:
        assert client.get("/web-lookup-probe").status_code == 401
        assert client.get("/web-lookup-probe", headers={"X-Internal-Token": "wrong"}).status_code == 401
        assert client.post("/web-lookup", json={"question": "q"}, headers={"X-Internal-Token": "wrong"}).status_code == 401
        assert client.post("/web-lookup", json={"question": "  "}, headers={"X-Internal-Token": "internal-secret"}).status_code == 400
    monkeypatch.setenv("WEB_LOOKUP_ENABLED", "0")
    with TestClient(proxy.app) as client:
        headers = {"X-Internal-Token": "internal-secret"}
        assert client.get("/web-lookup-probe", headers=headers).status_code == 503
        assert client.post("/web-lookup", json={"question": "q"}, headers=headers).status_code == 503
    assert upstream.requests == [], "nothing reaches the provider without a valid token"


def test_web_lookup_runs_a_server_side_search_and_parses_answer_and_sources(proxy, monkeypatch, upstream) -> None:
    monkeypatch.setenv("WEB_LOOKUP_INTERNAL_TOKEN", "internal-secret")
    headers = {"X-Internal-Token": "internal-secret"}
    with TestClient(proxy.app) as client:
        res = client.post("/web-lookup", json={"question": "CVE-2024-4577 affected and fixed versions?"}, headers=headers)
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["ok"] is True and body["route"] == "kimi" and body["searched"] is True
        assert body["answer"] == "The final answer.", "the text before the search result is the model's preamble, not the answer"
        assert body["sources"] == [{"url": "https://a.example/one", "title": "A one"}, {"url": "https://b.example/two", "title": "B two"}]
        assert body["usage"] == {"input_tokens": 120, "output_tokens": 45}

        probe = client.get("/web-lookup-probe", headers=headers)
        assert probe.status_code == 200 and probe.json()["ok"] is True and probe.json()["elapsed_sec"] is not None

        stats = client.get("/stats", headers={"X-Telemetry-Token": "telemetry-secret"}).json()
        assert stats["web_lookup"]["calls"] == 2 and stats["web_lookup"]["input"] == 240 and stats["web_lookup"]["failures"] == 0

    path, sent, body = upstream.requests[0]
    assert path == "/anthropic/v1/messages"
    assert sent["x-api-key"] == "provider-key" and sent["authorization"] == "Bearer provider-key"
    assert "x-internal-token" not in sent, "the internal token never travels upstream"
    assert body["model"] == "kimi-k3" and body["tools"] == [{"type": "web_search_20250305", "name": "web_search", "max_uses": 3}]
    assert body["messages"] == [{"role": "user", "content": "CVE-2024-4577 affected and fixed versions?"}]
    assert body["max_tokens"] == 4000 and body["output_config"] == {"effort": "low"}


def test_web_lookup_drops_effort_when_the_provider_rejects_it_and_fails_soft(proxy, monkeypatch, upstream) -> None:
    monkeypatch.setenv("WEB_LOOKUP_INTERNAL_TOKEN", "internal-secret")
    upstream.reject_effort = True
    headers = {"X-Internal-Token": "internal-secret"}
    with TestClient(proxy.app) as client:
        assert client.post("/web-lookup", json={"question": "q"}, headers=headers).status_code == 200
        assert len(upstream.requests) == 2 and "output_config" not in upstream.requests[1][2]

        # the gateway takes the request but never searches: the probe must say so
        upstream.reject_effort = False
        upstream.no_search = True
        probe = client.get("/web-lookup-probe", headers=headers)
        assert probe.status_code == 503 and probe.json() == {"ok": False, "error": "gateway accepted the request but no search ran"}
        lookup = client.post("/web-lookup", json={"question": "q"}, headers=headers).json()
        assert lookup["ok"] is True and lookup["searched"] is False and lookup["answer"] == "I cannot browse."

        # provider down / error answers: 502 / the provider's status, never an exception
        proxy.ROUTES["kimi"] = proxy.RouteTarget(
            name="kimi", url=f"http://127.0.0.1:{_free_port()}/anthropic", api_key="provider-key", auth_header="both", model_override="kimi-k3", fallbacks=[]
        )
        down = client.post("/web-lookup", json={"question": "q"}, headers=headers).json()
        assert down["ok"] is False and down["status"] == 502 and "provider unreachable" in down["error"]
        assert client.get("/web-lookup-probe", headers=headers).status_code == 503
        stats = client.get("/stats", headers={"X-Telemetry-Token": "telemetry-secret"}).json()
        assert stats["web_lookup"]["failures"] == 2, "the lookup and the probe each count one failure"

    # only keyless routes: nothing to search with
    proxy.ROUTES.pop("kimi")
    assert proxy._web_search("q", max_tokens=10, timeout=1.0) == {"ok": False, "status": 503, "error": "no provider route with a key for web lookup"}


def test_web_search_parser_takes_the_text_after_the_last_result() -> None:
    parse = _load_proxy("token_proxy_web_parser")._parse_web_search_answer
    content = [
        {"type": "text", "text": "Let me check."},
        {"type": "web_search_tool_result", "content": [{"url": "https://x/1", "title": "X"}]},
        {"type": "text", "text": "middle"},
        {"type": "web_search_tool_result", "content": [{"url": "https://y/2", "title": "Y"}, {"url": "https://x/1", "title": "again"}]},
        {"type": "text", "text": "Final."},
    ]
    assert parse(content) == ("Final.", [{"url": "https://x/1", "title": "X"}, {"url": "https://y/2", "title": "Y"}])
    # the gateway's echo of the query is not the answer, wherever it sits
    echoed = [{"type": "text", "text": "Search results for query: x"}, {"type": "web_search_tool_result", "content": []}, {"type": "text", "text": "  "}, {"type": "text", "text": "Real answer."}]
    assert parse(echoed) == ("Real answer.", [])
    only_echo_after = [{"type": "text", "text": "Answer before results."}, {"type": "web_search_tool_result", "content": []}, {"type": "text", "text": "Search results for query: x"}]
    assert parse(only_echo_after) == ("Answer before results.", [])
    assert parse([{"type": "text", "text": "no search"}]) == ("no search", [])
    assert parse(None) == ("", [])


# --- Module W / bridge: /bridge/web/search -------------------------------------------------


class _StubSearch(WebSearchClient):
    def __init__(self, *, limit: int = 8, answer: str = "Use version 9.0.71 or later."):
        super().__init__("http://proxy.invalid", "internal-secret", calls_limit=limit)
        self.enabled = True
        self.answer = answer
        self.asked: list[tuple[str, str]] = []
        self.responses: list[Any] = [(200, {"ok": True, "answer": answer, "sources": [{"url": "https://a.example/x", "title": "A"}], "elapsed_sec": 3.5})]

    def _request(self, method: str, path: str, payload: dict[str, Any] | None):
        self.asked.append((method, path, payload))
        item = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(item, Exception):
            raise item
        return item


def _bridge(state: RaceBridgeState, **admin):
    return TestClient(create_bridge_app(state, **admin))


def test_web_search_relays_answer_and_sources_with_the_project_budget() -> None:
    state = RaceBridgeState(_PassRace())
    binding = state.register_project("proj-1", "q1", token="tok-1")
    search = _StubSearch(limit=2)
    state.web_lookup = search
    with _bridge(state) as bridge:
        first = bridge.post("/bridge/web/search", json={"question": "  CVE-2024-4577 fixed versions?  "}, headers={"X-Project-Token": "tok-1"})
        assert first.status_code == 200
        assert first.json() == {
            "ok": True, "status": 200, "answer": "Use version 9.0.71 or later.",
            "sources": [{"url": "https://a.example/x", "title": "A"}], "calls_used": 1, "calls_limit": 2, "elapsed_sec": 3.5,
        }
        second = bridge.post("/bridge/web/search", json={"question": "PHP-CGI mitigations?"}, headers={"X-Project-Token": "tok-1"})
        assert second.status_code == 200 and second.json()["calls_used"] == 2
        third = bridge.post("/bridge/web/search", json={"question": "one more?"}, headers={"X-Project-Token": "tok-1"})
        assert third.status_code == 429
        assert third.json() == {"ok": False, "status": 429, "error": "web lookup quota exhausted for this question", "calls_used": 2, "calls_limit": 2}
    assert search.asked == [("POST", "/web-lookup", {"question": "CVE-2024-4577 fixed versions?"}), ("POST", "/web-lookup", {"question": "PHP-CGI mitigations?"})]
    assert binding.token not in json.dumps(state.snapshot()), "the snapshot for the operator carries no project token"


def test_web_search_checks_the_token_and_refuses_secrets() -> None:
    state = RaceBridgeState(_PassRace())
    state.register_project("proj-1", "q1", token="tok-1234567890abcdef")
    search = _StubSearch()
    state.web_lookup = search
    with _bridge(state) as bridge:
        assert bridge.post("/bridge/web/search", json={"question": "q"}).status_code == 401
        assert bridge.post("/bridge/web/search", json={"question": "q"}, headers={"X-Project-Token": "wrong"}).status_code == 401
        assert bridge.post("/bridge/web/search", json={"question": "  "}, headers={"X-Project-Token": "tok-1234567890abcdef"}).status_code == 400
        assert bridge.post("/bridge/web/search", json={"question": "x" * 2500}, headers={"X-Project-Token": "tok-1234567890abcdef"}).status_code == 400

        headers = {"X-Project-Token": "tok-1234567890abcdef"}
        for question in (
            "how to pivot to 192.168.1.5",
            "is 10.0.0.5 vulnerable",
            "is 10.1.2.3/8 internal",
            "127.0.0.1:8080 admin",
            "172.16.4.2 default login",
            "169.254.169.254 metadata",
            "what does flag{c0ffeedeadbeef} decode to",
            "password: hunter2 works on which version",
            "Authorization: Bearer abcdefghijklmnop",
            "sk-abcdefghijklmnopqrstuvwx leaked where",
            "my token tok-1234567890abcdef is",
        ):
            res = bridge.post("/bridge/web/search", json={"question": question}, headers=headers)
            assert res.status_code == 403, question
            assert res.json()["ok"] is False and res.json()["status"] == 403 and res.json()["error"].startswith("question refused: ")
        assert search.asked == [], "a refused question never reaches the proxy"
    assert web_lookup_refusal("CVE-2024-4577 PHP-CGI affected and fixed versions") is None
    assert web_lookup_refusal("Apache Tomcat 9 default credentials for the manager app") is None
    assert web_lookup_refusal("see 8.8.8.8 and version 1.2.3.4 notes") is None


def test_web_search_is_off_until_the_probe_passes(monkeypatch) -> None:
    state = RaceBridgeState(_PassRace())
    state.register_project("proj-1", "q1", token="tok-1")
    headers = {"X-Project-Token": "tok-1"}
    with _bridge(state) as bridge:
        off = bridge.post("/bridge/web/search", json={"question": "q"}, headers=headers)
        assert off.status_code == 503 and off.json()["error"] == "web lookup unavailable"
        assert state.snapshot()["web_lookup"] == {"enabled": False}

    search = _StubSearch()
    search.enabled = False  # probe failed
    state.web_lookup = search
    with _bridge(state) as bridge:
        res = bridge.post("/bridge/web/search", json={"question": "q"}, headers=headers)
        assert res.status_code == 503 and res.json() == {"ok": False, "status": 503, "error": "web lookup unavailable", "calls_used": 0, "calls_limit": 0}
        assert state.snapshot()["web_lookup"]["enabled"] is False
    assert search.asked == []

    # the proxy is up but the search fails: 503, and a failed call is not charged
    search.enabled = True
    search.calls_limit = 1  # at most three failed attempts per project
    search.responses = [OSError("proxy down")]
    with _bridge(state) as bridge:
        for _ in range(3):
            res = bridge.post("/bridge/web/search", json={"question": "q"}, headers=headers)
            assert res.status_code == 503 and res.json()["error"] == "web lookup unavailable: OSError" and res.json()["calls_used"] == 0
        capped = bridge.post("/bridge/web/search", json={"question": "q"}, headers=headers)
        assert capped.status_code == 429, "a flapping proxy is not hammered forever"

    search.attempts_by_project.clear()
    search.responses = [(200, {"ok": False, "error": "provider unreachable: ReadTimeout"})]
    with _bridge(state) as bridge:
        assert bridge.post("/bridge/web/search", json={"question": "q"}, headers=headers).status_code == 503


def test_search_client_probe_and_request_shapes(monkeypatch) -> None:
    client = WebSearchClient(None, None)
    assert client.configured() is False and client.available() is False
    assert client.probe() is False and "not configured" in client.probe_error

    seen: list[tuple] = []
    answers: list[Any] = []

    def fake(method, path, payload):
        seen.append((method, path, payload))
        item = answers.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    client = WebSearchClient("http://127.0.0.1:8100/", " internal ", calls_limit=1)
    assert client.proxy_url == "http://127.0.0.1:8100" and client.internal_token == "internal" and client.configured()
    monkeypatch.setattr(client, "_request", fake)

    answers.append((200, {"ok": True, "answer": "A", "sources": []}))
    assert client.search("p1", "q")["ok"] is True and client.calls_by_project == {"p1": 1}
    assert client.search("p1", "again")["status"] == 429, "the budget is per project"

    answers.extend([(503, {"ok": False, "error": "disabled"}), (200, {"ok": True, "answer": "", "sources": []})])
    assert client.search("p2", "q")["status"] == 503 and client.search("p2", "q")["status"] == 503
    assert client.calls_by_project == {"p1": 1}, "a failed lookup is not charged"
    assert seen == [("POST", "/web-lookup", {"question": "q"})] * 3

    answers.append((200, {"ok": True}))
    assert client.probe() is True and client.available() is True and client.probe_error is None
    assert seen[-1] == ("GET", "/web-lookup-probe", None)
    answers.append((503, {"ok": False, "error": "gateway accepted the request but no search ran"}))
    assert client.probe() is False and client.probe_error == "gateway accepted the request but no search ran (http 503)"
    answers.append(OSError("refused"))
    assert client.probe() is False and client.probe_error == "proxy unreachable: OSError (http 0)"

    # the real request helper: internal token header, JSON body, HTTP errors become (status, body)
    import io
    import urllib.error
    import urllib.request

    def raise_error(req, timeout=None):
        assert req.get_header("X-internal-token") == "internal"
        raise urllib.error.HTTPError(req.full_url, 401, "unauthorized", {}, io.BytesIO(b'{"error": "internal token required"}'))

    monkeypatch.setattr(client, "_request", WebSearchClient._request.__get__(client))
    monkeypatch.setattr(urllib.request, "urlopen", raise_error)
    assert client._request("GET", "/web-lookup-probe", None) == (401, {"error": "internal token required"})


# --- Module W / orchestrator: switch + start-up probe ---------------------------------------


def test_web_lookup_switch_modes(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("WEB_LOOKUP_INTERNAL_TOKEN", raising=False)
    off = _make_orch(tmp_path, _RecordingCairn(), _PassRace(), web_lookup="off")
    assert off.bridge.web_lookup is None and off._web_lookup_mode == "off"
    unknown = _make_orch(tmp_path, _RecordingCairn(), _PassRace(), web_lookup="maybe")
    assert unknown.bridge.web_lookup is None and unknown._web_lookup_mode == "off"

    # auto without the proxy URL / internal token: nothing is probed, the endpoint answers 503
    monkeypatch.setattr(WebSearchClient, "probe", lambda self: pytest.fail("an unconfigured client must not probe"))
    auto = _make_orch(tmp_path, _RecordingCairn(), _PassRace(), web_lookup="auto")
    assert auto.bridge.web_lookup is not None and auto.bridge.web_lookup.available() is False
    assert "not configured" in auto.bridge.web_lookup.probe_error
    auto._probe_web_lookup()
    assert auto.bridge.web_lookup.available() is False

    monkeypatch.setenv("WEB_LOOKUP_INTERNAL_TOKEN", "internal-secret")
    on = _make_orch(tmp_path, _RecordingCairn(), _PassRace(), web_lookup="on", token_proxy_url="http://127.0.0.1:8100", web_lookup_calls_limit=3)
    assert on.bridge.web_lookup.available() is True, "on skips the probe"
    assert on.bridge.web_lookup.calls_limit == 3
    on._probe_web_lookup()  # mode on: still no probe


def test_auto_mode_probes_once_before_the_loop_and_reports_the_outcome(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("WEB_LOOKUP_INTERNAL_TOKEN", "internal-secret")
    probes: list[int] = []
    outcomes: list[bool] = [True, False]

    def fake_probe(self) -> bool:
        probes.append(1)
        self.enabled = outcomes.pop(0)
        self.probe_error = None if self.enabled else "gateway accepted the request but no search ran (http 503)"
        return self.enabled

    monkeypatch.setattr(WebSearchClient, "probe", fake_probe)
    orch = _make_orch(tmp_path, _RecordingCairn(), _PassRace(), web_lookup="auto", token_proxy_url="http://127.0.0.1:8100")
    orch.run(max_ticks=0, embed_bridge=False)
    assert probes == [1] and orch.bridge.web_lookup.available() is True
    state = json.loads((tmp_path / "orch-state.json").read_text(encoding="utf-8"))
    assert state["web_lookup"]["mode"] == "auto" and state["web_lookup"]["enabled"] is True and state["web_lookup"]["calls_limit"] == 8

    failing = _make_orch(tmp_path / "b", _RecordingCairn(), _PassRace(), web_lookup="auto", token_proxy_url="http://127.0.0.1:8100")
    failing.run(max_ticks=0, embed_bridge=False)
    assert len(probes) == 2 and failing.bridge.web_lookup.available() is False
    assert "no search ran" in failing.bridge.web_lookup.probe_error
    assert json.loads((tmp_path / "b" / "orch-state.json").read_text(encoding="utf-8"))["web_lookup"]["enabled"] is False


def test_off_mode_state_and_zero_agent_token_leak(tmp_path: Path) -> None:
    state = RaceBridgeState(_PassRace())
    state.register_project("proj-1", "q1", token="tok-1")
    cfg = OrchestratorConfig(
        race_base_url="http://race.invalid", agent_token="AGENT-SECRET-TOKEN", state_file=str(tmp_path / "s.json"), web_lookup="off"
    )
    # the orchestrator (and its real race client) holds the team token; the bridge never does
    orch = RaceOrchestrator(cfg, race_client=OfficialRaceClient("http://race.invalid", "AGENT-SECRET-TOKEN"), cairn_client=_RecordingCairn(), bridge_state=state)
    orch._save_state()
    assert json.loads((tmp_path / "s.json").read_text(encoding="utf-8"))["web_lookup"] == {"mode": "off", "enabled": False}

    with _bridge(state, admin_token="admin-tok") as bridge:
        seen = [
            bridge.get("/bridge/health").text,
            bridge.post("/bridge/submit", json={"flag": "flag{x}"}, headers={"X-Project-Token": "tok-1"}).text,
            bridge.post("/bridge/checkpoint/fact", json={"description": "x"}, headers={"X-Project-Token": "tok-1"}).text,
            bridge.post("/bridge/web/search", json={"question": "q"}, headers={"X-Project-Token": "tok-1"}).text,
            bridge.get("/bridge/progress", headers={"X-Project-Token": "tok-1"}).text,
        ]
    assert all("AGENT-SECRET-TOKEN" not in text for text in seen)


# --- Module W / worker CLI: web-lookup -----------------------------------------------------


def test_web_lookup_cli_prints_answer_with_untrusted_banner(fake_bridge) -> None:
    url = f"http://127.0.0.1:{fake_bridge.server_address[1]}"
    fake_bridge.respond = lambda path, token, payload: (
        200,
        {"ok": True, "answer": "Fixed in 9.0.71.", "sources": [{"url": "https://a.example/x", "title": "A"}], "calls_used": 2, "calls_limit": 8},
    )
    proc = _run_cli("web-lookup", ["CVE-2024-4577 fixed version?"], bridge=url)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert proc.stdout.splitlines()[0].startswith("[untrusted:")
    assert "Fixed in 9.0.71." in proc.stdout and "Sources:" in proc.stdout and "https://a.example/x" in proc.stdout
    assert "2/8" in proc.stdout
    assert fake_bridge.received[-1] == ("/bridge/web/search", "proj-token", {"question": "CVE-2024-4577 fixed version?"})

    as_json = _run_cli("web-lookup", ["q", "--json"], bridge=url)
    assert as_json.returncode == 0 and json.loads(as_json.stdout)["answer"] == "Fixed in 9.0.71."


def test_web_lookup_cli_exit_codes_and_long_answers(fake_bridge, monkeypatch) -> None:
    url = f"http://127.0.0.1:{fake_bridge.server_address[1]}"
    dead = _run_cli("web-lookup", ["q"], bridge=f"http://127.0.0.1:{_free_port()}")
    assert dead.returncode == 3 and "Traceback" not in dead.stderr
    assert json.loads(dead.stdout)["error"] == "bridge unreachable"

    cases = [
        (503, {"ok": False, "error": "web lookup unavailable"}, 3),
        (403, {"ok": False, "status": 403, "error": "question refused: flag-shaped string"}, 1),
        (429, {"ok": False, "status": 429, "error": "web lookup quota exhausted for this question"}, 1),
        (401, {"detail": "invalid or expired project submit token"}, 1),
    ]
    for status, body, code in cases:
        fake_bridge.respond = lambda path, token, payload, s=status, b=body: (s, b)
        proc = _run_cli("web-lookup", ["q"], bridge=url)
        assert proc.returncode == code, (status, proc.stdout)

    long_text = "answer " * 1500
    fake_bridge.respond = lambda path, token, payload: (200, {"ok": True, "answer": long_text, "sources": [], "calls_used": 1, "calls_limit": 8})
    proc = _run_cli("web-lookup", ["q"], bridge=url)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    saved = [line for line in proc.stdout.splitlines() if "saved to" in line]
    assert len(saved) == 1
    path = Path(saved[0].split("saved to ")[1].rstrip("]"))
    assert path.is_file() and path.read_text(encoding="utf-8").count("answer") == 1500
    assert proc.stdout.count("answer") < 1500, "only the head is printed"
    path.unlink(missing_ok=True)

    assert _run_cli("web-lookup", [], bridge=url).returncode == 2
    assert _run_cli("web-lookup", ["q"], bridge=url, token="").returncode == 2
