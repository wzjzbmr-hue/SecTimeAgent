from fastapi import APIRouter, HTTPException, Response

from cairn.server.db import get_conn
from cairn.server.models import (
    CreateFactRequest,
    CreateFindingRequest,
    CreateSubGoalRequest,
    Fact,
    Finding,
    SubGoal,
    UpdateSubGoalRequest,
)
from cairn.server.services import (
    build_findings,
    build_sub_goals,
    check_project_active,
    finding_to_model,
    next_fact_id,
    next_finding_id,
    next_sub_goal_id,
    sub_goal_to_model,
    utcnow,
)

router = APIRouter(tags=["findings"])


def _get_sub_goal_or_404(conn, project_id: str, sub_goal_id: str):
    row = conn.execute(
        "SELECT * FROM sub_goals WHERE id = ? AND project_id = ?",
        (sub_goal_id, project_id),
    ).fetchone()
    if row is None:
        raise HTTPException(404, "Sub goal not found")
    return row


@router.post("/projects/{project_id}/findings", response_model=Finding, status_code=201)
def create_finding(project_id: str, body: CreateFindingRequest, response: Response):
    """Record a finding (foothold, credential, vuln, artifact, flag). Idempotent: the same
    (kind, summary) for a project is stored once; a repeat answers with the existing row and
    ``X-Duplicate: 1``. Only the host (admin token) may call this."""
    with get_conn() as conn:
        check_project_active(conn, project_id)
        existing = conn.execute(
            "SELECT * FROM findings WHERE project_id = ? AND kind = ? AND summary = ?",
            (project_id, body.kind, body.summary),
        ).fetchone()
        if existing is not None:
            response.status_code = 200  # a repeat answers 200 with the stored row (idempotent)
            response.headers["X-Duplicate"] = "1"
            return finding_to_model(existing)
        fid = next_finding_id(conn, project_id)
        now = utcnow()
        conn.execute(
            "INSERT INTO findings (id, project_id, kind, summary, artifact_path, verified, creator, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (fid, project_id, body.kind, body.summary, body.artifact_path, 1 if body.verified else 0, body.creator, now),
        )
        row = conn.execute("SELECT * FROM findings WHERE id = ? AND project_id = ?", (fid, project_id)).fetchone()
        return finding_to_model(row)


@router.get("/projects/{project_id}/findings", response_model=list[Finding])
def list_findings(project_id: str):
    with get_conn() as conn:
        if conn.execute("SELECT 1 FROM projects WHERE id = ?", (project_id,)).fetchone() is None:
            raise HTTPException(404, "Project not found")
        return build_findings(conn, project_id)


@router.post("/projects/{project_id}/facts", response_model=Fact, status_code=201)
def create_fact(project_id: str, body: CreateFactRequest):
    """Mid-run fact (cairn-checkpoint): the worker saves a confirmed observation without
    having to conclude an intent for it."""
    with get_conn() as conn:
        check_project_active(conn, project_id)
        fid = next_fact_id(conn, project_id)
        conn.execute(
            "INSERT INTO facts (id, project_id, description) VALUES (?, ?, ?)",
            (fid, project_id, body.description),
        )
        return Fact(id=fid, description=body.description)


@router.post("/projects/{project_id}/sub_goals", response_model=SubGoal, status_code=201)
def create_sub_goal(project_id: str, body: CreateSubGoalRequest):
    with get_conn() as conn:
        check_project_active(conn, project_id)
        sid = next_sub_goal_id(conn, project_id)
        now = utcnow()
        conn.execute(
            "INSERT INTO sub_goals (id, project_id, title, status, creator, created_at, updated_at) VALUES (?, ?, ?, 'open', ?, ?, ?)",
            (sid, project_id, body.title, body.creator, now, now),
        )
        row = conn.execute("SELECT * FROM sub_goals WHERE id = ? AND project_id = ?", (sid, project_id)).fetchone()
        return sub_goal_to_model(row)


@router.get("/projects/{project_id}/sub_goals", response_model=list[SubGoal])
def list_sub_goals(project_id: str):
    with get_conn() as conn:
        if conn.execute("SELECT 1 FROM projects WHERE id = ?", (project_id,)).fetchone() is None:
            raise HTTPException(404, "Project not found")
        return build_sub_goals(conn, project_id)


@router.patch("/projects/{project_id}/sub_goals/{sub_goal_id}", response_model=SubGoal)
def update_sub_goal(project_id: str, sub_goal_id: str, body: UpdateSubGoalRequest):
    with get_conn() as conn:
        check_project_active(conn, project_id)
        _get_sub_goal_or_404(conn, project_id, sub_goal_id)
        conn.execute(
            "UPDATE sub_goals SET status = ?, title = COALESCE(?, title), updated_at = ? WHERE id = ? AND project_id = ?",
            (body.status, body.title, utcnow(), sub_goal_id, project_id),
        )
        row = conn.execute("SELECT * FROM sub_goals WHERE id = ? AND project_id = ?", (sub_goal_id, project_id)).fetchone()
        return sub_goal_to_model(row)


def advance_flag_sub_goal(conn, project_id: str) -> str | None:
    """On an accepted flag, achieve the oldest open sub goal about a flag. Returns its id."""
    row = conn.execute(
        "SELECT id FROM sub_goals WHERE project_id = ? AND status = 'open' AND lower(title) LIKE '%flag%' ORDER BY created_at LIMIT 1",
        (project_id,),
    ).fetchone()
    if row is None:
        return None
    conn.execute(
        "UPDATE sub_goals SET status = 'achieved', updated_at = ? WHERE id = ? AND project_id = ?",
        (utcnow(), row["id"], project_id),
    )
    return row["id"]


@router.post("/projects/{project_id}/findings/flag-accepted", response_model=Finding, status_code=201)
def flag_accepted(project_id: str, body: CreateFactRequest):
    """Written by the host when submit-flag confirms a pass: a verified, redacted ``flag`` finding,
    and the open flag sub goal (if any) is achieved."""
    with get_conn() as conn:
        check_project_active(conn, project_id)
        fid = next_finding_id(conn, project_id)
        now = utcnow()
        conn.execute(
            "INSERT INTO findings (id, project_id, kind, summary, artifact_path, verified, creator, created_at) "
            "VALUES (?, ?, 'flag', ?, NULL, 1, 'race_bridge', ?)",
            (fid, project_id, body.description, now),
        )
        advance_flag_sub_goal(conn, project_id)
        row = conn.execute("SELECT * FROM findings WHERE id = ? AND project_id = ?", (fid, project_id)).fetchone()
        return finding_to_model(row)

