"""Engine compatibility: an optional internal-service header for the orchestrator's Cairn client."""

from __future__ import annotations

import pytest

from cairn.dispatcher.protocol.client import CairnClient


def test_internal_token_header_only_when_configured(monkeypatch) -> None:
    monkeypatch.delenv("CAIRN_CLIENT_INTERNAL_TOKEN", raising=False)
    plain = CairnClient("http://127.0.0.1:8000", admin_token="admin")
    assert "X-Cairn-Internal-Token" not in plain._session().headers
    assert plain._session().headers["Authorization"] == "Bearer admin"

    monkeypatch.setenv("CAIRN_CLIENT_INTERNAL_TOKEN", "rabbit-internal")
    both = CairnClient("http://127.0.0.1:18002")
    headers = both._session().headers
    assert headers["X-Cairn-Internal-Token"] == "rabbit-internal" and "Authorization" not in headers

    monkeypatch.setenv("CAIRN_CLIENT_INTERNAL_TOKEN", "   ")
    assert "X-Cairn-Internal-Token" not in CairnClient("http://127.0.0.1:18002")._session().headers


def test_project_detail_without_intents_reads_as_none() -> None:
    """Rabbit (Cairn-Y) reports steps and goals instead of intents; the orchestrator must still
    be able to read such a project (it only needs the status to suspend it in time)."""
    from cairn.server.models import ProjectDetail

    rabbit_shaped = {
        "project": {"id": "proj_1", "title": "t", "status": "active", "bootstrap_enabled": True, "created_at": "2026-11-29T14:04:37Z", "decide": None},
        "facts": [{"id": "origin", "description": "o"}],
        "steps": [],
        "goals": [],
        "findings": [],
        "hints": [{"id": "h001", "content": "hint", "creator": "human", "created_at": "2026-11-29T14:04:37Z"}],
    }
    detail = ProjectDetail.model_validate(rabbit_shaped)
    assert detail.intents == [] and detail.project.status == "active" and len(detail.facts) == 1 and len(detail.hints) == 1
