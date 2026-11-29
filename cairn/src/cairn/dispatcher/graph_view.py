"""Layered graph snapshot (FGS Phase 2): keep the high-signal state on top and leave the long
history behind a pointer.

Until the exported graph passes a threshold the worker gets the full YAML, as before. Past it
the worker gets a layered view - goal, open sub goals, verified findings, hints, the open
intents in dispatch order and the most recent facts in full, older facts as one-line
summaries - and the complete export stays available as graph_full.yaml in the same directory.
Threshold: CAIRN_GRAPH_COMPACT_THRESHOLD (chars, default 16000; 0 switches the layering off).
"""
from __future__ import annotations

import os
from typing import Any

import yaml

DEFAULT_THRESHOLD = 16000
RECENT_FULL_FACTS = 6
MAX_OLDER_FACTS = 40
SUMMARY_CHARS = 160


def compact_threshold() -> int:
    try:
        return int(os.environ.get("CAIRN_GRAPH_COMPACT_THRESHOLD", str(DEFAULT_THRESHOLD)))
    except ValueError:
        return DEFAULT_THRESHOLD


def build_layered_view(export_yaml: str, *, threshold: int | None = None) -> tuple[str, bool]:
    """(yaml to hand to the worker, layered?). Unparseable or small input is returned as is."""
    limit = compact_threshold() if threshold is None else threshold
    if limit <= 0 or len(export_yaml) <= limit:
        return export_yaml, False
    try:
        data = yaml.safe_load(export_yaml)
    except yaml.YAMLError:
        return export_yaml, False
    if not isinstance(data, dict):
        return export_yaml, False

    facts = [f for f in (data.get("facts") or []) if isinstance(f, dict)]
    pinned = [f for f in facts if f.get("id") in ("origin", "goal")]
    rest = [f for f in facts if f.get("id") not in ("origin", "goal")]
    keep_full = rest[-RECENT_FULL_FACTS:]
    # older facts as one-line summaries, newest first; the rest only in graph_full.yaml
    older_pool = rest[:-RECENT_FULL_FACTS]
    older = older_pool[-MAX_OLDER_FACTS:]
    omitted = len(older_pool) - len(older)

    intents = [i for i in (data.get("intents") or []) if isinstance(i, dict)]
    open_intents = [
        i for i in intents if not i.get("to") and not i.get("concluded_at") and i.get("status") != "deprecated"
    ]
    open_intents.sort(key=lambda i: (-(i.get("priority") or 0), str(i.get("created_at") or ""), str(i.get("id"))))
    other_intents = [
        {"id": i.get("id"), "to": i.get("to"), "status": i.get("status") or ("concluded" if i.get("concluded_at") else "open")}
        for i in intents
        if i not in open_intents
    ]

    sub_goals = [g for g in (data.get("sub_goals") or []) if isinstance(g, dict)]
    findings = [f for f in (data.get("findings") or []) if isinstance(f, dict)]
    view: dict[str, Any] = {
        "_view": "layered",
        "_note": (
            f"Layered view of a {len(export_yaml)}-char graph. Facts under recent_facts are complete; "
            "older_facts are one-line summaries"
            + (f" (the {len(older)} most recent of {len(older_pool)}; the rest only in graph_full.yaml)" if omitted else "")
            + ". The complete export is graph_full.yaml in the same directory: read it only for the "
            "full text of one specific older fact."
        ),
        "project": data.get("project"),
        "pinned_facts": pinned,
        "active_sub_goals": [g for g in sub_goals if g.get("status") == "open"],
        "other_sub_goals": [{"id": g.get("id"), "title": g.get("title"), "status": g.get("status")} for g in sub_goals if g.get("status") != "open"],
        "verified_findings": [f for f in findings if f.get("verified")],
        "unverified_findings": [f for f in findings if not f.get("verified")],
        "hints": data.get("hints"),
        "open_intents": open_intents,
        "other_intents": other_intents,
        "recent_facts": keep_full,
        "older_facts": [{"id": f.get("id"), "summary": str(f.get("description") or "")[:SUMMARY_CHARS]} for f in older],
    }
    return yaml.dump(view, allow_unicode=True, default_flow_style=False, sort_keys=False), True
