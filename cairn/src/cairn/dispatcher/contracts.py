from __future__ import annotations

from typing import TYPE_CHECKING, Any

from cairn.dispatcher.output_parser import extract_json_object

if TYPE_CHECKING:  # import-free at run time: scheduler.loop and tasks.reason both import this module
    from cairn.server.models import Intent


def is_open_intent(intent: "Intent") -> bool:
    """Open = neither concluded nor deprecated (a deprecated intent was pruned on purpose)."""
    return intent.to is None and intent.status != "deprecated"


def parse_json_output(stdout: str) -> dict[str, Any]:
    return extract_json_object(stdout)


def _unwrap_wrapped_payload(payload: dict[str, Any]) -> tuple[bool | None, dict[str, Any] | None]:
    accepted = payload.get("accepted")
    if accepted is False:
        return False, None
    if accepted is True:
        data = payload.get("data")
        if not isinstance(data, dict):
            raise ValueError("data must be an object")
        return True, data
    return None, None


def _is_dict(value: Any) -> bool:
    return isinstance(value, dict)


# FGS keys a reason may add next to (or instead of) new intents
REASON_MANAGEMENT_KEYS = {"deprecate_intents", "reprioritize_intents", "sub_goals_add", "sub_goals_update"}
SUB_GOAL_STATUSES = ("open", "achieved", "dropped")


def _looks_like_reason_data(payload: dict[str, Any]) -> bool:
    if not isinstance(payload, dict):
        return False
    keys = set(payload)
    has_management = bool(keys & REASON_MANAGEMENT_KEYS)
    core = keys - REASON_MANAGEMENT_KEYS
    if not core:
        return has_management
    if core == {"complete"}:
        complete = payload["complete"]
        return isinstance(complete, dict) and "from" in complete and "description" in complete
    if core == {"intents"}:
        return isinstance(payload["intents"], list)
    if core == {"intent"}:
        intent = payload["intent"]
        return isinstance(intent, dict) and "from" in intent and "description" in intent
    return False


def _looks_like_bootstrap_execute_data(payload: dict[str, Any]) -> bool:
    if not isinstance(payload, dict) or set(payload) != {"fact", "complete"}:
        return False
    return _is_dict(payload.get("fact")) and _is_dict(payload.get("complete"))


def _looks_like_bootstrap_conclude_data(payload: dict[str, Any]) -> bool:
    if not isinstance(payload, dict):
        return False
    keys = set(payload)
    if keys not in ({"fact"}, {"fact", "complete"}):
        return False
    return _is_dict(payload.get("fact"))


def _looks_like_explore_data(payload: dict[str, Any]) -> bool:
    return isinstance(payload, dict) and set(payload) == {"description"}


def validate_reason_payload(
    payload: dict[str, Any], open_intents_empty: bool, max_intents: int,
) -> tuple[str, dict[str, Any] | list[dict[str, Any]] | None]:
    accepted, data = _unwrap_wrapped_payload(payload)
    if accepted is False:
        return "rejected", None
    if accepted is None:
        if not _looks_like_reason_data(payload):
            raise ValueError("accepted must be true or false")
        data = payload
    if not isinstance(data, dict):
        raise ValueError("accepted must be true or false")
    complete = data.get("complete")
    intents = data.get("intents")
    # backward compat: accept singular "intent" key from LLMs
    if intents is None:
        singular = data.get("intent")
        if isinstance(singular, dict):
            intents = [singular]
    if complete is not None:
        if intents is not None:
            raise ValueError("complete and intents cannot coexist")
        if not isinstance(complete, dict) or "from" not in complete or "description" not in complete:
            raise ValueError("invalid complete payload")
        return "complete", complete
    if intents is not None:
        if not isinstance(intents, list):
            raise ValueError("intents must be an array")
        for i, intent in enumerate(intents):
            if not isinstance(intent, dict) or "from" not in intent or "description" not in intent:
                raise ValueError(f"invalid intent at index {i}")
        if not intents and open_intents_empty:
            raise ValueError("intents must not be empty when open_intents is empty")
        intents = intents[:max_intents]
        if not intents:
            return "noop", None
        return "intents", intents
    if open_intents_empty:
        raise ValueError("intents is required when open_intents is empty")
    return "noop", None


def intent_priority_of(intent_data: dict[str, Any], lo: int = -1000, hi: int = 1000) -> int:
    """Optional ``priority`` on a proposed intent (higher = more urgent). Anything that is not
    an integer - including the key being absent, as in every pre-FGS payload - means 0."""
    value = intent_data.get("priority")
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return max(lo, min(hi, value))


def extract_intent_management(payload: dict[str, Any]) -> dict[str, list]:
    """Optional FGS keys: ``deprecate_intents: ["i003"]`` prunes open intents whose worker is
    then stopped, ``reprioritize_intents: [{"id": "i004", "priority": 5}]`` re-orders them,
    ``sub_goals_add: ["title"]`` (Phase 2) opens sub goals and ``sub_goals_update:
    [{"id": "sg001", "status": "achieved"}]`` changes them. Malformed entries are dropped,
    never fatal; an old-style payload yields nothing (the sub-goal keys appear only when used)."""
    accepted, data = _unwrap_wrapped_payload(payload)
    if accepted is False:
        return {"deprecate_intents": [], "reprioritize_intents": []}
    source = data if isinstance(data, dict) else (payload if isinstance(payload, dict) else {})
    out: dict[str, list] = {"deprecate_intents": [], "reprioritize_intents": []}
    for item in source.get("deprecate_intents") or []:
        if isinstance(item, str) and item.strip():
            out["deprecate_intents"].append(item.strip())
    for item in source.get("reprioritize_intents") or []:
        if (
            isinstance(item, dict)
            and isinstance(item.get("id"), str)
            and item["id"].strip()
            and isinstance(item.get("priority"), int)
            and not isinstance(item["priority"], bool)
        ):
            out["reprioritize_intents"].append({"id": item["id"].strip(), "priority": intent_priority_of(item)})
    if source.get("sub_goals_add"):
        titles = []
        for item in source.get("sub_goals_add") or []:
            title = item.get("title") if isinstance(item, dict) else item
            if isinstance(title, str) and title.strip():
                titles.append(title.strip()[:300])
        if titles:
            out["sub_goals_add"] = titles
    if source.get("sub_goals_update"):
        updates = []
        for item in source.get("sub_goals_update") or []:
            if (
                isinstance(item, dict)
                and isinstance(item.get("id"), str)
                and item["id"].strip()
                and item.get("status") in SUB_GOAL_STATUSES
            ):
                updates.append({"id": item["id"].strip(), "status": item["status"]})
        if updates:
            out["sub_goals_update"] = updates
    return out


def validate_bootstrap_execute_payload(payload: dict[str, Any]) -> tuple[str, dict[str, str] | None]:
    accepted, data = _unwrap_wrapped_payload(payload)
    if accepted is False:
        return "rejected", None
    if accepted is None:
        if not _looks_like_bootstrap_execute_data(payload):
            raise ValueError("accepted must be true or false")
        data = payload
    if not isinstance(data, dict):
        raise ValueError("accepted must be true or false")

    fact = data.get("fact")
    if not isinstance(fact, dict):
        raise ValueError("fact is required")
    fact_description = fact.get("description")
    if not isinstance(fact_description, str) or not fact_description.strip():
        raise ValueError("fact.description is required")

    result = {"fact_description": fact_description.strip()}
    complete = data.get("complete")
    if complete is None:
        raise ValueError("complete is required")
    if not isinstance(complete, dict):
        raise ValueError("complete must be an object")
    complete_description = complete.get("description")
    if not isinstance(complete_description, str) or not complete_description.strip():
        raise ValueError("complete.description is required")
    result["complete_description"] = complete_description.strip()
    return "complete", result


def validate_bootstrap_conclude_payload(payload: dict[str, Any]) -> tuple[str, str | None]:
    accepted, data = _unwrap_wrapped_payload(payload)
    if accepted is False:
        return "rejected", None
    if accepted is None:
        if not _looks_like_bootstrap_conclude_data(payload):
            raise ValueError("accepted must be true or false")
        data = payload
    if not isinstance(data, dict):
        raise ValueError("accepted must be true or false")
    extra_keys = set(data) - {"fact", "complete"}
    if extra_keys:
        raise ValueError("unexpected keys in conclude payload")
    fact = data.get("fact")
    if not isinstance(fact, dict):
        raise ValueError("fact is required")
    fact_description = fact.get("description")
    if not isinstance(fact_description, str) or not fact_description.strip():
        raise ValueError("fact.description is required")
    return "fact", fact_description.strip()


def validate_explore_payload(payload: dict[str, Any]) -> tuple[str, str | None]:
    accepted, data = _unwrap_wrapped_payload(payload)
    if accepted is False:
        return "rejected", None
    if accepted is None:
        if not _looks_like_explore_data(payload):
            raise ValueError("accepted must be true or false")
        data = payload
    if not isinstance(data, dict):
        raise ValueError("accepted must be true or false")
    description = data.get("description")
    if not isinstance(description, str) or not description.strip():
        raise ValueError("description is required")
    return "fact", description.strip()
