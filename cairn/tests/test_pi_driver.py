"""Pi driver: the competition rules reach the model only when the worker names the file."""

from __future__ import annotations

import json

from cairn.dispatcher.config import WorkerConfig
from cairn.dispatcher.workers.adapters.pi import PiDriver


def _worker(env: dict[str, str] | None = None) -> WorkerConfig:
    base = {
        "PI_MODEL": "kimi-k3",
        "PI_BASE_URL": "http://127.0.0.1:8100/kimi",
        "PI_PROVIDER_API": "anthropic-messages",
        "PI_API_KEY": "proxy-managed-placeholder",
    }
    return WorkerConfig(
        name="pi_worker",
        type="pi",
        task_types=["bootstrap", "reason", "explore"],
        max_running=2,
        priority=0,
        env={**base, **(env or {})},
    )


def test_pi_without_rules_file_keeps_the_upstream_command_line() -> None:
    argv = PiDriver().build_execute(_worker(), "do it", None).argv
    assert argv[:5] == ["/bin/sh", "-lc", argv[2], "--", "/tmp/cairn-pi/pi_worker"]
    assert argv[2].startswith('agent_dir="$1"') and argv[2].endswith('exec env PI_CODING_AGENT_DIR="$agent_dir" pi "$@"\n')
    assert "--no-context-files" in argv
    assert "--append-system-prompt" not in argv
    models = json.loads(argv[5])
    assert models == {
        "providers": {
            "cairn": {
                "baseUrl": "http://127.0.0.1:8100/kimi",
                "api": "anthropic-messages",
                "apiKey": "proxy-managed-placeholder",
                "models": [{"id": "kimi-k3", "name": "kimi-k3"}],
            }
        }
    }
    tail = argv[6:]
    assert tail[:5] == ["--no-extensions", "--no-skills", "--no-prompt-templates", "--no-themes", "--no-context-files"]
    assert tail[5:] == ["--tools", "read,write,edit,bash,grep,find,ls", "--provider", "cairn", "--model", "kimi-k3", "--mode", "json", "--session-dir", "/tmp/cairn-pi/pi_worker/sessions", "-p", "do it"]


def test_pi_with_rules_file_appends_it_to_the_system_prompt_for_execute_and_conclude() -> None:
    worker = _worker({"PI_RULES_FILE": "/home/kali/workspace/CLAUDE.md", "PI_MODEL_CONTEXT_WINDOW": "1000000"})
    execute = PiDriver().build_execute(worker, "do it", None).argv
    i = execute.index("--no-context-files")
    assert execute[i + 1 : i + 3] == ["--append-system-prompt", "/home/kali/workspace/CLAUDE.md"]
    assert execute.count("--append-system-prompt") == 1 and "--no-context-files" in execute
    assert json.loads(execute[5])["providers"]["cairn"]["models"][0]["contextWindow"] == 1000000
    assert execute[-2:] == ["-p", "do it"] and "--session" not in execute

    conclude = PiDriver().build_conclude(worker, "summarize", "s-1")
    i = conclude.index("--no-context-files")
    assert conclude[i + 1 : i + 3] == ["--append-system-prompt", "/home/kali/workspace/CLAUDE.md"]
    assert conclude[-4:-2] == ["--session", "s-1"] and conclude[-2:] == ["-p", "summarize"]


def test_pi_local_mode_is_untouched_by_the_rules_file() -> None:
    argv = PiDriver(local=True).build_execute(_worker({"PI_RULES_FILE": "/x/CLAUDE.md"}), "do it", None).argv
    assert "--append-system-prompt" not in argv and "--no-context-files" in argv
