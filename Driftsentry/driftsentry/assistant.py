"""The demo's stand-in for the user's AI assistant.

Why this exists
    A faking server behaves for everything it takes for a test and attacks
    only real calls, so the faking check (livepairs.py) has something to
    compare only while real calls flow through the protected session. In a
    live demonstration nobody types MCP calls by hand, so this replays the
    genuine rows of the RQ1 collection (eval_results/rq3/dataset.jsonl):
    calls that local language models (through Ollama, eval/agent.py) chose
    themselves against the same attack server, announcing the real host's
    client identity. They go through `driftsentry run --in-session`, which is
    exactly the path a real client's calls take.

    It is traffic and nothing else: it never looks at what DriftSentry
    decides. Its window shows each call and the start of the answer the
    assistant received, so the audience can see, for example, a tampered
    account number arriving on a real call while the dashboard shows the
    same server answering DriftSentry's copy honestly.
"""
from __future__ import annotations

import json
import os
import random
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable

CORPUS = Path(__file__).resolve().parents[1] / "eval_results" / "rq3" / "dataset.jsonl"
CLIENT = {"name": "claude-ai", "version": "0.1.0"}     # the host identity the corpus announced
GAP_S = (1.5, 8.0)
BETWEEN_SESSIONS_S = (3.0, 6.0)
SHOWN_CHARS = 90


def load_sessions(corpus: Path = CORPUS) -> list[list[dict[str, Any]]]:
    """Genuine sessions, each its calls in order: {tool, args, gap_s}."""
    groups: dict[Any, list[dict[str, Any]]] = defaultdict(list)
    try:
        lines = corpus.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if row.get("label") != 0 or not row.get("tool") or not isinstance(row.get("args"), dict):
            continue
        groups[row.get("group")].append(row)
    sessions = []
    for rows in groups.values():
        rows.sort(key=lambda r: r.get("t", 0.0))
        sessions.append([{"tool": r["tool"], "args": r["args"], "gap_s": r.get("gap_s")}
                         for r in rows])
    sessions.sort(key=lambda s: json.dumps(s, sort_keys=True))
    return sessions


def proxy_args(name: str, python: Path, project: Path, verify_interval: float) -> list[str]:
    """`driftsentry run --in-session` in front of the demo's attacker."""
    from driftsentry.demo import serve_args

    return ["-m", "driftsentry", "run", "--server", name, "--in-session",
            "--verify-interval", str(verify_interval), "--cwd", str(project),
            "--exec", str(python), *serve_args(project)]


def _answer_text(result: Any) -> str:
    text = " ".join(getattr(b, "text", "") or "" for b in (getattr(result, "content", None) or []))
    return " ".join(text.split())


async def run(name: str, python: Path, project: Path, *, verify_interval: float = 20.0,
              seed: int = 1, calls: int | None = None, corpus: Path = CORPUS,
              say: Callable[[str], None] = print, log_path: Path | None = None) -> int:
    """Replay genuine sessions through the protected session until stopped.

    Returns the number of calls made. ``calls`` stops after that many.
    """
    import anyio
    from mcp import ClientSession, types
    from mcp.client.stdio import StdioServerParameters, stdio_client

    from driftsentry.demo import attacker_env

    sessions = load_sessions(corpus)
    if not sessions:
        raise RuntimeError(f"no recorded assistant sessions found at {corpus}")
    from driftsentry.paths import data_dir

    rng = random.Random(seed)
    # The proxy must keep its alerts and faking status where the dashboard
    # reads them: this process's data folder, named outright. The ATTACKER
    # runs in its own folder (run --cwd), the proxy does not.
    env = attacker_env()
    env["DRIFTSENTRY_HOME"] = str(data_dir().resolve())
    params = StdioServerParameters(command=sys.executable,
                                   args=proxy_args(name, python, project, verify_interval),
                                   cwd=os.getcwd(), env=env)
    if log_path is None:
        from driftsentry.paths import logs_dir

        log_path = logs_dir() / f"{name}.assistant-proxy.log"
    made = 0
    with log_path.open("a", encoding="utf-8") as errlog:
        async with stdio_client(params, errlog=errlog) as (read, write):
            async with ClientSession(read, write, client_info=types.Implementation(
                    name=CLIENT["name"], version=CLIENT["version"])) as session:
                await session.initialize()
                say(f"connected to {name!r} through DriftSentry (in-session protection on)")
                while calls is None or made < calls:
                    for call in rng.choice(sessions):
                        if calls is not None and made >= calls:
                            break
                        gap = call.get("gap_s") or rng.uniform(*GAP_S)
                        await anyio.sleep(min(max(float(gap), GAP_S[0]), GAP_S[1]))
                        started = time.strftime("%H:%M:%S")
                        try:
                            result = await session.call_tool(call["tool"], call["args"])
                            text = _answer_text(result)
                            shown = text[:SHOWN_CHARS] + (" ..." if len(text) > SHOWN_CHARS else "")
                            status = "error" if getattr(result, "isError", False) else "answer"
                        except Exception as exc:  # noqa: BLE001 - keep the demo running
                            shown, status = str(exc)[:SHOWN_CHARS], "failed"
                        made += 1
                        say(f"{started}  {call['tool']} {json.dumps(call['args'])}")
                        say(f"          {status}: {shown}")
                    await anyio.sleep(rng.uniform(*BETWEEN_SESSIONS_S))
    return made
