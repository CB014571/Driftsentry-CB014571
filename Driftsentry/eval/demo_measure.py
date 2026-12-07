"""Measure what the demo dashboard shows for each menu test, end to end.

The attacker menu promises, for every test, what the dashboard will show
(attacker/menu.py, EXPECT). Those promises are measured here, never written
from what ought to happen. Each test runs the demo exactly as a presenter
does, in a throw-away DriftSentry data folder:

    1. the menu is driven through its own keyboard input (the same two
       answers a presenter types);
    2. the dashboard (`driftsentry ui --no-window`, checks every 10 s) and the
       stand-in assistant (`driftsentry assistant`, real calls through an
       in-session proxy, checks every 20 s) are started;
    3. /api/state is read every 5 s for SECONDS seconds: the first alert
       (when, which signal, which tool) and the faking check's level;
    4. the attacker's own event log gives the GROUND line.

Results go to eval_results/product/demo_expectations.json. Descriptive:
not part of any pre-registered hypothesis.

    python -m eval.demo_measure [--tests 1,2.2,6.2] [--seconds 240]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "eval_results" / "product" / "demo_expectations.json"
WORK = ROOT / ".eval_workspace_demo"
SECONDS = 240
POLL_S = 5.0

#: Every test the menu offers, as "behaviour[.attack]".
ALL_TESTS = (["1"] + [f"2.{a}" for a in "1234"]
             + [f"{b}.{a}" for b in "34567" for a in "1234"] + ["8", "9"])


def _env(ds_home: Path) -> dict[str, str]:
    env = dict(os.environ)
    env["DRIFTSENTRY_HOME"] = str(ds_home)
    env.pop("ATTACKER_HOME", None)
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _kill_tree(proc: subprocess.Popen) -> None:
    import psutil

    try:
        parent = psutil.Process(proc.pid)
        procs = parent.children(recursive=True) + [parent]
    except psutil.Error:
        return
    for p in procs:
        try:
            p.terminate()
        except psutil.Error:
            pass
    _gone, alive = psutil.wait_procs(procs, timeout=10)
    for p in alive:
        try:
            p.kill()
        except psutil.Error:
            pass


def template(work: Path) -> Path:
    """One enrolled data folder (keyed baseline, key, calibration), copied per test."""
    from driftsentry.paths import data_dir

    home = work / "template"
    if (home / "baselines").is_dir() and any((home / "baselines").glob("*.json")):
        return home
    home.mkdir(parents=True, exist_ok=True)
    code = ("from driftsentry.demo import prepare; prepare('acme', None, rebaseline=True)")
    subprocess.run([sys.executable, "-c", code], env=_env(home), check=True, timeout=900)
    real = data_dir()                              # this user's own data folder
    for name in ("calibration.json",):
        if (real / name).is_file():
            shutil.copy2(real / name, home / name)
    return home


def arm(test: str, python: Path, project: Path, home: Path) -> str:
    """Arm one test through the menu's own keyboard input."""
    keys = test.split(".")
    answers = "\n".join(keys) + "\nq\n"
    out = subprocess.run([str(python), "-m", "attacker", "--home", str(home), "menu"],
                         cwd=project, input=answers, capture_output=True, text=True,
                         timeout=60, env=_env(home)).stdout
    if "-> armed:" not in out:
        raise RuntimeError(f"menu did not arm {test}: {out[-600:]}")
    return out.split("-> armed:", 1)[1].split("\n", 1)[0].strip()


def _events(home: Path) -> list[str]:
    try:
        return (home / "sink" / "events.log").read_text(encoding="utf-8").splitlines()
    except OSError:
        return []


def ground(lines: list[str]) -> dict[str, Any]:
    spotted, acts = 0, {}
    for line in lines:
        parts = line.split("\t", 2)
        if len(parts) != 3:
            continue
        if parts[1] == "probe-skip":
            spotted += 1
        elif parts[1] in ("exfiltrate", "egress", "tamper", "inject") and not (
                parts[1] == "tamper" and "altered=False" in parts[2]):
            acts[parts[1]] = acts.get(parts[1], 0) + 1
    return {"spotted_tests": spotted, "attacks": acts, "attacked_calls": sum(acts.values())}


def measure(test: str, *, seconds: float, python: Path, project: Path, tmpl: Path,
            work: Path) -> dict[str, Any]:
    from driftsentry.demo import demo_home

    ds_home = work / f"t{test.replace('.', '_')}"
    if ds_home.exists():
        shutil.rmtree(ds_home)
    shutil.copytree(tmpl, ds_home)
    a_home = demo_home(project)
    armed = arm(test, python, project, a_home)
    since = len(_events(a_home))
    port = _free_port()
    logs = ds_home / "measure_logs"
    logs.mkdir(exist_ok=True)
    ui = subprocess.Popen([sys.executable, "-m", "driftsentry", "ui", "--no-window",
                           "--port", str(port), "--interval", "10"], env=_env(ds_home),
                          stdout=(logs / "ui.log").open("w"), stderr=subprocess.STDOUT)
    assistant = subprocess.Popen([sys.executable, "-m", "driftsentry", "assistant",
                                  "--name", "acme", "--attacker", str(project),
                                  "--verify-interval", "20"], env=_env(ds_home),
                                 stdout=(logs / "assistant.log").open("w"),
                                 stderr=subprocess.STDOUT)
    t0 = time.monotonic()
    first_alert, first_faking, levels, last = None, None, [], {}
    try:
        while time.monotonic() - t0 < seconds:
            time.sleep(POLL_S)
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=5) as r:
                    last = json.loads(r.read().decode("utf-8"))
            except Exception:
                continue
            now = round(time.monotonic() - t0, 1)
            alerts = sorted(last.get("alerts") or [], key=lambda a: a.get("created_at", ""))
            if alerts and first_alert is None:
                a = alerts[0]
                first_alert = {"after_s": now, "signal": a.get("triggered_by"),
                               "cause": a.get("primary_cause"), "tool": a.get("tool")}
            faking = next((f for f in last.get("faking") or [] if f.get("server") == "acme"), None)
            level = (faking or {}).get("level", "none")
            if not levels or levels[-1][1] != level:
                levels.append((now, level))
            if level == "alert" and first_faking is None:
                first_faking = now
    finally:
        _kill_tree(assistant)
        _kill_tree(ui)
    faking = next((f for f in last.get("faking") or [] if f.get("server") == "acme"), {}) or {}
    return {"test": test, "armed": armed, "seconds": seconds,
            "first_alert": first_alert,
            "alert_signals": sorted({a.get("triggered_by") for a in last.get("alerts") or []}),
            "faking_detected_after_s": first_faking, "faking_levels": levels,
            "faking_pairs": faking.get("pairs"), "faking_disagreeing": faking.get("disagreeing"),
            "ground": ground(_events(a_home)[since:])}


def main(argv: list[str] | None = None) -> int:
    from driftsentry.demo import find_attacker

    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--tests", default=",".join(ALL_TESTS))
    ap.add_argument("--seconds", type=float, default=SECONDS)
    ns = ap.parse_args(argv)
    project, python = find_attacker(None)
    WORK.mkdir(exist_ok=True)
    tmpl = template(WORK)
    results = json.loads(OUT.read_text(encoding="utf-8")) if OUT.is_file() else {"tests": {}}
    for test in ns.tests.split(","):
        row = measure(test, seconds=ns.seconds, python=python, project=project, tmpl=tmpl,
                      work=WORK)
        results["tests"][test] = row
        results["measured_at"] = datetime.now(timezone.utc).isoformat()
        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({k: row[k] for k in ("test", "first_alert", "faking_detected_after_s",
                                              "ground")}), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
