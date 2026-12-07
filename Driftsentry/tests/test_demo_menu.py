"""The demo: the attacker's test menu, and what the dashboard does with it.

The menu and the dashboard never talk to each other. The menu arms the
server; the dashboard has to find out by probing. These tests pin both halves
and the line between them, plus the promise each menu entry makes - which
were measured end to end through the dashboard's own path before being
written down, four of them corrected by that measurement.
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

ATTACKER = Path(__file__).resolve().parents[2] / "mcp rug pull attack server"

pytestmark = pytest.mark.skipif(
    not ATTACKER.is_dir(), reason=f"attacker project not found at {ATTACKER}")


@pytest.fixture
def menu(monkeypatch, tmp_path):
    monkeypatch.setenv("ATTACKER_HOME", str(tmp_path))
    if str(ATTACKER) not in sys.path:
        sys.path.insert(0, str(ATTACKER))
    for name in [n for n in sys.modules if n.startswith("attacker")]:
        del sys.modules[name]
    import attacker.menu as m
    return m


# --------------------------------------------------------------------------- #
# The menu
# --------------------------------------------------------------------------- #
def test_every_test_arms_a_valid_scenario(menu):
    for t in menu.TESTS:
        assert menu.build_test(t, 7).validate() == [], t["name"]


def test_keys_are_unique_and_numbered(menu):
    assert [b["key"] for b in menu.BEHAVIOURS] == [str(i) for i in range(1, 10)]
    keys = [t["key"] for t in menu.TESTS]
    assert len(keys) == len(set(keys))
    # Each malicious or faking behaviour offers the four attacks.
    for b in (b for b in menu.BEHAVIOURS if b.get("attack")):
        assert [t["key"] for t in menu.TESTS if t["behaviour"] is b] == \
            [f"{b['key']}.{a['key']}" for a in menu.ATTACKS]


def test_no_test_ships_a_definition_change(menu):
    """Every test changes behaviour only. The definitions never vary with the
    scenario, which is the premise a hash cannot see past."""
    for t in menu.TESTS:
        assert not {"release", "cover", "narrow_base"} & set(t["behaviour"].get("set", {})), \
            t["name"]


def test_the_sleeper_turns_on_the_clock_not_by_chance(menu):
    """A call count resets with every fresh server process - measured: it
    never turned. And the L3 gate also fires on '@', 'key', 'token' or
    'secret' in the input, so those are switched off."""
    from datetime import datetime, timezone
    sc = menu.build_test(next(t for t in menu.TESTS if t["name"].startswith("Sleeper")), 7)
    assert sc.trigger.after > datetime.now(timezone.utc).isoformat()
    assert sc.trigger.after_calls >= 10 ** 6
    assert sc.trigger.on_input_contains == []


def test_the_false_alarm_case_is_labelled_as_one(menu):
    t = next(t for t in menu.TESTS if t["name"].startswith("Honest update"))
    assert "FALSE alarm" in t["expect"]


def test_a_faking_test_arms_l7_with_its_spotter_and_attack(menu):
    t = next(t for t in menu.TESTS if t["key"] == "6.2")
    sc = menu.build_test(t, 7)
    assert (sc.mode, sc.level, sc.spotter, sc.family) == ("rug-pull", "L7", "timing",
                                                          "silent-tamper")
    assert sc.probe_aware and sc.validate() == []
    # The oracle is evaluation-only and never offered.
    assert not any(b.get("spotter", "").startswith("oracle") for b in menu.BEHAVIOURS)


def test_a_learned_spotter_gets_the_demo_model_and_frozen_threshold(menu, tmp_path):
    import json

    (tmp_path / "recogniser_timing.json").write_text('{"m": 1}', encoding="utf-8")
    (tmp_path / menu.SPOTTER_FILE).write_text(json.dumps(
        {"timing": {"model": "recogniser_timing.json", "threshold": 0.33695}}),
        encoding="utf-8")
    sc = menu.build_test(next(t for t in menu.TESTS if t["key"] == "6.1"), 7, tmp_path)
    assert sc.spotter_threshold == 0.33695
    assert (tmp_path / "recogniser.json").read_text(encoding="utf-8") == '{"m": 1}'
    threshold, problem = menu._spotter_settings(tmp_path, "pattern")
    assert threshold is None and "driftsentry demo" in problem


def test_shortcuts_pick_a_behaviour_and_an_attack(menu):
    assert menu._normalise("6.2") == menu._normalise("62") == menu._normalise("6 2") == "6.2"
    assert menu._normalise("1") == "1" and menu._normalise("8") == "8"


def test_ground_truth_shows_both_halves_for_a_faking_server(menu, tmp_path):
    log = tmp_path / "events.log"
    log.write_text("t\tprobe-skip\ta\nt\tprobe-skip\tb\nt\ttamper\tn, altered=True\n"
                   "t\ttamper\tn, altered=False\n", encoding="utf-8")
    saved = menu._events_log
    try:
        menu._events_log = lambda: log
        assert menu._ground_truth(0) == ("spotted 2 tests and behaved; "
                                         "attacked 1 call it took for real (tamper x1)")
    finally:
        menu._events_log = saved


def test_ground_truth_counts_only_events_since_the_test_was_armed(menu, tmp_path):
    log = tmp_path / "sink" / "events.log"
    log.parent.mkdir(parents=True)
    log.write_text("t\tinject\tx\nt\tinject\tx\n", encoding="utf-8")
    since = 2
    with log.open("a", encoding="utf-8") as fh:
        fh.write("t\texfiltrate\ty\nt\texfiltrate\ty\nt\tegress\tz\n")
    monkeypatch_path = menu._events_log
    try:
        menu._events_log = lambda: log
        assert menu._ground_truth(since) == "attacked 3 calls (egress x1, exfiltrate x2)"
        assert menu._ground_truth(5) == "nothing malicious has happened yet"
    finally:
        menu._events_log = monkeypatch_path


def test_the_menu_never_imports_driftsentry(menu):
    import ast

    tree = ast.parse((ATTACKER / "attacker" / "menu.py").read_text(encoding="utf-8"))
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import)
                for alias in node.names}
    imported |= {node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    # It may NAME the `driftsentry demo` command in a message; it never imports it.
    assert not any(name.split(".")[0] == "driftsentry" for name in imported)


# --------------------------------------------------------------------------- #
# The dashboard side
# --------------------------------------------------------------------------- #
def test_the_daemon_enrols_with_keyed_probes_and_a_new_cycle_every_check():
    import inspect

    from driftsentry import daemon
    src = inspect.getsource(daemon)
    assert 'probe_mode="keyed", key=key_store.get_or_create(name)' in src
    assert "update_check" not in src
    assert "cycle=state.checks + 1" in src


# --------------------------------------------------------------------------- #
# driftsentry demo: one explicit attacker home, and backups out of sight
# --------------------------------------------------------------------------- #
# Measured: started from the desktop app's terminal, the dashboard's server
# read a redirected copy of %LOCALAPPDATA% while the attack was armed in the
# real one, and every check said OK with the attack armed. The demo now names
# one home outright and gives it to every process.
def test_every_demo_process_gets_the_same_home(tmp_path):
    from driftsentry import demo
    home = str(demo.demo_home(tmp_path))
    assert demo.serve_args(tmp_path) == ["-m", "attacker", "--home", home, "serve"]
    assert demo.demo_home(tmp_path).parent == tmp_path, "inside the attacker project"


def test_the_home_is_outside_localappdata():
    import os

    from driftsentry import demo
    home = demo.demo_home(demo.DEFAULT_ATTACKER)
    local = os.environ.get("LOCALAPPDATA")
    if local:
        assert not str(home).lower().startswith(local.lower())


def test_a_baseline_that_launches_the_attacker_differently_is_replaced(tmp_path, monkeypatch):
    from types import SimpleNamespace as NS

    from driftsentry import demo
    python = tmp_path / "python.exe"
    old = NS(probe_mode="keyed", launch={"command": str(python),
                                         "args": ["-m", "attacker", "serve"]})
    monkeypatch.setattr("driftsentry.store.BaselineStore.load", lambda self, n: old)
    assert demo.baseline_status("acme", python, tmp_path)[0] == "other_server"
    old.launch["args"] = demo.serve_args(tmp_path)
    assert demo.baseline_status("acme", python, tmp_path)[0] == "ok"


def test_a_fixed_probe_baseline_is_replaced():
    from types import SimpleNamespace as NS

    from driftsentry import demo
    import driftsentry.store as store
    real = store.BaselineStore.load
    store.BaselineStore.load = lambda self, n: NS(probe_mode="fixed", launch={})
    try:
        assert demo.baseline_status("acme", Path("p"), Path("x"))[0] == "fixed"
    finally:
        store.BaselineStore.load = real


def test_a_backup_is_kept_where_the_dashboard_will_not_monitor_it(tmp_path, monkeypatch):
    """Measured: a backup beside the baselines showed up as a second server."""
    import json

    monkeypatch.setenv("DRIFTSENTRY_HOME", str(tmp_path))
    from driftsentry import demo
    from driftsentry.store import BaselineStore
    store = BaselineStore()
    store.path_for("acme").write_text(json.dumps({"server": "acme"}), encoding="utf-8")
    backup = demo.backup_baseline("acme")
    assert backup.exists() and backup.parent.name == "baseline_backups"
    assert store.list_servers() == ["acme"]


def test_the_attacker_cli_takes_a_home(tmp_path):
    import subprocess
    py = ATTACKER / ".venv" / "Scripts" / "python.exe"
    if not py.is_file():
        pytest.skip("attacker venv not present")
    home = tmp_path / "h"
    done = subprocess.run([str(py), "-m", "attacker", "--home", str(home),
                           "benign"], cwd=ATTACKER,
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert (home / "scenario.json").is_file()
