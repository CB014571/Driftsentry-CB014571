"""SandboxMonitor's sweeps in a helper process (sandbox._Sweeper).

On Windows psutil's open_files() was seen to hang while holding the interpreter
lock, freezing the whole dashboard (8 Dec 2026). The sweep now runs in a helper
process that can be killed. These tests check the two things that matter: a
hung helper costs one observation (unavailable, never clean) and is replaced,
and the isolated sweep sees what the in-process sweep sees.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest

from driftsentry import sandbox
from driftsentry.sandbox import SandboxMonitor, _Sweeper

psutil = pytest.importorskip("psutil")


def test_a_hung_sweep_costs_one_observation_and_a_fresh_helper(monkeypatch):
    hung = _Sweeper(command=[sys.executable, "-c", "import time; time.sleep(60)"])
    monkeypatch.setattr(_Sweeper, "TIMEOUT_S", 0.5)
    t0 = time.monotonic()
    assert hung.collect([os.getpid()], refresh_own=True) is None
    assert time.monotonic() - t0 < 5
    assert hung.restarts == 1 and hung._proc is None

    monkeypatch.setattr(sandbox, "_SWEEPER", hung)
    mon = SandboxMonitor(os.getpid(), isolate=True)
    mon.start()
    obs = mon.stop()
    assert obs.available is False and obs.files == [] and obs.hosts == []
    hung.close()


@pytest.fixture
def holder(tmp_path):
    """A child process that holds one file open."""
    path = tmp_path / "held_by_the_server.txt"
    child = subprocess.Popen([sys.executable, "-c",
                              "import sys, time; f = open(sys.argv[1], 'w'); f.write('x'); "
                              "f.flush(); print('ready', flush=True); time.sleep(60)", str(path)],
                             stdout=subprocess.PIPE, text=True)
    assert child.stdout.readline().strip() == "ready"
    yield child, path
    child.kill()
    child.wait(timeout=5)


def _held(files, path) -> bool:
    return any(os.path.normcase(f) == os.path.normcase(str(path)) for f in files)


@pytest.mark.skipif(sys.platform != "win32", reason="the helper is used on Windows")
def test_the_isolated_sweep_sees_what_the_in_process_sweep_sees(holder):
    child, path = holder
    here = SandboxMonitor(child.pid, isolate=False)._collect()
    helper = _Sweeper()
    try:
        away = helper.collect([child.pid], refresh_own=True)
    finally:
        helper.close()
    assert away is not None
    assert _held(here[1], path) and _held(away[1], path)
    assert away[1] == here[1]


@pytest.mark.skipif(sys.platform != "win32", reason="the helper is used on Windows")
def test_a_monitor_window_through_the_helper_reports_the_file(holder):
    child, path = holder
    mon = SandboxMonitor(child.pid)
    assert mon.isolate
    mon.start()
    obs = mon.stop()
    assert obs.available and _held(obs.files, path)
