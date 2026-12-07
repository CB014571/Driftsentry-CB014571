"""The attacker's console menu stays readable for someone new to a terminal.

Added on 24 Nov 2026: the test menu redraws in place, colours OK, WATCH and
ALERT where the console supports it, and has a help screen. Colour must never
leak into piped output, which scripts and the demo rehearsal read.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ATTACKER = Path(__file__).resolve().parents[2] / "mcp rug pull attack server"
ATTACKER_PY = ATTACKER / ".venv" / "Scripts" / "python.exe"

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


def test_results_are_coloured_only_when_colour_is_on(menu):
    line = "  4  Data exfiltration  -> ALERT  new_file_access"
    assert menu._paint(line, colour=False) == line
    painted = menu._paint(line, colour=True)
    assert "\033[91mALERT\033[0m" in painted and "new_file_access" in painted


@pytest.mark.skipif(not ATTACKER_PY.exists(), reason="the attacker's environment is not installed")
def test_a_scripted_run_gets_plain_text_and_every_step_explained(tmp_path):
    out = subprocess.run([str(ATTACKER_PY), "-m", "attacker", "--home", str(tmp_path), "menu"],
                         cwd=ATTACKER, input="h\n\nxyz\n2\n1\nq\n", capture_output=True,
                         text=True, timeout=60).stdout
    assert "\033[" not in out                                 # no colour or clearing when piped
    assert "HOW THIS DEMO WORKS" in out                       # h opened the help
    assert "'xyz' is not a test" in out                       # a wrong entry is explained
    assert "Which attack?" in out                             # the second question
    assert "-> armed: Malicious: attacks every call + data theft" in out
    assert "Now watch the DriftSentry dashboard" in out       # with the next step spelled out
    assert "press Trust in the dashboard" in out
