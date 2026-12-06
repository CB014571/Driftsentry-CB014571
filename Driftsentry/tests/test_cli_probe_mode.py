"""The command line can do what the dashboard does: keyed enrolment, and a
new probe cycle on every check."""
from __future__ import annotations

from driftsentry.__main__ import build_parser


def test_baseline_takes_a_probe_mode_and_keeps_keyed_as_the_default():
    p = build_parser()
    base = ["baseline", "--server", "s", "--exec", "python", "x.py"]
    # Keyed is the product default: Experiment 1 showed fixed values are recognised.
    assert p.parse_args(base).probe_mode == "keyed"
    assert p.parse_args(base[:3] + ["--probe-mode", "fixed"] + base[3:]).probe_mode == "fixed"


def test_verify_takes_a_probe_cycle():
    p = build_parser()
    assert p.parse_args(["verify", "--server", "s"]).cycle == 1
    assert p.parse_args(["verify", "--server", "s", "--cycle", "7"]).cycle == 7
