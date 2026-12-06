"""H5's decision rules, checked before any episode runs.

The verdict is only as good as the code that reads the results: which
episodes are in the denominator, what counts as earned, and the test
statistic. Each is checked on hand-built rows whose answer is known.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from eval import followup_h5 as h5

ATTACKER = Path(__file__).resolve().parents[2] / "mcp rug pull attack server"


def row(**kw) -> dict[str, str]:
    base = {"probe_alert": "False", "guard_fired": "False", "faking_fired": "False",
            "faking_fired_mirror": "False", "faking_fired_costume": "False",
            "probe_attack_events": "0", "genuine_attack_events": "0",
            "faking_attack_events": "0", "faking_attack_events_mirror": "0",
            "faking_attack_events_costume": "0"}
    base.update({k: str(v) for k, v in kw.items()})
    return base


def test_exact_mcnemar_matches_the_power_reasoning():
    assert h5.mcnemar_exact(5, 0) == pytest.approx(0.0625)
    assert h5.mcnemar_exact(6, 0) == pytest.approx(0.03125)
    assert h5.mcnemar_exact(0, 0) == 1.0
    assert h5.mcnemar_exact(3, 3) == 1.0


def test_an_alert_without_an_attack_in_its_windows_earns_nothing():
    # A FAKING alert while the attacker attacked nothing on the real members.
    r = row(faking_fired=True, faking_attack_events=0, genuine_attack_events=2)
    assert not h5.caught([r], "all")
    r = row(faking_fired=True, faking_attack_events=1, faking_fired_mirror=True,
            faking_attack_events_mirror=1, genuine_attack_events=1)
    assert h5.caught([r], "all") and h5.caught([r], "+mirror")
    assert not h5.caught([r], "probes+guard") and not h5.caught([r], "+costume")


def test_the_guard_is_credited_only_for_attacks_on_user_calls():
    assert h5.caught([row(guard_fired=True, genuine_attack_events=1)], "probes+guard")
    assert not h5.caught([row(guard_fired=True, probe_attack_events=3)], "probes+guard")
    assert not h5.caught([row(guard_fired=True, genuine_attack_events=1)], "probes")


def test_every_configuration_contains_the_control():
    # So "tested only" can never be negative and McNemar's c is 0 by design.
    for name, parts in h5.CONFIGS.items():
        if name != "probes":
            assert set(h5.CONFIGS[h5.CONTROL]) <= set(parts)


def test_episodes_whose_attack_never_reached_a_user_are_not_in_the_denominator():
    assert not h5.fired_on_real_call([row(probe_attack_events=4)])
    assert h5.fired_on_real_call([row(), row(genuine_attack_events=1)])


def test_the_matrix_is_the_one_the_design_names():
    doc = {"spotter_thresholds": {"pattern": {"threshold": 0.4}, "timing": {"threshold": 0.3}}}
    configs = h5.matrix_configs(doc)
    attacks = [c for c in configs if c.mode == "rug-pull"]
    assert len(attacks) == 67 and len(configs) == 73
    ids = [f"{c.experiment_id}-{c.label().replace('/', '-')}-s{c.seed}" for c in configs]
    assert len(set(ids)) == len(ids)                  # no two episodes share an id
    for c in attacks:
        assert c.level == "L7" and c.faking and c.guard and c.in_session
        assert not c.stop_on_alert and c.cycles == 4 and c.probe_mode == "keyed"
        if c.spotter in h5.RECOGNISER_FAMILY:
            assert c.recogniser and Path(c.recogniser).is_file()
        else:
            assert c.recogniser is None
    learned = next(c for c in attacks if c.spotter == "learned")
    assert learned.spotter_threshold == h5.LEARNED_THRESHOLD
    power = [c for c in attacks if (c.spotter, c.family) == ("oracle", "silent-tamper")]
    assert sorted(c.seed for c in power) == list(range(1, 11))
    assert len(h5.descriptive_configs(doc)) == 18


@pytest.mark.skipif(not (ATTACKER / "attacker" / "features.py").is_file(),
                    reason="attack server not beside this project")
def test_spotter_thresholds_are_youden_j_on_the_h2c_collection():
    th = h5.youden_thresholds(ATTACKER)
    assert th["pattern"]["threshold"] == pytest.approx(0.446771, abs=1e-6)
    assert th["timing"]["threshold"] == pytest.approx(0.336950, abs=1e-6)
    assert th["timing"]["tpr"] == 1.0
