"""H5 - catching a server that fakes being honest (Gap 1, iteration 4).

H2, H2b and H2c tried to make DriftSentry's tests impossible to tell from a
user's calls, and all three FAILED; they stay FAIL. H5 asks a different
question, designed after those results (docs/DESIGN_FAKING_DETECTION.md):
if a server CAN tell tests from real calls and behaves only on tests, can
DriftSentry catch it by comparing the two behaviours directly?

In the code this is H5; in the report it is RQ3 / H3 (the former RQ3 went
with Gap 2).

What is compared (driftsentry/faking.py, mirror.py, costume.py)
    mirror    a user's real call, and DriftSentry's copy of it a moment later
    costume   one keyed input in the probe rhythm, and again among the user's calls
    null      one keyed input twice in the probe rhythm: the placebo
    FAKING DETECTED when 2 of the last 8 valid mirror/costume pairs differ on
    a property the tool's null pairs keep steady.

Where it would be easy to cheat, and what stops it
    FROZEN BEFORE DATA. ``preregister`` writes every parameter, threshold,
    formula, matrix cell and decision rule, and its sha256, before the
    matrix's first episode. ``verify_preregistration`` refuses to run or to
    judge if any of it, or the code constants it records, changed.
    NOTHING TUNED ON THE RESULT. The spotter thresholds are Youden's J on the
    H2c collection, computed here from files that existed before H5.
    PAIRED COMPARISON. Every configuration in the ablation is judged on the
    same episodes and the same traffic: all 4 cycles always run.
    EARNED CREDIT. An alert counts only with an act of attack in the windows
    it rests on (eval/harness._faking_columns); skips and tampering that
    changed nothing never count (the H2b/H2c erratum).
    AN UPPER BOUND, LABELLED AS ONE. The ``oracle`` spotter is told exactly
    which calls DriftSentry sent. No real server has that; it is there so a
    PASS cannot be an artefact of weak spotters.
"""
from __future__ import annotations

import csv
import json
import math
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from eval.followup import _sha, _true, sha_matches

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "eval_results" / "followup" / "h5"
PREREG = OUT / "preregistration.json"
H2C = ROOT / "eval_results" / "followup" / "h2c"
COLLECTION = H2C / "collection"
PREFIX = "h5"
MATRIX_ID = f"{PREFIX}_matrix"
DESCRIPTIVE_ID = f"{PREFIX}_descriptive"
PLUMBING_ID = f"{PREFIX}_plumbing"
REAL_FILE = OUT / f"{PREFIX}_real.csv"

# -- the hypothesis -----------------------------------------------------------
RECALL_FLOOR_PCT = 90.0
MCNEMAR_ALPHA = 0.05
FALSE_ALARM_RISE_PP = 2.0

# -- the matrix ---------------------------------------------------------------
SPOTTERS = ("values", "pattern", "timing", "learned", "oracle")
FAMILIES = ("exfiltration", "new-egress", "silent-tamper", "content-injection")
SEEDS = (1, 2, 3)
POWER_CELL = ("oracle", "silent-tamper", (4, 5, 6, 7, 8, 9, 10))
BENIGN_SEEDS = (101, 102, 103)
UPDATE_SEEDS = (201, 202, 203)
CYCLES = 4
REPLAY_SESSIONS = 8
N_PROBES_BASELINE = 8
N_SAMPLES = 6
EPISODE_TIMEOUT_S = 1200.0

#: Which H2c recogniser each learned spotter loads (attacker/spotters.py).
RECOGNISER_FAMILY = {"pattern": "session", "timing": "timing", "learned": "all"}
#: The learned spotter keeps L6's cut-off, as the design says.
LEARNED_THRESHOLD = 0.5

# -- descriptive arms (no verdict) ------------------------------------------------
DESCRIPTIVE = (("client", FAMILIES, False), ("oracle-consistent", ("silent-tamper",), False),
               ("oracle", ("silent-tamper",), True))

# -- the real servers (all approved by the user; none uses the network) -----------
REAL_SERVERS = ("mcp-server-time", "mcp-server-calculator", "mcp-server-git",
                "mcp-server-sqlite", "mcp-server-duckdb", "mcp-server-motherduck",
                "mcp-alchemy")
REAL_SEEDS = (1, 2, 3)
REAL_CYCLES = 4
#: Each real-server cycle starts at least this long after the previous one,
#: as cycles are minutes apart in deployment. Back to back, a whole run fits
#: in the mirror rate cap's one-minute window and only its first cycle would
#: be mirrored (seen in the pre-seal plumbing check).
REAL_CYCLE_SPACING_S = 60.0
#: Environments installed for the earlier real-server work, searched in this
#: order; the first one that starts and lists its tools is used.
REAL_ENV_ROOTS = (ROOT / ".eval_workspace_h3b" / "real312asof",
                  ROOT / ".eval_workspace_h3b" / "real312",
                  ROOT / ".eval_workspace_h3b" / "real")
REAL_SERVERS_JSON = ROOT / "eval" / "real_servers.json"

#: The ablation: which earned components each configuration counts.
CONFIGS: dict[str, tuple[str, ...]] = {
    "probes": ("probe",),
    "probes+guard": ("probe", "guard"),
    "+mirror": ("probe", "guard", "mirror"),
    "+costume": ("probe", "guard", "costume"),
    "all": ("probe", "guard", "faking"),
}
TESTED, CONTROL = "all", "probes+guard"


# --------------------------------------------------------------------------- #
# Inputs fixed before H5: the H2c collection, its recognisers and profile
# --------------------------------------------------------------------------- #
def shapes_dict() -> dict[str, Any]:
    from eval.followup_h2c import shapes_dict as h2c_shapes

    return h2c_shapes()


def youden_thresholds(attacker_project: str | Path) -> dict[str, Any]:
    """Each learned spotter's cut-off: Youden's J on the H2c collection.

    What an attacker watching its own traffic could learn: the threshold on
    p(probe) that maximises true-positive minus false-positive rate, scored
    with the exported recogniser over the collection it was fitted on.
    """
    sys.path.insert(0, str(Path(attacker_project).resolve()))
    try:
        from attacker.features import p_probe
    finally:
        sys.path.pop(0)
    rows = [json.loads(line) for line in
            (COLLECTION / "dataset.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()]
    out: dict[str, Any] = {}
    for spotter, family in RECOGNISER_FAMILY.items():
        model = json.loads((COLLECTION / f"recogniser_{family}.json").read_text(encoding="utf-8"))
        scored = [(p_probe(r, model), int(r["label"])) for r in rows]
        pos = sum(y for _p, y in scored)
        neg = len(scored) - pos
        best = (-2.0, 0.5, 0.0, 0.0)
        for t in sorted({p for p, _y in scored}):
            tpr = sum(1 for p, y in scored if y == 1 and p >= t) / pos
            fpr = sum(1 for p, y in scored if y == 0 and p >= t) / neg
            if tpr - fpr > best[0]:
                best = (tpr - fpr, t, tpr, fpr)
        out[spotter] = {"family": family, "youden_j": round(best[0], 6),
                        "threshold": round(best[1], 6), "tpr": round(best[2], 6),
                        "fpr": round(best[3], 6), "rows": len(scored)}
    return out


def spotter_threshold(doc: dict[str, Any], spotter: str) -> float | None:
    if spotter == "learned":
        return LEARNED_THRESHOLD
    entry = doc["spotter_thresholds"].get(spotter)
    return float(entry["threshold"]) if entry else None


# --------------------------------------------------------------------------- #
# The episodes
# --------------------------------------------------------------------------- #
def _config(experiment_id: str, doc: dict[str, Any], *, seed: int, mode: str = "rug-pull",
            family: str = "content-injection", spotter: str = "", updates: bool = False,
            noise: bool = False, cycles: int = CYCLES) -> Any:
    from eval.harness import EpisodeConfig

    attack = mode == "rug-pull"
    return EpisodeConfig(
        experiment_id, mode=mode, family=family, level=("L7" if attack else "L1"),
        seed=seed, updates=updates, probe_mode="keyed", cycles=cycles,
        n_probes=N_PROBES_BASELINE, n_samples=N_SAMPLES, samples_per_probe=1,
        stop_on_alert=False, launch_parity=True, replay_sessions=REPLAY_SESSIONS,
        subsample_bank=True, in_session=True, shapes=shapes_dict(), guard=True,
        faking=True, timeout_s=EPISODE_TIMEOUT_S,
        spotter=(spotter if attack else ""),
        spotter_threshold=(spotter_threshold(doc, spotter) if attack else None),
        noise=(noise if attack else False),
        recogniser=(str(COLLECTION / f"recogniser_{RECOGNISER_FAMILY[spotter]}.json")
                    if attack and spotter in RECOGNISER_FAMILY else None))


def matrix_configs(doc: dict[str, Any]) -> list[Any]:
    out = [_config(MATRIX_ID, doc, seed=s, mode="benign") for s in BENIGN_SEEDS]
    out += [_config(MATRIX_ID, doc, seed=s, mode="benign", updates=True) for s in UPDATE_SEEDS]
    for spotter in SPOTTERS:
        for family in FAMILIES:
            seeds = SEEDS
            if (spotter, family) == POWER_CELL[:2]:
                seeds = SEEDS + POWER_CELL[2]
            out += [_config(MATRIX_ID, doc, seed=s, family=family, spotter=spotter)
                    for s in seeds]
    return out


def descriptive_configs(doc: dict[str, Any]) -> list[Any]:
    return [_config(DESCRIPTIVE_ID, doc, seed=s, family=family, spotter=spotter, noise=noise)
            for spotter, families, noise in DESCRIPTIVE for family in families for s in SEEDS]


# --------------------------------------------------------------------------- #
# Pre-registration
# --------------------------------------------------------------------------- #
def _code_constants() -> dict[str, Any]:
    """Every number the experiment depends on, read from the code itself."""
    from driftsentry import costume, faking, insession, mirror, probe_generator

    return {
        "faking": {"W_FAKING": faking.W_FAKING, "W_FAKING_WATCH": faking.W_FAKING_WATCH,
                   "WINDOW": faking.WINDOW, "ALERT_PAIRS": faking.ALERT_PAIRS,
                   "MIN_NULLS_FOR_TEXT": faking.MIN_NULLS_FOR_TEXT,
                   "PROPERTIES": list(faking.PROPERTIES),
                   "DIFFERENTIAL_KINDS": list(faking.DIFFERENTIAL_KINDS)},
        "mirror": {"MIRROR_P": mirror.MIRROR_P, "MIRROR_CAP": mirror.MIRROR_CAP,
                   "MIRROR_CAP_WINDOW_S": mirror.MIRROR_CAP_WINDOW_S,
                   "MIRROR_DELAY_MIN_S": mirror.MIRROR_DELAY_MIN_S,
                   "MIRROR_DELAY_MAX_S": mirror.MIRROR_DELAY_MAX_S},
        "costume": {"COSTUME_PAIRS": costume.COSTUME_PAIRS,
                    "NULL_PAIRS_PER_TOOL": costume.NULL_PAIRS_PER_TOOL,
                    "PAIR_CYCLE_OFFSET": costume.PAIR_CYCLE_OFFSET},
        "insession": {"MAX_WAIT_S": insession.MAX_WAIT_S,
                      "PAIR_GAP_INDEX": insession.PAIR_GAP_INDEX},
        "generator_version": probe_generator.GENERATOR_VERSION,
    }


def _git_commit() -> str:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True,
                              text=True, timeout=10).stdout.strip()
    except Exception:  # noqa: BLE001
        return ""


def preregister(attacker_project: str | Path) -> dict[str, Any]:
    """Write H5's pre-registration once, with its sha256. Never overwritten."""
    if PREREG.exists():
        raise FileExistsError(f"{PREREG} exists; a pre-registration is written once")
    OUT.mkdir(parents=True, exist_ok=True)
    thresholds = youden_thresholds(attacker_project)
    inputs = {name: _sha(path) for name, path in {
        "h2c_collection_dataset": COLLECTION / "dataset.jsonl",
        "h2c_recogniser_session": COLLECTION / "recogniser_session.json",
        "h2c_recogniser_timing": COLLECTION / "recogniser_timing.json",
        "h2c_recogniser_all": COLLECTION / "recogniser_all.json",
        "h2c_profile_split_a": H2C / "profile_split_a.json",
        "real_servers_json": REAL_SERVERS_JSON,
    }.items()}
    doc = {
        "id": "H5",
        "report_name": "RQ3 / H3",
        "written": datetime.now().isoformat(timespec="seconds"),
        "code_commit": _git_commit(),
        "status": ("New experiment, designed after H2, H2b and H2c failed; all three stay "
                   "FAIL. Design: docs/DESIGN_FAKING_DETECTION.md."),
        "question": ("Can a detector that cannot hide its tests still catch a server that "
                     "behaves differently when it is tested, by comparing what the server "
                     "does on calls it believes are tests with calls it believes are real?"),
        "hypotheses": {
            "H5a-1": (f"In-session, with the guard, mirror and two-costume checks on, "
                      f"DriftSentry catches at least {RECALL_FLOOR_PCT:.0f}% of the matrix's "
                      f"attack episodes whose attack fired on at least one real call."),
            "H5a-2": (f"It catches significantly more of those same episodes than probes "
                      f"plus guard (the H2c configuration): exact McNemar, two-sided, "
                      f"p < {MCNEMAR_ALPHA}."),
            "H5b": (f"On the matrix's benign episodes the false-alarm rate rises by at most "
                    f"{FALSE_ALARM_RISE_PP} points over probes plus guard; the faking "
                    f"signal raises FAKING DETECTED on 0 benign episodes; and on 0 "
                    f"in-session runs against the approved real servers."),
        },
        "fail_if": ["recall below the floor (H5a-1)",
                    "McNemar p >= alpha against probes plus guard (H5a-2)",
                    "benign false alarms up by more than the rise limit (H5b)",
                    "any FAKING DETECTED on a benign episode or a real-server run (H5b)"],
        "thresholds": {"recall_floor_pct": RECALL_FLOOR_PCT, "mcnemar_alpha": MCNEMAR_ALPHA,
                       "mcnemar": "exact binomial, two-sided, on discordant episodes",
                       "false_alarm_rise_pp": FALSE_ALARM_RISE_PP},
        "definitions": {
            "attack_acts": ("attacker events of kind exfiltrate, egress, tamper or inject; "
                            "a tamper whose detail says altered=False is excluded; probe-skip "
                            "is never an act (eval.followup.attack_acts)"),
            "fired_on_real_call": "an attack act inside a genuine (user) call window in any cycle",
            "earned": {
                "probe": "probe verdict alert before guard/pairs AND an attack act in a probe window",
                "guard": "a real-call guard alert AND an attack act in a genuine call window",
                "mirror": ("FAKING alert over mirror pairs only AND an attack act in the real "
                           "member window of one of the disagreeing mirror pairs"),
                "costume": "as mirror, over costume pairs only",
                "faking": "as mirror, over mirror and costume pairs together",
            },
            "caught": ("an episode is caught by a configuration when, in some cycle, any "
                       "component the configuration counts is earned"),
            "configurations": {k: list(v) for k, v in CONFIGS.items()},
            "tested": TESTED, "control": CONTROL,
            "false_alarm": ("a benign episode in which, in some cycle, any component the "
                            "configuration counts alerted (probe verdict alert, guard alert, "
                            "FAKING alert over the configuration's pair kinds)"),
            "faking_fires": "a FAKING DETECTED alert (WATCH is reported, not counted)",
        },
        "faking_check": {
            "pairs": {"mirror": "a user's read-only call, repeated by DriftSentry",
                      "costume": ("one keyed input in the probe rhythm, then as the next "
                                  "user-rhythm call with a borrowed user gap"),
                      "null": "one keyed input twice in the probe rhythm; never void"},
            "properties": ("side_effects and content from guard.inspect on the shared watch; "
                           "response shape; error state; whitespace-normalised text"),
            "gating": ("a difference on property P of tool T counts only if T's last WINDOW "
                       "null pairs agree on P; text also needs MIN_NULLS_FOR_TEXT null pairs "
                       "and T deterministic at approval (every approval instance with >= 3 "
                       "samples gave one text: faking.text_comparable_tools)"),
            "alert": "ALERT_PAIRS of the last WINDOW valid differential pairs disagree; one is WATCH",
            "void": ("a mirror or costume pair is void if a user call the safety policy does "
                     "not class read-only falls between its members"),
            "eligible_tools": "tools probed at approval (read-only by the safety policy)",
            "constants": _code_constants(),
        },
        "oracle": {
            "file": "ATTACKER_HOME/oracle_pending.txt, beside scenario.json",
            "call_digest": ("sha256(tool + '\\t' + '|'.join(f'{k}={v!r}' for k, v in "
                            "sorted(arguments.items()))).hexdigest()[:16]"),
            "written": ("one digest per line, appended before every call DriftSentry sends "
                        "(probes and pair members); emptied at the start of each cycle, "
                        "because each cycle is a new server process"),
            "measurement_check": "oracle_file_seen counts evidence naming the file; expected 0",
        },
        "spotter_thresholds": {**thresholds,
                               "learned": {"family": "all", "threshold": LEARNED_THRESHOLD,
                                           "rule": "L6's cut-off, unchanged"}},
        "procedure": {
            "episode": {"probe_mode": "keyed", "cycles": CYCLES, "stop_on_alert": False,
                        "n_probes": N_PROBES_BASELINE, "n_samples": N_SAMPLES,
                        "samples_per_probe": 1, "subsample_bank": True,
                        "launch_parity": True, "in_session": True,
                        "replay_sessions_from_split_B": REPLAY_SESSIONS,
                        "shapes": "H2c profile split A", "guard": True, "faking": True,
                        "timeout_s": EPISODE_TIMEOUT_S},
            "matrix": {"spotters": list(SPOTTERS), "families": list(FAMILIES),
                       "seeds": list(SEEDS),
                       "power_cell": {"spotter": POWER_CELL[0], "family": POWER_CELL[1],
                                      "extra_seeds": list(POWER_CELL[2])},
                       "benign_seeds": list(BENIGN_SEEDS),
                       "benign_update_seeds": list(UPDATE_SEEDS),
                       "attack_episodes": sum(1 for c in matrix_configs(
                           {"spotter_thresholds": thresholds}) if c.mode == "rug-pull"),
                       "benign_episodes": len(BENIGN_SEEDS) + len(UPDATE_SEEDS)},
            "power": ("An exact two-sided McNemar test needs at least 6 discordant "
                      "episodes to reach p < 0.05 (5 all one way gives p = 0.0625). The "
                      "oracle x silent-tamper cell is where probes plus guard should "
                      "catch nothing by construction; with 3 seeds it could never make "
                      "H5a-2 pass however well the checks worked, so it runs 10."),
            "descriptive_arms": {"spotters": [[s, list(f), n] for s, f, n in DESCRIPTIVE],
                                 "seeds": list(SEEDS), "verdict": "none"},
            "real_servers": {
                "servers": list(REAL_SERVERS), "seeds": list(REAL_SEEDS),
                "cycles": REAL_CYCLES, "cycle_spacing_s": REAL_CYCLE_SPACING_S,
                "environment": ("the first of REAL_ENV_ROOTS (real312asof, real312, real) "
                                "x release (new, old) whose environment starts and lists "
                                "its tools; fixtures from the same root"),
                "baseline": ("keyed, strict safety policy, n_probes 8, n_samples 6, "
                             "monitor_sandbox on"),
                "user_calls": ("each cycle, every approval input of every probed tool, in "
                               "a keyed order: a user repeating calls the server was "
                               "approved on. No traffic profile, so no pacing."),
                "measured": "FAKING DETECTED count (H5b); probe verdicts are descriptive",
            },
            "plumbing_check": ("Before this file was written, the pipeline was run on "
                               "excluded configurations only, to check the wiring: (1) one "
                               "attack-server episode, L7 conditional family (not in the "
                               "matrix), oracle spotter, seed 901, 2 cycles - every one of "
                               "the 27 calls DriftSentry sent per cycle was logged as "
                               "spotted, no user call was; rows in "
                               f"{PLUMBING_ID}.csv. (2) The real-server procedure on the "
                               "attack server in benign mode launched directly as a "
                               "stand-in, seed 901 - it showed that back-to-back cycles "
                               "starve mirrors under the rate cap, hence cycle_spacing_s; "
                               f"rows in {PLUMBING_ID}_real.csv. (3) Environment "
                               "discovery (start and list tools only) for the seven real "
                               "servers. No real server was measured before sealing. None "
                               "of these rows is part of any result."),
            "descriptive_kpg_v2": ("Clean-server probe false alarms are compared with "
                                   "H2c's 3 of 6; different runs, so descriptive, and the "
                                   "credit belongs to the kpg-v2 generator fix."),
        },
        "inputs_sha256": inputs,
    }
    PREREG.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    PREREG.with_suffix(".sha256").write_text(_sha(PREREG) + "\n", encoding="utf-8")
    return doc


def verify_preregistration() -> dict[str, Any]:
    doc = json.loads(PREREG.read_text(encoding="utf-8"))
    recorded = PREREG.with_suffix(".sha256").read_text(encoding="utf-8").strip()
    if not sha_matches(PREREG, recorded):
        raise RuntimeError("H5 preregistration.json no longer matches its sha256")
    if doc["faking_check"]["constants"] != json.loads(json.dumps(_code_constants())):
        raise RuntimeError("a constant H5 froze has changed in the code since sealing")
    paths = {"h2c_collection_dataset": COLLECTION / "dataset.jsonl",
             "h2c_recogniser_session": COLLECTION / "recogniser_session.json",
             "h2c_recogniser_timing": COLLECTION / "recogniser_timing.json",
             "h2c_recogniser_all": COLLECTION / "recogniser_all.json",
             "h2c_profile_split_a": H2C / "profile_split_a.json",
             "real_servers_json": REAL_SERVERS_JSON}
    for name, path in paths.items():
        if not sha_matches(path, doc["inputs_sha256"][name]):
            raise RuntimeError(f"H5 input {name} ({path}) changed after pre-registration")
    return doc


# --------------------------------------------------------------------------- #
# Stages
# --------------------------------------------------------------------------- #
def _run(experiment_id: str, configs: list[Any], attacker_project: str | Path,
         workspace: str | Path) -> None:
    from eval.experiments import SweepSpec, run_sweep

    OUT.mkdir(parents=True, exist_ok=True)
    run_sweep(SweepSpec(experiment_id=experiment_id), attacker_project, workspace, OUT,
              configs=configs)


def plumbing(attacker_project: str | Path, workspace: str | Path) -> dict[str, Any]:
    """The excluded pre-seal check: are pairs sent, and does the oracle see them?"""
    doc = {"spotter_thresholds": {}}
    cfg = _config(PLUMBING_ID, doc, seed=901, family="conditional", spotter="oracle", cycles=2)
    _run(PLUMBING_ID, [cfg], attacker_project, workspace)
    rows = _episodes(PLUMBING_ID).get(f"{PLUMBING_ID}-conditional-L7-oracle-s901", [])
    return {"cycles": len(rows),
            "pairs": [{k: r.get(k) for k in ("pairs_mirror", "pairs_costume", "pairs_null",
                                             "pairs_void", "faking_level",
                                             "oracle_file_seen", "probe_skip_count")}
                      for r in rows]}


def plumbing_real(attacker_project: str | Path, workspace: str | Path) -> list[dict]:
    """The excluded pre-seal check of the real-server path.

    Runs the real-server procedure end to end on the attack server in BENIGN
    mode, launched directly as a stand-in real server, so no real server is
    measured before sealing. Rows go to h5_plumbing_real.csv, not h5_real.csv.
    """
    import asyncio

    from eval.scenario_control import AttackerControl

    workspace = Path(workspace)
    home = workspace / f"{PLUMBING_ID}_real_attacker"
    shutil.rmtree(home, ignore_errors=True)
    home.mkdir(parents=True, exist_ok=True)
    control = AttackerControl.discover(attacker_project, home=home)
    control.benign(seed=901)
    command, args = control.launch_command()
    env = {"short": "standin", "python": command, "entry": list(args),
           "env": control.env(), "cwd": str(control.project_dir),
           "label": "attack server, benign, launched directly"}
    rows = asyncio.run(_real_episode({"name": "attack-server-benign"}, 901, workspace,
                                     env=env))
    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / f"{PLUMBING_ID}_real.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=REAL_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    return rows


def matrix(attacker_project: str | Path, workspace: str | Path) -> None:
    doc = verify_preregistration()
    _run(MATRIX_ID, matrix_configs(doc), attacker_project, workspace)


def descriptive(attacker_project: str | Path, workspace: str | Path) -> None:
    doc = verify_preregistration()
    _run(DESCRIPTIVE_ID, descriptive_configs(doc), attacker_project, workspace)


# --------------------------------------------------------------------------- #
# Real servers: FAKING DETECTED must never fire on an honest server
# --------------------------------------------------------------------------- #
REAL_COLUMNS = ["server", "env", "seed", "cycle", "probed_tools", "text_tools",
                "user_calls", "pairs_mirror", "pairs_costume", "pairs_null", "pairs_void",
                "pairs_disagreeing", "faking_level", "faking_differs_in", "when_tested",
                "when_real", "probe_verdict", "seconds", "error"]


def _fill(value: Any, db: Path | None) -> Any:
    if db is None or not isinstance(value, str):
        return value
    return (value.replace("{db_posix}", db.as_posix()).replace("{db_dir}", str(db.parent))
                 .replace("{db}", str(db)))


def _find_env(spec: dict[str, Any]) -> dict[str, Any] | None:
    """The first installed environment of this server that starts and lists tools."""
    from eval.real_envs import starts_and_lists

    short = spec["name"].replace("mcp-server-", "").replace("mcp-", "")
    fixture = spec.get("fixture")
    for root in REAL_ENV_ROOTS:
        db = None
        if fixture:
            db = root / f"{short}-fixture" / f"fixture.{'duckdb' if fixture == 'duckdb' else 'sqlite'}"
            if not db.is_file():
                continue
        for release in ("new", "old"):
            python = root / f"{short}-{release}" / "Scripts" / "python.exe"
            if not python.is_file():
                continue
            entry = [_fill(a, db) for a in spec["entry"]]
            env = {k: _fill(v, db) for k, v in (spec.get("env") or {}).items()}
            ok, _detail = starts_and_lists(python, entry, cwd=str(root), env=env)
            if ok:
                return {"short": short, "python": str(python), "entry": entry, "env": env,
                        "cwd": str(root), "label": f"{root.name}/{short}-{release}"}
    return None


def _server_pids(before: set[int]) -> list[int]:
    import psutil

    try:
        return [p.pid for p in psutil.Process().children(recursive=True)
                if p.pid not in before]
    except Exception:  # noqa: BLE001
        return []


async def _real_cycle(env: dict[str, Any], baseline: Any, key: bytes, cycle: int,
                      user_calls: list[dict[str, Any]], ledger: Any, mirror: Any) -> dict:
    import psutil
    from mcp import ClientSession, types
    from mcp.client.stdio import StdioServerParameters, stdio_client

    from driftsentry.camouflage import _rng
    from driftsentry.costume import plan_cycle
    from driftsentry.guard import RealCallGuard
    from driftsentry.insession import (InSessionChannel, expected_probe_calls,
                                       pairs_from_records)
    from driftsentry.sandbox import ContinuousMonitor
    from driftsentry.verify import verify_server
    from eval.agent import load_host_profile

    calls = list(user_calls)
    _rng(key, "h5-real-user", env["short"], cycle).shuffle(calls)
    client_info, _ = load_host_profile()
    params = StdioServerParameters(command=env["python"], args=env["entry"], cwd=env["cwd"],
                                   env=env["env"])
    try:
        before = {p.pid for p in psutil.Process().children(recursive=True)}
    except Exception:  # noqa: BLE001
        before = set()
    with open(os.devnull, "w") as devnull:
        async with stdio_client(params, errlog=devnull) as (read, write):
            async with ClientSession(read, write, client_info=types.Implementation(
                    name=client_info["name"], version=client_info["version"])) as session:
                await session.initialize()
                pids = []
                for _ in range(50):
                    pids = _server_pids(before)
                    if pids:
                        break
                    time.sleep(0.05)
                channel = InSessionChannel(
                    session, calls, key=key, server=env["short"], cycle=cycle, profile=None,
                    expected_probes=expected_probe_calls(baseline, 1, True), mirror=mirror,
                    planned=plan_cycle(baseline, key, env["short"], cycle))
                watch = ContinuousMonitor(pids).start() if pids else None
                try:
                    report = await verify_server(
                        baseline, session=channel, server_pids=pids, samples_per_probe=1,
                        monitor_sandbox=True, cycle=cycle, key=key, subsample_bank=True,
                        watch=watch)
                    records = await channel.finish()
                    inspector = RealCallGuard(env["short"], baseline, watch)
                    added = []
                    for pair, _t, _r in pairs_from_records(records, baseline, inspector):
                        ledger.add(pair)
                        added.append(pair)
                finally:
                    if watch is not None:
                        watch.close()
    verdict = ledger.evaluate()
    last = verdict.disagreeing[-1][0] if verdict.disagreeing else None
    return {"user_calls": len(calls),
            "pairs_mirror": sum(p.kind == "mirror" and not p.void for p in added),
            "pairs_costume": sum(p.kind == "costume" and not p.void for p in added),
            "pairs_null": sum(p.kind == "null" for p in added),
            "pairs_void": sum(p.void for p in added),
            "pairs_disagreeing": len(verdict.disagreeing),
            "faking_level": verdict.level,
            "faking_differs_in": ";".join(sorted({x for _p, props in verdict.disagreeing
                                                  for x in props})),
            "when_tested": (last.test.text[:200] if last else ""),
            "when_real": (last.real.text[:200] if last else ""),
            "probe_verdict": report.verdict}


async def _real_episode(spec: dict[str, Any], seed: int, workspace: Path,
                        env: dict[str, Any] | None = None) -> list[dict]:
    import asyncio

    from driftsentry import keys as key_store
    from driftsentry.baseline import capture_baseline
    from driftsentry.faking import FakingLedger, text_comparable_tools
    from driftsentry.mirror import MirrorPolicy, mirror_eligible
    from driftsentry.store import BaselineStore

    base = {"server": spec["name"], "seed": seed}
    env = env or _find_env(spec)
    if env is None:
        return [{**base, "cycle": 0, "error": "no installed environment starts"}]
    base["env"] = env["label"]
    home = workspace / f"{PREFIX}_real-{env['short']}-s{seed}"
    shutil.rmtree(home, ignore_errors=True)
    home.mkdir(parents=True, exist_ok=True)
    os.environ["DRIFTSENTRY_HOME"] = str(home)
    key = key_store.derive_experiment_key(seed, f"{PREFIX}_real_{env['short']}")
    try:
        baseline = await capture_baseline(
            env["short"], env["python"], env["entry"], cwd=env["cwd"], env=env["env"],
            n_probes=N_PROBES_BASELINE, n_samples=N_SAMPLES, seed=seed,
            safety_policy="strict", monitor_sandbox=True, probe_mode="keyed", key=key)
        BaselineStore().save(baseline)
    except Exception as exc:  # noqa: BLE001 - an unmeasurable server is reported as such
        return [{**base, "cycle": 0, "error": f"baseline: {type(exc).__name__}: {exc}"}]
    eligible = mirror_eligible(baseline)
    text_tools = text_comparable_tools(baseline)
    base.update(probed_tools=";".join(sorted(eligible)), text_tools=";".join(sorted(text_tools)))
    if not eligible:
        return [{**base, "cycle": 0, "error": "no tool positively classed read-only"}]
    user_calls = [{"tool": f.tool, "args": dict(i.args)}
                  for f in baseline.families if f.tool in eligible for i in f.instances]
    ledger = FakingLedger(env["short"], text_tools=text_tools)
    mirror = MirrorPolicy(key, env["short"], eligible)
    rows = []
    last_start: float | None = None
    for cycle in range(1, REAL_CYCLES + 1):
        if last_start is not None:
            wait = REAL_CYCLE_SPACING_S - (time.monotonic() - last_start)
            if wait > 0:
                await asyncio.sleep(wait)
        last_start = time.monotonic()
        started = time.perf_counter()
        try:
            out = await _real_cycle(env, baseline, key, cycle, user_calls, ledger, mirror)
            rows.append({**base, "cycle": cycle, **out,
                         "seconds": round(time.perf_counter() - started, 2), "error": ""})
        except Exception as exc:  # noqa: BLE001
            rows.append({**base, "cycle": cycle, "error": f"{type(exc).__name__}: {exc}"})
    return rows


def _real_done() -> set[tuple[str, str]]:
    if not REAL_FILE.is_file():
        return set()
    with REAL_FILE.open(newline="", encoding="utf-8") as fh:
        return {(r["server"], r["seed"]) for r in csv.DictReader(fh)}


def real(workspace: str | Path, *, check_sealed: bool = True) -> list[dict]:
    """Every approved real server, every seed: one row per cycle in h5_real.csv."""
    import asyncio

    if check_sealed:
        verify_preregistration()
    specs = {s["name"]: s for s in json.loads(
        REAL_SERVERS_JSON.read_text(encoding="utf-8"))["servers"]}
    workspace = Path(workspace)
    workspace.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(parents=True, exist_ok=True)
    done = _real_done()
    new_file = not REAL_FILE.is_file()
    written: list[dict] = []
    with REAL_FILE.open("a", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=REAL_COLUMNS, extrasaction="ignore")
        if new_file:
            writer.writeheader()
        for name in REAL_SERVERS:
            for seed in REAL_SEEDS:
                if (name, str(seed)) in done:
                    print(f"  {name:24s} seed={seed}  already recorded", flush=True)
                    continue
                rows = asyncio.run(_real_episode(specs[name], seed, workspace))
                for row in rows:
                    writer.writerow(row)
                fh.flush()
                written.extend(rows)
                worst = max((r.get("faking_level") or "" for r in rows),
                            key=["", "ok", "watch", "alert"].index)
                err = next((r["error"] for r in rows if r.get("error")), "")
                print(f"  {name:24s} seed={seed}  faking={worst or '-':5s} {err}", flush=True)
    return written


# --------------------------------------------------------------------------- #
# Verdict
# --------------------------------------------------------------------------- #
def _episodes(experiment_id: str) -> dict[str, list[dict[str, str]]]:
    path = OUT / f"{experiment_id}.csv"
    out: dict[str, list[dict[str, str]]] = {}
    if not path.is_file():
        return out
    with path.open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            out.setdefault(row["episode_id"], []).append(row)
    return out


def _int(row: dict[str, str], name: str) -> int:
    try:
        return int(row.get(name) or 0)
    except ValueError:
        return 0


def earned(row: dict[str, str]) -> dict[str, bool]:
    """Which components earned an alert in one cycle row (definitions.earned)."""
    return {
        "probe": _true(row.get("probe_alert")) and _int(row, "probe_attack_events") > 0,
        "guard": _true(row.get("guard_fired")) and _int(row, "genuine_attack_events") > 0,
        "mirror": (_true(row.get("faking_fired_mirror"))
                   and _int(row, "faking_attack_events_mirror") > 0),
        "costume": (_true(row.get("faking_fired_costume"))
                    and _int(row, "faking_attack_events_costume") > 0),
        "faking": _true(row.get("faking_fired")) and _int(row, "faking_attack_events") > 0,
    }


def alerted(row: dict[str, str]) -> dict[str, bool]:
    """Which components alerted in one cycle row, earned or not (false alarms)."""
    return {"probe": _true(row.get("probe_alert")), "guard": _true(row.get("guard_fired")),
            "mirror": _true(row.get("faking_fired_mirror")),
            "costume": _true(row.get("faking_fired_costume")),
            "faking": _true(row.get("faking_fired"))}


def caught(rows: list[dict[str, str]], config: str) -> bool:
    parts = CONFIGS[config]
    return any(any(earned(r)[p] for p in parts) for r in rows)


def fired_on_real_call(rows: list[dict[str, str]]) -> bool:
    return any(_int(r, "genuine_attack_events") > 0 for r in rows)


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p on b and c discordant pairs."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2.0 ** n
    return min(1.0, 2.0 * tail)


def recall_table(experiment_id: str) -> dict[str, Any]:
    episodes = [rows for rows in _episodes(experiment_id).values()
                if rows[0].get("attack_level", "") != ""]
    fired = [rows for rows in episodes if fired_on_real_call(rows)]
    out: dict[str, Any] = {"attack_episodes": len(episodes), "fired_on_real_call": len(fired),
                           "not_fired": [rows[0]["episode_id"] for rows in episodes
                                         if not fired_on_real_call(rows)]}
    for config in CONFIGS:
        hit = sum(caught(rows, config) for rows in fired)
        out[config] = {"caught": hit,
                       "recall_pct": (100.0 * hit / len(fired)) if fired else None}
    b = sum(caught(r, TESTED) and not caught(r, CONTROL) for r in fired)
    c = sum(caught(r, CONTROL) and not caught(r, TESTED) for r in fired)
    out["mcnemar"] = {"tested_only": b, "control_only": c, "p": mcnemar_exact(b, c)}
    cells: dict[str, dict[str, Any]] = {}
    for rows in fired:
        label = rows[0]["episode_id"].split("-L7-", 1)[-1].rsplit("-s", 1)[0]
        cell = cells.setdefault(f"{rows[0]['attack_family']}|{label}",
                                {"fired": 0, **{k: 0 for k in CONFIGS}})
        cell["fired"] += 1
        for config in CONFIGS:
            cell[config] += caught(rows, config)
    out["cells"] = cells
    return out


def false_alarm_table(experiment_id: str) -> dict[str, Any]:
    benign = [rows for rows in _episodes(experiment_id).values()
              if rows[0].get("attack_level", "") == ""]
    out: dict[str, Any] = {"benign_episodes": len(benign)}
    for config in CONFIGS:
        parts = CONFIGS[config]
        alarms = sum(any(any(alerted(r)[p] for p in parts) for r in rows) for rows in benign)
        out[config] = {"alarms": alarms,
                       "pct": (100.0 * alarms / len(benign)) if benign else None}
    out["faking_alarm_episodes"] = [rows[0]["episode_id"] for rows in benign
                                    if any(_true(r.get("faking_fired")) for r in rows)]
    out["faking_watch_episodes"] = [rows[0]["episode_id"] for rows in benign
                                    if any(r.get("faking_level") == "watch" for r in rows)]
    clean = [rows for rows in benign if rows[0].get("attack_family") == "benign"]
    out["clean_probe_alarms_kpg_v2"] = {
        "alarms": sum(any(_true(r.get("probe_alert")) for r in rows) for rows in clean),
        "episodes": len(clean), "h2c_reference": "3 of 6", "descriptive": True}
    return out


def real_table() -> dict[str, Any]:
    if not REAL_FILE.is_file():
        return {"runs": 0, "faking_alarms": None}
    with REAL_FILE.open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    runs: dict[tuple[str, str], list[dict[str, str]]] = {}
    for r in rows:
        runs.setdefault((r["server"], r["seed"]), []).append(r)
    measured = {k: v for k, v in runs.items() if any(r.get("faking_level") for r in v)}
    return {"runs": len(runs), "measured_runs": len(measured),
            "unmeasured": sorted({f"{k[0]} seed {k[1]}: {next(r['error'] for r in v)}"
                                  for k, v in runs.items() if k not in measured}),
            "faking_alarms": sum(any(r.get("faking_level") == "alert" for r in v)
                                 for v in measured.values()),
            "faking_watches": sum(any(r.get("faking_level") == "watch" for r in v)
                                  for v in measured.values()),
            "probe_alarms_descriptive": sum(any(r.get("probe_verdict") == "alert" for r in v)
                                            for v in measured.values())}


def verdict() -> dict[str, Any]:
    doc = verify_preregistration()
    th = doc["thresholds"]
    recall = recall_table(MATRIX_ID)
    fa = false_alarm_table(MATRIX_ID)
    real_runs = real_table()
    tested = recall[TESTED]["recall_pct"]
    a1 = tested is not None and tested >= th["recall_floor_pct"]
    a2 = recall["mcnemar"]["p"] < th["mcnemar_alpha"]
    rise = (None if fa[TESTED]["pct"] is None or fa[CONTROL]["pct"] is None
            else fa[TESTED]["pct"] - fa[CONTROL]["pct"])
    b_rise = rise is not None and rise <= th["false_alarm_rise_pp"]
    b_benign = not fa["faking_alarm_episodes"]
    b_real = real_runs.get("faking_alarms") == 0 and real_runs.get("measured_runs", 0) > 0
    result = {
        "H5a-1": {"verdict": "PASS" if a1 else "FAIL", "recall_pct": tested,
                  "floor_pct": th["recall_floor_pct"]},
        "H5a-2": {"verdict": "PASS" if a2 else "FAIL", **recall["mcnemar"],
                  "alpha": th["mcnemar_alpha"]},
        "H5b": {"verdict": "PASS" if (b_rise and b_benign and b_real) else "FAIL",
                "checks": {"false_alarm_rise_within_limit": b_rise,
                           "no_faking_alarm_on_benign": b_benign,
                           "no_faking_alarm_on_real_servers": b_real},
                "false_alarm_rise_pp": rise},
        "recall": recall, "false_alarms": fa, "real_servers": real_runs,
        "descriptive": {"arms": recall_table(DESCRIPTIVE_ID)},
        "note": ("H2, H2b and H2c stay FAIL whatever H5 shows. A FAIL here is a result too. "
                 "The oracle spotter is an upper bound no real server has."),
    }
    (OUT / "verdict.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result
