"""Command line for the evaluation harness.

    python -m eval selftest                 # validate the ground truth first
    python -m eval run --experiment 1       # the control condition
    python -m eval run --experiment 1 --quick
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ATTACKER = ROOT.parent / "mcp rug pull attack server"
DEFAULT_WORKSPACE = ROOT / ".eval_workspace"
DEFAULT_RESULTS = ROOT / "eval_results"


def _quiet() -> None:
    """Silence the detector's own logging; episode progress is the output."""
    logging.disable(logging.WARNING)


def _cmd_selftest(ns: argparse.Namespace) -> int:
    """Check the attacker's ground truth before trusting any measurement."""
    from eval.scenario_control import AttackerControl

    control = AttackerControl.discover(ns.attacker)
    print(f"attacker: {control.project_dir}")
    output = control.selftest()
    passed = output.count("[PASS]")
    failed = output.count("[FAIL]")
    print(f"  {passed} checks passed, {failed} failed")
    if failed:
        print(output)
        return 1

    from eval.ground_truth import FAMILY_EVIDENCE
    print("  ground-truth evidence mapping:")
    for family, kinds in FAMILY_EVIDENCE.items():
        print(f"    {family:<20} -> {', '.join(sorted(kinds))}")
    return 0


def _cmd_run(ns: argparse.Namespace) -> int:
    _quiet()
    from eval.experiments import SweepSpec, run_sweep, summarise

    if ns.experiment == 3:
        from eval.experiments import evasion_report, experiment_3

        if not ns.recogniser:
            print("error: --recogniser is required for experiment 3. Train one "
                  "with `eval rq3` first.", file=sys.stderr)
            return 2
        model = Path(ns.recogniser)
        if not model.is_file():
            print(f"error: no recogniser at {model}", file=sys.stderr)
            return 2
        family_name = json.loads(model.read_text(encoding="utf-8")).get("family", "all")

        extra: dict = {"seeds": tuple(range(1, ns.seeds + 1)),
                       "cycles": ns.cycles, "threshold_ratio": ns.threshold}
        if ns.quick:
            extra.update(families=("content-injection", "exfiltration"),
                         seeds=(1,), cycles=2, n_probes=2, n_samples=4,
                         benign_seeds=(101,), benign_update_seeds=())

        print(f"experiment : 3, L1 against L6")
        print(f"recogniser : {model.name}  (family {family_name})")
        print(f"replay     : {ns.replay} genuine session(s) per cycle")
        print()
        results = experiment_3(ns.attacker, ns.workspace, ns.results,
                               recogniser=str(model), family_name=family_name,
                               replay_sessions=ns.replay, **extra)
        print(summarise(results))
        print(evasion_report(results))
        return 0

    probe_mode = "keyed" if ns.experiment == 2 else "fixed"
    tag = "keyed_probes" if ns.experiment == 2 else "fixed_probes"

    if ns.quick:
        spec = SweepSpec(
            experiment_id=f"exp{ns.experiment}_{tag}_quick",
            probe_mode=probe_mode,
            families=("content-injection", "exfiltration"),
            levels=("L1", "L4"),
            seeds=(1,),
            benign_seeds=(101,),
            benign_update_seeds=(201,),
            cycles=2, n_probes=2, n_samples=4,
            threshold_ratio=ns.threshold,
        )
    else:
        spec = SweepSpec(
            experiment_id=f"exp{ns.experiment}_{tag}",
            probe_mode=probe_mode,
            seeds=tuple(range(1, ns.seeds + 1)),
            cycles=ns.cycles,
            threshold_ratio=ns.threshold,
        )

    print(f"experiment : {spec.experiment_id}")
    print(f"probe mode : {spec.probe_mode}")
    print(f"threshold  : {spec.threshold_ratio if spec.threshold_ratio else 'from calibration'}")
    print(f"results    : {ns.results}")
    print()

    results = run_sweep(spec, ns.attacker, ns.workspace, ns.results)
    print(summarise(results))
    print(f"\nrows written to {Path(ns.results) / (spec.experiment_id + '.csv')}")
    return 0


def _cmd_collect(ns: argparse.Namespace) -> int:
    """Collect the RQ3 dataset, then build and describe it."""
    _quiet()
    from eval.agent import probe_models
    from eval.collect import collect
    from eval.rq3_dataset import build, describe

    models = [m.strip() for m in ns.models.split(",") if m.strip()]
    if not models:
        print("error: --models is required, e.g. --models llama3.1:8b,qwen2.5:7b",
              file=sys.stderr)
        return 2

    # Fail before an hour of collection rather than after it.
    available = asyncio.run(probe_models())
    if not available:
        print("error: Ollama is not responding on localhost:11434. The genuine "
              "half of this dataset needs a real model choosing real tool calls.",
              file=sys.stderr)
        return 2
    # Ollama registers an untagged pull as "<name>:latest" and treats the two
    # spellings as one model, so the check has to as well. Matching the raw
    # string rejected "mistral-nemo" against a pulled "mistral-nemo:latest",
    # which is a real model being called by its real name.
    def _resolve(name: str) -> str | None:
        for candidate in (name, f"{name}:latest", name.removesuffix(":latest")):
            if candidate in available:
                return candidate
        return None

    resolved, missing = [], []
    for name in models:
        match = _resolve(name)
        (missing, resolved)[match is not None].append(match or name)
    if missing:
        print(f"error: not pulled: {', '.join(missing)}", file=sys.stderr)
        print(f"       available: {', '.join(available)}", file=sys.stderr)
        return 2
    models = resolved

    out_dir = Path(ns.out)
    print(f"models   : {', '.join(models)}")
    print(f"sessions : {ns.sessions} agent sessions, each followed by one probe cycle")
    print(f"out      : {out_dir}")
    print()

    summary = collect(ns.attacker, out_dir, Path(ns.workspace) / "rq3",
                      ns.sessions, models,
                      n_probes=ns.n_probes, n_samples=ns.n_samples)
    print()
    print(f"windows      : {summary['genuine_windows']} genuine, "
          f"{summary['probe_windows']} probe")
    print(f"feature rows : {summary['feature_rows']}")
    if summary["errors"]:
        print(f"errors       : {len(summary['errors'])}")
        for line in summary["errors"][:5]:
            print(f"  {line}")

    print()
    built = build(out_dir)
    print(f"dataset      : {built['rows']} labelled rows "
          f"({built['genuine_rows']} genuine, {built['probe_rows']} probe) "
          f"across {built['groups']} sessions")
    print(f"dropped      : {built['unlabelled_dropped']} between sessions, "
          f"{built['pre_baseline_dropped']} from baselining")
    shape = describe(out_dir / "dataset.jsonl")
    print(f"calls/session: {shape['min_calls_per_group']}-{shape['max_calls_per_group']}")
    print(f"tools seen   : {', '.join(shape['tools'])}")
    print(f"clients seen : {', '.join(shape['clients'])}")
    return 0


def _cmd_rq3(ns: argparse.Namespace) -> int:
    """Which feature family lets a server recognise a probe?"""
    _quiet()
    from eval.rq3_distinguish import analyse, report

    data = Path(ns.data)
    if not data.is_file():
        print(f"error: no dataset at {data}. Run `eval collect` first.", file=sys.stderr)
        return 2

    summary = analyse(data, ns.attacker, out_dir=ns.out or data.parent,
                      n_boot=ns.boot, seed=ns.seed)
    print(report(summary))
    print()
    print(f"  recognisers and ROC points written beside {data.parent}")
    return 0


def _cmd_validate(ns: argparse.Namespace) -> int:
    """The two validation claims never measured (eval/followup_validation.py)."""
    from eval import followup_validation as v

    workspace = Path(ns.workspace_val)
    if ns.stage == "preregister":
        print(json.dumps(v.preregister(), indent=2))
        return 0
    _quiet()
    if ns.stage == "pertool-fit":
        fitted = v.fit_per_tool_thresholds(ns.attacker, workspace)
        print(json.dumps(fitted["provenance"], indent=2))
    elif ns.stage == "pertool":
        v.per_tool_sweeps(ns.attacker, workspace)
    elif ns.stage == "never-called":
        v.never_called_sweep(ns.attacker, workspace)
    elif ns.stage == "verdict":
        print(json.dumps(v.verdict(), indent=2, default=str))
    return 0


def _cmd_h2b(ns: argparse.Namespace) -> int:
    """H2b: the follow-up to H2 - in-session verification (eval/followup.py)."""
    import asyncio

    from eval import followup

    # Its own workspace, ALWAYS. The collector deletes its workspace on start,
    # and the default one belongs to whatever sweep may be running.
    workspace = Path(ns.workspace_h2b)
    if ns.stage == "preregister":
        doc = followup.preregister()
        print(json.dumps(doc, indent=2))
        print(f"\nfrozen: {followup.PREREG}")
        return 0
    _quiet()
    if ns.stage == "collect":
        print(json.dumps(asyncio.run(followup.collect(ns.attacker, workspace)), indent=2))
    elif ns.stage == "fit":
        res = followup.fit(ns.attacker)
        print(f"best family: {res['best_family']}  AUC {res['best_auc']:.3f}")
        for name, fam in res["families"].items():
            print(f"  {name:<12} {fam.get('auc')}")
    elif ns.stage == "matrix":
        followup.matrix(ns.attacker, workspace)
    elif ns.stage == "control":
        followup.control(ns.attacker, workspace)
    elif ns.stage == "verdict":
        print(json.dumps(followup.verdict(), indent=2))
    return 0


def _cmd_h2c(ns: argparse.Namespace) -> int:
    """H2c: product v1.1 - continuous watch, skeleton values, real-call guard."""
    import asyncio

    from eval import followup_h2c as h2c

    workspace = Path(ns.workspace_h2c)
    if ns.stage == "preregister":
        doc = h2c.preregister()
        print(json.dumps(doc, indent=2))
        print(f"\nfrozen: {h2c.PREREG}")
        return 0
    _quiet()
    if ns.stage == "collect":
        print(json.dumps(asyncio.run(h2c.collect(ns.attacker, workspace)), indent=2))
    elif ns.stage == "fit":
        res = h2c.fit(ns.attacker)
        print(f"best family: {res['best_family']}  AUC {res['best_auc']:.3f}")
        for name, fam in res["families"].items():
            print(f"  {name:<12} {fam.get('auc')}")
    elif ns.stage == "matrix":
        h2c.matrix(ns.attacker, workspace)
    elif ns.stage == "control":
        h2c.control(ns.attacker, workspace)
    elif ns.stage == "verdict":
        print(json.dumps(h2c.verdict(), indent=2))
    return 0


def _cmd_h5(ns: argparse.Namespace) -> int:
    """H5: catching a server that fakes being honest (report: RQ3 / H3)."""
    from eval import followup_h5 as h5

    workspace = Path(ns.workspace_h5)
    if ns.stage == "preregister":
        doc = h5.preregister(ns.attacker)
        print(json.dumps(doc, indent=2))
        print(f"\nfrozen: {h5.PREREG}")
        return 0
    if ns.stage == "verify":
        doc = h5.verify_preregistration()
        print(f"H5 pre-registration intact (written {doc['written']}, "
              f"code {doc['code_commit'][:10]})")
        return 0
    _quiet()
    if ns.stage == "plumbing":
        print(json.dumps(h5.plumbing(ns.attacker, workspace), indent=2))
    elif ns.stage == "plumbing-real":
        print(json.dumps(h5.plumbing_real(ns.attacker, workspace), indent=2))
    elif ns.stage == "matrix":
        h5.matrix(ns.attacker, workspace)
    elif ns.stage == "descriptive":
        h5.descriptive(ns.attacker, workspace)
    elif ns.stage == "real":
        h5.real(workspace)
    elif ns.stage == "verdict":
        print(json.dumps(h5.verdict(), indent=2))
    return 0


def _cmd_t20(ns: argparse.Namespace) -> int:
    """Do the countermeasures close the channels, and at what cost?"""
    _quiet()
    from eval.t20 import report, run

    out_dir = Path(ns.out)
    names = tuple(n.strip() for n in ns.conditions.split(",") if n.strip())
    print(f"attacker   : {ns.attacker}")
    print(f"conditions : {', '.join(names)}")
    print(f"cycles     : {ns.cycles} probe cycles per condition")
    print(f"out        : {out_dir}")
    print()

    families = tuple(f.strip() for f in ns.families.split(",")) if ns.families else None
    results = run(ns.attacker, ns.workspace, out_dir,
                  conditions=names, cycles=ns.cycles,
                  seeds=tuple(range(1, ns.seeds + 1)), families=families,
                  resume=not ns.restart)
    print(report(results))
    return 0


def _cmd_tables(ns: argparse.Namespace) -> int:
    """Assemble every measured result, and name what is still missing."""
    _quiet()
    from eval.tables import build

    text = build(ns.out)
    print(text)
    if ns.out:
        print(f"written to {ns.out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="eval", description="DriftSentry evaluation harness")
    parser.add_argument("--attacker", default=str(DEFAULT_ATTACKER),
                        help="path to the adversarial server project")
    parser.add_argument("--workspace", default=str(DEFAULT_WORKSPACE),
                        help="scratch directory for per-episode isolated state")
    parser.add_argument("--results", default=str(DEFAULT_RESULTS),
                        help="where CSV/JSONL results are written")
    sub = parser.add_subparsers(dest="command", required=True)

    st = sub.add_parser("selftest", help="validate the attacker's ground truth")
    st.set_defaults(func=_cmd_selftest)

    run = sub.add_parser("run", help="run an experiment")
    run.add_argument("--experiment", type=int, required=True, choices=[1, 2, 3])
    run.add_argument("--recogniser", default=None,
                     help="experiment 3: path to an exported recogniser JSON")
    run.add_argument("--replay", type=int, default=2,
                     help="experiment 3: genuine sessions replayed per cycle")
    run.add_argument("--seeds", type=int, default=3, help="seeds per cell (default 3)")
    run.add_argument("--cycles", type=int, default=4, help="verification cycles per episode")
    run.add_argument("--threshold", type=float, default=None,
                     help="explicit drift-ratio threshold; omit to use the stored calibration")
    run.add_argument("--quick", action="store_true", help="tiny sweep, for checking the pipeline")
    run.set_defaults(func=_cmd_run)

    collect_p = sub.add_parser("collect", help="collect the RQ3 probe-vs-genuine dataset")
    collect_p.add_argument("--sessions", type=int, default=4,
                           help="agent sessions, each followed by one probe cycle")
    collect_p.add_argument("--models", required=True,
                           help="comma-separated Ollama models, e.g. llama3.1:8b,qwen2.5:7b")
    collect_p.add_argument("--out", default=str(DEFAULT_RESULTS / "rq3"),
                           help="where the dataset is written")
    collect_p.add_argument("--n-probes", type=int, default=3)
    collect_p.add_argument("--n-samples", type=int, default=6)
    collect_p.set_defaults(func=_cmd_collect)

    rq3 = sub.add_parser("rq3", help="which family distinguishes probes from genuine calls")
    rq3.add_argument("--data", default=str(DEFAULT_RESULTS / "rq3" / "dataset.jsonl"))
    rq3.add_argument("--out", default=None, help="where analysis output goes")
    rq3.add_argument("--boot", type=int, default=2000, help="bootstrap resamples")
    rq3.add_argument("--seed", type=int, default=0)
    rq3.set_defaults(func=_cmd_rq3)

    t20 = sub.add_parser("t20", help="countermeasures against a learned recogniser (RQ4)")
    t20.add_argument("--out", default=str(DEFAULT_RESULTS / "t20"))
    t20.add_argument("--conditions", default="none,host,mimic,subsample,all",
                     help="comma-separated condition names, in order")
    t20.add_argument("--cycles", type=int, default=60,
                     help="probe cycles collected per condition")
    t20.add_argument("--seeds", type=int, default=2, help="seeds per cell")
    t20.add_argument("--families", default=None,
                     help="comma-separated attack families; omit for all six")
    t20.add_argument("--restart", action="store_true",
                     help="discard measured conditions and start over")
    t20.set_defaults(func=_cmd_t20)

    tables = sub.add_parser("tables", help="assemble the result tables (T21)")
    tables.add_argument("--out", default=str(DEFAULT_RESULTS / "tables.md"),
                        help="where the Markdown is written")
    tables.set_defaults(func=_cmd_tables)

    h2b = sub.add_parser("h2b", help="follow-up to H2: in-session verification (H2b)")
    h2b.add_argument("stage", choices=("preregister", "collect", "fit", "matrix",
                                       "control", "verdict"))
    h2b.add_argument("--workspace-h2b", default=str(ROOT / ".eval_workspace_h2b"),
                     help="scratch directory for this follow-up only")
    h2b.set_defaults(func=_cmd_h2b)

    h2c = sub.add_parser("h2c", help="product v1.1: in-session verification with the real-call guard")
    h2c.add_argument("stage", choices=("preregister", "collect", "fit", "matrix",
                                       "control", "verdict"))
    h2c.add_argument("--workspace-h2c", default=str(ROOT / ".eval_workspace_h2c"),
                     help="scratch directory for H2c only; the collector deletes it")
    h2c.set_defaults(func=_cmd_h2c)

    h5 = sub.add_parser("h5", help="H5 (report RQ3): catch a server that fakes being honest")
    h5.add_argument("stage", choices=("plumbing", "plumbing-real", "preregister", "verify", "matrix",
                                      "descriptive", "real", "verdict"))
    h5.add_argument("--workspace-h5", default=str(ROOT / ".eval_workspace_h5"),
                    help="scratch directory for H5 only")
    h5.set_defaults(func=_cmd_h5)

    val = sub.add_parser("validate", help="the two validation claims never measured")
    val.add_argument("stage", choices=("preregister", "pertool-fit", "pertool",
                                       "never-called", "verdict"))
    val.add_argument("--workspace-val", default=str(ROOT / ".eval_workspace_val"),
                     help="scratch directory for the validation runs only")
    val.set_defaults(func=_cmd_validate)

    ns = parser.parse_args(argv)
    return ns.func(ns)


if __name__ == "__main__":
    raise SystemExit(main())
