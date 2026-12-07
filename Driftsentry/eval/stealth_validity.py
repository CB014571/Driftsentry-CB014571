"""Validity check for the F5 stealth meter (driftsentry/stealth.py).

The design (docs/DESIGN_FAKING_DETECTION.md, F5) says the meter's AUC is
compared with the evaluator's (rq3_distinguish) on the same traffic. This
does that on the H2c collection: 1,231 in-session calls, labelled genuine or
probe, whose evaluator AUCs are frozen in eval_results/followup/h2c/fit.json.

The two recognisers are not the same model. The evaluator uses all six RQ1
feature families and its own classifier; the meter uses only what a server
can see in a live session (client and environment are the user's own there,
so they carry nothing). Agreement within the evaluator's confidence band is
what "the meter measures the same thing" means here; a meter reading well
below the evaluator's would mean it under-reports how recognisable probes are.

Descriptive only: not part of any pre-registered hypothesis.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
COLLECTION = ROOT / "eval_results" / "followup" / "h2c" / "collection" / "dataset.jsonl"
FIT = ROOT / "eval_results" / "followup" / "h2c" / "fit.json"
OUT = ROOT / "eval_results" / "product" / "stealth_meter_validity.json"

#: The meter's feature families against the evaluator's.
PAIRING = {"timing": "timing", "position": "session", "arguments": "argument"}


def calls_from_collection(path: Path = COLLECTION) -> tuple[list[Any], dict[str, float]]:
    from driftsentry.stealth import Call

    calls, starts = [], {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        group = str(row["group"])
        t = float(row["t"])
        calls.append(Call(group, t, str(row["tool"]), dict(row.get("args") or {}),
                          bool(row["label"]), "probe" if row["label"] else "", "paced"))
        start = t - float(row.get("proc_age_s") or 0.0)
        starts[group] = min(starts.get(group, start), start)
    return calls, starts


def run(out: Path = OUT) -> dict[str, Any]:
    from driftsentry.stealth import measure

    calls, starts = calls_from_collection()
    reading = measure(calls, starts)
    fit = json.loads(FIT.read_text(encoding="utf-8"))
    evaluator = fit["families"]
    rows = {"overall": {"meter": reading.overall, "evaluator": evaluator["all"]["auc"],
                        "evaluator_95ci": [evaluator["all"]["low"], evaluator["all"]["high"]]}}
    for meter_family, eval_family in PAIRING.items():
        e = evaluator[eval_family]
        rows[meter_family] = {"meter": reading.by_family.get(meter_family),
                              "evaluator_family": eval_family, "evaluator": e["auc"],
                              "evaluator_95ci": [e["low"], e["high"]]}
    for name, row in rows.items():
        lo, hi = row["evaluator_95ci"]
        row["meter_inside_evaluator_ci"] = (row["meter"] is not None and lo <= row["meter"] <= hi)
    data = {"what": "F5 stealth meter vs the evaluator (rq3_distinguish) on the H2c collection",
            "measured_at": datetime.now(timezone.utc).isoformat(),
            "calls": {"genuine": reading.calls_genuine, "probe": reading.calls_injected},
            "sessions": reading.sessions, "comparison": rows,
            "meter_extra_families": {k: reading.by_family.get(k) for k in ("repeat", "tool")}}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return data


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
