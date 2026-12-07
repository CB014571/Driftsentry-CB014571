"""F3, probe variety: the timing styles DriftSentry's own calls are sent in.

Why this exists
    RQ1 found timing a strong tell (AUC 0.951 for the timing family), and a
    detector that always paces its calls one way gives a server one pattern
    to learn. In the live proxy each injected call - probe or pair member -
    now draws its timing style under a keyed RNG, so the server cannot
    predict it:

        paced      a gap drawn from the user's own gaps (traffic profile),
                   as H2b and H2c sent every probe
        burst      a short pause, BURST_GAP_S, after the previous call,
                   as an assistant does when it chains calls
        piggyback  sent just after an answer goes back to the user's client,
                   PIGGYBACK_GAP_S later, so it rides on the user's activity

    The styles are mixed with weights from the stealth meter (stealth.py):
    proportional to exp(-4 * (AUC - 0.5)) for each style's measured AUC, with
    a floor of STYLE_FLOOR per style so variety never collapses onto one
    style. With no meter reading yet, every style weighs the same.

What this does NOT change
    The probes behavioural_drift scores, and their ARGUMENTS, are exactly as
    before; only when they are sent moves. And this is the product path: the
    H5 experiment's channel (insession.InSessionChannel) is untouched, so the
    sealed results do not depend on this module.

Not built
    The design (docs/DESIGN_FAKING_DETECTION.md, F3) also lists metamorphic
    input variants verified at approval. They are not built; metamorphic.py
    stays experimental.
"""
from __future__ import annotations

import math
from typing import Any

TIMING_STYLES = ("paced", "burst", "piggyback")
STYLE_FLOOR = 0.10
BURST_GAP_S = (0.2, 1.0)
PIGGYBACK_GAP_S = (0.2, 1.5)


def style_weights(aucs: dict[str, float] | None = None, *,
                  floor: float = STYLE_FLOOR) -> dict[str, float]:
    """Mixing weights per timing style from the meter's AUCs.

    exp(-4 * (AUC - 0.5)), normalised, then every style below ``floor`` is
    raised to it and the rest share what is left in proportion. A style the
    meter has no reading for counts as AUC 0.5 (no evidence either way).
    """
    aucs = aucs or {}
    raw = {s: math.exp(-4.0 * (float(aucs.get(s, 0.5)) - 0.5)) for s in TIMING_STYLES}
    total = sum(raw.values())
    weights = {s: v / total for s, v in raw.items()}
    pinned: set[str] = set()
    while True:
        low = {s for s in TIMING_STYLES if s not in pinned and weights[s] < floor}
        if not low:
            break
        pinned |= low
        free = [s for s in TIMING_STYLES if s not in pinned]
        left = 1.0 - floor * len(pinned)
        mass = sum(raw[s] for s in free) or 1.0
        weights = {s: (floor if s in pinned else left * raw[s] / mass) for s in TIMING_STYLES}
    return weights


def choose_style(key: bytes, server: str, cycle: int, index: int,
                 weights: dict[str, float] | None) -> str:
    """The keyed timing style of one injected call. None weights: always paced."""
    if not weights:
        return "paced"
    from driftsentry.camouflage import _rng

    u = _rng(key, "timing-style", server, cycle, index).random()
    acc = 0.0
    for style in TIMING_STYLES:
        acc += float(weights.get(style, 0.0))
        if u < acc:
            return style
    return TIMING_STYLES[-1]


def short_gap(key: bytes, server: str, cycle: int, index: int, style: str) -> float:
    """The keyed pause of a burst or piggybacked call, in seconds."""
    from driftsentry.camouflage import _rng

    lo, hi = BURST_GAP_S if style == "burst" else PIGGYBACK_GAP_S
    return lo + (hi - lo) * _rng(key, "timing-gap", server, cycle, index).random()


def describe(weights: dict[str, float] | None) -> dict[str, Any]:
    """For the dashboard: the current mix, as percentages."""
    weights = weights or {"paced": 1.0}
    return {s: round(100.0 * float(weights.get(s, 0.0)), 1) for s in TIMING_STYLES}
