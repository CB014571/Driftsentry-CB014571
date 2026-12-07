"""F5, the stealth meter: DriftSentry red-teams its own calls.

Why this exists
    H1 showed a server can learn to tell DriftSentry's calls from the user's.
    DriftSentry knows which calls in its own exchange log were its own (the
    proxy labels every injected call, proxy._log_injected), so it can run the
    attacker's experiment on itself: train a recogniser on what a server can
    observe, and measure how well it separates DriftSentry's calls from the
    user's. That number is shown on the dashboard as a meter, and it steers
    the timing-style mix (variety.py) towards the styles the recogniser finds
    hardest.

What a server can observe, per call (FAMILIES)
    timing     log seconds since the previous call; log seconds since the
               session started
    position   log index of the call in the session; whether it is the first
    arguments  number of arguments, log length of their text, and the share
               of digits, capitals, spaces and punctuation in it
    repeat     whether the same tool and arguments came earlier in the
               session, and how long ago (a mirror repeats a real call)
    tool       which tool was called

    Client identity, process and session counters are not features: in the
    live session they are the user's own, the same for every call.

How it is measured
    L2-regularised logistic regression (numpy only, no new dependency),
    cross-validated with folds grouped by SESSION, so a session is never in
    both training and test data. The out-of-fold scores give one AUC.
    Reported overall, per kind of DriftSentry call (probe, mirror, costume,
    null), per timing style (paced, burst, piggyback) and per feature family.

    AUC 0.5 means the recogniser does no better than a coin; 1.0 that it
    separates the two perfectly. Meter: green below 0.6, amber 0.6 to 0.8,
    red from 0.8.

What it is not
    A logistic regression is one recogniser, not the strongest possible one,
    so a low reading is a lower bound on what a determined server could do.
    And a recognised call is not a missed attack: a server that spots tests
    and attacks real calls is what the faking check (H5) exists to catch.
"""
from __future__ import annotations

import json
import math
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import numpy as np

FAMILIES = ("timing", "position", "arguments", "repeat", "tool")
GREEN_BELOW = 0.6
RED_FROM = 0.8
MIN_CALLS_PER_CLASS = 5
MIN_SESSIONS = 2
MAX_CALLS = 5000
FOLDS = 5
L2 = 1.0
#: The proxy re-measures every this many verification cycles.
MEASURE_EVERY_CYCLES = 5


@dataclass
class Call:
    session: str
    t: float                       # seconds (epoch)
    tool: str
    args: dict[str, Any]
    injected: bool
    purpose: str = ""              # probe | mirror | costume | null (injected only)
    style: str = ""                # paced | burst | piggyback (injected only)


@dataclass
class Reading:
    calls_genuine: int = 0
    calls_injected: int = 0
    sessions: int = 0
    overall: float | None = None
    by_purpose: dict[str, float | None] = field(default_factory=dict)
    by_timing_style: dict[str, float | None] = field(default_factory=dict)
    by_family: dict[str, float | None] = field(default_factory=dict)
    note: str = ""

    @property
    def colour(self) -> str:
        return colour(self.overall)

    def to_dict(self) -> dict[str, Any]:
        from driftsentry.variety import describe, style_weights

        aucs = {k: v for k, v in self.by_timing_style.items() if v is not None}
        return {"calls": {"genuine": self.calls_genuine, "injected": self.calls_injected},
                "sessions": self.sessions, "overall": self.overall, "colour": self.colour,
                "by_purpose": self.by_purpose, "by_timing_style": self.by_timing_style,
                "by_family": self.by_family, "note": self.note,
                "style_mix_percent": describe(style_weights(aucs))}


def colour(auc: float | None) -> str:
    if auc is None:
        return "grey"
    return "green" if auc < GREEN_BELOW else "amber" if auc < RED_FROM else "red"


# --------------------------------------------------------------------------- #
# Reading the exchange log
# --------------------------------------------------------------------------- #
def _stamp(text: str) -> float | None:
    try:
        return datetime.fromisoformat(text).timestamp()
    except (TypeError, ValueError):
        return None


def calls_from_log(path: Path, *, limit: int = MAX_CALLS) -> tuple[list[Call], dict[str, float]]:
    """Every tools/call request in a proxy log, labelled, and each session's start."""
    calls: list[Call] = []
    starts: dict[str, float] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return [], {}
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        t = _stamp(rec.get("ts", ""))
        session = str(rec.get("session", ""))
        if t is None or not session:
            continue
        starts[session] = min(starts.get(session, t), t)
        if rec.get("kind") != "request" or rec.get("method") != "tools/call" or rec.get("blocked"):
            continue
        if rec.get("dir") == "c2s":
            calls.append(Call(session, t, str(rec.get("tool")), dict(rec.get("args") or {}), False))
        elif rec.get("dir") == "probe":
            calls.append(Call(session, t, str(rec.get("tool")), dict(rec.get("args") or {}), True,
                              str(rec.get("purpose") or "probe"), str(rec.get("style") or "paced")))
    return calls[-limit:], starts


# --------------------------------------------------------------------------- #
# Features a server can observe
# --------------------------------------------------------------------------- #
def _arg_text(args: dict[str, Any]) -> str:
    return " ".join(str(v) for _, v in sorted(args.items()))


def _share(text: str, pred) -> float:
    return sum(1 for c in text if pred(c)) / len(text) if text else 0.0


def features(calls: list[Call], starts: dict[str, float]) -> tuple[np.ndarray, dict[str, list[int]]]:
    """One row per call; the column indices of each family."""
    tools = sorted({c.tool for c in calls})
    by_session: dict[str, list[int]] = defaultdict(list)
    for i, c in enumerate(calls):
        by_session[c.session].append(i)
    rows: list[list[float] | None] = [None] * len(calls)
    for session, idx in by_session.items():
        idx.sort(key=lambda i: calls[i].t)
        seen: dict[str, float] = {}
        prev = None
        for n, i in enumerate(idx):
            c = calls[i]
            text = _arg_text(c.args)
            key = c.tool + "\t" + json.dumps(c.args, sort_keys=True, default=str)
            gap = c.t - prev if prev is not None else c.t - starts.get(session, c.t)
            again = key in seen
            rows[i] = [
                math.log1p(max(gap, 0.0)), math.log1p(max(c.t - starts.get(session, c.t), 0.0)),
                math.log1p(n), 1.0 if n == 0 else 0.0,
                float(len(c.args)), math.log1p(len(text)), _share(text, str.isdigit),
                _share(text, str.isupper), _share(text, str.isspace),
                _share(text, lambda ch: not ch.isalnum() and not ch.isspace()),
                1.0 if again else 0.0, math.log1p(c.t - seen[key]) if again else 0.0,
                *[1.0 if c.tool == t else 0.0 for t in tools],
            ]
            seen[key] = c.t
            prev = c.t
    cols = {"timing": [0, 1], "position": [2, 3], "arguments": [4, 5, 6, 7, 8, 9],
            "repeat": [10, 11], "tool": list(range(12, 12 + len(tools)))}
    return np.array(rows, dtype=float).reshape(len(calls), 12 + len(tools)), cols


# --------------------------------------------------------------------------- #
# The recogniser
# --------------------------------------------------------------------------- #
def _fit(X: np.ndarray, y: np.ndarray, l2: float = L2, iters: int = 60) -> np.ndarray:
    """L2 logistic regression by Newton's method (IRLS). Intercept unpenalised."""
    n, d = X.shape
    Xb = np.hstack([X, np.ones((n, 1))])
    w = np.zeros(d + 1)
    reg = l2 * np.eye(d + 1)
    reg[-1, -1] = 0.0
    for _ in range(iters):
        p = 1.0 / (1.0 + np.exp(-np.clip(Xb @ w, -30, 30)))
        grad = Xb.T @ (p - y) + reg @ w
        hess = Xb.T @ (Xb * (p * (1 - p))[:, None]) + reg + 1e-9 * np.eye(d + 1)
        step = np.linalg.solve(hess, grad)
        w -= step
        if np.max(np.abs(step)) < 1e-7:
            break
    return w


def _predict(w: np.ndarray, X: np.ndarray) -> np.ndarray:
    Xb = np.hstack([X, np.ones((X.shape[0], 1))])
    return 1.0 / (1.0 + np.exp(-np.clip(Xb @ w, -30, 30)))


def auc(scores: Iterable[float], labels: Iterable[int]) -> float | None:
    """Mann-Whitney AUC, ties counted half. None without both classes."""
    s = np.asarray(list(scores), dtype=float)
    y = np.asarray(list(labels), dtype=int)
    pos, neg = int((y == 1).sum()), int((y == 0).sum())
    if not pos or not neg:
        return None
    order = np.argsort(s, kind="mergesort")
    ranks = np.empty(len(s))
    i = 0
    while i < len(s):
        j = i
        while j + 1 < len(s) and s[order[j + 1]] == s[order[i]]:
            j += 1
        ranks[order[i:j + 1]] = (i + j) / 2.0 + 1.0
        i = j + 1
    return float((ranks[y == 1].sum() - pos * (pos + 1) / 2.0) / (pos * neg))


def _group_folds(groups: list[str], k: int) -> list[np.ndarray]:
    """Sessions dealt to k folds, largest first, each to the smallest fold."""
    sizes: dict[str, int] = defaultdict(int)
    for g in groups:
        sizes[g] += 1
    folds: list[list[str]] = [[] for _ in range(k)]
    load = [0] * k
    for g in sorted(sizes, key=lambda g: (-sizes[g], g)):
        f = load.index(min(load))
        folds[f].append(g)
        load[f] += sizes[g]
    arr = np.array(groups)
    return [np.where(np.isin(arr, fold))[0] for fold in folds if fold]


def cv_auc(X: np.ndarray, y: np.ndarray, groups: list[str]) -> float | None:
    """Out-of-fold AUC with folds grouped by session."""
    if len(set(groups)) < MIN_SESSIONS or y.sum() < 1 or (1 - y).sum() < 1:
        return None
    scores = np.full(len(y), np.nan)
    for test in _group_folds(groups, min(FOLDS, len(set(groups)))):
        train = np.setdiff1d(np.arange(len(y)), test)
        if len(set(y[train].tolist())) < 2:
            continue
        mu = X[train].mean(axis=0)
        sd = X[train].std(axis=0)
        sd[sd == 0] = 1.0
        w = _fit((X[train] - mu) / sd, y[train])
        scores[test] = _predict(w, (X[test] - mu) / sd)
    keep = ~np.isnan(scores)
    if keep.sum() < 2:
        return None
    value = auc(scores[keep], y[keep])
    return None if value is None else round(value, 3)


def measure(calls: list[Call], starts: dict[str, float]) -> Reading:
    """The meter's reading over one server's logged calls."""
    reading = Reading(calls_genuine=sum(not c.injected for c in calls),
                      calls_injected=sum(c.injected for c in calls),
                      sessions=len({c.session for c in calls}))
    if reading.calls_injected < MIN_CALLS_PER_CLASS or reading.calls_genuine < MIN_CALLS_PER_CLASS:
        reading.note = (f"not enough traffic yet: needs {MIN_CALLS_PER_CLASS} of the user's "
                        f"calls and {MIN_CALLS_PER_CLASS} of DriftSentry's")
        return reading
    if reading.sessions < MIN_SESSIONS:
        reading.note = f"needs {MIN_SESSIONS} sessions at least, to test on unseen sessions"
        return reading
    X, cols = features(calls, starts)
    y = np.array([1 if c.injected else 0 for c in calls])
    groups = [c.session for c in calls]
    reading.overall = cv_auc(X, y, groups)

    def subset(pred) -> float | None:
        idx = [i for i, c in enumerate(calls) if not c.injected or pred(c)]
        if sum(calls[i].injected for i in idx) < MIN_CALLS_PER_CLASS:
            return None
        return cv_auc(X[idx], y[idx], [groups[i] for i in idx])

    for purpose in ("probe", "mirror", "costume", "null"):
        reading.by_purpose[purpose] = subset(lambda c, p=purpose: c.purpose == p)
    for style in ("paced", "burst", "piggyback"):
        reading.by_timing_style[style] = subset(lambda c, s=style: c.style == s)
    for family in FAMILIES:
        reading.by_family[family] = cv_auc(X[:, cols[family]], y, groups) if cols[family] else None
    return reading


# --------------------------------------------------------------------------- #
# Saving, for the dashboard and the timing-style mix
# --------------------------------------------------------------------------- #
def result_path(server: str) -> Path:
    from driftsentry.paths import data_dir

    return data_dir() / "stealth" / f"{server}.json"


def measure_server(server: str) -> dict[str, Any]:
    """Measure one server from its exchange log and save the reading."""
    from driftsentry.paths import logs_dir

    calls, starts = calls_from_log(logs_dir() / f"{server}.jsonl")
    data = {"server": server, "measured_at": datetime.now(timezone.utc).isoformat(),
            **measure(calls, starts).to_dict()}
    path = result_path(server)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    tmp.replace(path)
    return data


def load(server: str) -> dict[str, Any] | None:
    try:
        return json.loads(result_path(server).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def load_aucs(server: str) -> dict[str, float] | None:
    """The last reading's AUC per timing style, for variety.style_weights."""
    data = load(server) or {}
    aucs = {k: v for k, v in (data.get("by_timing_style") or {}).items() if v is not None}
    return aucs or None
