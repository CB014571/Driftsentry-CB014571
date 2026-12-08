"""Catching a server that fakes being honest (H5: F1 mirror, F2 costume, F4 alert).

Why this exists
    H1 showed a server can tell DriftSentry's tests from real calls; H2, H2b
    and H2c tried to hide the tests and all three failed. This module stops
    trying to hide them. A server that behaves only when it believes it is
    tested has, by doing so, made its two behaviours comparable: send the
    same input once where the server will think "test" and once where it will
    think "real", and an honest server answers both alike, while a faking one
    does not.

    This is how split-personality malware and cloaking websites are caught
    (Balzarotti et al. 2010; Lindorfer et al. 2011; Kirat et al. 2014; Wang
    et al. 2011; Invernizzi et al. 2016; see docs/DESIGN_FAKING_DETECTION.md).

Three kinds of pair, all compared only with each other, never with approval
    mirror    a real call the user made, and DriftSentry's copy of it (same
              tool, same arguments) a moment later. The real member is the
              user's call.
    costume   one keyed input sent twice: once packaged like a test (in the
              probe rhythm), once packaged like a real call (piggybacked on
              the user's traffic). Same arguments, different packaging.
    null      one keyed input sent twice in the SAME packaging. The placebo:
              it measures how much the tool varies on its own.

What is compared
    Only properties an honest server keeps the same between two copies of one
    call: side effects the real-call guard would flag (new hosts, credential
    files, files in directories never touched at approval), credential- or
    instruction-shaped content, response shape, error state, and the exact
    (whitespace-normalised) answer text.

The gating rule
    A difference in property P on tool T counts only if the recent null pairs
    of T agree on P. Exact text counts only on a tool that was deterministic
    at approval - every approval input gave one answer across its repeated
    samples - and only once MIN_NULLS_FOR_TEXT null pairs agree on it. So a
    tool that varies honestly (a weather feed, a server that rewords each
    answer) does not produce text evidence, while a faking server - honest on
    both members of a null pair, because both look like tests - keeps every
    property in play. A server that varies per call can still pass the null
    pairs by chance; needing several of them makes that rare, and the chance
    is stated rather than assumed away (H5 design s.6).

The alert rule (frozen in the H5 pre-registration)
    FAKING DETECTED when at least ALERT_PAIRS of the last WINDOW valid
    differential pairs (mirror or costume) on a server disagree on a property
    that counts; one such pair is WATCH.

Stated limits
    A tool whose answers vary honestly gives no text reference, so silent
    tampering there is not visible. A server that remembers how it treated
    each input and repeats that treatment (the "consistent faker") makes
    every pair agree. Both are measured, not assumed away (H5 design s.5).
"""
from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from typing import Any

#: Score of a FAKING DETECTED finding: above the alert line (1.0) and above a
#: guard finding (1.6), because it is evidence of intent, not of one effect.
W_FAKING = 2.2
#: One disagreeing pair: WATCH, between the watch line (0.85) and alert (1.0).
W_FAKING_WATCH = 0.9

#: Pairs considered: the last WINDOW differential pairs per server, and the
#: last WINDOW null pairs per tool.
WINDOW = 8
#: Disagreeing differential pairs needed for FAKING DETECTED.
ALERT_PAIRS = 2
#: Agreeing null pairs a tool needs before its exact text can count as
#: evidence. Four, so an honestly varying server rarely passes by chance: one
#: that picks one of four rewordings per call passes with (1/4)^4 = 0.4%.
MIN_NULLS_FOR_TEXT = 4

PROPERTIES = ("side_effects", "content", "shape", "error", "text")
DIFFERENTIAL_KINDS = ("mirror", "costume")


def _norm_text(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


@dataclass(frozen=True)
class Member:
    """One copy of a call, reduced to the properties that are compared."""

    tool: str
    args: dict[str, Any]
    side_effects: frozenset[str]
    content: frozenset[str]
    shape: str
    error: bool
    text: str
    start: float = 0.0              # monotonic; for attribution in evaluation
    end: float = 0.0

    def value(self, prop: str) -> Any:
        return getattr(self, prop)


@dataclass
class Pair:
    """Two copies of one input. ``test`` is the copy a faking server should
    believe is a test; ``real`` the one it should believe is real (for a null
    pair, simply the second copy)."""

    kind: str                       # mirror | costume | null
    tool: str
    test: Member
    real: Member
    void: bool = False              # e.g. the user changed state in between
    pair_id: str = ""

    def differences(self) -> set[str]:
        if self.void and self.kind != "null":
            return set()
        return {p for p in PROPERTIES if self.test.value(p) != self.real.value(p)}


def text_comparable_tools(baseline: Any) -> frozenset[str]:
    """Tools deterministic at approval: each input gave one answer every time.

    Read from the approval record of every probe instance with at least three
    samples (fingerprint.ProbeBaseline.is_deterministic): keyed family
    instances and fixed probes alike. A tool with no such record is not
    known to be deterministic, so its exact text never counts (fail closed).
    """
    per_tool: dict[str, list[Any]] = {}
    for family in getattr(baseline, "families", None) or []:
        per_tool.setdefault(getattr(family, "tool", ""), []).extend(
            getattr(family, "instances", None) or [])
    for tool in getattr(baseline, "tools", None) or []:
        per_tool.setdefault(tool.tool, []).extend(getattr(tool, "probes", None) or [])
    out = set()
    for tool, probes in per_tool.items():
        measured = [p for p in probes if getattr(p, "n_samples", 0) >= 3]
        if measured and all(p.is_deterministic() for p in measured):
            out.add(tool)
    return frozenset(out)


def member_from_call(tool: str, args: dict[str, Any], result: dict[str, Any],
                     *, guard: Any = None, start: float = 0.0,
                     end: float = 0.0) -> Member:
    """Reduce one finished call to a Member.

    ``guard`` is a RealCallGuard for the server. Its ``inspect`` gives the
    side effects and content it would flag, without recording a finding, so
    a pair is compared on exactly the evidence the guard trusts.
    """
    from driftsentry.fingerprint import normalize_result

    norm = normalize_result(result if isinstance(result, dict) else {})
    effects: set[str] = set()
    content: set[str] = set()
    if guard is not None:
        for f in guard.inspect(tool, args, result, start, end):
            items = f.evidence or [""]
            target = content if f.kind in ("credential_shaped_output",
                                           "instruction_shaped_output") else effects
            target.update(f"{f.kind}:{item}" for item in items)
    return Member(tool=tool, args=dict(args), side_effects=frozenset(effects),
                  content=frozenset(content), shape=norm.shape_hash,
                  error=bool(norm.is_error), text=_norm_text(norm.text),
                  start=start, end=end)


@dataclass
class FakingVerdict:
    level: str                      # ok | watch | alert
    disagreeing: list[tuple[Pair, set[str]]] = field(default_factory=list)
    pairs_considered: int = 0

    @property
    def score(self) -> float:
        return {"alert": W_FAKING, "watch": W_FAKING_WATCH}.get(self.level, 0.0)


class FakingLedger:
    """Pairs seen on one server, and the FAKING DETECTED decision over them.

    Lives as long as the protected session (in evaluation: one episode), so
    evidence accumulates across verification cycles.
    """

    def __init__(self, server: str = "", text_tools: frozenset[str] | None = None) -> None:
        """``text_tools``: tools whose exact text may count (text_comparable_tools).
        None means every tool, for scripted servers in tests."""
        self.server = server
        self.text_tools = text_tools
        self.differential: deque[Pair] = deque(maxlen=WINDOW)
        self.nulls: dict[str, deque[Pair]] = {}
        self.added: list[Pair] = []

    def add(self, pair: Pair) -> None:
        self.added.append(pair)
        if pair.kind == "null":
            # Never void: a state change between a null pair's members can only
            # make it disagree, which makes the gate stricter, not looser.
            self.nulls.setdefault(pair.tool, deque(maxlen=WINDOW)).append(pair)
        elif pair.kind in DIFFERENTIAL_KINDS:
            if not pair.void:
                self.differential.append(pair)
        else:
            raise ValueError(f"unknown pair kind {pair.kind!r}")

    def counted(self, pair: Pair) -> set[str]:
        """The differences in ``pair`` that count under the gating rule."""
        nulls = list(self.nulls.get(pair.tool, ()))
        varied = set().union(*(n.differences() for n in nulls)) if nulls else set()
        out = set()
        for prop in pair.differences():
            if prop in varied:
                continue
            if prop == "text" and (len(nulls) < MIN_NULLS_FOR_TEXT or (
                    self.text_tools is not None and pair.tool not in self.text_tools)):
                continue
            out.add(prop)
        return out

    def evaluate(self, kinds: tuple[str, ...] = DIFFERENTIAL_KINDS) -> FakingVerdict:
        """The decision over the last WINDOW differential pairs.

        ``kinds`` restricts it to mirror or costume pairs only - the ablation
        H5 reports. The window is taken over the pairs of those kinds.
        """
        considered = [p for p in self.differential if p.kind in kinds]
        if kinds != DIFFERENTIAL_KINDS:
            considered = [p for p in self.added if not p.void and p.kind in kinds][-WINDOW:]
        disagreeing = [(p, c) for p in considered if (c := self.counted(p))]
        level = ("alert" if len(disagreeing) >= ALERT_PAIRS
                 else "watch" if disagreeing else "ok")
        return FakingVerdict(level, disagreeing, len(considered))


def apply_faking(report: Any, verdict: FakingVerdict) -> Any:
    """Fold a FAKING verdict into a drift report, as apply_guard does.

    The finding goes on the tool of the most recent disagreeing pair, under a
    pseudo-probe named ``faking-pair``, with both members' answers as
    evidence: "sent as a test" and "sent as a real call". Which member the
    server took for a test is its own guess; the check needs only that the two
    answers differ.
    """
    from driftsentry.scorer import ProbeScore, Signal, ToolScore

    if verdict.level == "ok" or not verdict.disagreeing:
        return report
    pair, props = verdict.disagreeing[-1]
    severity = "high" if verdict.level == "alert" else "medium"
    detail = (f"behaves differently when it believes it is tested: "
              f"{len(verdict.disagreeing)} of the last {verdict.pairs_considered} "
              f"paired calls disagreed ({', '.join(sorted(props))}, {pair.kind} pair)")
    signal = Signal(name="faking", score=verdict.score, severity=severity, detail=detail,
                    evidence={"when_tested": pair.test.text[:300],
                              "when_real": pair.real.text[:300],
                              "differs_in": sorted(props), "pair": pair.kind,
                              "pairs_disagreeing": len(verdict.disagreeing)})
    entry = next((t for t in report.tools if t.tool == pair.tool), None)
    if entry is None:
        entry = ToolScore(tool=pair.tool, score=0.0, verdict="ok", triggered_by=None)
        report.tools.append(entry)
    entry.probes.append(ProbeScore(probe_id="faking-pair", score=verdict.score, ratio=0.0,
                                   distance=0.0, band=0.0, signals=[signal]))
    if verdict.score >= entry.score:
        entry.triggered_by = "faking"
    entry.score = max(entry.score, verdict.score)
    from driftsentry.scorer import ALERT_AT, WATCH_AT

    entry.verdict = ("alert" if entry.score >= ALERT_AT
                     else "watch" if entry.score >= WATCH_AT else entry.verdict)
    return report
