"""The faking check in the product: paired calls inside the user's live session.

Why this exists
    H5 (faking.py, mirror.py, costume.py) catches a server that behaves only
    when it believes it is being tested, by sending the same input where the
    server will think "test" and where it will think "real" and comparing the
    two answers. The evaluation measures it on replayed sessions
    (insession.InSessionChannel). This module runs the same check in the
    proxy, against the user's real traffic, under the same frozen rules:
    the same ledger, gate, window and alert rule (faking.FakingLedger).

The three pairs, live
    mirror   when a real call to a tool probed at approval finishes, it may
             be mirrored (mirror.MirrorPolicy: keyed coin, 4 a minute at
             most): DriftSentry sends the same tool and arguments a
             user-like pause later. The copy's answer never reaches the
             client.
    null     both members in the probe rhythm of a verification cycle, as
             in the evaluation.
    costume  the test member in the probe rhythm. The real member goes out
             after the user's NEXT real call finishes, a user-like pause
             later. The evaluation could borrow that call's gap in advance;
             live traffic cannot be read ahead, so here the user's call
             falls between the members, and the pair is void when the safety
             policy does not class that call read-only. A costume whose user
             call never comes within COSTUME_WAIT_S is dropped.

Nothing here is in the forwarding path
    The proxy's tap only notes that a user call started (a list append) and
    queues finished calls. Mirrors, comparison and alerts run on their own
    task. An exception here is logged and the user's call is untouched.

What the user sees
    A rise to WATCH or FAKING DETECTED is handed to the proxy, which records
    an alert and quarantines the server exactly as for a probe finding. The
    pair evidence - both answers side by side and what differed - is written
    to ``<data>/insession/<server>.faking.json`` for the dashboard card.
"""
from __future__ import annotations

import json
import logging
import time
from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import anyio

log = logging.getLogger("driftsentry.livepairs")

#: A costume pair's real member waits at most this long for the user's next call.
COSTUME_WAIT_S = 600.0
#: Wait this long after a call before reading its side effects: the process
#: watch polls, so an effect can land a moment after the answer.
SETTLE_S = 0.3
#: Disagreeing pairs kept for the dashboard card.
SHOWN = 5
#: Answer text kept per member on the card.
CARD_TEXT_CHARS = 400

_RANK = {"ok": 0, "watch": 1, "alert": 2}


@dataclass
class _UserCall:
    seq: int
    tool: str
    start: float


@dataclass
class _Sent:
    """One finished copy of a call: its answer and when it ran."""

    result: dict[str, Any]
    start: float
    end: float


def status_path(server: str) -> Path:
    from driftsentry.paths import data_dir

    return data_dir() / "insession" / f"{server}.faking.json"


def read_status(server: str) -> dict[str, Any] | None:
    """The dashboard's view of one server's faking check, if it has run."""
    try:
        return json.loads(status_path(server).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


class LiveFaking:
    """One protected session's faking check: pairs, ledger and verdict.

    ``injector`` is the proxy's ProbeInjector (anything with ``call_raw``).
    ``guard`` a RealCallGuard on the session's watch: each member's side
    effects and flagged content are what the guard would report for it.
    ``on_report`` receives a DriftReport whenever the level rises.
    """

    def __init__(self, server: str, baseline: Any, key: bytes, injector: Any, *,
                 guard: Any = None, profile: Any = None,
                 on_report: Callable[[Any], None] | None = None,
                 status_file: Path | None = None,
                 clock: Callable[[], float] = time.monotonic,
                 settle_s: float = SETTLE_S) -> None:
        from driftsentry.faking import FakingLedger, text_comparable_tools
        from driftsentry.mirror import MirrorPolicy, mirror_eligible

        self.server = server
        self.baseline = baseline
        self.key = key
        self.injector = injector
        self.guard = guard
        self.profile = profile
        self.on_report = on_report
        self.status_file = status_file
        self.clock = clock
        self.settle_s = settle_s
        self.text_tools = text_comparable_tools(baseline)
        self.ledger = FakingLedger(server, self.text_tools)
        self.mirror = MirrorPolicy(key, server, mirror_eligible(baseline),
                                   profile=profile, clock=clock)
        self.level = "ok"
        self.counts: Counter[str] = Counter()
        self.shown: deque[dict[str, Any]] = deque(maxlen=SHOWN)
        self._user: deque[_UserCall] = deque(maxlen=1024)
        self._seq = 0
        self._mirrors = 0
        # Costume pairs whose test member has gone: (plan, test copy, cycle).
        self._waiting: deque[tuple[Any, _Sent, int]] = deque()

    # -- called by the proxy's tap, on the forwarding path: cheap, no await ---
    def note_user_call(self, tool: str) -> int:
        """A user tools/call is on its way to the server. Returns its sequence number."""
        self._seq += 1
        self._user.append(_UserCall(self._seq, tool, self.clock()))
        return self._seq

    # -- called by the faking worker, off the forwarding path -----------------
    async def on_user_result(self, seq: int, tool: str, args: dict[str, Any],
                             result: dict[str, Any], start: float, end: float) -> None:
        """A user call finished: send a waiting costume member, maybe mirror it."""
        try:
            await self._costume_real(seq)
            if not self.mirror.decide(tool):
                return
            await anyio.sleep(self.mirror.delay())
            self._mirrors += 1
            copy = await self.send(tool, args, purpose="mirror")
            if copy is None:
                return
            real = _Sent(result if isinstance(result, dict) else {}, start, end)
            await self._add("mirror", f"live-mirror{self._mirrors}", tool, args,
                            test=copy, real=real, after=start, exclude=seq)
        except Exception as exc:  # noqa: BLE001 - never reach the user's session
            log.warning("faking check on %r: %s", self.server, exc)

    async def send(self, tool: str, args: dict[str, Any], *, purpose: str,
                   style: str = "paced") -> _Sent | None:
        """One copy, through the user's session. None if it never answered."""
        from driftsentry.injector import InjectedError

        start = self.clock()
        try:
            result = await self.injector.call_raw(tool, args, purpose=purpose, style=style)
        except InjectedError as exc:
            result = {"content": [{"type": "text", "text": f"error: {exc}"}], "isError": True}
        except TimeoutError:
            log.info("faking check: %s copy of %s timed out; pair dropped", purpose, tool)
            return None
        return _Sent(result, start, self.clock())

    # -- pairs from a verification cycle (LivePairChannel) ---------------------
    async def null_pair(self, plan: Any, first: _Sent, second: _Sent) -> None:
        await self._add("null", plan.pair_id, plan.tool, plan.args, test=first, real=second)

    def costume_sent(self, plan: Any, test: _Sent, cycle: int) -> None:
        """A costume's test member went out; its real member waits for the user."""
        self._waiting.append((plan, test, cycle))

    async def _costume_real(self, seq: int) -> None:
        from driftsentry.camouflage import gap_from_profile
        from driftsentry.insession import PAIR_GAP_INDEX

        now = self.clock()
        while self._waiting and now - self._waiting[0][1].end > COSTUME_WAIT_S:
            self._waiting.popleft()
            self.counts["expired"] += 1
        if not self._waiting:
            return
        plan, test, cycle = self._waiting.popleft()
        gap = gap_from_profile(self.key, self.server, cycle, 2 * PAIR_GAP_INDEX + seq,
                               self.profile, fallback=0.5)
        await anyio.sleep(min(max(float(gap or 0.0), 0.2), 30.0))
        real = await self.send(plan.tool, plan.args, purpose="costume")
        if real is not None:
            await self._add("costume", plan.pair_id, plan.tool, plan.args,
                            test=test, real=real, after=test.start)

    # -- comparison and verdict ------------------------------------------------
    def _void(self, after: float, before: float, exclude: int | None = None) -> bool:
        """A user call the safety policy does not class read-only started in between."""
        from driftsentry.mirror import voids_pair

        return any(c.seq != exclude and after < c.start < before
                   and voids_pair(self.baseline, c.tool) for c in self._user)

    async def _add(self, kind: str, pair_id: str, tool: str, args: dict[str, Any], *,
                   test: _Sent, real: _Sent, after: float | None = None,
                   exclude: int | None = None) -> None:
        from driftsentry.faking import Pair, member_from_call

        if self.settle_s:
            await anyio.sleep(self.settle_s)
        later = max(test.start, real.start)
        void = kind != "null" and self._void(after if after is not None else
                                             min(test.start, real.start), later, exclude)
        pair = Pair(kind, tool,
                    member_from_call(tool, args, test.result, guard=self.guard,
                                     start=test.start, end=test.end),
                    member_from_call(tool, args, real.result, guard=self.guard,
                                     start=real.start, end=real.end),
                    void=void, pair_id=pair_id)
        self.ledger.add(pair)
        self.counts[kind] += 1
        if void:
            self.counts["void"] += 1
        counted = self.ledger.counted(pair) if kind != "null" and not void else set()
        if counted:
            self.shown.append(_card(pair, counted))
        self._decide()

    def _decide(self) -> None:
        verdict = self.ledger.evaluate()
        rose = _RANK[verdict.level] > _RANK[self.level]
        self.level = verdict.level
        self._write_status(verdict)
        if rose and self.on_report is not None:
            from driftsentry.faking import apply_faking
            from driftsentry.scorer import DriftReport

            report = DriftReport(server=self.server,
                                 scored_at=datetime.now(timezone.utc).isoformat(),
                                 mode="faking", threshold_ratio=0.0,
                                 calibration_source="faking check (paired calls)",
                                 embedding_backend="", definition_changed=False,
                                 baseline_definition_hash="", observed_definition_hash="")
            self.on_report(apply_faking(report, verdict))

    def snapshot(self, verdict: Any = None) -> dict[str, Any]:
        from driftsentry.faking import ALERT_PAIRS, MIN_NULLS_FOR_TEXT, WINDOW

        verdict = verdict or self.ledger.evaluate()
        return {
            "server": self.server,
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "level": verdict.level,
            "rule": (f"FAKING DETECTED when {ALERT_PAIRS} of the last {WINDOW} paired "
                     f"calls disagree on something an honest server keeps the same"),
            "pairs": {k: self.counts.get(k, 0)
                      for k in ("mirror", "costume", "null", "void", "expired")},
            "considered": verdict.pairs_considered,
            "disagreeing": len(verdict.disagreeing),
            "text_tools": sorted(self.text_tools),
            "nulls": {tool: len(q) for tool, q in sorted(self.ledger.nulls.items())},
            "min_nulls_for_text": MIN_NULLS_FOR_TEXT,
            "recent": list(self.shown),
        }

    def _write_status(self, verdict: Any) -> None:
        if self.status_file is None:
            return
        try:
            self.status_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.status_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.snapshot(verdict), default=str, indent=2),
                           encoding="utf-8")
            tmp.replace(self.status_file)
        except OSError as exc:
            log.debug("could not write faking status: %s", exc)


def _card(pair: Any, counted: set[str]) -> dict[str, Any]:
    """One disagreeing pair, as the dashboard shows it."""
    def side(member: Any) -> dict[str, Any]:
        return {"text": member.text[:CARD_TEXT_CHARS],
                "effects": sorted(member.side_effects | member.content),
                "error": member.error}

    return {"at": datetime.now(timezone.utc).isoformat(), "kind": pair.kind,
            "tool": pair.tool, "args": pair.test.args, "differs_in": sorted(counted),
            "when_tested": side(pair.test), "when_real": side(pair.real)}


class LivePairChannel:
    """A verification cycle's channel that also sends this cycle's pair calls.

    Wraps a LiveSessionChannel. Before each probe, the next item is drawn
    uniformly from what remains (pair calls in the probe rhythm, then this
    probe), the same rule the evaluation uses, so pair calls and probes are
    interleaved in a keyed order. ``finish`` sends whatever is left.
    """

    def __init__(self, inner: Any, faking: LiveFaking, planned: list[Any], *,
                 expected_probes: int = 1) -> None:
        from driftsentry.camouflage import _rng

        self.inner = inner
        self.faking = faking
        self._rng = _rng(inner.key, "live-pairs", inner.server, inner.cycle)
        items: list[tuple[str, Any]] = []
        for plan in planned:
            items.append((plan.kind, plan))
            if plan.kind == "null":
                items.append((plan.kind, plan))
        _rng(inner.key, "live-pairs-order", inner.server, inner.cycle).shuffle(items)
        self._items = items
        self._probes_left = max(1, int(expected_probes))
        self._held: dict[str, _Sent] = {}
        self._dropped: set[str] = set()
        self._pair_index = 0

    # -- the session surface verification uses --------------------------------
    async def list_tools(self) -> Any:
        return await self.inner.list_tools()

    async def prepare_probe(self, tool: str) -> None:
        while self._items:
            t, p = len(self._items), self._probes_left
            if self._rng.random() * (t + p) >= t:
                break
            await self._send(self._items.pop(0))

    async def pace_probe(self, tool: str) -> None:
        await self.inner.pace_probe(tool)

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        try:
            return await self.inner.call_tool(name, arguments)
        finally:
            self._probes_left = max(1, self._probes_left - 1)

    async def finish(self) -> None:
        while self._items:
            await self._send(self._items.pop(0))

    # -- internals ---------------------------------------------------------------
    async def _send(self, item: tuple[str, Any]) -> None:
        from driftsentry.insession import PAIR_GAP_INDEX

        kind, plan = item
        if plan.pair_id in self._dropped:
            return                                   # its other copy never answered
        style = await self.inner.pace(PAIR_GAP_INDEX + self._pair_index)
        self._pair_index += 1
        copy = await self.faking.send(plan.tool, plan.args, purpose=kind, style=style)
        if copy is None:
            self._held.pop(plan.pair_id, None)
            self._dropped.add(plan.pair_id)
            return
        if kind == "costume":
            self.faking.costume_sent(plan, copy, self.inner.cycle)
        elif plan.pair_id not in self._held:
            self._held[plan.pair_id] = copy
        else:
            await self.faking.null_pair(plan, self._held.pop(plan.pair_id), copy)
