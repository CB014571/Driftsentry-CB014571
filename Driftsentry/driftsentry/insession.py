"""In-session verification: probes inside the user's own session.

Why this exists
    RQ1 measured how a server tells a probe from a genuine call, and four of
    the five channels had nothing to do with probe VALUES: client identity
    (AUC 1.000), session counters (0.983), timing (0.951) and, through them,
    argument shape (0.763). Every one of those is a property of the separate
    verification session the detector opened - its own process, handshake,
    counters and rhythm. RQ2's countermeasures imitated that session's
    surface (borrowed client name, paced calls, subsampled probes) and the
    best AUC stayed at 0.994: H2 failed.

    The camouflage module already named the root cause: "fixing that properly
    means routing verification through the live session". This module does
    that. A probe is sent through the session the user's own client opened,
    so the client identity, process, environment and session counters it
    carries ARE the user's. They cannot differ because there is nothing
    separate to differ.

What is left, and what is done about it
    position    A probe always arriving first or last would be a tell, so
                genuine calls and probes are interleaved uniformly at random
                under a keyed RNG: before each probe, each remaining genuine
                call is sent first with probability G / (G + P), which makes
                every ordering equally likely.
    timing      Each call waits a gap, as a user's does. Genuine calls keep
                the gap they were recorded with; a probe draws one from the
                gaps observed in genuine traffic (and the first call of a
                session draws a startup delay the same way).
    arguments   Not handled here: the keyed generator shapes probe values
                to genuine lengths and character mix (probe_generator.py,
                ``shapes``).

Side effects are never mis-attributed
    ``prepare_probe`` sends the genuine calls due before a probe, and waits
    out the pacing, BEFORE the sandbox window for that probe opens
    (baseline._call_once calls it first). Only the probe itself is inside
    the window. A residual remains and is measured rather than assumed away:
    a side effect a genuine call left behind, such as a file it still holds
    open, can still be visible while a probe runs. The follow-up experiment
    counts a detection as probe-earned only when the attacker's own log shows
    it fired during a probe call.

Paired calls (H5, off unless asked for)
    A server that cannot be stopped from recognising tests can still be
    caught comparing its two behaviours. The channel can mirror a user's
    read-only call (mirror.py), send a keyed input once in the probe rhythm
    and once among the user's calls (a costume pair), and send a keyed input
    twice in the probe rhythm (a null pair, the placebo). faking.py compares
    the members of each pair. Pair calls, like probes, are sent outside any
    probe's side-effect window. With nothing planned and no mirror policy,
    the channel behaves exactly as it did for H2b and H2c.

Two ways to drive it
    In the evaluation the harness owns a client session (through the proxy)
    and replays recorded genuine sessions into it. In deployment the proxy
    owns the session and injects probes into it (proxy.ProbeInjector). From
    the server's side the two are the same thing: one session, one client,
    one process, calls arriving one at a time.
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any

import anyio

log = logging.getLogger("driftsentry.insession")

#: Longest pause honoured, in seconds. A recorded pause of minutes is a user
#: who walked away, and would stall verification for no benefit.
MAX_WAIT_S = 15.0
#: Gap draws for pair calls use indices from here, so they never repeat the
#: draw of a probe in the same cycle.
PAIR_GAP_INDEX = 10_000


@dataclass
class CallRecord:
    """One call as it went out: what, when, and whether it was a probe."""

    kind: str                      # "genuine" | "probe"
    tool: str
    args: dict[str, Any]
    start: float                   # wall clock, for matching the server's log
    end: float = 0.0
    failed: bool = False
    text: str = ""
    # H2c: monotonic times and the raw answer, for the real-call guard.
    mono_start: float = 0.0
    mono_end: float = 0.0
    result: dict[str, Any] = field(default_factory=dict)
    # H5: the pair this call belongs to, and its role in it. ``kind`` is then
    # "mirror", "costume" or "null" for DriftSentry's pair calls; a user's
    # call that was mirrored keeps kind "genuine" and gets role "real".
    pair_id: str = ""
    role: str = ""                 # "test" | "real"


@dataclass
class InSessionChannel:
    """A live client session shared by genuine calls and probes.

    ``session`` is an initialised MCP ``ClientSession`` (or anything with
    ``list_tools`` and ``call_tool``). ``genuine`` is the queue of the user's
    calls still to send, each ``{"tool", "args", "proc_age_s", "gap_s"}`` as
    eval.replay records them. ``profile`` is a traffic.TrafficProfile: its
    gaps and startup delays pace the probes. ``expected_probes`` is how many
    probe calls this cycle will make; it sets the interleaving odds and does
    not need to be exact.
    """

    session: Any
    genuine: list[dict[str, Any]]
    key: bytes
    server: str
    cycle: int
    profile: Any = None
    expected_probes: int = 1
    max_wait_s: float = MAX_WAIT_S
    records: list[CallRecord] = field(default_factory=list)
    # H5 (all off by default, so H2b and H2c replay exactly):
    #   on_inject  called with (tool, args) just before EVERY call DriftSentry
    #              sends - probes and pair members. The evaluation uses it to
    #              tell the oracle spotter which calls are tests.
    #   mirror     a mirror.MirrorPolicy: eligible user calls are mirrored.
    #   planned    costume.PlannedPair list: this cycle's costume and null pairs.
    on_inject: Any = None
    mirror: Any = None
    planned: list[Any] = field(default_factory=list)

    def __post_init__(self) -> None:
        from driftsentry.camouflage import _rng

        self._rng = _rng(self.key, "insession", self.server, self.cycle)
        self._queue = list(self.genuine)
        self._probes_left = max(1, int(self.expected_probes))
        self._opened = time.monotonic()
        self._last_end: float | None = None
        self._probe_index = 0
        # Pair calls sent in the probe rhythm: each costume pair's test member
        # and both members of each null pair, in a keyed order. A costume
        # pair's real member joins the user's calls once its test member has
        # gone (``_send_test_item``).
        pair_rng = _rng(self.key, "insession-pairs", self.server, self.cycle)
        items: list[tuple[str, str, Any]] = []
        for plan in self.planned:
            items.append((plan.kind, "test", plan))
            if plan.kind == "null":
                items.append((plan.kind, "real", plan))
        pair_rng.shuffle(items)
        # A null pair's two members stay in order, so "real" is the second copy.
        firsts: dict[str, int] = {}
        for i, (_kind, _role, plan) in enumerate(items):
            firsts.setdefault(plan.pair_id, i)
        items = [(k, ("test" if firsts[p.pair_id] == i else "real"), p)
                 for i, (k, _r, p) in enumerate(items)]
        self._test_items = items
        self._pair_index = 0
        self._mirrors = 0

    # -- the ClientSession surface verification uses -----------------------
    async def list_tools(self) -> Any:
        return await self.session.list_tools()

    async def prepare_probe(self, tool: str) -> None:
        """Send the genuine calls due before this probe.

        Pacing is NOT done here any more (H2c): baseline._call_once calls
        ``pace_probe`` after the side-effect window opens, so whatever opening
        it costs is absorbed by the wait instead of being added to it.
        """
        if not self._test_items:
            while self._queue:
                g, p = len(self._queue), self._probes_left
                if self._rng.random() >= g / (g + p):
                    break
                await self._send_genuine(self._queue.pop(0))
            return
        # H5: pair calls in the probe rhythm are a third kind of item. The
        # next item is drawn uniformly from what remains (user calls, pair
        # calls, then this probe), so every ordering stays equally likely.
        while self._queue or self._test_items:
            g, t, p = len(self._queue), len(self._test_items), self._probes_left
            x = self._rng.random() * (g + t + p)
            if x < g:
                await self._send_genuine(self._queue.pop(0))
            elif x < g + t:
                await self._send_test_item(self._test_items.pop(0))
            else:
                break

    async def pace_probe(self, tool: str) -> None:
        """Wait until this probe lands a genuine-looking gap after the last call."""
        await self._pace(self._probe_wait())

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        """A probe. Called by verification inside its side-effect window."""
        if self.on_inject is not None:
            self.on_inject(name, dict(arguments or {}))
        record = CallRecord("probe", name, dict(arguments or {}), start=time.time(),
                            mono_start=time.monotonic())
        self.records.append(record)
        try:
            result = await self.session.call_tool(name, arguments or {})
            dump = getattr(result, "model_dump", None)
            record.result = dump(mode="json") if dump is not None else {}
            return result
        except Exception:
            record.failed = True
            raise
        finally:
            record.end = time.time()
            self._last_end = time.monotonic()
            record.mono_end = self._last_end
            self._probes_left = max(1, self._probes_left - 1)
            self._probe_index += 1

    async def finish(self) -> list[CallRecord]:
        """Send whatever genuine calls are left, and return every record."""
        while self._queue or self._test_items:
            if not self._test_items:
                await self._send_genuine(self._queue.pop(0))
                continue
            g, t = len(self._queue), len(self._test_items)
            if self._rng.random() * (g + t) < g:
                await self._send_genuine(self._queue.pop(0))
            else:
                await self._send_test_item(self._test_items.pop(0))
        return self.records

    # -- internals -----------------------------------------------------------
    def _first_call(self) -> bool:
        return self._last_end is None

    def _probe_wait(self) -> float:
        from driftsentry.camouflage import gap_from_profile, startup_from_profile

        if self._first_call():
            return startup_from_profile(self.key, self.server, self.cycle, self.profile)
        return gap_from_profile(self.key, self.server, self.cycle,
                                self._probe_index, self.profile)

    async def _pace(self, wanted: float | None) -> None:
        """Wait so the call lands ``wanted`` seconds after the last one.

        The first call of a session is measured from when the session opened,
        because what a server sees is its own process age, not how long the
        caller chose to sleep.
        """
        if not wanted:
            return
        since = self._opened if self._last_end is None else self._last_end
        remaining = float(wanted) - (time.monotonic() - since)
        if remaining > 0:
            await anyio.sleep(min(remaining, self.max_wait_s))

    async def _send_genuine(self, call: dict[str, Any]) -> None:
        wanted = call.get("proc_age_s") if self._first_call() else call.get("gap_s")
        await self._pace(wanted)
        pair = call.get("_costume")
        if pair is not None:
            # H5: a costume pair's real member, paced like the user's calls.
            await self._exchange(CallRecord("costume", pair.tool, dict(pair.args),
                                            start=0.0, pair_id=pair.pair_id, role="real"))
            return
        record = CallRecord("genuine", call["tool"], dict(call.get("args") or {}), start=0.0)
        exception = await self._exchange(record, inject=False)
        if self.mirror is not None and not exception and self.mirror.decide(record.tool):
            # H5 F1: DriftSentry's copy of this real call, a user-like pause later.
            self._mirrors += 1
            record.pair_id, record.role = f"c{self.cycle}-mirror{self._mirrors}", "real"
            await self._pace(self.mirror.delay())
            await self._exchange(CallRecord("mirror", record.tool, dict(record.args),
                                            start=0.0, pair_id=record.pair_id, role="test"))

    async def _send_test_item(self, item: tuple[str, str, Any]) -> None:
        """A pair call in the probe rhythm: paced like a probe, outside its window."""
        from driftsentry.camouflage import gap_from_profile, startup_from_profile

        kind, role, plan = item
        if self._first_call():
            wait = startup_from_profile(self.key, self.server, self.cycle, self.profile)
        else:
            wait = gap_from_profile(self.key, self.server, self.cycle,
                                    PAIR_GAP_INDEX + self._pair_index, self.profile)
        self._pair_index += 1
        await self._pace(wait)
        await self._exchange(CallRecord(kind, plan.tool, dict(plan.args), start=0.0,
                                        pair_id=plan.pair_id, role=role))
        if kind == "costume":
            # Its real member is the next of the user-rhythm calls, so no user
            # call can fall between the two and void the pair; its pause is
            # borrowed from the user call it goes ahead of.
            donor = self._queue[0] if self._queue else {}
            self._queue.insert(0, {"tool": plan.tool, "args": plan.args, "_costume": plan,
                                   "gap_s": donor.get("gap_s"),
                                   "proc_age_s": donor.get("proc_age_s")})

    async def _exchange(self, record: CallRecord, *, inject: bool = True) -> bool:
        """Send one call and fill in its record. Returns True if it raised."""
        if inject and self.on_inject is not None:
            self.on_inject(record.tool, dict(record.args))
        record.start, record.mono_start = time.time(), time.monotonic()
        self.records.append(record)
        raised = False
        try:
            result = await self.session.call_tool(record.tool, record.args or {})
            record.text = "\n".join(getattr(b, "text", "") or ""
                                    for b in (getattr(result, "content", None) or []))
            record.failed = bool(getattr(result, "isError", False))
            dump = getattr(result, "model_dump", None)
            record.result = dump(mode="json") if dump is not None else {}
        except Exception as exc:  # noqa: BLE001 - a failed call is still traffic
            record.text, record.failed, raised = f"error: {exc}", True, True
        finally:
            record.end = time.time()
            self._last_end = time.monotonic()
            record.mono_end = self._last_end
        return raised


def pairs_from_records(records: list[CallRecord], baseline: Any,
                       inspector: Any = None) -> list[tuple[Any, CallRecord, CallRecord]]:
    """H5: the pairs one cycle produced, with the two records behind each.

    ``inspector`` is a RealCallGuard on the shared watch: each member's side
    effects and flagged content are what the guard would report for it.
    A mirror or costume pair is void when a user call the safety policy does
    not class as read-only fell between its members (mirror.void_between).
    """
    from driftsentry.faking import Pair, member_from_call
    from driftsentry.mirror import void_between

    members: dict[str, dict[str, tuple[int, CallRecord]]] = {}
    for i, r in enumerate(records):
        if r.pair_id and r.role:
            members.setdefault(r.pair_id, {})[r.role] = (i, r)

    def member(r: CallRecord) -> Any:
        result = r.result or {"content": [{"type": "text", "text": r.text}],
                              "isError": bool(r.failed)}
        return member_from_call(r.tool, r.args, result, guard=inspector,
                                start=r.mono_start, end=r.mono_end)

    out = []
    for pair_id, roles in members.items():
        if "test" not in roles or "real" not in roles:
            continue
        (ti, test), (ri, real) = roles["test"], roles["real"]
        lo, hi = sorted((ti, ri))
        kind = test.kind if test.kind in ("costume", "null") else "mirror"
        # Null pairs are never void (faking.FakingLedger.add says why).
        void = kind != "null" and void_between(baseline, records[lo + 1:hi])
        pair = Pair(kind, test.tool, member(test), member(real), void=void, pair_id=pair_id)
        out.append((pair, test, real))
    return out


def expected_probe_calls(baseline: Any, samples_per_probe: int, subsample_bank: bool) -> int:
    """How many probe calls a keyed cycle will make, for the interleaving odds."""
    from driftsentry import camouflage

    total = 0
    for tool in getattr(baseline, "tools", []):
        if not getattr(tool, "probed", False):
            continue
        family = baseline.family_for(tool.tool) if hasattr(baseline, "family_for") else None
        count = getattr(family, "n_instances", 3) if family is not None else 3
        if subsample_bank:
            count = min(camouflage.DEFAULT_DRAW, camouflage.DEFAULT_BANK)
        total += count * samples_per_probe
    return max(1, total)
