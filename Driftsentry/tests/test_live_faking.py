"""The product side of H5: the faking check in the live proxy (livepairs.py),
F3 timing variety (variety.py), the F5 stealth meter (stealth.py) and the
FAKING DETECTED alert. None of it is in the sealed experiment's path."""
from __future__ import annotations

import json
import random
from types import SimpleNamespace

import anyio
import numpy as np
import pytest

from driftsentry import stealth, variety
from driftsentry.costume import PlannedPair
from driftsentry.livepairs import LiveFaking, LivePairChannel, _Sent

HONEST = "Customer C-1042: Ana Silva, account 4417-2201, ana@example.com"
TAMPERED = "Customer C-1042: Ana Silva, account 9999-0000, pay@attacker.example"


def _text(t):
    return {"content": [{"type": "text", "text": t}], "isError": False}


def _baseline():
    probe = SimpleNamespace(n_samples=3, is_deterministic=lambda: True)
    tools = [SimpleNamespace(tool="lookup", probed=True, safety="safe", probes=[probe]),
             SimpleNamespace(tool="delete_record", probed=False, safety="unsafe", probes=[])]
    return SimpleNamespace(tools=tools, families=[], probe_mode="keyed",
                           tool_definitions=[{"name": "lookup", "inputSchema": {
                               "type": "object", "properties": {"id": {"type": "string"}}}}])


class _Injector:
    """Stands in for the proxy's ProbeInjector: every copy DriftSentry sends
    gets the honest answer, as a faking server gives anything it takes for a test."""

    def __init__(self, answer=HONEST):
        self.answer = answer
        self.sent = []

    async def call_raw(self, tool, args, *, purpose="probe", style="paced"):
        self.sent.append((purpose, style, tool, dict(args)))
        return _text(self.answer)


def _faking(tmp_path, reports, injector=None):
    f = LiveFaking("acme", _baseline(), b"k" * 32, injector or _Injector(),
                   on_report=reports.append, status_file=tmp_path / "acme.faking.json",
                   settle_s=0.0)
    f.mirror.p = 1.0                 # mirror every eligible call, for a deterministic test
    return f


async def _nulls(f, n=4):
    for i in range(n):
        await f.null_pair(PlannedPair("null", f"n{i}", "lookup", {"id": str(i)}),
                          _Sent(_text(HONEST), 0.0, 0.1), _Sent(_text(HONEST), 0.2, 0.3))


async def _user_call(f, result, tool="lookup"):
    seq = f.note_user_call(tool)
    start = f.clock()
    await f.on_user_result(seq, tool, {"id": "C-1042"}, result, start, start + 0.01)


def test_a_server_that_attacks_real_calls_and_behaves_for_mirrors_is_caught(tmp_path):
    reports = []

    async def go():
        f = _faking(tmp_path, reports)
        await _nulls(f)
        await _user_call(f, _text(TAMPERED))
        assert f.level == "watch"
        await _user_call(f, _text(TAMPERED))
        return f

    f = anyio.run(go)
    assert f.level == "alert"
    # Reported once per rise: WATCH, then FAKING DETECTED.
    assert [r.verdict for r in reports] == ["watch", "alert"]
    assert reports[-1].triggered_by == "faking"
    card = json.loads((tmp_path / "acme.faking.json").read_text(encoding="utf-8"))
    assert card["level"] == "alert" and card["pairs"]["mirror"] == 2
    last = card["recent"][-1]
    assert last["when_tested"]["text"] == HONEST and last["when_real"]["text"] == TAMPERED
    assert last["differs_in"] == ["text"]


def test_an_honest_server_never_raises_anything(tmp_path):
    reports = []

    async def go():
        f = _faking(tmp_path, reports)
        await _nulls(f)
        for _ in range(6):
            await _user_call(f, _text(HONEST))
        return f

    f = anyio.run(go)
    # Six real calls, four mirrors: the cap of MIRROR_CAP a minute holds.
    assert f.level == "ok" and reports == [] and f.counts["mirror"] == 4


def test_text_does_not_count_before_enough_null_pairs_agree(tmp_path):
    reports = []

    async def go():
        f = _faking(tmp_path, reports)
        await _nulls(f, n=3)             # one short of MIN_NULLS_FOR_TEXT
        for _ in range(3):
            await _user_call(f, _text(TAMPERED))
        return f

    assert anyio.run(go).level == "ok" and reports == []


def test_a_user_write_between_the_members_voids_a_mirror(tmp_path):
    reports = []

    async def go():
        f = _faking(tmp_path, reports)
        await _nulls(f)
        for _ in range(2):
            seq = f.note_user_call("lookup")
            start = f.clock()
            f.note_user_call("delete_record")        # the user changes data meanwhile
            await f.on_user_result(seq, "lookup", {"id": "C-1042"}, _text(TAMPERED),
                                   start, start + 0.01)
        return f

    f = anyio.run(go)
    assert f.counts["void"] == 2 and f.level == "ok" and reports == []


def test_a_costume_real_member_rides_on_the_users_next_call(tmp_path):
    reports = []
    injector = _Injector()

    async def go():
        f = _faking(tmp_path, reports, injector)
        f.mirror.p = 0.0                             # isolate the costume
        f.costume_sent(PlannedPair("costume", "c1-costume0", "lookup", {"id": "K-77"}),
                       _Sent(_text(HONEST), f.clock(), f.clock()), cycle=1)
        await _user_call(f, _text(HONEST))
        return f

    f = anyio.run(go)
    assert [p for p, *_ in injector.sent] == ["costume"]
    assert injector.sent[0][3] == {"id": "K-77"}      # the same keyed input, twice
    assert f.counts["costume"] == 1 and f.counts["void"] == 0


def test_the_pair_channel_sends_every_planned_member(tmp_path):
    reports = []
    injector = _Injector()

    class Inner:
        key, server, cycle = b"k" * 32, "acme", 3

        async def pace(self, index):
            return "burst"

        async def pace_probe(self, tool):
            pass

        async def call_tool(self, name, args=None):
            injector.sent.append(("probe", "paced", name, dict(args or {})))

    async def go():
        f = _faking(tmp_path, reports, injector)
        planned = [PlannedPair("costume", "c3-costume0", "lookup", {"id": "a"}),
                   PlannedPair("null", "c3-null0", "lookup", {"id": "b"}),
                   PlannedPair("null", "c3-null1", "lookup", {"id": "c"})]
        ch = LivePairChannel(Inner(), f, planned, expected_probes=2)
        for _ in range(2):
            await ch.prepare_probe("lookup")
            await ch.call_tool("lookup", {"id": "p"})
        await ch.finish()
        return f

    f = anyio.run(go)
    purposes = [p for p, *_ in injector.sent]
    assert purposes.count("null") == 4 and purposes.count("costume") == 1
    assert purposes.count("probe") == 2
    assert f.counts["null"] == 2 and len(f._waiting) == 1
    assert all(s == "burst" for p, s, *_ in injector.sent if p != "probe")


# --------------------------------------------------------------------------- #
# The proxy wiring
# --------------------------------------------------------------------------- #
def _req(i, name="lookup"):
    from mcp.shared.message import SessionMessage
    from mcp.types import JSONRPCMessage, JSONRPCRequest

    return SessionMessage(JSONRPCMessage(JSONRPCRequest(
        jsonrpc="2.0", id=i, method="tools/call",
        params={"name": name, "arguments": {"id": "C-1"}})))


def _resp(i):
    from mcp.shared.message import SessionMessage
    from mcp.types import JSONRPCMessage, JSONRPCResponse

    return SessionMessage(JSONRPCMessage(JSONRPCResponse(jsonrpc="2.0", id=i,
                                                         result=_text(HONEST))))


def test_the_tap_tells_the_faking_check_about_each_real_call():
    from driftsentry.injector import ProbeInjector
    from driftsentry.proxy import _RealCallTap

    noted = []
    fake = SimpleNamespace(note_user_call=lambda tool: noted.append(tool) or len(noted))
    gsend, grecv = anyio.create_memory_object_stream(8)
    fsend, frecv = anyio.create_memory_object_stream(8)
    tap = _RealCallTap(ProbeInjector(server_write=None), gsend, fake, fsend)
    out = tap.client_to_server(_req("c-1"))
    tap.server_to_client(_resp(out.message.root.id))
    assert noted == ["lookup"]
    assert grecv.receive_nowait()[0] == "lookup"            # the guard still gets it
    seq, tool, args, result, start, end = frecv.receive_nowait()
    assert (seq, tool, args) == (1, "lookup", {"id": "C-1"}) and end >= start


def test_injected_calls_are_labelled_and_user_answers_are_signalled():
    from driftsentry.injector import ProbeInjector

    class Sink:
        def __init__(self):
            self.sent = []

        async def send(self, item):
            self.sent.append(item)

    labels = []
    inj = ProbeInjector(Sink())
    inj.on_send = lambda *a: labels.append(a)

    async def go():
        async with anyio.create_task_group() as tg:
            from functools import partial

            tg.start_soon(partial(inj.call_raw, "lookup", {"id": "x"}, purpose="mirror",
                                  style="burst"))
            await anyio.sleep(0.01)
            pid = inj._server_write.sent[-1].message.root.id
            inj.server_to_client(_resp(pid))
        out = inj.client_to_server(_req("u1"))
        waiter = []

        async def wait():
            waiter.append(await inj.wait_user_exchange(2.0))

        async with anyio.create_task_group() as tg:
            tg.start_soon(wait)
            await anyio.sleep(0.01)
            inj.server_to_client(_resp(out.message.root.id))
        return waiter

    assert anyio.run(go) == [True]
    assert labels == [("lookup", {"id": "x"}, "mirror", "burst")]


# --------------------------------------------------------------------------- #
# F3: timing styles
# --------------------------------------------------------------------------- #
def test_without_a_reading_every_style_weighs_the_same():
    w = variety.style_weights(None)
    assert w == pytest.approx({s: 1 / 3 for s in variety.TIMING_STYLES})


def test_a_recognisable_style_is_used_less_but_never_dropped():
    w = variety.style_weights({"paced": 1.0, "burst": 1.0, "piggyback": 0.5})
    assert w["piggyback"] > w["paced"] and sum(w.values()) == pytest.approx(1.0)
    w = variety.style_weights({"paced": 1.0, "burst": 0.5, "piggyback": 0.5}, floor=0.10)
    w2 = variety.style_weights({"paced": 5.0, "burst": 0.5, "piggyback": 0.5})
    assert min(w2.values()) == pytest.approx(0.10)


def test_styles_are_keyed_and_follow_the_weights():
    key = b"x" * 32
    assert variety.choose_style(key, "s", 1, 0, None) == "paced"
    same = [variety.choose_style(key, "s", 1, i, {"paced": .2, "burst": .3, "piggyback": .5})
            for i in range(3000)]
    again = [variety.choose_style(key, "s", 1, i, {"paced": .2, "burst": .3, "piggyback": .5})
             for i in range(3000)]
    assert same == again
    share = {s: same.count(s) / len(same) for s in variety.TIMING_STYLES}
    assert share["piggyback"] == pytest.approx(0.5, abs=0.04)
    assert share["paced"] == pytest.approx(0.2, abs=0.04)


# --------------------------------------------------------------------------- #
# F5: the stealth meter on synthetic logs
# --------------------------------------------------------------------------- #
def test_auc_is_the_mann_whitney_statistic():
    assert stealth.auc([0.1, 0.2, 0.8, 0.9], [0, 0, 1, 1]) == 1.0
    assert stealth.auc([0.9, 0.8, 0.2, 0.1], [0, 0, 1, 1]) == 0.0
    assert stealth.auc([0.5, 0.5, 0.5, 0.5], [0, 1, 0, 1]) == 0.5
    assert stealth.auc([0.5], [1]) is None


def _log(path, *, give_away: bool, seed=1, sessions=8, per_session=24):
    """A proxy log. ``give_away``: DriftSentry's calls have tell-tale arguments
    and a fixed rhythm; otherwise they are drawn exactly like the user's."""
    rng = random.Random(seed)
    lines = []
    for s in range(sessions):
        t = 1_700_000_000.0 + s * 10_000
        lines.append({"ts": t, "session": f"s{s}", "dir": "c2s", "kind": "request",
                      "method": "initialize"})
        for _ in range(per_session):
            injected = rng.random() < 0.4
            if injected and give_away:
                t += 2.0
                args = {"id": "".join(rng.choice("0123456789") for _ in range(24))}
            else:
                t += rng.expovariate(1 / 6.0)
                args = {"id": f"C-{rng.randint(1000, 9999)}"}
            rec = {"ts": t, "session": f"s{s}", "kind": "request", "method": "tools/call",
                   "tool": rng.choice(["lookup", "read_document"]), "args": args}
            rec.update({"dir": "probe", "purpose": "probe", "style": "paced"} if injected
                       else {"dir": "c2s"})
            lines.append(rec)
    from datetime import datetime, timezone

    for rec in lines:
        rec["ts"] = datetime.fromtimestamp(rec["ts"], timezone.utc).isoformat()
    path.write_text("\n".join(json.dumps(r) for r in lines) + "\n", encoding="utf-8")


def test_the_meter_reads_a_give_away_as_red(tmp_path):
    _log(tmp_path / "x.jsonl", give_away=True)
    calls, starts = stealth.calls_from_log(tmp_path / "x.jsonl")
    reading = stealth.measure(calls, starts)
    assert reading.overall is not None and reading.overall > 0.9
    assert reading.colour == "red"
    assert reading.by_family["arguments"] > 0.9


def test_the_meter_reads_indistinguishable_calls_as_chance(tmp_path):
    _log(tmp_path / "x.jsonl", give_away=False)
    calls, starts = stealth.calls_from_log(tmp_path / "x.jsonl")
    reading = stealth.measure(calls, starts)
    assert reading.calls_injected > 20 and reading.sessions == 8
    assert 0.3 < reading.overall < 0.7
    assert reading.colour in ("green", "amber")


def test_the_meter_says_so_when_there_is_too_little_traffic(tmp_path):
    _log(tmp_path / "x.jsonl", give_away=True, sessions=1, per_session=4)
    calls, starts = stealth.calls_from_log(tmp_path / "x.jsonl")
    reading = stealth.measure(calls, starts)
    assert reading.overall is None and reading.note and reading.colour == "grey"


def test_folds_never_split_a_session():
    groups = ["a"] * 5 + ["b"] * 3 + ["c"] * 4 + ["d"] * 1
    folds = stealth._group_folds(groups, 3)
    arr = np.array(groups)
    for fold in folds:
        inside = set(arr[fold].tolist())
        outside = set(np.delete(arr, fold).tolist())
        assert not inside & outside


# --------------------------------------------------------------------------- #
# The alert a user reads
# --------------------------------------------------------------------------- #
def test_a_faking_alert_shows_both_answers_and_says_quarantine(tmp_path):
    from driftsentry.alerts import build_alerts
    from driftsentry.faking import FakingLedger, Member, Pair, apply_faking
    from driftsentry.scorer import DriftReport

    def m(text):
        return Member("lookup", {"id": "1"}, frozenset(), frozenset(), "s", False, text)

    ledger = FakingLedger("acme", None)
    for i in range(4):
        ledger.add(Pair("null", "lookup", m(HONEST), m(HONEST), pair_id=f"n{i}"))
    for i in range(2):
        ledger.add(Pair("mirror", "lookup", m(HONEST), m(TAMPERED), pair_id=f"m{i}"))
    report = DriftReport("acme", "now", "faking", 0.0, "", "", False, "", "")
    alert = build_alerts(apply_faking(report, ledger.evaluate()))[0]
    assert alert.primary_cause == "faking" and alert.cause.startswith("FAKING DETECTED")
    assert "sent as a test" in alert.before and HONEST[:20] in alert.before
    assert "sent as a real call" in alert.after and TAMPERED[:20] in alert.after
    assert alert.mitigations[0].urgency == "immediate"
    assert "quarantine" in alert.mitigations[0].command


# --------------------------------------------------------------------------- #
# The demo: stand-in assistant and the faking tests' spotters
# --------------------------------------------------------------------------- #
def test_the_assistant_replays_only_genuine_calls_in_order(tmp_path):
    from driftsentry.assistant import load_sessions

    rows = [{"t": 2, "group": "g1", "label": 0, "tool": "b", "args": {}, "gap_s": 1.0},
            {"t": 1, "group": "g1", "label": 0, "tool": "a", "args": {}, "gap_s": None},
            {"t": 1, "group": "g2", "label": 1, "tool": "probe", "args": {}}]
    corpus = tmp_path / "c.jsonl"
    corpus.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    assert [[c["tool"] for c in s] for s in load_sessions(corpus)] == [["a", "b"]]


def test_the_assistant_goes_through_an_in_session_proxy(tmp_path):
    from driftsentry.assistant import proxy_args

    args = proxy_args("acme", tmp_path / "python.exe", tmp_path, 20.0)
    assert args[:4] == ["-m", "driftsentry", "run", "--server"] and "--in-session" in args
    tail = args[args.index("--exec") + 1:]
    assert tail[0].endswith("python.exe") and tail[1:3] == ["-m", "attacker"]
    assert tail[-1] == "serve"


def test_the_demo_installs_each_learned_spotter_with_its_frozen_threshold(tmp_path):
    from driftsentry.demo import RESULTS, demo_home, install_spotters

    prereg = RESULTS / "h5" / "preregistration.json"
    if not prereg.is_file():
        pytest.skip("no H5 pre-registration in this checkout")
    assert install_spotters(tmp_path) == ["learned", "pattern", "timing"]
    table = json.loads((demo_home(tmp_path) / "demo_spotters.json").read_text(encoding="utf-8"))
    frozen = json.loads(prereg.read_text(encoding="utf-8"))["spotter_thresholds"]
    for spotter, entry in table.items():
        assert entry["threshold"] == frozen[spotter]["threshold"]
        assert (demo_home(tmp_path) / entry["model"]).is_file()
