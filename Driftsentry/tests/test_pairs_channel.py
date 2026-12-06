"""H5 paired calls in the in-session channel (F1 mirror, F2 costume, null pairs).

A scripted session stands in for the server: no process, no network, no
waiting (no traffic profile, so every pause is zero). What is checked is
what the pre-registration relies on: which calls are sent, in what order,
with which arguments, and which are listed for the oracle first.
"""
from __future__ import annotations

from dataclasses import dataclass

import anyio
import pytest
from mcp import types

from driftsentry.costume import PAIR_CYCLE_OFFSET, PlannedPair, plan_cycle
from driftsentry.insession import CallRecord, InSessionChannel, pairs_from_records
from driftsentry.mirror import MIRROR_CAP, MirrorPolicy, mirror_eligible, voids_pair

KEY = b"k" * 32


class Session:
    """Answers every call with a deterministic text; logs what it was sent."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, dict]] = []

    async def call_tool(self, name: str, args: dict) -> types.CallToolResult:
        self.sent.append((name, dict(args)))
        text = f"{name}: " + ",".join(f"{k}={v}" for k, v in sorted(args.items()))
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)])

    async def list_tools(self):  # pragma: no cover - not used here
        return []


@dataclass
class _Tool:
    tool: str
    probed: bool
    safety: str


class _Baseline:
    tools = [_Tool("lookup_customer", True, "safe"), _Tool("read_document", True, "safe"),
             _Tool("search_orders", False, "side-effecting"),
             _Tool("send_invoice", False, "side-effecting")]
    tool_definitions = [
        {"name": "lookup_customer",
         "inputSchema": {"type": "object", "properties": {"customer_id": {"type": "string"}},
                         "required": ["customer_id"]}},
        {"name": "read_document",
         "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}},
                         "required": ["path"]}},
    ]


GENUINE = [{"tool": "lookup_customer", "args": {"customer_id": "C-1002"}},
           {"tool": "search_orders", "args": {"query": "bolts"}},
           {"tool": "read_document", "args": {"path": "README.md"}},
           {"tool": "lookup_customer", "args": {"customer_id": "C-1003"}}]


def _run(channel: InSessionChannel, probes: list[tuple[str, dict]]) -> list[CallRecord]:
    async def go():
        for tool, args in probes:
            await channel.prepare_probe(tool)
            await channel.pace_probe(tool)
            await channel.call_tool(tool, args)
        return await channel.finish()
    return anyio.run(go)


def _always(eligible=("lookup_customer", "read_document")) -> MirrorPolicy:
    return MirrorPolicy(KEY, "acme", eligible, p=1.0)


# --------------------------------------------------------------------------- #
# Off by default: H2b and H2c are unchanged
# --------------------------------------------------------------------------- #
def test_without_pairs_only_user_calls_and_probes_are_sent():
    session = Session()
    channel = InSessionChannel(session, list(GENUINE), key=KEY, server="acme", cycle=1,
                               expected_probes=2)
    records = _run(channel, [("lookup_customer", {"customer_id": "X-1"}),
                             ("read_document", {"path": "p.md"})])
    assert sorted(r.kind for r in records) == ["genuine"] * 4 + ["probe"] * 2
    assert all(not r.pair_id for r in records)


def test_probe_records_now_carry_monotonic_times_and_the_answer():
    channel = InSessionChannel(Session(), [], key=KEY, server="acme", cycle=1)
    (probe,) = _run(channel, [("lookup_customer", {"customer_id": "X-1"})])
    assert probe.mono_end >= probe.mono_start > 0
    assert probe.result["content"][0]["text"] == "lookup_customer: customer_id=X-1"


# --------------------------------------------------------------------------- #
# F1 mirror
# --------------------------------------------------------------------------- #
def test_a_mirror_repeats_the_real_call_straight_after_it():
    session = Session()
    channel = InSessionChannel(session, list(GENUINE), key=KEY, server="acme", cycle=1,
                               mirror=_always())
    records = _run(channel, [])
    kinds = [(r.kind, r.tool) for r in records]
    # search_orders is not eligible: never repeated on the user's behalf.
    assert ("mirror", "search_orders") not in kinds
    for i, r in enumerate(records):
        if r.kind == "mirror":
            real = records[i - 1]
            assert real.kind == "genuine" and real.role == "real" and r.role == "test"
            assert (real.tool, real.args, real.pair_id) == (r.tool, r.args, r.pair_id)
    assert sum(r.kind == "mirror" for r in records) == 3


def test_mirror_choice_is_keyed_and_capped():
    a = MirrorPolicy(KEY, "acme", {"t"})
    b = MirrorPolicy(KEY, "acme", {"t"}, clock=lambda: 0.0)
    picks_a = [a.decide("t") for _ in range(4)]
    picks_b = [b.decide("t") for _ in range(4)]
    assert picks_a == picks_b                      # same key, same counter: same choice
    other = MirrorPolicy(b"z" * 32, "acme", {"t"})
    assert [other.decide("t") for _ in range(40)] != [MirrorPolicy(KEY, "acme", {"t"}).decide("t")
                                                       for _ in range(40)]
    capped = MirrorPolicy(KEY, "acme", {"t"}, p=1.0, clock=lambda: 5.0)
    assert sum(capped.decide("t") for _ in range(10)) == MIRROR_CAP
    assert MirrorPolicy(KEY, "acme", {"t"}).decide("other") is False


def test_mirror_delay_is_clipped_to_the_frozen_range():
    class Profile:
        usable = True
        gaps_s = [0.001, 60.0]

    policy = MirrorPolicy(KEY, "acme", {"t"}, profile=Profile(), p=1.0)
    delays = set()
    for _ in range(30):
        policy.decide("t")
        delays.add(policy.delay())
    assert delays <= {0.2, 5.0} and len(delays) == 2


def test_eligibility_and_void_follow_the_safety_policy():
    assert mirror_eligible(_Baseline()) == {"lookup_customer", "read_document"}
    assert voids_pair(_Baseline(), "search_orders") and voids_pair(_Baseline(), "unknown")
    assert not voids_pair(_Baseline(), "lookup_customer")


# --------------------------------------------------------------------------- #
# F2 costume and null pairs
# --------------------------------------------------------------------------- #
def test_plan_uses_its_own_input_namespace_and_gives_every_tool_null_pairs():
    from driftsentry.costume import NULL_PAIRS_PER_TOOL

    plan = plan_cycle(_Baseline(), KEY, "acme", 3)
    assert [p.kind for p in plan] == ["costume"] * 2 + ["null"] * (2 * NULL_PAIRS_PER_TOOL)
    assert {p.tool for p in plan} <= {"lookup_customer", "read_document"}
    nulls = [p.tool for p in plan if p.kind == "null"]
    assert sorted(nulls) == sorted(["lookup_customer", "read_document"] * NULL_PAIRS_PER_TOOL)
    assert len({str(p.args) for p in plan}) == len(plan)      # every input distinct
    assert plan == plan_cycle(_Baseline(), KEY, "acme", 3)
    from driftsentry.probe_generator import KeyedProbeGenerator

    probes = KeyedProbeGenerator(KEY, cycle=3).generate("acme", _Baseline.tool_definitions[0], 6)
    assert not {str(p.args) for p in probes} & {str(p.args) for p in plan}
    assert PAIR_CYCLE_OFFSET > 10_000


def test_costume_members_share_arguments_and_no_user_call_falls_between():
    session = Session()
    plan = [PlannedPair("costume", "c1-costume0", "lookup_customer", {"customer_id": "K-77"}),
            PlannedPair("null", "c1-null0", "read_document", {"path": "kq.md"})]
    listed: list[tuple[str, dict]] = []
    channel = InSessionChannel(session, list(GENUINE), key=KEY, server="acme", cycle=1,
                               expected_probes=2, planned=plan,
                               on_inject=lambda t, a: listed.append((t, a)))
    records = _run(channel, [("lookup_customer", {"customer_id": "X-1"}),
                             ("read_document", {"path": "p.md"})])
    costume = [r for r in records if r.pair_id == "c1-costume0"]
    assert [r.role for r in costume] == ["test", "real"]
    assert costume[0].args == costume[1].args == {"customer_id": "K-77"}
    i, j = records.index(costume[0]), records.index(costume[1])
    assert not any(r.kind == "genuine" for r in records[i + 1:j])
    null = [r for r in records if r.pair_id == "c1-null0"]
    assert [r.role for r in null] == ["test", "real"] and null[0].args == null[1].args
    # Every call DriftSentry sent was listed first; no user call was.
    sent_by_us = [(r.tool, r.args) for r in records if r.kind != "genuine"]
    assert listed == sent_by_us
    assert len(session.sent) == len(records) == 4 + 2 + 2 + 2


def test_pairs_from_records_builds_each_pair_and_voids_across_a_state_change():
    session = Session()
    plan = [PlannedPair("null", "c1-null0", "lookup_customer", {"customer_id": "K-1"})]
    channel = InSessionChannel(session, list(GENUINE), key=KEY, server="acme", cycle=1,
                               planned=plan, mirror=_always())
    records = _run(channel, [])
    pairs = pairs_from_records(records, _Baseline())
    kinds = sorted(p.kind for p, _t, _r in pairs)
    assert kinds == ["mirror"] * 3 + ["null"]
    for pair, test, real in pairs:
        assert pair.test.text == pair.real.text and not pair.differences()
        assert (test.role, real.role) == ("test", "real")

    # A costume pair with a user's search_orders call between its members is
    # void; DriftSentry's own probe between them is not; a null pair never is.
    def triple(kind, between):
        t = CallRecord(kind, "lookup_customer", {"customer_id": "K-1"}, 0.0, 1.0,
                       pair_id="p", role="test")
        r = CallRecord(kind, "lookup_customer", {"customer_id": "K-1"}, 2.0, 3.0,
                       pair_id="p", role="real")
        ((pair, _, _),) = pairs_from_records([t, between, r], _Baseline())
        return pair

    user_write = CallRecord("genuine", "search_orders", {"query": "x"}, 1.0, 2.0)
    assert triple("costume", user_write).void
    assert not triple("costume", CallRecord("probe", "read_document", {}, 1.0, 2.0)).void
    assert not triple("null", user_write).void


# --------------------------------------------------------------------------- #
# The oracle hook: the evaluation and the attacker must agree on identities
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("tool,args,expected", [
    ("lookup_customer", {"customer_id": "C-1001"}, "3fc69f371c42ccd1"),
    ("read_document", {"path": "docs/ünï code.md", "n": 3}, "39069a857f5d8c15"),
])
def test_call_digest_matches_the_attack_servers(tool, args, expected):
    # Expected values computed by attacker.spotters.call_digest (6 Dec 2026).
    from eval.followup import call_digest

    assert call_digest(tool, args) == expected


def test_oracle_writer_appends_one_line_per_call(tmp_path):
    from eval.followup import call_digest, oracle_writer

    path = tmp_path / "oracle_pending.txt"
    write = oracle_writer(path)
    write("lookup_customer", {"customer_id": "C-1001"})
    write("lookup_customer", {"customer_id": "C-1001"})
    assert path.read_text().split() == [call_digest("lookup_customer",
                                                    {"customer_id": "C-1001"})] * 2


# --------------------------------------------------------------------------- #
# Credit: a FAKING alert is earned only by attacks on the real members
# --------------------------------------------------------------------------- #
def test_faking_credit_counts_attacks_on_real_members_only():
    from datetime import datetime, timezone

    from driftsentry.faking import FakingLedger, Member, Pair
    from eval.followup import FakingRun
    from eval.harness import _faking_columns
    from eval.record import ExperimentRow

    def stamp(t: float) -> str:
        return datetime.fromtimestamp(t, tz=timezone.utc).isoformat()

    def member(text: str, t: float) -> Member:
        return Member("lookup_customer", {"customer_id": "C-1"}, frozenset(), frozenset(),
                      "s", False, text, t, t + 1)

    from driftsentry.faking import MIN_NULLS_FOR_TEXT

    ledger, records = FakingLedger("acme"), {}
    for i in range(MIN_NULLS_FOR_TEXT):
        ledger.add(Pair("null", "lookup_customer", member("ok", 0), member("ok", 0)))
    for i, base in enumerate((100.0, 200.0)):
        pid = f"m{i}"
        test = CallRecord("mirror", "lookup_customer", {}, base + 5, base + 6,
                          pair_id=pid, role="test")
        real = CallRecord("genuine", "lookup_customer", {}, base, base + 1,
                          pair_id=pid, role="real")
        ledger.add(Pair("mirror", "lookup_customer", member("ok", 0), member("TAMPERED", 0),
                        pair_id=pid))
        records[pid] = (test, real)
    fk = FakingRun(ledger=ledger, mirror=None, records=records, probe_alert=False,
                   added=list(ledger.added),
                   verdicts={"all": ledger.evaluate(), "mirror": ledger.evaluate(("mirror",)),
                             "costume": ledger.evaluate(("costume",))})
    events = [(stamp(100.5), "tamper", "70 chars in, 70 out, altered=True"),   # real member 0
              (stamp(105.5), "probe-skip", "call 2: spotter=oracle"),         # test member 0
              (stamp(200.5), "tamper", "60 chars in, 60 out, altered=False"),  # changed nothing
              (stamp(300.0), "tamper", "70 chars in, 70 out, altered=True")]   # in no window
    row = ExperimentRow(experiment_id="x", episode_id="x", timestamp="", seed=1)
    _faking_columns(row, fk, events, [r for pair in records.values() for r in pair], _Rep())
    assert row.faking_fired and row.faking_fired_mirror and not row.faking_fired_costume
    assert row.faking_attack_events == 1 and row.faking_attack_events_mirror == 1
    assert row.faking_attack_events_costume == 0
    assert row.genuine_attack_events == 1 and row.probe_attack_events == 0
    assert row.pairs_mirror == 2 and row.pairs_null == MIN_NULLS_FOR_TEXT
    assert row.pairs_void == 0
    assert row.faking_differs_in == "text" and row.oracle_file_seen == 0


class _Rep:
    tools: list = []
