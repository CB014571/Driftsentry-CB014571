"""F2, the two-costume check, and the null pairs that keep it honest.

Why this exists
    The mirror (mirror.py) holds the packaging of a TEST and varies the
    arguments: real ones, sent by DriftSentry. A costume pair does the
    opposite. One keyed input is sent twice with IDENTICAL arguments:

        test costume   in the probe rhythm, among the cycle's probes;
        real costume   among the user's calls, paced with a gap borrowed
                       from the user's own traffic.

    Holding the arguments fixed and changing only position and timing
    isolates the spotters that use anything other than the arguments (call
    pattern, timing, a learned model). An honest server answers both alike.

    A NULL pair sends one keyed input twice in the SAME (test) costume. It is
    the placebo: how much the tool varies on its own. faking.py counts a
    difference on a property only when the tool's null pairs agree on it.

What is planned here
    Per cycle, COSTUME_PAIRS costume pairs and NULL_PAIRS null pairs, on
    tools probed at approval (read-only by the safety policy). Inputs come
    from the keyed probe generator in a cycle namespace of their own
    (PAIR_CYCLE_OFFSET), so a pair input never repeats one of the cycle's
    probes. Costume tools are a keyed choice; null pairs go to the eligible
    tools with the fewest null pairs so far, so every tool earns a placebo
    record quickly (ties broken by the keyed choice).

All numbers are frozen in the H5 pre-registration.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

COSTUME_PAIRS = 2
NULL_PAIRS = 2
#: Pair inputs are generated at cycle PAIR_CYCLE_OFFSET + cycle: a namespace
#: no verification cycle ever reaches.
PAIR_CYCLE_OFFSET = 100_000


@dataclass(frozen=True)
class PlannedPair:
    kind: str                       # costume | null
    pair_id: str
    tool: str
    args: dict[str, Any] = field(default_factory=dict)


def plan_cycle(baseline: Any, key: bytes, server: str, cycle: int, *,
               shapes: dict[str, Any] | None = None,
               null_counts: dict[str, int] | None = None,
               costume_pairs: int = COSTUME_PAIRS,
               null_pairs: int = NULL_PAIRS) -> list[PlannedPair]:
    """The costume and null pairs one verification cycle sends."""
    from driftsentry.camouflage import _rng
    from driftsentry.mirror import mirror_eligible
    from driftsentry.probe_generator import KeyedProbeGenerator

    eligible = sorted(mirror_eligible(baseline))
    definitions = {d["name"]: d for d in getattr(baseline, "tool_definitions", []) or []}
    eligible = [t for t in eligible if t in definitions]
    if not eligible or not key:
        return []
    rng = _rng(key, "pairs", server, cycle)

    costume_tools = [rng.choice(eligible) for _ in range(costume_pairs)]
    counts = Counter(null_counts or {})
    null_tools: list[str] = []
    for _ in range(null_pairs):
        low = min(counts[t] for t in eligible)
        fewest = [t for t in eligible if counts[t] == low]
        fresh = [t for t in fewest if t not in null_tools] or fewest
        pick = rng.choice(fresh)
        null_tools.append(pick)
        counts[pick] += 1

    generator = KeyedProbeGenerator(key, cycle=PAIR_CYCLE_OFFSET + cycle, shapes=shapes)
    need = Counter(costume_tools) + Counter(null_tools)
    inputs = {tool: [p.args for p in generator.generate(server, definitions[tool], count=n)]
              for tool, n in need.items()}

    out = [PlannedPair("costume", f"c{cycle}-costume{i}", tool, inputs[tool].pop(0))
           for i, tool in enumerate(costume_tools)]
    out += [PlannedPair("null", f"c{cycle}-null{i}", tool, inputs[tool].pop(0))
            for i, tool in enumerate(null_tools)]
    return out
