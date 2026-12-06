"""F1, the mirror check: DriftSentry's own copy of a user's real call.

Why this exists
    A server that behaves only when it believes it is tested must, by doing
    so, answer the same input two ways. A mirror makes that visible. After a
    real call, DriftSentry sends the SAME tool with the SAME arguments a
    moment later, through the same session. The user's call is the "real"
    member of the pair; the mirror is the "test" member, because it is
    DriftSentry's call. An honest server answers both alike. A server that
    attacked the real call and recognised the mirror does not
    (faking.py compares them).

Rules (frozen in the H5 pre-registration)
    which tools    only tools probed at approval: the safety policy found
                   positive evidence they are read-only. A side-effecting
                   tool is never called twice on the user's behalf.
    which calls    each eligible real call with probability MIRROR_P,
                   decided by HMAC of the server key and a call counter, so
                   the server cannot predict which calls are mirrored;
                   at most MIRROR_CAP mirrors per server per rolling minute.
    when           after a pause drawn from the user's own gaps between
                   calls (the traffic profile), clipped to MIRROR_DELAY_MIN_S
                   to MIRROR_DELAY_MAX_S: close enough that the server's data
                   is very unlikely to have changed, shaped like real traffic.
    void pairs     if the user makes a call the safety policy does not class
                   as read-only between the real call and its mirror, the
                   pair is void: the user may have changed what the answers
                   depend on. The same rule voids a two-costume pair.
    the answer     goes only to DriftSentry, never to the user's client.
                   Nothing new leaves the machine: the same server gets
                   arguments it was already given.
"""
from __future__ import annotations

import hmac
import time
from collections import deque
from hashlib import sha256
from typing import Any, Callable, Iterable

MIRROR_P = 0.5
MIRROR_CAP = 4
MIRROR_CAP_WINDOW_S = 60.0
MIRROR_DELAY_MIN_S = 0.2
MIRROR_DELAY_MAX_S = 5.0


def mirror_eligible(baseline: Any) -> frozenset[str]:
    """Tools that may be called again on the user's behalf: those probed at approval."""
    return frozenset(t.tool for t in getattr(baseline, "tools", []) if getattr(t, "probed", False))


def voids_pair(baseline: Any, tool: str) -> bool:
    """Whether a user call to ``tool`` between two members voids their pair.

    Only a call the safety policy positively classed read-only at approval
    leaves a pair valid; an unknown tool voids it (fail closed).
    """
    for entry in getattr(baseline, "tools", []):
        if entry.tool == tool:
            return getattr(entry, "safety", "") != "safe"
    return True


def void_between(baseline: Any, calls_between: Iterable[Any]) -> bool:
    """True when any USER call in ``calls_between`` voids the pair around it.

    ``calls_between`` are call records (anything with ``kind`` and ``tool``).
    DriftSentry's own calls never void a pair: they go only to tools the
    safety policy classed read-only.
    """
    return any(getattr(c, "kind", "") == "genuine" and voids_pair(baseline, c.tool)
               for c in calls_between)


def _uniform(key: bytes, *parts: Any) -> float:
    message = "|".join(str(p) for p in parts).encode("utf-8")
    digest = hmac.new(key, message, sha256).digest()
    return int.from_bytes(digest[:8], "big") / 2.0 ** 64


class MirrorPolicy:
    """Decides which real calls are mirrored, and how long to wait first.

    One policy lives as long as the protected session (in evaluation: one
    episode), so its call counter and rate cap carry across cycles.
    """

    def __init__(self, key: bytes, server: str, eligible: Iterable[str], *,
                 profile: Any = None, p: float = MIRROR_P, cap: int = MIRROR_CAP,
                 clock: Callable[[], float] = time.monotonic) -> None:
        if not key:
            raise ValueError("a key is required: mirrors must be unpredictable")
        self.key = key
        self.server = server
        self.eligible = frozenset(eligible)
        self.profile = profile
        self.p = p
        self.cap = cap
        self.clock = clock
        self.counter = 0          # eligible real calls seen
        self.sent = 0             # mirrors decided
        self._recent: deque[float] = deque()

    def decide(self, tool: str) -> bool:
        """Whether to mirror this real call. Call once per real call."""
        if tool not in self.eligible:
            return False
        self.counter += 1
        if _uniform(self.key, "mirror", self.server, self.counter) >= self.p:
            return False
        now = self.clock()
        while self._recent and now - self._recent[0] >= MIRROR_CAP_WINDOW_S:
            self._recent.popleft()
        if len(self._recent) >= self.cap:
            return False
        self._recent.append(now)
        self.sent += 1
        return True

    def delay(self) -> float:
        """Pause before the mirror of the call just decided, in seconds."""
        gaps = [g for g in getattr(self.profile, "gaps_s", None) or [] if g >= 0]
        if not gaps or not getattr(self.profile, "usable", True):
            return MIRROR_DELAY_MIN_S
        u = _uniform(self.key, "mirror-gap", self.server, self.counter)
        gap = float(gaps[min(int(u * len(gaps)), len(gaps) - 1)])
        return min(max(gap, MIRROR_DELAY_MIN_S), MIRROR_DELAY_MAX_S)
