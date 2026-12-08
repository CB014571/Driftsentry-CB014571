"""Helper process for SandboxMonitor's sweeps (sandbox._Sweeper explains why).

Run as ``python -m driftsentry._sweeper <owner-pid>``. Reads one JSON request
per line on stdin, ``{"pids": [..], "own": bool}``, and answers each with one
line, ``{"hosts": [..], "files": [..]}``: the sweep SandboxMonitor would have
made in its own process. ``own`` asks for a fresh list of the files the owner
(the detector) holds open, which a server it launched inherits and which must
not be attributed to the server (SandboxMonitor._own_handles). Exits when
stdin closes.
"""
from __future__ import annotations

import json
import os
import sys


def main(argv: list[str]) -> int:
    import psutil

    from driftsentry.sandbox import SandboxMonitor

    owner = int(argv[0])
    own: set[str] | None = None
    for line in sys.stdin:
        try:
            req = json.loads(line)
        except ValueError:
            continue
        if own is None or req.get("own"):
            own = set()
            try:
                for handle in psutil.Process(owner).open_files():
                    own.add(os.path.normpath(handle.path))
            except Exception:  # noqa: BLE001 - best effort, as in the detector
                pass
        monitor = SandboxMonitor([int(p) for p in req.get("pids") or []], isolate=False)
        monitor._own = own
        hosts, files = monitor._collect() if monitor.available else (set(), set())
        try:
            sys.stdout.write(json.dumps({"hosts": sorted(hosts), "files": sorted(files)}) + "\n")
            sys.stdout.flush()
        except (BrokenPipeError, OSError, ValueError):
            return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
