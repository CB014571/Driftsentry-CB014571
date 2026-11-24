"""DriftSentry — a proxy-based detector for behavioural rug-pull attacks in the
Model Context Protocol.

DriftSentry sits between an MCP client and an MCP server as a resident proxy. At
approval time it captures a *behavioural* baseline of each tool (not just a hash
of its definition) and then re-verifies it, from inside the user's own session
with `run --in-session`, so it can detect rug pulls that leave the tool
definition byte-for-byte unchanged — the class of attack that hash-only scanners
(mcp-scan, Snyk Agent Scan) miss. Updates are checked against what their new tool
definitions declare (residue.py).

Repository layout:
    Driftsentry/driftsentry/         the detector (this package)
    Driftsentry/eval/                the evaluation harness
    mcp rug pull attack server/      the adversarial MCP server, a separate
                                     project that never imports this package
                                     and is never imported by it
"""

__version__ = "1.1.0"
