"""init wires each server into the product's protect step, and restore undoes it.

Found on 24 Nov 2026: `driftsentry init` launched servers with a plain
`driftsentry run`, so a client onboarded with it got the relay but not the
in-session verification and real-call guard that release 1.1.0 calls protect.
"""
from driftsentry.clientconfig import is_wrapped, unwrap_entry, wrap_entry

ENTRY = {"command": "python", "args": ["-m", "mcp_server_time"], "cwd": "C:/servers/time",
         "env": {"TZ_TOKEN": "secret-value"}}
LAUNCHER = ("driftsentry.exe", [])


def test_wrapped_entry_runs_in_session():
    args = wrap_entry("time", ENTRY, LAUNCHER)["args"]
    assert args[:4] == ["run", "--server", "time", "--in-session"]
    assert args.index("--in-session") < args.index("--exec")


def test_wrapped_entry_is_recognised_and_unwraps_to_the_original():
    wrapped = wrap_entry("time", ENTRY, LAUNCHER)
    assert is_wrapped(wrapped)
    assert unwrap_entry(wrapped) == ENTRY


def test_secret_values_never_reach_the_command_line():
    wrapped = wrap_entry("time", ENTRY, LAUNCHER)
    assert "secret-value" not in " ".join(wrapped["args"])
    assert "TZ_TOKEN" in wrapped["args"]
