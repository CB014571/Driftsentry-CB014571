"""The verify output says what its definition line covers.

Found on 24 Nov 2026: an update check printed "definition : unchanged" and,
below it, "UPDATE: the tool definitions changed". Both were true - the pinned
hash covers names, descriptions and input schemas, while the update check also
reads output schemas and annotations - but together they read as a
contradiction. The labels now say what each one covers.
"""
from types import SimpleNamespace

from driftsentry.__main__ import _print_drift_report


def _report(changed: bool) -> SimpleNamespace:
    return SimpleNamespace(server="acme", mode="residue", embedding_backend="hashing",
                           threshold_ratio=1.5, calibration_source="provisional",
                           definition_changed=changed, verdict="ok", score=0.2,
                           triggered_by=None, tools=[])


def test_definition_line_names_what_the_hash_covers(capsys):
    _print_drift_report(_report(False))
    out = capsys.readouterr().out
    assert "definition : unchanged  (hash of tool names, descriptions and input schemas)" in out


def test_a_changed_hash_still_reads_changed(capsys):
    _print_drift_report(_report(True))
    assert "definition : CHANGED  (hash of" in capsys.readouterr().out
