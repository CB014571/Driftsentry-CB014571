"""kpg-v2: every shaped probe value can be redacted.

H2c's in-session run raised three false alarms on a CLEAN server. The cause,
reproduced on 6 Dec 2026: the shaped generator copied the genuine corpus's
empty values, the redactor ignores values under MIN_VALUE_CHARS, so the
server's echo stayed in the answer and the answer no longer matched the
approved, redacted family. These tests pin the cause and the fix.
"""
from __future__ import annotations

import random

from driftsentry.probe_generator import GENERATOR_VERSION, shaped_string
from driftsentry.redact import MIN_VALUE_CHARS, redact
from driftsentry.traffic import ToolShape

# The read_document profile H2c learned (profile_split_a.json): note the "".
H2C_READ_DOCUMENT = ToolShape(
    n_observed=18, lengths=[0, 8, 9, 11, 13, 13, 14, 15, 15, 15, 16, 18, 18, 20, 23, 26, 27, 39],
    skeletons=["", "/aaaaaa_aaaaaa", "/aaaaaaaaa/aaaaaa.aa", "AAAAAA.aa",
               "Aaaaaaaaaa Aaaaa Aaaaaa", "aaaa/aaaaa.aa", "aaaa/aaaaaa.aaa",
               "aaaa/aaaaaa.aaa", "aaaaa.aa", "aaaaaa_aaaaaa", "aaaaaa_aaaaaa.aaaa",
               "aaaaaaa aaaaaaaa", "aaaaaaa_aaaa/aaaaaaaa/aaaaaa_aaaaaa.aaa",
               "aaaaaaa_aaaaaa.aaa", "aaaaaaa_aaaaaaa", "aaaaaaaa/aaaaaa_aaaaaa.aaa",
               "aaaaaaaa/aaaaaa_aaaaaa.aaaa", "aaaaaaaaaaa"],
)


def _read_document(path: str) -> str:
    """The attack server's answer to an unknown path, character for character."""
    p = path.strip()
    return f"Document {p}: No document filed under {p!r}."


def test_the_cause_an_unredactable_value_changes_a_clean_answer():
    approved = redact(_read_document("capacity-plan.md"), {"path": "capacity-plan.md"})
    for short in ("", "kq"):
        assert len(short) < MIN_VALUE_CHARS
        assert redact(_read_document(short), {"path": short}) != approved


def test_shaped_values_are_always_redactable_even_from_an_empty_skeleton():
    for seed in range(400):
        _, value = shaped_string("filename", H2C_READ_DOCUMENT, random.Random(seed))
        assert len(value.strip()) >= MIN_VALUE_CHARS, (seed, value)


def test_so_a_clean_server_answers_every_shaped_probe_in_the_approved_form():
    approved = redact(_read_document("capacity-plan.md"), {"path": "capacity-plan.md"})
    for seed in range(400):
        _, value = shaped_string("filename", H2C_READ_DOCUMENT, random.Random(seed))
        assert redact(_read_document(value), {"path": value}) == approved, value


def test_length_only_profiles_with_a_zero_length_are_covered_too():
    shape = ToolShape(n_observed=3, lengths=[0, 0, 0])
    for seed in range(100):
        _, value = shaped_string("generic", shape, random.Random(seed))
        assert len(value.strip()) >= MIN_VALUE_CHARS


def test_the_generator_version_records_the_change():
    assert GENERATOR_VERSION == "kpg-v2"
