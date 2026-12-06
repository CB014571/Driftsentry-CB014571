"""Table 7 reports every follow-up that has results, H2b and H2c.

Found on 20 Nov 2026: tables.md once listed H2b only, although H2c had a
verdict, so the generated results file disagreed with the report.
"""
from eval import tables


def test_h2c_row_comes_from_its_verdict_and_fails_as_measured():
    row = tables._h2c_row()
    assert row.startswith("| H2c |")
    assert "| FAIL |" in row
    assert "best AUC 0.782" in row
    assert "caught L1 10/10, L6 10/10" in row
    assert "false alarms 9/12 in-session against 3/6 control" in row


def test_table_7_lists_both_follow_ups():
    text = tables.table_followups()
    assert text.startswith("### Table 7.")
    for name in ("| H2b |", "| H2c |"):
        assert name in text
    for gone in ("| H3b |", "| H3c |"):
        assert gone not in text
