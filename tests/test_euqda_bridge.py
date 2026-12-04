"""Tests for Module 5 (Euqda passive dependency map -> active remediation bridge)."""

from pathlib import Path

from donor_shield.euqda_bridge import load_and_audit_euqda


def test_euqda_manifest_converts_into_prioritized_active_remediation():
    findings, passed, queue = load_and_audit_euqda(Path("examples/sample_euqda_manifest.json"))
    rids = {f.rule_id for f in findings}
    assert "DSC-EUQ-001" in rids  # single-point-of-failure critical payment/DNS
    assert "DSC-EUQ-002" in rids  # Meta pixel on humanitarian portal
    assert "DSC-EUQ-003" in rids  # unmonitored dependencies
    assert any(item["priority"] == "P0" for item in queue)
    assert len(passed) >= 1
