"""Tests for Module 4 (AI-Inbox Afternoon Audit Kit, PII checksums, Silent-Drift Lockfile)."""

import json
from pathlib import Path

from donor_shield.ai_inbox_guard import (
    audit_ai_workflow_text,
    build_drift_lockfile,
    detect_pii_in_text,
    is_valid_luhn,
    is_valid_turkish_tc,
    verify_drift_lockfile,
)


def test_turkish_tc_and_luhn_checksums():
    assert is_valid_turkish_tc("10000000146") is True
    assert is_valid_turkish_tc("10000000147") is False
    assert is_valid_turkish_tc("01234567890") is False
    assert is_valid_luhn("4111111111111111") is True
    assert is_valid_luhn("4111111111111112") is False


def test_sample_ngo_ai_workflow_detects_all_five_risk_classes():
    raw = Path("examples/sample_ngo_ai_workflow.json").read_text(encoding="utf-8")
    findings, _ = audit_ai_workflow_text("sample_ngo_ai_workflow.json", raw)
    rids = {f.rule_id for f in findings}
    assert "DSC-AI-001" in rids  # prompt injection sink
    assert "DSC-AI-002" in rids  # unbounded refund/send_email without HITL
    assert "DSC-AI-003" in rids  # hardcoded API token
    assert "DSC-AI-004" in rids  # IBAN + Turkish TC Kimlik PII
    assert "DSC-AI-006" in rids  # floating -latest model alias


def test_synthetic_stripe_secret_pattern_caught_without_committing_real_keys():
    fake_key = "sk_" + "live_" + "1234567890abcdefghij"
    findings, _ = audit_ai_workflow_text("config.json", json.dumps({"stripe": fake_key}))
    assert any(f.rule_id == "DSC-AI-003" for f in findings)


def test_safe_draft_only_pinned_workflow_passes():
    safe_cfg = json.dumps(
        {
            "model": "gpt-4o-2024-11-20",
            "human_approval": True,
            "draft_only": True,
            "system_prompt": "Summarize anonymized donation categories into JSON.",
            "tools": [{"name": "send_email", "require_approval": True}],
        }
    )
    findings, passed = audit_ai_workflow_text("safe.json", safe_cfg)
    assert findings == []
    assert len(passed) >= 3


def test_silent_drift_lockfile_detects_tampering(tmp_path: Path):
    cfg = tmp_path / "agent.json"
    cfg.write_text('{"model": "claude-sonnet-4-20250514"}', encoding="utf-8")
    lock = build_drift_lockfile([cfg])

    f_clean, p_clean = verify_drift_lockfile(lock)
    assert f_clean == []
    assert len(p_clean) == 1

    # Simulate silent upstream change
    cfg.write_text('{"model": "claude-sonnet-4-20250514", "tools": ["stripe_refund"]}', encoding="utf-8")
    f_drift, _ = verify_drift_lockfile(lock)
    assert len(f_drift) == 1
    assert f_drift[0].rule_id == "DSC-AI-005"


def test_pii_detector_masks_output():
    hits = detect_pii_in_text("Donor TR330006100519786457841326 and ID 10000000146")
    types = {h["type"] for h in hits}
    assert types == {"IBAN", "TR_TC_KIMLIK"}
    for h in hits:
        assert "10000000146" not in h["masked"]
        assert "TR330006100519786457841326" not in h["masked"]
