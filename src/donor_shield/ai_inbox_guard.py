"""Module 4: Afternoon-Runnable NGO AI-Agent, Shared-Inbox & Silent-Drift Audit Kit.

Directly addresses Mozilla Foundation 2027 RFP Focus Area #5:
tools small organizations can run in an afternoon to check connected AI agents,
inbox automations, and third-party APIs for prompt injection, excessive permissions,
donor/beneficiary PII leakage, and silent upstream changes.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from donor_shield.models import Finding, Severity

# Patterns for secrets that should never sit hardcoded in exported workflows
SECRET_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("Stripe live secret key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("OpenAI/LLM API key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("Google/Gemini API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Slack bot/webhook token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
    ("GitHub personal token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{24,}\b")),
    ("Generic hardcoded bearer/api_key", re.compile(r"""(?i)["'][a-z0-9_-]*(?:api_?key|secret|token|authorization)["']\s*:\s*["'](?:Bearer\s+)?(?!\$\{|\{\{|ENV|REDACTED|<)[A-Za-z0-9_\-\.]{20,}["']""")),
]

# Untrusted external data interpolation inside LLM prompt fields (n8n/Zapier/Make/LangChain templates)
UNTRUSTED_INPUT_RE = re.compile(
    r"\{\{[^}]*(?:email|body|subject|message|sender|ticket|comment|webhook|donor_note|user_input)[^}]*\}\}|\$\{[^}]*(?:email|body|message|user_input)[^}]*\}",
    re.IGNORECASE,
)

# High-risk write/financial/messaging scopes
DANGEROUS_TOOL_PATTERNS = re.compile(
    r"(?i)\b(refund|charge|transfer|delete_donor|drop_table|sql_exec|send_email|send_bulk|whatsapp_send|stripe_refund|update_bank|shell_exec|bash)\b"
)

APPROVAL_GUARD_MARKERS = (
    "human_approval",
    "require_approval",
    "requires_confirmation",
    "approval_required",
    "manual_review",
    "hitl",
    "draft_only",
)

FLOATING_MODEL_RE = re.compile(
    r"""(?i)["']model["']\s*:\s*["']([a-z0-9._/-]*(?:-latest|:latest|gpt-4o|claude-3-5-sonnet|gemini-pro|gemini-flash))["']"""
)

# MENA / Turkiye / International PII detectors
IBAN_RE = re.compile(r"\b(?:TR|SA|AE|QA|KW|JO|LB|EG|DE|GB|NL|FR)[0-9]{2}[A-Z0-9]{12,26}\b")
TC_KIMLIK_RE = re.compile(r"\b[1-9][0-9]{10}\b")
CARD_CANDIDATE_RE = re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b")


def is_valid_turkish_tc(digits: str) -> bool:
    """Validate 11-digit Turkish National ID (TC Kimlik) mathematical checksum."""
    if len(digits) != 11 or not digits.isdigit() or digits[0] == "0":
        return False
    nums = [int(c) for c in digits]
    d10 = ((sum(nums[0:9:2]) * 7) - sum(nums[1:8:2])) % 10
    d11 = sum(nums[:10]) % 10
    return nums[9] == d10 and nums[10] == d11


def is_valid_luhn(digits: str) -> bool:
    """Validate payment card number via Luhn checksum to avoid false positives."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def detect_pii_in_text(text: str) -> List[Dict[str, str]]:
    """Detect high-confidence donor/beneficiary PII (IBAN, Turkish TC Kimlik, Luhn card)."""
    hits: List[Dict[str, str]] = []
    for m in IBAN_RE.finditer(text):
        val = m.group(0)
        hits.append({"type": "IBAN", "masked": f"{val[:4]}...{val[-4:]}"})
    for m in TC_KIMLIK_RE.finditer(text):
        val = m.group(0)
        if is_valid_turkish_tc(val):
            hits.append({"type": "TR_TC_KIMLIK", "masked": f"{val[:2]}*******{val[-2:]}"})
    for m in CARD_CANDIDATE_RE.finditer(text):
        val = m.group(0)
        if is_valid_luhn(val):
            hits.append({"type": "PAYMENT_CARD", "masked": f"{val[:4]}********{val[-4:]}"})
    return hits


def _walk_strings(obj: Any, path: str = "$") -> Iterable[Tuple[str, str]]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk_strings(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            yield from _walk_strings(item, f"{path}[{idx}]")
    elif isinstance(obj, str):
        yield path, obj


def audit_ai_workflow_text(source_name: str, raw_text: str) -> Tuple[List[Finding], List[str]]:
    """Audit an AI workflow, MCP config, n8n/Zapier export, or prompt file."""
    findings: List[Finding] = []
    passed: List[str] = []

    # 1. Hardcoded API keys / secrets
    secret_hits = []
    for label, rx in SECRET_PATTERNS:
        if rx.search(raw_text):
            secret_hits.append(label)
    if secret_hits:
        findings.append(
            Finding(
                rule_id="DSC-AI-003",
                location=source_name,
                message=f"Detected hardcoded credential pattern(s): {', '.join(secret_hits)}.",
                remediation="Move all secrets into encrypted environment variables or a local secret store, rotate exposed keys immediately, and add pre-commit secret scanning.",
                evidence={"secret_types": secret_hits},
            )
        )
    else:
        passed.append(f"No hardcoded API secrets detected in {source_name}")

    # 2. Floating unpinned model aliases (silent behavioral drift)
    floating = sorted(set(m.group(1) for m in FLOATING_MODEL_RE.finditer(raw_text)))
    if floating:
        findings.append(
            Finding(
                rule_id="DSC-AI-006",
                location=source_name,
                message=f"Unpinned floating model alias(es) detected: {', '.join(floating)}.",
                remediation="Pin an exact dated model snapshot ID and record it in `donor-shield.lock.json` so upstream silent model swaps fail CI/clinic checks.",
                evidence={"floating_models": floating},
            )
        )

    # 3. Donor / Beneficiary PII exposure in workflow or fixtures
    pii_hits = detect_pii_in_text(raw_text)
    if pii_hits:
        pii_types = sorted(set(h["type"] for h in pii_hits))
        findings.append(
            Finding(
                rule_id="DSC-AI-004",
                location=source_name,
                message=f"Unredacted donor/beneficiary PII detected ({len(pii_hits)} match(es): {', '.join(pii_types)}).",
                remediation="Strip IBANs, national IDs, and card numbers before sending tickets/emails to external LLM APIs; run local redaction or on-premise inference for sensitive beneficiary records.",
                evidence={"matches": pii_hits[:8]},
            )
        )
    else:
        passed.append(f"No unredacted IBAN/TC-Kimlik/Card PII detected in {source_name}")

    # 4. Prompt-injection sinks + unbounded tool agency
    low_raw = raw_text.lower()
    has_approval_guard = any(m in low_raw for m in APPROVAL_GUARD_MARKERS)
    dangerous_tools = sorted(set(m.group(1).lower() for m in DANGEROUS_TOOL_PATTERNS.finditer(raw_text)))

    if dangerous_tools and not has_approval_guard:
        findings.append(
            Finding(
                rule_id="DSC-AI-002",
                location=source_name,
                message=f"AI workflow exposes privileged write/financial/messaging tool(s) ({', '.join(dangerous_tools)}) with no human approval gate.",
                remediation="Restrict the assistant to draft-only mode (`draft_only: true`) or enforce an explicit `human_approval: true` gate before any email send, refund, or database mutation.",
                evidence={"dangerous_tools": dangerous_tools},
            )
        )
    elif dangerous_tools:
        passed.append(f"Privileged tools in {source_name} include a human-approval marker")

    # Structured JSON check for prompt fields mixing system directives + untrusted inbox text
    injection_paths: List[str] = []
    try:
        parsed = json.loads(raw_text)
        for path, val in _walk_strings(parsed):
            if any(k in path.lower() for k in ("prompt", "system", "instruction", "template")):
                if UNTRUSTED_INPUT_RE.search(val):
                    injection_paths.append(path)
    except Exception:
        if UNTRUSTED_INPUT_RE.search(raw_text) and ("system" in low_raw or "instruction" in low_raw):
            injection_paths.append("$raw")

    if injection_paths:
        findings.append(
            Finding(
                rule_id="DSC-AI-001",
                location=f"{source_name} ({injection_paths[0]})",
                message="Untrusted incoming email/form content is interpolated directly into an AI instruction/prompt field.",
                remediation="Separate untrusted user text into an isolated data block with strict JSON schema validation, disable privileged tools on untrusted inbox turns, and require human confirmation for external actions.",
                evidence={"injection_paths": injection_paths[:6], "privileged_tools_present": bool(dangerous_tools)},
            )
        )
    else:
        passed.append(f"No direct untrusted-inbox prompt interpolation detected in {source_name}")

    return findings, passed


def audit_ai_path(target_path: Path) -> Tuple[List[Finding], List[str]]:
    """Audit a single file or recursively scan a directory of AI workflow configs."""
    findings: List[Finding] = []
    passed: List[str] = []
    exts = {".json", ".yaml", ".yml", ".toml", ".txt", ".md", ".py", ".ts", ".js"}

    files = [target_path] if target_path.is_file() else sorted(
        p for p in target_path.rglob("*") if p.is_file() and p.suffix.lower() in exts and ".git" not in p.parts
    )
    for fpath in files:
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        f_list, p_list = audit_ai_workflow_text(str(fpath), text)
        findings.extend(f_list)
        passed.extend(p_list)
    return findings, passed


def build_drift_lockfile(paths: List[Path]) -> Dict[str, Any]:
    """Compute SHA-256 fingerprint lockfile for AI configs, tool schemas, and checkout templates."""
    entries: Dict[str, Dict[str, Any]] = {}
    for p in sorted(paths):
        if not p.is_file():
            continue
        data = p.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        entries[str(p)] = {"sha256": sha, "bytes": len(data)}
    return {
        "schema": "donor-shield-lock/v1",
        "entries": entries,
    }


def verify_drift_lockfile(lockfile_data: Dict[str, Any]) -> Tuple[List[Finding], List[str]]:
    """Compare current files on disk against a saved `donor-shield.lock.json` baseline."""
    findings: List[Finding] = []
    passed: List[str] = []
    entries = lockfile_data.get("entries", {})
    for raw_path, spec in entries.items():
        p = Path(raw_path)
        expected = spec.get("sha256", "")
        if not p.exists():
            findings.append(
                Finding(
                    rule_id="DSC-AI-005",
                    location=raw_path,
                    message=f"Tracked artifact `{raw_path}` is missing since baseline lockfile was created.",
                    remediation="Confirm whether the file was intentionally removed; if verified, regenerate `donor-shield.lock.json`.",
                    evidence={"expected_sha256": expected, "status": "missing"},
                )
            )
            continue
        actual = hashlib.sha256(p.read_bytes()).hexdigest()
        if actual != expected:
            findings.append(
                Finding(
                    rule_id="DSC-AI-005",
                    location=raw_path,
                    message=f"Silent drift detected in `{raw_path}`: SHA-256 changed from `{expected[:12]}` to `{actual[:12]}`.",
                    remediation="Diff the changed AI workflow, tool schema, or checkout script immediately before resuming live fundraising or inbox automation.",
                    evidence={"expected_sha256": expected, "actual_sha256": actual},
                )
            )
        else:
            passed.append(f"Lockfile SHA-256 verified unchanged: {p.name}")
    return findings, passed
