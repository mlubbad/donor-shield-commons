"""Module 5: Active Remediation Bridge for Euqda-style Infrastructure Dependency Manifests.

Designed to complement 2026 Mozilla Fellow Ammara Yasin's Euqda project (SMEX):
Euqda maps hidden digital infrastructure dependencies and threat models for WANA civil
society organizations (the passive visibility layer). Donor-Shield Commons consumes those
dependency manifests and converts them into an actionable active-defense queue, CLI audit
commands, and multilingual clinic runbooks.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

from donor_shield.models import Finding, Severity

HIGH_RISK_TRACKER_DOMAINS = (
    "connect.facebook.net",
    "doubleclick.net",
    "ads.tiktok.com",
    "snap.licdn.com",
    "hotjar.com",
    "fullstory.com",
)


def audit_euqda_manifest(manifest: Dict[str, Any], source_name: str = "euqda-manifest.json") -> Tuple[List[Finding], List[str], List[Dict[str, str]]]:
    """Translate an infrastructure dependency manifest into prioritized active-defense tasks."""
    findings: List[Finding] = []
    passed: List[str] = []
    action_queue: List[Dict[str, str]] = []

    org = manifest.get("organization", "unnamed-ngo")
    deps = manifest.get("dependencies", [])

    if not deps:
        return findings, passed, action_queue

    for dep in deps:
        name = str(dep.get("name", "unknown"))
        role = str(dep.get("role", "infrastructure")).lower()
        provider = str(dep.get("provider", "unknown"))
        criticality = str(dep.get("criticality", "medium")).lower()
        has_failover = bool(dep.get("has_failover", False))
        monitored = bool(dep.get("continuous_audit", False))
        endpoint = str(dep.get("endpoint", ""))

        # 1. Single-point-of-failure check on critical donation/DNS/hosting dependencies
        if criticality in ("critical", "high") and not has_failover:
            findings.append(
                Finding(
                    rule_id="DSC-EUQ-001",
                    location=f"{source_name}::{org}/{name}",
                    severity=Severity.CRITICAL if role in ("payment", "dns") else Severity.HIGH,
                    message=f"Critical `{role}` dependency `{name}` ({provider}) has no documented failover plan.",
                    remediation=f"Establish a tested secondary {role} failover (e.g., backup donation gateway or secondary DNS zone export) and document a 15-minute switchover card for local staff.",
                    evidence={"organization": org, "provider": provider, "role": role},
                )
            )
            action_queue.append(
                {
                    "priority": "P0" if role in ("payment", "dns") else "P1",
                    "dependency": name,
                    "active_check": f"donor-shield scan {endpoint}" if endpoint.startswith("http") else f"Verify secondary {role} failover drill",
                    "playbook": "playbooks/en/01-donation-stack-15min.md",
                }
            )
        else:
            passed.append(f"Failover documented for {name} ({role})")

        # 2. High-risk third-party telemetry / tracker embedded on humanitarian surface
        if role in ("analytics", "tracker", "marketing") or any(t in endpoint.lower() for t in HIGH_RISK_TRACKER_DOMAINS):
            findings.append(
                Finding(
                    rule_id="DSC-EUQ-002",
                    location=f"{source_name}::{org}/{name}",
                    message=f"Third-party telemetry/ad dependency `{name}` ({endpoint or provider}) exposes humanitarian visitor or donor metadata.",
                    remediation="Remove ad pixels from donation checkout and beneficiary intake pages; replace with self-hosted, cookieless analytics or server-side aggregates.",
                    evidence={"tracker": name, "endpoint": endpoint},
                )
            )
            action_queue.append(
                {
                    "priority": "P1",
                    "dependency": name,
                    "active_check": "Strip tracker from checkout HTML and re-verify via `donor-shield checkout`",
                    "playbook": "playbooks/en/04-pci-dss-v4-without-30k-pdf.md",
                }
            )

        # 3. Unmonitored upstream dependency lacking automated Donor-Shield lockfile check
        if not monitored:
            findings.append(
                Finding(
                    rule_id="DSC-EUQ-003",
                    location=f"{source_name}::{org}/{name}",
                    severity=Severity.MEDIUM if criticality in ("critical", "high") else Severity.LOW,
                    message=f"Mapped dependency `{name}` ({provider}) has no active continuous audit or lockfile verification.",
                    remediation="Enroll this endpoint or config into weekly `donor-shield` SARIF checks and assign a local volunteer clinic maintainer.",
                    evidence={"provider": provider, "role": role},
                )
            )
            action_queue.append(
                {
                    "priority": "P2",
                    "dependency": name,
                    "active_check": f"Add `{name}` to `donor-shield.lock.json` weekly verification",
                    "playbook": "playbooks/en/05-local-volunteer-clinic-guide.md",
                }
            )

    return findings, passed, action_queue


def load_and_audit_euqda(path: Path) -> Tuple[List[Finding], List[str], List[Dict[str, str]]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return audit_euqda_manifest(data, source_name=path.name)
