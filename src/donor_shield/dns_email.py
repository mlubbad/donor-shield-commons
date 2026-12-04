"""Module 2: Anti-spoofing DNS & fundraising email checks (SPF, DMARC, CAA)."""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple

from donor_shield.models import Finding, Severity


def audit_dns_records(
    domain: str,
    txt_records: List[str],
    dmarc_records: List[str],
    caa_records: Optional[List[str]] = None,
) -> Tuple[List[Finding], List[str]]:
    """Pure deterministic SPF, DMARC, and CAA evaluator (works online or offline)."""
    findings: List[Finding] = []
    passed: List[str] = []

    spf_list = [r.strip('"') for r in txt_records if "v=spf1" in r.lower()]
    if not spf_list:
        findings.append(
            Finding(
                rule_id="DSC-DNS-001",
                location=f"dns://{domain}/TXT",
                message=f"No SPF record found for {domain}; anyone can forge fundraising appeal emails.",
                remediation=f"Publish a TXT record on {domain}: `v=spf1 include:<your-mail-provider> -all`.",
            )
        )
    else:
        spf = spf_list[0].lower()
        if "+all" in spf or "?all" in spf:
            findings.append(
                Finding(
                    rule_id="DSC-DNS-001",
                    location=f"dns://{domain}/TXT",
                    severity=Severity.CRITICAL if "+all" in spf else Severity.HIGH,
                    message=f"SPF record uses permissive qualifier (`{spf_list[0]}`).",
                    remediation="Replace `+all` or `?all` with `~all` during rollout, then tighten to `-all`.",
                    evidence={"spf": spf_list[0]},
                )
            )
        else:
            passed.append(f"SPF record configured ({spf_list[0][:60]})")

    dmarc_list = [r.strip('"') for r in dmarc_records if "v=dmarc1" in r.lower()]
    if not dmarc_list:
        findings.append(
            Finding(
                rule_id="DSC-DNS-002",
                location=f"dns://_dmarc.{domain}/TXT",
                message=f"No DMARC policy published at _dmarc.{domain}.",
                remediation=f"Publish `_dmarc.{domain}` TXT: `v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@{domain}` (upgrade to `p=reject` after 14 days of clean reports).",
            )
        )
    else:
        dmarc = dmarc_list[0].lower()
        if "p=none" in dmarc:
            findings.append(
                Finding(
                    rule_id="DSC-DNS-002",
                    location=f"dns://_dmarc.{domain}/TXT",
                    severity=Severity.MEDIUM,
                    message="DMARC policy is monitoring-only (`p=none`) and does not block spoofed charity appeals.",
                    remediation="Review aggregate reports (`rua`), verify DKIM alignment, and upgrade DMARC policy to `p=quarantine` or `p=reject`.",
                    evidence={"dmarc": dmarc_list[0]},
                )
            )
        else:
            passed.append("DMARC enforcing policy active")

    if caa_records is not None:
        if not caa_records:
            findings.append(
                Finding(
                    rule_id="DSC-DNS-003",
                    location=f"dns://{domain}/CAA",
                    message=f"No CAA record found for {domain}.",
                    remediation='Add a CAA record authorizing only your chosen CA, e.g. `0 issue "letsencrypt.org"`.',
                )
            )
        else:
            passed.append("DNS CAA certificate-authority pin active")

    return findings, passed


def query_doh_records(name: str, rtype: str = "TXT", timeout: float = 5.0) -> List[str]:
    """Query DNS-over-HTTPS (Cloudflare 1.1.1.1 JSON API) with zero external deps."""
    qs = urllib.parse.urlencode({"name": name, "type": rtype})
    req = urllib.request.Request(
        f"https://cloudflare-dns.com/dns-query?{qs}",
        headers={"Accept": "application/dns-json", "User-Agent": "donor-shield-commons/0.1"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload: Dict = json.loads(resp.read().decode("utf-8"))
        return [str(ans.get("data", "")).strip('"') for ans in payload.get("Answer", [])]
    except Exception:
        return []


def live_audit_dns(domain: str, timeout: float = 5.0) -> Tuple[List[Finding], List[str]]:
    txt = query_doh_records(domain, "TXT", timeout=timeout)
    dmarc = query_doh_records(f"_dmarc.{domain}", "TXT", timeout=timeout)
    caa = query_doh_records(domain, "CAA", timeout=timeout)
    return audit_dns_records(domain, txt, dmarc, caa)
