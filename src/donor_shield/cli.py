"""Command-line interface for Donor-Shield Commons (`donor-shield`)."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlparse

from donor_shield import __version__
from donor_shield.ai_inbox_guard import (
    audit_ai_path,
    build_drift_lockfile,
    verify_drift_lockfile,
)
from donor_shield.dns_email import live_audit_dns
from donor_shield.donation_surface import audit_checkout_html, probe_sensitive_paths
from donor_shield.euqda_bridge import load_and_audit_euqda
from donor_shield.models import AuditReport
from donor_shield.reporters import write_outputs
from donor_shield.tls_http import audit_http_headers, check_tls_certificate


def _cmd_scan(args: argparse.Namespace) -> int:
    url = args.url if args.url.startswith(("http://", "https://")) else f"https://{args.url}"
    parsed = urlparse(url)
    host = parsed.hostname or ""
    report = AuditReport(target=url, profile="live-portal-scan")

    if parsed.scheme == "https" and host:
        f_tls, p_tls = check_tls_certificate(host, port=parsed.port or 443)
        report.findings.extend(f_tls)
        report.passed_checks.extend(p_tls)

    req = urllib.request.Request(url, headers={"User-Agent": "donor-shield-commons/0.1 (authorized-audit)"})
    try:
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            headers = dict(resp.headers.items())
            set_cookies = resp.headers.get_all("Set-Cookie") or []
            body = resp.read(200_000).decode("utf-8", errors="replace")
        f_hdr, p_hdr = audit_http_headers(url, headers, set_cookies=set_cookies)
        report.findings.extend(f_hdr)
        report.passed_checks.extend(p_hdr)

        f_chk, p_chk, inv = audit_checkout_html(url, body)
        report.findings.extend(f_chk)
        report.passed_checks.extend(p_chk)
        report.metadata["checkout_script_inventory"] = inv
    except Exception as exc:
        report.metadata["fetch_error"] = str(exc)

    if not args.skip_dns and host:
        f_dns, p_dns = live_audit_dns(host)
        report.findings.extend(f_dns)
        report.passed_checks.extend(p_dns)

    if not args.skip_paths:
        f_path, p_path = probe_sensitive_paths(url)
        report.findings.extend(f_path)
        report.passed_checks.extend(p_path)

    rendered = write_outputs(report, fmt=args.format, out_path=args.output or "")
    if not args.output:
        print(rendered)
    return 1 if args.fail_on_critical and report.counts()["critical"] > 0 else 0


def _cmd_checkout(args: argparse.Namespace) -> int:
    html_path = Path(args.html_file)
    html_text = html_path.read_text(encoding="utf-8")
    allowed = [h.strip() for h in args.allow_host] if args.allow_host else None
    f_list, p_list, inv = audit_checkout_html(args.page_url, html_text, authorized_script_hosts=allowed)
    report = AuditReport(
        target=str(html_path),
        profile="pci-dss-v4-checkout",
        findings=f_list,
        passed_checks=p_list,
        metadata={"page_url": args.page_url, "script_inventory": inv},
    )
    rendered = write_outputs(report, fmt=args.format, out_path=args.output or "")
    if not args.output:
        print(rendered)
    return 1 if args.fail_on_critical and report.counts()["critical"] > 0 else 0


def _cmd_ai_audit(args: argparse.Namespace) -> int:
    target = Path(args.path)
    f_list, p_list = audit_ai_path(target)
    report = AuditReport(
        target=str(target),
        profile="ai-inbox-afternoon-audit",
        findings=f_list,
        passed_checks=p_list,
    )
    rendered = write_outputs(report, fmt=args.format, out_path=args.output or "")
    if not args.output:
        print(rendered)
    return 1 if args.fail_on_critical and report.counts()["critical"] > 0 else 0


def _cmd_lock(args: argparse.Namespace) -> int:
    lock_path = Path(args.lockfile)
    if args.verify:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
        f_list, p_list = verify_drift_lockfile(data)
        report = AuditReport(
            target=str(lock_path),
            profile="silent-drift-verify",
            findings=f_list,
            passed_checks=p_list,
        )
        rendered = write_outputs(report, fmt=args.format, out_path=args.output or "")
        if not args.output:
            print(rendered)
        return 1 if report.findings else 0

    paths = [Path(p) for p in args.paths]
    lock_data = build_drift_lockfile(paths)
    lock_path.write_text(json.dumps(lock_data, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(lock_data['entries'])} baseline SHA-256 fingerprint(s) to {lock_path}")
    return 0


def _cmd_euqda(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    f_list, p_list, queue = load_and_audit_euqda(manifest_path)
    report = AuditReport(
        target=str(manifest_path),
        profile="euqda-active-remediation-bridge",
        findings=f_list,
        passed_checks=p_list,
        metadata={"remediation_queue": queue},
    )
    rendered = write_outputs(report, fmt=args.format, out_path=args.output or "")
    if not args.output:
        print(rendered)
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    """Run an end-to-end offline audit across the bundled anonymized humanitarian NGO fixtures."""
    root = Path(args.examples_dir)
    report = AuditReport(
        target="anonymized-relief-portal (bundled offline clinic demo)",
        profile="full-clinic-offline-demo",
    )
    # 1. Checkout HTML PCI-DSS v4.0 audit
    chk_file = root / "sample_checkout_page.html"
    if chk_file.exists():
        f_chk, p_chk, inv = audit_checkout_html(
            "https://donate.example-relief.org/emergency",
            chk_file.read_text(encoding="utf-8"),
            authorized_script_hosts=["js.stripe.com"],
        )
        report.findings.extend(f_chk)
        report.passed_checks.extend(p_chk)
        report.metadata["checkout_script_inventory"] = inv

    # 2. AI inbox workflow audit
    ai_file = root / "sample_ngo_ai_workflow.json"
    if ai_file.exists():
        f_ai, p_ai = audit_ai_path(ai_file)
        report.findings.extend(f_ai)
        report.passed_checks.extend(p_ai)

    # 3. Euqda dependency manifest bridge
    euq_file = root / "sample_euqda_manifest.json"
    if euq_file.exists():
        f_euq, p_euq, queue = load_and_audit_euqda(euq_file)
        report.findings.extend(f_euq)
        report.passed_checks.extend(p_euq)
        report.metadata["euqda_remediation_queue"] = queue

    rendered = write_outputs(report, fmt=args.format, out_path=args.output or "")
    if not args.output:
        print(rendered)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="donor-shield",
        description="Donor-Shield Commons: Open-source active security, PCI-DSS v4.0, AI-inbox, and Euqda-bridge auditor for grassroots NGOs.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_out_flags(p: argparse.ArgumentParser) -> None:
        p.add_argument("--format", choices=["text", "json", "sarif", "html"], default="text")
        p.add_argument("-o", "--output", default="", help="Write report to path instead of stdout")
        p.add_argument("--fail-on-critical", action="store_true", help="Exit 1 if critical findings exist")

    p_scan = sub.add_parser("scan", help="Run a non-intrusive live portal audit (TLS, headers, DNS, backup exposure, checkout scripts)")
    p_scan.add_argument("url", help="Authorized NGO portal URL to inspect")
    p_scan.add_argument("--skip-dns", action="store_true")
    p_scan.add_argument("--skip-paths", action="store_true")
    add_out_flags(p_scan)
    p_scan.set_defaults(func=_cmd_scan)

    p_chk = sub.add_parser("checkout", help="Audit a local donation/checkout HTML snapshot for PCI-DSS v4.0 Req 6.4.3 & 11.6.1")
    p_chk.add_argument("html_file", help="Path to saved checkout HTML file")
    p_chk.add_argument("--page-url", default="https://donate.example-relief.org/checkout")
    p_chk.add_argument("--allow-host", action="append", default=[], help="Authorized payment script hostname (repeatable)")
    add_out_flags(p_chk)
    p_chk.set_defaults(func=_cmd_checkout)

    p_ai = sub.add_parser("ai-audit", help="Run the afternoon AI-agent and shared-inbox audit kit on workflow JSON/prompt files")
    p_ai.add_argument("path", help="File or directory containing n8n/Zapier/MCP configs or prompts")
    add_out_flags(p_ai)
    p_ai.set_defaults(func=_cmd_ai_audit)

    p_lock = sub.add_parser("lock", help="Create or verify a SHA-256 silent-drift lockfile (donor-shield.lock.json)")
    p_lock.add_argument("paths", nargs="*", help="Files to fingerprint when creating a lockfile")
    p_lock.add_argument("--lockfile", default="donor-shield.lock.json")
    p_lock.add_argument("--verify", action="store_true", help="Verify files against existing lockfile")
    add_out_flags(p_lock)
    p_lock.set_defaults(func=_cmd_lock)

    p_euq = sub.add_parser("euqda", help="Convert an Euqda-style dependency manifest into an active remediation queue")
    p_euq.add_argument("manifest", help="Path to Euqda dependency JSON manifest")
    add_out_flags(p_euq)
    p_euq.set_defaults(func=_cmd_euqda)

    p_demo = sub.add_parser("demo", help="Run an offline end-to-end audit across the bundled anonymized clinic fixtures")
    p_demo.add_argument("--examples-dir", default="examples")
    add_out_flags(p_demo)
    p_demo.set_defaults(func=_cmd_demo)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
