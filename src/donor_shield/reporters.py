"""Reporters: OASIS SARIF 2.1.0, JSON, Terminal Summary, and Standalone Offline HTML."""

from __future__ import annotations

import html
import json
from typing import Any, Dict, List

from donor_shield.models import AuditReport, RULE_CATALOG, Severity

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def to_sarif(report: AuditReport) -> Dict[str, Any]:
    """Generate a strict OASIS SARIF 2.1.0 document uploadable to GitHub Code Scanning or grantmakers."""
    used_rule_ids = sorted(set(f.rule_id for f in report.findings))
    rules_arr: List[Dict[str, Any]] = []
    for rid in used_rule_ids:
        spec = RULE_CATALOG[rid]
        rules_arr.append(
            {
                "id": spec.rule_id,
                "name": spec.title.replace(" ", "")[:60],
                "shortDescription": {"text": spec.title},
                "fullDescription": {"text": spec.summary},
                "help": {
                    "text": f"Standard: {spec.standard_ref}. Playbook: {spec.playbook_ref}",
                },
                "defaultConfiguration": {"level": spec.default_severity.sarif_level()},
                "properties": {
                    "layer": spec.layer.value,
                    "standardRef": spec.standard_ref,
                    "playbookRef": spec.playbook_ref,
                    "tags": ["security", "humanitarian-ngo", spec.layer.value],
                },
            }
        )

    results_arr: List[Dict[str, Any]] = []
    for f in report.sorted_findings():
        results_arr.append(
            {
                "ruleId": f.rule_id,
                "level": f.resolved_severity().sarif_level(),
                "message": {"text": f"{f.message} Fix: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.location},
                        }
                    }
                ],
                "properties": {
                    "severity": f.resolved_severity().value,
                    "remediation": f.remediation,
                    "evidence": f.evidence,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Donor-Shield Commons",
                        "version": report.tool_version,
                        "informationUri": "https://github.com/mlubbad/donor-shield-commons",
                        "rules": rules_arr,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": report.generated_at,
                    }
                ],
                "properties": {
                    "target": report.target,
                    "profile": report.profile,
                    "hygieneScore": report.score(),
                    "severityCounts": report.counts(),
                    "passedChecksCount": len(report.passed_checks),
                },
                "results": results_arr,
            }
        ],
    }


def to_terminal_text(report: AuditReport) -> str:
    """Clean, no-slop plain-text report suitable for terminals and CI logs."""
    counts = report.counts()
    lines = [
        f"Donor-Shield Commons v{report.tool_version} | Profile: {report.profile}",
        f"Target: {report.target}",
        f"Hygiene Score: {report.score()}/100 | Critical: {counts['critical']}  High: {counts['high']}  Medium: {counts['medium']}  Low: {counts['low']}  Passed: {len(report.passed_checks)}",
        "-" * 78,
    ]
    if not report.findings:
        lines.append("No findings detected across checked controls.")
    else:
        for f in report.sorted_findings():
            sev = f.resolved_severity().value.upper().ljust(8)
            lines.append(f"[{sev}] {f.rule_id} @ {f.location}")
            lines.append(f"  Issue: {f.message}")
            lines.append(f"  Fix:   {f.remediation}")
    if report.passed_checks:
        lines.append("-" * 78)
        lines.append("Verified Controls:")
        for pc in report.passed_checks:
            lines.append(f"  [PASS] {pc}")
    return "\n".join(lines)


def to_standalone_html(report: AuditReport) -> str:
    """Generate a single-file offline HTML attestation report for NGO boards and grantmakers."""
    counts = report.counts()
    rows = []
    for f in report.sorted_findings():
        sev = f.resolved_severity().value
        rows.append(
            f"<tr>"
            f"<td><code>{html.escape(f.rule_id)}</code></td>"
            f"<td><span class='sev sev-{sev}'>{sev.upper()}</span></td>"
            f"<td>{html.escape(f.location)}</td>"
            f"<td><strong>{html.escape(f.message)}</strong><br><span class='fix'>Fix: {html.escape(f.remediation)}</span></td>"
            f"</tr>"
        )
    passed_items = "".join(f"<li>{html.escape(p)}</li>" for p in report.passed_checks)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Donor-Shield Commons Audit Report - {html.escape(report.target)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "IBM Plex Sans", sans-serif; background: #f2f4f3; color: #141a1d; margin: 0; padding: 32px; line-height: 1.55; }}
  .sheet {{ max-width: 1020px; margin: 0 auto; background: #fff; border: 1px solid #d7dedb; border-radius: 10px; padding: 28px 32px; }}
  h1 {{ margin: 0 0 8px; font-size: 22px; font-weight: 600; }}
  .meta {{ color: #4c5a60; font-size: 13px; font-family: monospace; margin-bottom: 20px; }}
  .stats {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 24px; }}
  .stat {{ border: 1px solid #d7dedb; border-radius: 8px; padding: 12px 14px; background: #fafbfb; }}
  .stat b {{ display: block; font-size: 22px; font-variant-numeric: tabular-nums; }}
  .stat span {{ font-size: 12px; color: #526167; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13.5px; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #e5eae8; vertical-align: top; }}
  th {{ font-size: 12px; color: #526167; font-weight: 600; background: #f7f9f8; }}
  code {{ font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; background: #eef3f1; padding: 2px 6px; border-radius: 4px; color: #0b5e56; }}
  .sev {{ display: inline-block; font-size: 11px; font-family: monospace; padding: 2px 7px; border-radius: 4px; font-weight: 600; }}
  .sev-critical {{ background: #fdecea; color: #b42318; }}
  .sev-high {{ background: #fef3e6; color: #9a5b13; }}
  .sev-medium {{ background: #eef4fa; color: #1d4e89; }}
  .sev-low {{ background: #eef2f1; color: #4c5a60; }}
  .fix {{ color: #3d4b50; font-size: 12.5px; }}
  ul {{ margin: 12px 0 0; padding-left: 20px; color: #166534; font-size: 13px; }}
</style>
</head>
<body>
<div class="sheet">
  <h1>Donor-Shield Commons Security Attestation</h1>
  <div class="meta">Target: {html.escape(report.target)} | Profile: {html.escape(report.profile)} | Generated: {html.escape(report.generated_at)} | Apache-2.0 Open Tooling</div>
  <div class="stats">
    <div class="stat"><b>{report.score()}/100</b><span>Hygiene score</span></div>
    <div class="stat"><b>{counts['critical']}</b><span>Critical</span></div>
    <div class="stat"><b>{counts['high']}</b><span>High</span></div>
    <div class="stat"><b>{counts['medium']}</b><span>Medium</span></div>
    <div class="stat"><b>{len(report.passed_checks)}</b><span>Passed checks</span></div>
  </div>
  <table>
    <thead><tr><th>Rule</th><th>Severity</th><th>Location</th><th>Finding and remediation</th></tr></thead>
    <tbody>{''.join(rows) if rows else '<tr><td colspan="4">No findings detected.</td></tr>'}</tbody>
  </table>
  <h2 style="font-size:15px;margin-top:24px;">Verified controls</h2>
  <ul>{passed_items}</ul>
</div>
</body>
</html>"""


def write_outputs(report: AuditReport, fmt: str = "text", out_path: str = "") -> str:
    if fmt == "sarif":
        rendered = json.dumps(to_sarif(report), indent=2)
    elif fmt == "json":
        rendered = json.dumps(report.to_dict(), indent=2)
    elif fmt == "html":
        rendered = to_standalone_html(report)
    else:
        rendered = to_terminal_text(report)

    if out_path:
        from pathlib import Path

        Path(out_path).write_text(rendered, encoding="utf-8")
    return rendered
