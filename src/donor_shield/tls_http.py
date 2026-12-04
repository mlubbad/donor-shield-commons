"""Module 1: TLS certificate, HTTP security headers, and session cookie hygiene."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Dict, List, Tuple
from urllib.parse import urlparse

from donor_shield.models import Finding, Severity


def audit_http_headers(
    url: str,
    headers: Dict[str, str],
    set_cookies: Optional[List[str]] = None,
) -> Tuple[List[Finding], List[str]]:
    """Pure deterministic check over response headers and Set-Cookie values."""
    findings: List[Finding] = []
    passed: List[str] = []
    norm = {k.lower(): v for k, v in headers.items()}
    parsed = urlparse(url)

    if parsed.scheme != "https":
        findings.append(
            Finding(
                rule_id="DSC-TLS-001",
                location=url,
                message="Endpoint is served over plain HTTP instead of HTTPS.",
                remediation="Enable HTTPS with automatic renewal (Let's Encrypt or Cloudflare Full Strict) and redirect all HTTP requests with 301.",
                evidence={"scheme": parsed.scheme},
            )
        )
    else:
        passed.append("HTTPS scheme active")

    hsts = norm.get("strict-transport-security", "")
    if not hsts or "max-age=" not in hsts.lower():
        findings.append(
            Finding(
                rule_id="DSC-TLS-002",
                location=url,
                message="Missing Strict-Transport-Security (HSTS) header.",
                remediation="Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` at Nginx or Cloudflare edge.",
            )
        )
    else:
        passed.append("HSTS header configured")

    csp = norm.get("content-security-policy", "")
    if not csp:
        findings.append(
            Finding(
                rule_id="DSC-TLS-003",
                location=url,
                message="Missing Content-Security-Policy (CSP) header on donation surface.",
                remediation="Deploy a report-only then enforcing CSP restricting `script-src` to your origin and verified payment gateway domains.",
            )
        )
    elif "unsafe-inline" in csp and "script-src" in csp:
        findings.append(
            Finding(
                rule_id="DSC-TLS-003",
                location=url,
                severity=Severity.MEDIUM,
                message="Content-Security-Policy permits `'unsafe-inline'` in script execution.",
                remediation="Replace `'unsafe-inline'` with cryptographic nonces or SHA-256 script hashes on checkout pages.",
                evidence={"csp": csp[:240]},
            )
        )
    else:
        passed.append("Content-Security-Policy active")

    xcto = norm.get("x-content-type-options", "").lower()
    xfo = norm.get("x-frame-options", "").upper()
    has_frame_ancestors = "frame-ancestors" in csp.lower()
    missing_protections = []
    if xcto != "nosniff":
        missing_protections.append("X-Content-Type-Options: nosniff")
    if not has_frame_ancestors and xfo not in ("DENY", "SAMEORIGIN"):
        missing_protections.append("X-Frame-Options: DENY (or CSP frame-ancestors)")
    if missing_protections:
        findings.append(
            Finding(
                rule_id="DSC-TLS-004",
                location=url,
                message=f"Missing browser hardening headers: {', '.join(missing_protections)}.",
                remediation="Set `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, and `X-Frame-Options: SAMEORIGIN`.",
                evidence={"missing": missing_protections},
            )
        )
    else:
        passed.append("Clickjacking and MIME-sniffing protections active")

    server_hdr = norm.get("server", "")
    powered_by = norm.get("x-powered-by", "")
    disclosures = []
    if any(ch.isdigit() for ch in server_hdr) and "/" in server_hdr:
        disclosures.append(f"Server: {server_hdr}")
    if powered_by:
        disclosures.append(f"X-Powered-By: {powered_by}")
    if disclosures:
        findings.append(
            Finding(
                rule_id="DSC-TLS-006",
                location=url,
                message=f"Exact runtime versions exposed in headers ({'; '.join(disclosures)}).",
                remediation="Set `server_tokens off;` in Nginx and `expose_php = Off` in php.ini.",
                evidence={"disclosures": disclosures},
            )
        )
    else:
        passed.append("Server and PHP version banners suppressed")

    cookies = set_cookies or ([] if "set-cookie" not in norm else [norm["set-cookie"]])
    for raw_cookie in cookies:
        cname = raw_cookie.split("=", 1)[0].strip()
        low = raw_cookie.lower()
        missing = []
        if "secure" not in low:
            missing.append("Secure")
        if "httponly" not in low:
            missing.append("HttpOnly")
        if "samesite=" not in low:
            missing.append("SameSite")
        if missing:
            findings.append(
                Finding(
                    rule_id="DSC-TLS-005",
                    location=f"{url} (cookie:{cname})",
                    message=f"Cookie `{cname}` is missing security flags: {', '.join(missing)}.",
                    remediation="Enforce `Secure; HttpOnly; SameSite=Lax` on all admin and donor session cookies.",
                    evidence={"cookie": cname, "missing_flags": missing},
                )
            )
    return findings, passed


def check_tls_certificate(hostname: str, port: int = 443, timeout: float = 6.0) -> Tuple[List[Finding], List[str]]:
    """Inspect remote TLS certificate expiry and negotiated protocol safely."""
    findings: List[Finding] = []
    passed: List[str] = []
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version() or "unknown"
        not_after = cert.get("notAfter")
        if not_after:
            exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (exp - datetime.now(timezone.utc)).days
            if days_left < 14:
                findings.append(
                    Finding(
                        rule_id="DSC-TLS-001",
                        location=f"tls://{hostname}:{port}",
                        message=f"TLS certificate expires in {days_left} days ({exp.date().isoformat()}).",
                        remediation="Renew certificate immediately and enable automated certbot/ACME renewal alerts.",
                        evidence={"days_left": days_left, "protocol": proto},
                    )
                )
            else:
                passed.append(f"TLS certificate valid ({days_left} days remaining, {proto})")
    except Exception as exc:
        findings.append(
            Finding(
                rule_id="DSC-TLS-001",
                location=f"tls://{hostname}:{port}",
                message=f"TLS handshake or certificate validation failed: {exc}",
                remediation="Install a valid CA-signed TLS certificate chain covering the full donation domain.",
                evidence={"error": str(exc)},
            )
        )
    return findings, passed


from typing import Optional  # noqa: E402
