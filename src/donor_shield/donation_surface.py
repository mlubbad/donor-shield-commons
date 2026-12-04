"""Module 3: Donation surface checks and PCI-DSS v4.0 Req 6.4.3 / 11.6.1 checkout script auditing."""

from __future__ import annotations

import hashlib
import re
import urllib.error
import urllib.request
from html.parser import HTMLParser
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from donor_shield.models import Finding, Severity

SENSITIVE_PATHS: List[Tuple[str, str, Tuple[str, ...]]] = [
    ("/.env", "Environment file with live API/DB credentials", ("DB_PASSWORD", "STRIPE", "APP_KEY", "SECRET")),
    ("/.git/HEAD", "Exposed Git repository metadata", ("ref: refs/",)),
    ("/wp-config.php.bak", "WordPress config backup", ("DB_NAME", "DB_PASSWORD", "<?php")),
    ("/wp-config.php~", "Editor swap/backup of wp-config.php", ("DB_NAME", "DB_PASSWORD", "<?php")),
    ("/backup.sql", "Public SQL database dump", ("CREATE TABLE", "INSERT INTO", "-- MySQL")),
    ("/db.sql", "Public SQL database dump", ("CREATE TABLE", "INSERT INTO", "-- MySQL")),
    ("/phpinfo.php", "Exposed phpinfo diagnostics", ("PHP Version", "phpinfo()")),
]

# Payment processors where SRI hashes change dynamically by design (cannot use static SRI, must still be HTTPS + CSP-pinned)
DYNAMIC_PAYMENT_SDK_HOSTS = (
    "js.stripe.com",
    "checkout.stripe.com",
    "www.paypal.com",
    "js.braintreegateway.com",
    "checkout.iyzipay.com",
    "static.iyzipay.com",
)


class _CheckoutHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.scripts: List[Dict[str, str]] = []
        self.card_inputs: List[Dict[str, str]] = []
        self.forms: List[Dict[str, str]] = []
        self._in_script = False
        self._inline_buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        amap = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "script":
            src = amap.get("src", "").strip()
            if src:
                self.scripts.append(
                    {
                        "type": "external",
                        "src": src,
                        "integrity": amap.get("integrity", "").strip(),
                        "crossorigin": amap.get("crossorigin", "").strip(),
                    }
                )
            else:
                self._in_script = True
                self._inline_buf = []
        elif t == "input":
            name_id = f"{amap.get('name', '')} {amap.get('id', '')} {amap.get('autocomplete', '')}".lower()
            if any(k in name_id for k in ("cc-number", "card_number", "cardnumber", "cc-csc", "cvc", "cvv")):
                self.card_inputs.append(amap)
        elif t == "form":
            self.forms.append(amap)

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._inline_buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_script:
            body = "".join(self._inline_buf).strip()
            if body:
                digest = hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]
                self.scripts.append({"type": "inline", "sha256_prefix": digest, "bytes": str(len(body))})
            self._in_script = False
            self._inline_buf = []


def audit_checkout_html(
    page_url: str,
    html_text: str,
    authorized_script_hosts: Optional[List[str]] = None,
) -> Tuple[List[Finding], List[str], List[Dict[str, str]]]:
    """Audit a donation/checkout HTML document for PCI-DSS v4.0 Req 6.4.3 & 11.6.1 risks."""
    findings: List[Finding] = []
    passed: List[str] = []
    parser = _CheckoutHTMLParser()
    parser.feed(html_text)
    origin_host = (urlparse(page_url).hostname or "").lower()
    allowed_hosts = set(h.lower() for h in (authorized_script_hosts or []))
    inventory: List[Dict[str, str]] = []

    if parser.card_inputs:
        findings.append(
            Finding(
                rule_id="DSC-PCI-003",
                location=page_url,
                message=f"Found {len(parser.card_inputs)} raw card/CVC `<input>` field(s) hosted directly inside charity HTML instead of a tokenized payment iframe.",
                remediation="Migrate card entry to Stripe Elements, PayPal Hosted Fields, or iyzico Hosted Checkout so card data never touches charity PHP servers (SAQ-A).",
                evidence={"fields": [c.get("name") or c.get("id") or c.get("autocomplete") for c in parser.card_inputs]},
            )
        )
    else:
        passed.append("No raw card/CVC inputs detected directly in page HTML")

    for form in parser.forms:
        action = form.get("action", "").strip()
        if action.lower().startswith("http://"):
            findings.append(
                Finding(
                    rule_id="DSC-PCI-002",
                    location=page_url,
                    message=f"Donation form submits over unencrypted HTTP (`action={action}`).",
                    remediation="Change form action URL to HTTPS and enforce HSTS.",
                    evidence={"form_action": action},
                )
            )

    ext_scripts = [s for s in parser.scripts if s.get("type") == "external"]
    for s in ext_scripts:
        src = s["src"]
        abs_src = urljoin(page_url, src)
        parsed = urlparse(abs_src)
        host = (parsed.hostname or "").lower()
        is_third_party = bool(host and host != origin_host)
        inventory.append(
            {
                "src": abs_src,
                "host": host,
                "third_party": str(is_third_party).lower(),
                "has_sri": str(bool(s.get("integrity"))).lower(),
            }
        )
        if parsed.scheme == "http":
            findings.append(
                Finding(
                    rule_id="DSC-PCI-002",
                    location=f"{page_url} -> {abs_src}",
                    message=f"Checkout page loads script over plain HTTP: `{abs_src}`.",
                    remediation="Load all scripts strictly over HTTPS or self-host pinned assets.",
                    evidence={"script": abs_src},
                )
            )
        if is_third_party and host not in DYNAMIC_PAYMENT_SDK_HOSTS:
            if not s.get("integrity"):
                findings.append(
                    Finding(
                        rule_id="DSC-PCI-001",
                        location=f"{page_url} -> {abs_src}",
                        message=f"Third-party checkout script from `{host}` lacks a Subresource Integrity (`integrity=sha384-...`) hash.",
                        remediation=f"Remove non-essential scripts from donation pages, or pin `{abs_src}` with `integrity=\"sha384-...\" crossorigin=\"anonymous\"` and track it in `donor-shield.lock.json`.",
                        evidence={"host": host, "src": abs_src},
                    )
                )
            if allowed_hosts and host not in allowed_hosts:
                findings.append(
                    Finding(
                        rule_id="DSC-PCI-002",
                        location=f"{page_url} -> {abs_src}",
                        severity=Severity.HIGH,
                        message=f"Unauthorized third-party script host `{host}` detected on payment page (not in PCI-DSS v4.0 Req 6.4.3 inventory).",
                        remediation="Audit whether this script is required for donation processing; remove marketing trackers from checkout pages.",
                        evidence={"unauthorized_host": host},
                    )
                )

    if ext_scripts and not any(f.rule_id in ("DSC-PCI-001", "DSC-PCI-002") for f in findings):
        passed.append(f"All {len(ext_scripts)} checkout scripts pass HTTPS/SRI hygiene checks")

    return findings, passed, inventory


def audit_webhook_config_text(source_name: str, text: str) -> Tuple[List[Finding], List[str]]:
    """Static check on PHP/Python/JS webhook handlers for missing cryptographic signature checks."""
    findings: List[Finding] = []
    passed: List[str] = []
    low = text.lower()
    mentions_webhook = any(k in low for k in ("stripe", "paypal", "iyzico", "woocommerce", "webhook"))
    if not mentions_webhook:
        return findings, passed

    sig_markers = (
        "construct_event",
        "constructevent",
        "stripe-signature",
        "verify_webhook_signature",
        "hmac.compare_digest",
        "hash_equals",
        "x-wc-webhook-signature",
    )
    if any(m in low for m in sig_markers):
        passed.append(f"Webhook cryptographic signature verification marker found in {source_name}")
    elif re.search(r"(payment_intent\.succeeded|checkout\.session\.completed|donation_complete)", low):
        findings.append(
            Finding(
                rule_id="DSC-PAY-003",
                location=source_name,
                message="Webhook handler processes payment completion events without visible cryptographic signature verification.",
                remediation="Verify `Stripe-Signature` via `Stripe::Webhook::constructEvent` (or `hmac.compare_digest` / `hash_equals`) against the raw request payload before crediting any donation.",
            )
        )
    return findings, passed


def probe_sensitive_paths(
    base_url: str,
    timeout: float = 5.0,
) -> Tuple[List[Finding], List[str]]:
    """Safe, read-only GET probes for accidentally exposed backups/secrets and WP user enumeration."""
    findings: List[Finding] = []
    passed: List[str] = []
    exposed_count = 0

    for rel_path, desc, markers in SENSITIVE_PATHS:
        target = urljoin(base_url.rstrip("/") + "/", rel_path.lstrip("/"))
        req = urllib.request.Request(target, headers={"User-Agent": "donor-shield-commons/0.1 (authorized-audit)"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = getattr(resp, "status", 200)
                body = resp.read(2048).decode("utf-8", errors="replace")
            if status == 200 and any(m in body for m in markers):
                exposed_count += 1
                findings.append(
                    Finding(
                        rule_id="DSC-PAY-001",
                        location=target,
                        message=f"Publicly accessible {desc} returned HTTP 200 with live configuration markers.",
                        remediation=f"Delete `{rel_path}` from the webroot immediately, block dotfile/backup access in Nginx (`location ~ /\\. {{ deny all; }}`), and rotate any exposed credentials.",
                        evidence={"path": rel_path, "http_status": status},
                    )
                )
        except Exception:
            continue

    if exposed_count == 0:
        passed.append(f"No exposed secrets or SQL dumps across {len(SENSITIVE_PATHS)} sensitive paths")

    # WordPress REST user enumeration check
    wp_users = urljoin(base_url.rstrip("/") + "/", "wp-json/wp/v2/users")
    try:
        req = urllib.request.Request(wp_users, headers={"User-Agent": "donor-shield-commons/0.1"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if getattr(resp, "status", 0) == 200:
                snippet = resp.read(1024).decode("utf-8", errors="replace")
                if '"slug"' in snippet and '"name"' in snippet:
                    findings.append(
                        Finding(
                            rule_id="DSC-PAY-002",
                            location=wp_users,
                            message="WordPress `/wp-json/wp/v2/users` publicly enumerates admin usernames.",
                            remediation="Restrict `/wp-json/wp/v2/users` to authenticated editors/admins via a small mu-plugin or Cloudflare WAF rule.",
                        )
                    )
    except Exception:
        pass

    return findings, passed
