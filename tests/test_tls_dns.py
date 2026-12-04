"""Tests for Module 1 (TLS/HTTP headers) and Module 2 (SPF/DMARC/CAA)."""

from donor_shield.dns_email import audit_dns_records
from donor_shield.tls_http import audit_http_headers


def test_http_headers_flags_plain_http_missing_hsts_csp_and_cookies():
    findings, passed = audit_http_headers(
        "http://donate.charity.org",
        headers={"Server": "nginx/1.18.0", "X-Powered-By": "PHP/7.4.33"},
        set_cookies=["PHPSESSID=abc123; Path=/"],
    )
    rule_ids = {f.rule_id for f in findings}
    assert "DSC-TLS-001" in rule_ids
    assert "DSC-TLS-002" in rule_ids
    assert "DSC-TLS-003" in rule_ids
    assert "DSC-TLS-004" in rule_ids
    assert "DSC-TLS-005" in rule_ids
    assert "DSC-TLS-006" in rule_ids
    assert passed == []


def test_http_headers_passes_hardened_portal():
    findings, passed = audit_http_headers(
        "https://donate.charity.org",
        headers={
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'; script-src 'self' https://js.stripe.com; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Server": "cloudflare",
        },
        set_cookies=["session=xyz; Secure; HttpOnly; SameSite=Lax"],
    )
    assert findings == []
    assert len(passed) >= 4


def test_dns_email_flags_missing_records():
    findings, _ = audit_dns_records("charity.org", txt_records=[], dmarc_records=[], caa_records=[])
    rids = {f.rule_id for f in findings}
    assert rids == {"DSC-DNS-001", "DSC-DNS-002", "DSC-DNS-003"}


def test_dns_email_passes_enforcing_spf_dmarc_caa():
    findings, passed = audit_dns_records(
        "charity.org",
        txt_records=["v=spf1 include:_spf.google.com -all"],
        dmarc_records=["v=DMARC1; p=reject; rua=mailto:dmarc@charity.org"],
        caa_records=['0 issue "letsencrypt.org"'],
    )
    assert findings == []
    assert len(passed) == 3
