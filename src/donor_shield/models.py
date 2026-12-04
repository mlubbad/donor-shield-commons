"""Core domain models and canonical rule catalog for Donor-Shield Commons."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"

    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }[self]


class Layer(str, Enum):
    TLS_HTTP = "tls-http"
    DNS_EMAIL = "dns-email"
    DONATION_SURFACE = "donation-surface"
    PCI_CLIENT = "pci-dss-v4"
    AI_INBOX = "ai-inbox-guard"
    EUQDA_BRIDGE = "euqda-remediation"


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    title: str
    layer: Layer
    default_severity: Severity
    standard_ref: str
    summary: str
    playbook_ref: str


RULE_CATALOG: Dict[str, RuleSpec] = {
    # TLS & HTTP Hardening
    "DSC-TLS-001": RuleSpec(
        "DSC-TLS-001",
        "HTTPS not enforced or certificate nearing expiry",
        Layer.TLS_HTTP,
        Severity.CRITICAL,
        "PCI-DSS v4.0 Req 4.2.1",
        "Donation traffic or donor metadata is served without valid HTTPS or with an expiring TLS certificate.",
        "playbooks/en/01-donation-stack-15min.md",
    ),
    "DSC-TLS-002": RuleSpec(
        "DSC-TLS-002",
        "Missing Strict-Transport-Security (HSTS) header",
        Layer.TLS_HTTP,
        Severity.HIGH,
        "OWASP ASVS 14.4.5",
        "Browsers can still be downgraded to plain HTTP on public Wi-Fi or hostile networks.",
        "playbooks/en/01-donation-stack-15min.md",
    ),
    "DSC-TLS-003": RuleSpec(
        "DSC-TLS-003",
        "Missing or weak Content-Security-Policy (CSP)",
        Layer.TLS_HTTP,
        Severity.HIGH,
        "PCI-DSS v4.0 Req 6.4.3 / OWASP ASVS 14.4.3",
        "Without a restrictive CSP, injected third-party scripts can skim donor payment forms silently.",
        "playbooks/en/04-pci-dss-v4-without-30k-pdf.md",
    ),
    "DSC-TLS-004": RuleSpec(
        "DSC-TLS-004",
        "Missing clickjacking or MIME-sniffing protection headers",
        Layer.TLS_HTTP,
        Severity.MEDIUM,
        "OWASP ASVS 14.4.4",
        "Donation pages missing X-Content-Type-Options or frame protection can be embedded in decoy appeals.",
        "playbooks/en/01-donation-stack-15min.md",
    ),
    "DSC-TLS-005": RuleSpec(
        "DSC-TLS-005",
        "Insecure session cookie flags (missing Secure/HttpOnly/SameSite)",
        Layer.TLS_HTTP,
        Severity.HIGH,
        "OWASP ASVS 3.4",
        "Admin or donor session cookies lack Secure, HttpOnly, or SameSite attributes.",
        "playbooks/en/01-donation-stack-15min.md",
    ),
    "DSC-TLS-006": RuleSpec(
        "DSC-TLS-006",
        "Server or PHP version banner disclosed in HTTP headers",
        Layer.TLS_HTTP,
        Severity.LOW,
        "OWASP ASVS 14.3.3",
        "Exposing exact PHP/Nginx/Apache patch versions speeds up automated exploit targeting during campaigns.",
        "playbooks/en/01-donation-stack-15min.md",
    ),
    # DNS & Fundraising Email Integrity
    "DSC-DNS-001": RuleSpec(
        "DSC-DNS-001",
        "Missing or overly permissive SPF record",
        Layer.DNS_EMAIL,
        Severity.HIGH,
        "RFC 7208",
        "Attackers can spoof emergency fundraising appeals from your charity domain when SPF is absent or uses +all/?all.",
        "playbooks/en/02-email-dns-emergency-appeal.md",
    ),
    "DSC-DNS-002": RuleSpec(
        "DSC-DNS-002",
        "Missing or non-enforcing DMARC policy",
        Layer.DNS_EMAIL,
        Severity.HIGH,
        "RFC 7489",
        "Without DMARC p=quarantine or p=reject, fraudulent appeal emails land directly in donor inboxes.",
        "playbooks/en/02-email-dns-emergency-appeal.md",
    ),
    "DSC-DNS-003": RuleSpec(
        "DSC-DNS-003",
        "Missing DNS CAA record restricting TLS certificate issuance",
        Layer.DNS_EMAIL,
        Severity.LOW,
        "RFC 8659",
        "No CAA record restricts which certificate authorities may issue certificates for your donation domain.",
        "playbooks/en/02-email-dns-emergency-appeal.md",
    ),
    # Donation Stack & Surface Exposure
    "DSC-PAY-001": RuleSpec(
        "DSC-PAY-001",
        "Exposed secret, repository metadata, or database backup file",
        Layer.DONATION_SURFACE,
        Severity.CRITICAL,
        "PCI-DSS v4.0 Req 3.3 / CWE-538",
        "Publicly readable .env, .git/HEAD, wp-config backup, or SQL dump exposes live donor records and Stripe/PayPal keys.",
        "playbooks/en/01-donation-stack-15min.md",
    ),
    "DSC-PAY-002": RuleSpec(
        "DSC-PAY-002",
        "Exposed WordPress XML-RPC or unauthenticated user enumeration",
        Layer.DONATION_SURFACE,
        Severity.MEDIUM,
        "OWASP Top 10 A05",
        "Open xmlrpc.php or /wp-json/wp/v2/users enables credential stuffing against charity admins during peak campaigns.",
        "playbooks/en/01-donation-stack-15min.md",
    ),
    "DSC-PAY-003": RuleSpec(
        "DSC-PAY-003",
        "Payment webhook endpoint accepts unsigned or unauthenticated requests",
        Layer.DONATION_SURFACE,
        Severity.CRITICAL,
        "PCI-DSS v4.0 Req 6.2.4",
        "Donation webhook endpoints that skip cryptographic signature verification allow forged receipts or order hijacking.",
        "playbooks/en/01-donation-stack-15min.md",
    ),
    # PCI-DSS v4.0 Client-Side Payment Script Inventory (Req 6.4.3 & 11.6.1)
    "DSC-PCI-001": RuleSpec(
        "DSC-PCI-001",
        "External checkout script missing Subresource Integrity (SRI) hash",
        Layer.PCI_CLIENT,
        Severity.HIGH,
        "PCI-DSS v4.0 Req 6.4.3",
        "Third-party scripts loaded on a donation checkout page without integrity hashes can be tampered with upstream to steal card data.",
        "playbooks/en/04-pci-dss-v4-without-30k-pdf.md",
    ),
    "DSC-PCI-002": RuleSpec(
        "DSC-PCI-002",
        "Mixed HTTP or unpinned third-party script on payment page",
        Layer.PCI_CLIENT,
        Severity.CRITICAL,
        "PCI-DSS v4.0 Req 6.4.3 & 11.6.1",
        "Payment page loads scripts over plain HTTP or from unverified/floating URLs outside the authorized script inventory.",
        "playbooks/en/04-pci-dss-v4-without-30k-pdf.md",
    ),
    "DSC-PCI-003": RuleSpec(
        "DSC-PCI-003",
        "Raw card input fields rendered directly instead of hosted payment iframe",
        Layer.PCI_CLIENT,
        Severity.CRITICAL,
        "PCI-DSS v4.0 SAQ-A Boundary",
        "Hosting raw card number or CVC inputs on charity PHP servers massively expands PCI scope and breach impact.",
        "playbooks/en/04-pci-dss-v4-without-30k-pdf.md",
    ),
    # Afternoon-Runnable NGO AI-Agent & Shared-Inbox Audit Kit
    "DSC-AI-001": RuleSpec(
        "DSC-AI-001",
        "Prompt-injection sink: untrusted inbox or form text concatenated into privileged AI prompt",
        Layer.AI_INBOX,
        Severity.CRITICAL,
        "OWASP LLM01:2025",
        "An attacker emailing a relief inbox can hijack an automated assistant to issue refunds, leak donor lists, or send phishing replies.",
        "playbooks/en/03-ai-inbox-afternoon-audit.md",
    ),
    "DSC-AI-002": RuleSpec(
        "DSC-AI-002",
        "Unbounded write/send/refund tool permissions without human approval gate",
        Layer.AI_INBOX,
        Severity.HIGH,
        "OWASP LLM06:2025 (Excessive Agency)",
        "Connected AI workflows hold direct write, bulk-email, or payment-refund tokens with no human confirmation step.",
        "playbooks/en/03-ai-inbox-afternoon-audit.md",
    ),
    "DSC-AI-003": RuleSpec(
        "DSC-AI-003",
        "Hardcoded API secret or webhook token in AI workflow definition",
        Layer.AI_INBOX,
        Severity.CRITICAL,
        "CWE-798",
        "LLM, Stripe, Mailgun, or WhatsApp API keys stored directly inside exported n8n/Zapier/MCP JSON files.",
        "playbooks/en/03-ai-inbox-afternoon-audit.md",
    ),
    "DSC-AI-004": RuleSpec(
        "DSC-AI-004",
        "Donor or beneficiary PII detected in prompts, logs, or unredacted fixtures",
        Layer.AI_INBOX,
        Severity.HIGH,
        "GDPR Art. 5 / Humanitarian Data Minimization",
        "IBANs, Turkish TC Kimlik IDs, payment cards, or beneficiary phones/emails are sent raw to third-party AI APIs.",
        "playbooks/en/03-ai-inbox-afternoon-audit.md",
    ),
    "DSC-AI-005": RuleSpec(
        "DSC-AI-005",
        "Silent model, tool-schema, or endpoint drift detected against baseline lockfile",
        Layer.AI_INBOX,
        Severity.HIGH,
        "Mozilla RFP Focus Area 5 (Silent Change Detection)",
        "An upstream AI model alias, MCP tool definition, or checkout script changed silently since the last verified audit.",
        "playbooks/en/03-ai-inbox-afternoon-audit.md",
    ),
    "DSC-AI-006": RuleSpec(
        "DSC-AI-006",
        "Floating unpinned AI model alias (e.g. -latest) enables silent behavioral drift",
        Layer.AI_INBOX,
        Severity.MEDIUM,
        "Mozilla RFP Focus Area 5 (Silent Change Detection)",
        "Using unpinned model aliases allows vendors to alter refusal, privacy, or tool-calling behavior without notice.",
        "playbooks/en/03-ai-inbox-afternoon-audit.md",
    ),
    # Euqda (2026 Mozilla Fellow Ammara Yasin / SMEX) -> Active Remediation Bridge
    "DSC-EUQ-001": RuleSpec(
        "DSC-EUQ-001",
        "Single-point-of-failure critical infrastructure dependency without failover",
        Layer.EUQDA_BRIDGE,
        Severity.HIGH,
        "Euqda Dependency Map -> Active Defense Bridge",
        "Critical fundraising DNS, hosting, or payment processor relies on a single upstream provider with no documented failover.",
        "playbooks/en/01-donation-stack-15min.md",
    ),
    "DSC-EUQ-002": RuleSpec(
        "DSC-EUQ-002",
        "High-risk third-party telemetry or tracker embedded on humanitarian portal",
        Layer.EUQDA_BRIDGE,
        Severity.MEDIUM,
        "Euqda Dependency Map -> Active Defense Bridge",
        "Non-essential ad/analytics scripts on beneficiary or donor pages leak visitor metadata to external data brokers.",
        "playbooks/en/04-pci-dss-v4-without-30k-pdf.md",
    ),
    "DSC-EUQ-003": RuleSpec(
        "DSC-EUQ-003",
        "Unmonitored upstream dependency requires active continuous checks",
        Layer.EUQDA_BRIDGE,
        Severity.MEDIUM,
        "Euqda Dependency Map -> Active Defense Bridge",
        "Dependency mapped in Euqda inventory lacks automated Donor-Shield lockfile verification or clinic ownership.",
        "playbooks/en/05-local-volunteer-clinic-guide.md",
    ),
}


@dataclass
class Finding:
    rule_id: str
    message: str
    location: str
    remediation: str
    severity: Optional[Severity] = None
    evidence: Dict[str, Any] = field(default_factory=dict)

    def resolved_severity(self) -> Severity:
        if self.severity is not None:
            return self.severity
        return RULE_CATALOG[self.rule_id].default_severity

    def to_dict(self) -> Dict[str, Any]:
        spec = RULE_CATALOG[self.rule_id]
        return {
            "rule_id": self.rule_id,
            "title": spec.title,
            "layer": spec.layer.value,
            "severity": self.resolved_severity().value,
            "standard_ref": spec.standard_ref,
            "playbook_ref": spec.playbook_ref,
            "location": self.location,
            "message": self.message,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass
class AuditReport:
    target: str
    profile: str
    findings: List[Finding] = field(default_factory=list)
    passed_checks: List[str] = field(default_factory=list)
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    )
    tool_version: str = "0.1.0-alpha.1"
    metadata: Dict[str, Any] = field(default_factory=dict)

    def counts(self) -> Dict[str, int]:
        out = {s.value: 0 for s in Severity}
        for f in self.findings:
            out[f.resolved_severity().value] += 1
        return out

    def score(self) -> int:
        penalties = {
            Severity.CRITICAL: 25,
            Severity.HIGH: 12,
            Severity.MEDIUM: 6,
            Severity.LOW: 2,
            Severity.INFO: 0,
        }
        deduct = sum(penalties[f.resolved_severity()] for f in self.findings)
        return max(0, 100 - deduct)

    def sorted_findings(self) -> List[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (-f.resolved_severity().rank(), f.rule_id, f.location),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": "donor-shield-commons",
            "tool_version": self.tool_version,
            "generated_at": self.generated_at,
            "target": self.target,
            "profile": self.profile,
            "hygiene_score": self.score(),
            "severity_counts": self.counts(),
            "passed_checks": self.passed_checks,
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "metadata": self.metadata,
        }
