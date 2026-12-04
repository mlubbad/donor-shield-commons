# Donor-Shield Commons

**Active, open-source security, payment-integrity, and AI-inbox audit tooling for grassroots humanitarian NGOs.**

*Apache-2.0 licensed. Zero external runtime dependencies. Runs on any $5 VPS or volunteer laptop with Python 3.9+.*

---

## Why this exists

At 2 a.m. during an emergency relief campaign, a six-person charity does not have a security operations center. It runs WordPress, WooCommerce or GiveWP, Stripe or iyzico webhooks, shared Gmail/Outlook inboxes, and increasingly an n8n or Zapier AI triage bot on a tight budget, while holding live donor payment metadata and displaced-family records.

Commercial security firms quote $25,000 to $50,000 for annual penetration tests and compliance PDFs that grassroots organizations cannot pay and rarely know how to apply. One exposed `.env` file, unsigned payment webhook, unhashed checkout script, or prompt-injected inbox assistant stalls emergency fundraising and puts real civilians at risk.

**Donor-Shield Commons** turns emergency field hardening learned across eight humanitarian and education organizations into free, verifiable, community-governed public infrastructure.

## How it complements existing civil-society mapping (`Euqda` -> `Donor-Shield`)

In 2026, Mozilla Fellow Ammara Yasin's **Euqda** (with SMEX) began mapping hidden digital infrastructure dependencies and threat models for civil society in WANA. **Donor-Shield Commons** is the complementary active defense layer:

```text
  [1] Passive Infrastructure Map (e.g. Euqda manifest)
                 |
                 v
  [2] Donor-Shield Commons CLI (`donor-shield euqda / scan / checkout / ai-audit`)
                 |
        +--------+--------+--------+
        |                 |        |
        v                 v        v
  OASIS SARIF 2.1.0   SHA-256      Plain-Language Playbooks
  Attestation         Lockfile     (Arabic / Turkish / English)
  (for grantmakers)   (drift gate) (for local volunteer clinics)
```

## 30-second quickstart

```bash
git clone https://github.com/mlubbad/donor-shield-commons.git
cd donor-shield-commons

# Run the offline end-to-end clinic demo across bundled anonymized NGO fixtures
PYTHONPATH=src python3 -m donor_shield demo --examples-dir examples --format text

# Emit an OASIS SARIF 2.1.0 attestation (uploadable to GitHub Code Scanning or shared with grantmakers)
PYTHONPATH=src python3 -m donor_shield demo --examples-dir examples --format sarif -o clinic-audit.sarif

# Audit an authorized charity portal live (read-only checks: TLS, headers, DNS/DMARC, exposed backups, checkout scripts)
PYTHONPATH=src python3 -m donor_shield scan https://donate.your-authorized-ngo.org --format html -o report.html

# Afternoon AI-Agent & Shared-Inbox Audit Kit (prompt injection, unbounded refund/email tools, IBAN/TC PII, floating models)
PYTHONPATH=src python3 -m donor_shield ai-audit examples/sample_ngo_ai_workflow.json

# Create and verify a silent-drift SHA-256 lockfile for checkout pages and AI workflow configs
PYTHONPATH=src python3 -m donor_shield lock examples/sample_ngo_ai_workflow.json examples/sample_checkout_page.html
PYTHONPATH=src python3 -m donor_shield lock --verify

# Convert an Euqda-style dependency manifest into a prioritized active remediation queue
PYTHONPATH=src python3 -m donor_shield euqda examples/sample_euqda_manifest.json
```

## Five audit modules (24 concrete rules)

| Module | Rule Prefix | What it checks in under 5 minutes |
| :--- | :--- | :--- |
| **TLS & HTTP Hardening** | `DSC-TLS-001..006` | HTTPS enforcement, certificate expiry (<14 days), HSTS, CSP, clickjacking/MIME headers, `Secure`/`HttpOnly`/`SameSite` cookies, server/PHP version leaks |
| **Fundraising DNS & Email** | `DSC-DNS-001..003` | SPF syntax and `+all`/`?all` traps, DMARC enforcement (`p=quarantine`/`p=reject`), DNS CAA certificate authority pinning |
| **Donation Surface & PCI-DSS v4.0** | `DSC-PAY-001..003`, `DSC-PCI-001..003` | Exposed `.env`/`.git/HEAD`/`wp-config.php.bak`/SQL dumps, WordPress user enumeration, unsigned payment webhooks, PCI-DSS v4.0 Req 6.4.3 & 11.6.1 checkout script inventory, missing SRI hashes, raw card inputs |
| **Afternoon AI-Inbox & Drift Kit** | `DSC-AI-001..006` | Prompt-injection sinks (`{{email_body}}` in privileged system prompts), unbounded write/refund/email tools lacking human approval, hardcoded keys, MENA/international donor PII (IBAN, validated Turkish TC Kimlik, Luhn cards), floating `-latest` models, SHA-256 silent-drift lockfile |
| **Euqda Active Remediation Bridge** | `DSC-EUQ-001..003` | Single-point-of-failure DNS/payment dependencies without failover, ad/telemetry pixels on humanitarian surfaces, unmonitored upstream dependencies |

## Interactive browser demo (zero login)

Open `site/index.html` locally or visit the live static preview at **[donor-shield-commons.pages.dev](https://donor-shield-commons.pages.dev)**. It runs entirely client-side with zero backend storage and supports **English**, **Arabic (native RTL)**, and **Turkish**.

## Running the test suite

```bash
pytest -v
```

All 18 unit, schema, lockfile, and local HTTP integration tests run cleanly in under 1 second with zero external network dependencies.

## Governance, ethics, and non-commercial public benefit

- **Authorized scanning only:** Read [`SECURITY.md`](SECURITY.md). Never scan domains you do not own or hold written authorization to test.
- **Community governance:** Read [`GOVERNANCE.md`](GOVERNANCE.md). Core scanners, SARIF rulebooks, AI-audit checks, and multilingual clinic playbooks are permanently free under Apache-2.0 with zero dependency on any commercial service.
- **Field Manifesto:** Read [`essays/why-small-charities-shouldnt-pay-30k-for-a-security-pdf.md`](essays/why-small-charities-shouldnt-pay-30k-for-a-security-pdf.md).
