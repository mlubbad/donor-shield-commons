# Contributing to Donor-Shield Commons

We welcome security practitioners, NGO IT administrators, WordPress/WooCommerce maintainers, and Arabic/Turkish/English technical writers.

## High-Impact Contributions Right Now

1. **New Donation-Stack Rules:** Checks for GiveWP, Charitable, Donorbox embeds, iyzico/PayTR/HyperPay regional payment webhooks, or Odoo/Moodle NGO portals.
2. **AI-Inbox Fixtures:** Anonymized examples of real n8n, Make, Zapier, WhatsApp Business, or MCP workflows used by small nonprofits so our afternoon audit kit catches real failure modes without false positives.
3. **Plain-Language Playbook Translations:** Clear, non-jargon Arabic, Turkish, French, or Spanish remediation guides written for a charity coordinator working at midnight.

## Development Workflow

```bash
git clone https://github.com/mlubbad/donor-shield-commons.git
cd donor-shield-commons
pytest -v
```

### Pull Request Checklist
- Keep zero external runtime dependencies inside `src/donor_shield/` (Python 3.9+ standard library only) so any charity can run the CLI on low-resource hosting.
- Never commit real NGO domains, donor emails, IBANs, or API keys. Use clearly labeled synthetic fixtures only.
- Add at least one unit test under `tests/` covering any new rule ID (`DSC-*`).
