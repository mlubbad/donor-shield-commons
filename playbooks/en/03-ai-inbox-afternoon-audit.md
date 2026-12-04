# Playbook 03: Audit Your NGO's AI Inbox Assistant in One Afternoon

**Applies to rules:** `DSC-AI-001..006`

Small charities increasingly wire up n8n, Zapier, Make, or MCP agents to answer donor emails and WhatsApp messages. Run this four-step check in one afternoon:

1. **Export every AI workflow JSON** and run:
   ```bash
   donor-shield ai-audit ./ai-workflows/ --format html -o ai-clinic-report.html
   ```
2. **Enforce Draft-Only or Human Approval:** Never grant an inbox-connected AI agent direct permissions to call `stripe_refund`, `send_email`, `whatsapp_send`, or database writes without an explicit human approval step.
3. **Redact Donor and Beneficiary PII Before External LLM Calls:** Strip IBANs, national IDs (such as Turkish TC Kimlik), phone numbers, and card numbers before passing tickets to cloud LLMs. Keep sensitive beneficiary casework on-premise or fully redacted.
4. **Pin Model Versions and Lock Against Silent Drift:** Replace `-latest` aliases with exact dated snapshot IDs, then generate a baseline lockfile:
   ```bash
   donor-shield lock ./ai-workflows/*.json ./templates/checkout.html
   ```
   Re-run `donor-shield lock --verify` every Monday or in GitHub Actions to detect silent upstream changes.
