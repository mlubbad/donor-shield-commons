# Playbook 05: How to Run a 2-Hour Local Volunteer NGO Security Clinic

**Applies to rules:** `DSC-EUQ-003` and Community Governance Clinics

Donor-Shield Commons is designed to operate like a local public library, not an external consultancy.

## Clinic Format (90 to 120 minutes, 3 to 5 local NGOs)
- **Minutes 0-15 (Written Consent & Scope):** Each NGO IT coordinator signs a simple one-page authorization noting their own donation domain and workflow files. Never scan unowned domains.
- **Minutes 15-40 (Baseline Run):** Run `donor-shield scan`, `donor-shield ai-audit`, and (if available) `donor-shield euqda` on each organization's own laptop so zero findings leave their control.
- **Minutes 40-90 (Live Remediation Sprint):** Pair each NGO with one trained volunteer maintainer to apply the highest-severity fixes immediately (blocking `.env`/`.sql` backups, fixing SPF/DMARC, removing ad pixels from checkout, enabling human approval on AI workflows).
- **Minutes 90-110 (Lockfile & SARIF Attestation):** Re-run the scan, generate `donor-shield.lock.json`, and archive the clean `.sarif` and standalone `.html` report for the NGO's board or grantmaker.
- **Minutes 110-120 (Community Feedback):** Record missing local payment gateways or unclear Arabic/Turkish wording as GitHub Issues to improve the commons for everyone.
