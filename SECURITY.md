# Security Policy and Ethical Scanning Rules

## 1. Authorized Testing Only

Donor-Shield Commons is a defensive audit toolkit designed for charity IT staff, system administrators, and local volunteer security clinics inspecting **systems they own or hold explicit written permission to test**.

- Do **not** run `donor-shield scan` against third-party websites without authorization.
- All live probes in `donor_shield.donation_surface` are strictly **read-only, low-rate, and non-destructive** (standard TLS handshake, single homepage GET, DNS-over-HTTPS queries, and bounded GET checks on 7 common accidental backup paths). The tool never performs brute-force logins, fuzzing, SQL injection, or denial-of-service traffic.

## 2. Zero Telemetry and Zero PII Persistence

- The CLI does not phone home or transmit scan findings to any external server.
- PII detections (`DSC-AI-004`) automatically mask detected IBANs, Turkish TC Kimlik IDs, and card numbers before writing terminal, JSON, HTML, or SARIF output so audit logs never become a secondary data leak.

## 3. Reporting a Vulnerability in Donor-Shield Commons

If you discover a security bug in Donor-Shield Commons itself (for example, an HTML escaping bug in the standalone report generator or a bypass in a scanner rule):
- Please email `engmlubbad@gmail.com` with subject `[Donor-Shield Security] <short summary>` or open a GitHub Private Security Advisory on this repository.
- We acknowledge reports within 48 hours and publish coordinated fixes with credit to the reporter.
