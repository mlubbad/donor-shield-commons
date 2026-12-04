# Playbook 02: Lock Down Fundraising Email & DNS Before Emergency Appeals

**Applies to rules:** `DSC-DNS-001`, `DSC-DNS-002`, `DSC-DNS-003`

Fraudsters routinely impersonate humanitarian NGOs during Ramadan, winter appeals, and disaster responses to divert wire transfers.

## 1. Publish a strict SPF TXT record
List only the mail services authorized to send on behalf of your domain:

```text
v=spf1 include:_spf.google.com include:mailgun.org -all
```

Avoid `+all` or `?all` (they let any server spoof your domain).

## 2. Roll out DMARC safely in two stages
- **Week 1 (observe):** `_dmarc.your-ngo.org` TXT -> `v=DMARC1; p=none; rua=mailto:dmarc@your-ngo.org`
- **Week 2+ (enforce):** Once DKIM passes for all legitimate mailers, upgrade to `p=quarantine; pct=100` and then `p=reject`.

## 3. Pin your TLS certificate authority with CAA
```text
your-ngo.org. CAA 0 issue "letsencrypt.org"
```
