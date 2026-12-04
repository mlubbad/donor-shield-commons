# Playbook 04: PCI-DSS v4.0 Req 6.4.3 & 11.6.1 Without Paying $30,000

**Applies to rules:** `DSC-PCI-001`, `DSC-PCI-002`, `DSC-PCI-003`, `DSC-TLS-003`, `DSC-EUQ-002`

PCI-DSS v4.0 Requirements 6.4.3 and 11.6.1 (effective March 31, 2025) target payment-page skimming (Magecart): organizations must authorize, maintain an inventory of, and verify the integrity of every script running on a payment page.

## Four free steps for small nonprofits
1. **Stay strictly inside SAQ-A:** Never host raw card or CVC `<input>` fields in your WordPress/PHP HTML. Use hosted iframes (Stripe Elements, PayPal Hosted Fields, iyzico Hosted Checkout).
2. **Strip marketing pixels off `/donate` and `/checkout`:** Keep Meta Pixel, TikTok, Hotjar, and ad trackers strictly off payment URLs.
3. **Pin every remaining third-party script with SRI + CSP:** Add `integrity="sha384-..." crossorigin="anonymous"` and restrict `Content-Security-Policy: script-src` to approved hosts only.
4. **Generate a repeatable inventory and lockfile before every campaign:**
   ```bash
   donor-shield checkout ./checkout-snapshot.html --allow-host js.stripe.com --format sarif -o pci-643.sarif
   donor-shield lock ./checkout-snapshot.html
   ```
