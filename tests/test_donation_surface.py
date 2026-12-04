"""Tests for Module 3 (PCI-DSS v4.0 checkout script inventory & webhook hygiene)."""

from pathlib import Path

from donor_shield.donation_surface import audit_checkout_html, audit_webhook_config_text


def test_sample_checkout_fixture_catches_all_pci_risks():
    html_text = Path("examples/sample_checkout_page.html").read_text(encoding="utf-8")
    findings, _, inventory = audit_checkout_html(
        "https://donate.example-relief.org/emergency",
        html_text,
        authorized_script_hosts=["js.stripe.com"],
    )
    rids = {f.rule_id for f in findings}
    assert "DSC-PCI-001" in rids  # missing SRI
    assert "DSC-PCI-002" in rids  # plain HTTP + unauthorized host
    assert "DSC-PCI-003" in rids  # raw card_number input
    assert len(inventory) == 4


def test_clean_stripe_elements_checkout_passes():
    clean_html = """<!doctype html><html><head>
    <script src="https://js.stripe.com/v3/"></script>
    <script src="https://cdn.trusted.org/app.js" integrity="sha384-abc123" crossorigin="anonymous"></script>
    </head><body>
    <form method="post" action="https://donate.charity.org/pay">
      <div id="stripe-card-element"></div>
      <button type="submit">Donate</button>
    </form></body></html>"""
    findings, passed, _ = audit_checkout_html(
        "https://donate.charity.org/pay",
        clean_html,
        authorized_script_hosts=["js.stripe.com", "cdn.trusted.org"],
    )
    assert findings == []
    assert len(passed) >= 2


def test_webhook_signature_detection():
    unsigned_php = "<?php // stripe webhook\nif ($event->type == 'payment_intent.succeeded') { credit_donor(); }"
    f_bad, _ = audit_webhook_config_text("webhook.php", unsigned_php)
    assert any(f.rule_id == "DSC-PAY-003" for f in f_bad)

    signed_php = "<?php $event = \\Stripe\\Webhook::constructEvent($payload, $_SERVER['HTTP_STRIPE_SIGNATURE'], $secret);"
    f_ok, p_ok = audit_webhook_config_text("webhook_safe.php", signed_php)
    assert f_ok == []
    assert len(p_ok) == 1
