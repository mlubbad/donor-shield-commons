# Playbook 01: Harden a Charity Donation Stack in 15 Minutes

**Applies to rules:** `DSC-TLS-001..006`, `DSC-PAY-001..003`, `DSC-EUQ-001`

## Step 1: Block exposed secrets and backups at Nginx (3 minutes)
Add this inside your `server { ... }` block before `location /`:

```nginx
server_tokens off;
location ~ /\.(?!well-known) { deny all; return 404; }
location ~* \.(bak|old|sql|swp|orig|env|log)$ { deny all; return 404; }
location = /xmlrpc.php { deny all; return 403; }
```

## Step 2: Add baseline security headers (3 minutes)

```nginx
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "SAMEORIGIN" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
```

## Step 3: Verify payment webhook signatures (5 minutes)
Never trust raw POST JSON arriving at a Stripe, PayPal, or iyzico webhook URL. Verify the cryptographic signature header (`Stripe-Signature`, `X-WC-Webhook-Signature`) against the raw request body using `Stripe::Webhook::constructEvent` or `hash_equals` before marking any donation paid.

## Step 4: Re-scan and save proof (2 minutes)

```bash
donor-shield scan https://donate.your-charity.org --format sarif -o pre-campaign.sarif
```
