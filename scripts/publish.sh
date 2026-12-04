#!/usr/bin/env bash
# Publish Donor-Shield Commons v0.1.0-alpha to GitHub (mlubbad/donor-shield-commons)
# and deploy the zero-login browser demo to Cloudflare Pages (donor-shield-commons.pages.dev).
# Run ONLY after explicit review & approval by Dr. Mohammed Lubbad.

set -euo pipefail
cd "$(dirname "$0")/.."

echo "1/4 Running full pytest suite..."
pytest -v

echo "2/4 Creating public GitHub repository mlubbad/donor-shield-commons (if needed) and pushing main + v0.1.0-alpha..."
if ! gh repo view mlubbad/donor-shield-commons >/dev/null 2>&1; then
  gh repo create mlubbad/donor-shield-commons \
    --public \
    --description "Active open-source security, PCI-DSS v4.0, AI-inbox & Euqda-bridge audit CLI for grassroots humanitarian NGOs (Apache-2.0)." \
    --homepage "https://donor-shield-commons.pages.dev" \
    --source=. \
    --remote=origin \
    --push
else
  git push -u origin main
fi

if ! git rev-parse v0.1.0-alpha >/dev/null 2>&1; then
  git tag -a v0.1.0-alpha -m "Donor-Shield Commons v0.1.0-alpha: 24 open rules, PCI-DSS v4.0, AI-inbox guard, Euqda bridge, OASIS SARIF 2.1.0"
fi
git push origin v0.1.0-alpha

echo "3/4 Creating GitHub Release v0.1.0-alpha (if needed)..."
if ! gh release view v0.1.0-alpha --repo mlubbad/donor-shield-commons >/dev/null 2>&1; then
  gh release create v0.1.0-alpha examples/sample_audit_report.sarif \
    --repo mlubbad/donor-shield-commons \
    --title "v0.1.0-alpha: Active Open Security & AI-Inbox Clinic Prototype" \
    --notes "First public alpha of Donor-Shield Commons (Apache-2.0): zero-dependency Python 3.9+ CLI covering TLS/HTTP, SPF/DMARC/CAA, PCI-DSS v4.0 Req 6.4.3 & 11.6.1, afternoon AI-inbox & silent-drift auditing, Euqda passive-to-active remediation bridge, OASIS SARIF 2.1.0 attestations, and trilingual (AR/TR/EN) clinic playbooks." \
    --prerelease
fi

echo "4/4 Deploying site/ to Cloudflare Pages (donor-shield-commons)..."
if command -v wrangler >/dev/null 2>&1; then
  wrangler pages deploy site --project-name donor-shield-commons --branch main
elif command -v npx >/dev/null 2>&1; then
  npx --yes wrangler pages deploy site --project-name donor-shield-commons --branch main
else
  echo "wrangler/npx not found; enable GitHub Pages on /site or install wrangler."
fi

echo "DONE! Live URLs:"
echo "  Repo: https://github.com/mlubbad/donor-shield-commons"
echo "  Demo: https://donor-shield-commons.pages.dev"
