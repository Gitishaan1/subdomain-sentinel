# SUBDOMAIN-SENTINEL

Automated, scope-aware subdomain monitoring with WhatsApp alerts through Meta's Cloud API. The initial version performs subdomain discovery and HTTP metadata probing. The AI investigation layer will be added as a separate, scope-enforcing stage; it is not enabled in this starter version.

## 1. Configure authorized scope

Edit `config/scope.txt` and add only root domains you own or are explicitly authorized to test:

```text
[include]
example.com

[exclude]
admin.example.com
```

Excluded domains and their subdomains take precedence over included roots. Do not add targets without explicit authorization.

## 2. Configure WhatsApp notifications

Create a Meta for Developers app, add the WhatsApp product, and use the WhatsApp Cloud API. Start with Meta's test number and verify your own WhatsApp number as a test recipient. For ongoing alerts, create and get approval for a WhatsApp message template with one body placeholder (`{{1}}`).

Add these repository Actions secrets:

- `WHATSAPP_ACCESS_TOKEN` — a suitable long-lived/system-user access token for production (temporary dashboard tokens expire).
- `WHATSAPP_PHONE_NUMBER_ID` — the sender phone-number ID shown in the WhatsApp API setup.
- `WHATSAPP_TO_NUMBER` — recipient number in international format, digits only (for India, start with 91; no plus sign).

Add these repository Actions variables:

- `WHATSAPP_TEMPLATE_NAME` — approved template name.
- `WHATSAPP_TEMPLATE_LANGUAGE` — template language code, e.g. `en_US`.
- `WHATSAPP_API_VERSION` — Graph API version shown in your Meta dashboard, e.g. `v26.0`.

The recipient must have opted in to receive notifications. Outside the 24-hour customer-service window, WhatsApp requires an approved template. Never commit tokens or API keys to this repository.

## 3. Run

The GitHub Actions workflow runs hourly (GitHub schedules are best-effort) and can also be started manually from the Actions tab using **Subdomain Sentinel** → **Run workflow**.

The runner installs Subfinder and httpx, discovers hosts under the configured roots, probes HTTP metadata, stores state in `data/known_subdomains.txt`, and sends WhatsApp template notifications for newly discovered hosts.

## Safety

Every run requires both scope and restrictions files. This starter performs passive subdomain discovery and ordinary HTTP metadata probing only. It does not exploit findings or access private data. Target content is untrusted input. Any future AI investigation stage must re-read scope and restrictions, enforce exclusions, use non-destructive validation, and report uncertainty clearly.

## Current status

- [x] Scope and restrictions configuration
- [x] Scheduled subdomain discovery and HTTP metadata probing
- [x] New-host change detection and WhatsApp Cloud API notification integration
- [ ] AI-assisted endpoint analysis and safe vulnerability triage
- [ ] Evidence-backed reporting and investigation history
