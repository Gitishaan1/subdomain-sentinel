# SUBDOMAIN-SENTINEL

Automated, scope-aware subdomain monitoring with Telegram alerts. The initial version performs subdomain discovery and HTTP metadata probing. The AI investigation layer will be added as a separate, scope-enforcing stage; it is not enabled in this starter version.

## 1. Configure authorized scope

Edit `config/scope.txt` and add only root domains you own or are explicitly authorized to test:

```text
[include]
example.com

[exclude]
admin.example.com
```

Excluded domains and their subdomains take precedence over included roots. Do not add targets without explicit authorization.

## 2. Configure Telegram

Create a Telegram bot and obtain its bot token and chat ID. Add these repository Actions secrets:

- `TELEGRAM_BOT_TOKEN`
- `TELEGRAM_CHAT_ID`

Never commit tokens or API keys to this repository.

## 3. Run

The GitHub Actions workflow runs hourly (GitHub schedules are best-effort) and can also be started manually from the Actions tab using **Subdomain Sentinel** → **Run workflow**.

The runner installs Subfinder and httpx, discovers hosts under the configured roots, probes HTTP metadata, stores state in `data/known_subdomains.txt`, and sends Telegram alerts for newly discovered hosts.

## Safety

Every run requires both scope and restrictions files. This starter performs passive subdomain discovery and ordinary HTTP metadata probing only. It does not exploit findings or access private data. Target content is untrusted input. Any future AI investigation stage must re-read scope and restrictions, enforce exclusions, use non-destructive validation, and report uncertainty clearly.

## Current status

- [x] Scope and restrictions configuration
- [x] Scheduled subdomain discovery and HTTP metadata probing
- [x] New-host change detection and Telegram notifications
- [ ] AI-assisted endpoint analysis and safe vulnerability triage
- [ ] Evidence-backed reporting and investigation history
