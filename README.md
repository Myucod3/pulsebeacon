# PulseBeacon — Uptime, SSL & Cron Monitoring + Public Status Pages

[![CI](https://github.com/Myucod3/pulsebeacon/actions/workflows/ci.yml/badge.svg)](https://github.com/Myucod3/pulsebeacon/actions/workflows/ci.yml)
[![Live Status](https://pulsebeacon.onrender.com/badge/acme-cloud.svg)](https://pulsebeacon.onrender.com/s/acme-cloud)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)

**Live Demo:** [https://pulsebeacon.onrender.com](https://pulsebeacon.onrender.com) · **Public Status Demo:** [https://pulsebeacon.onrender.com/s/acme-cloud](https://pulsebeacon.onrender.com/s/acme-cloud)

**PulseBeacon** is a zero-dependency, production-ready micro-SaaS built in pure Python 3 + SQLite (WAL mode) + vanilla HTML/CSS/JS. It needs **zero external packages** to run locally and deploys cleanly via Docker, Render, Fly.io, or a $4/mo VPS.

## Features
- **HTTP / HTTPS & Keyword Monitoring**: Measures status codes, response latency, keyword assertions, and automatic **SSL certificate expiry days**.
- **Cron & Backup Heartbeats (Dead-Man's Switch)**: Generates unique `/ping/<token>` endpoints; opens an incident and alerts if a scheduled job stops checking in.
- **Public Status Pages (`/s/<slug>`)**: 30-day uptime bars, SVG latency sparklines, incident timeline, RSS feed, and JSON status API.
- **Built-in Viral Growth Loop**: Dynamic embeddable SVG status badges (`/badge/<slug>.svg`) for GitHub READMEs + `"Powered by PulseBeacon"` status page footer (removable on Pro/Team).
- **Multi-Channel Alerting**: Discord, Slack, Telegram, and HMAC-SHA256 signed JSON webhooks with delivery logs and 1-click test fire.
- **SaaS Multi-Tenancy & Billing**: PBKDF2-SHA256 auth, CSRF-protected sessions, `pb_live_...` REST API keys, Free/Pro/Team quotas, Stripe/LemonSqueezy hosted checkout links + HMAC-verified billing webhook (`/api/webhooks/billing`), and CSV export.

## Quickstart (Zero Installs Needed)
```bash
python3 run.py
```
Open:
- Landing Page: `http://127.0.0.1:8080/`
- Dashboard: `http://127.0.0.1:8080/app` (Demo login: `founder@pulsebeacon.demo` / `DemoPass123!`)
- Live Demo Status Page: `http://127.0.0.1:8080/s/acme-cloud`
- Live SVG Badge: `http://127.0.0.1:8080/badge/acme-cloud.svg`

## Run Automated Tests
```bash
python3 -m unittest discover -s tests -v
```

## Production Deployment & $10 Launch Plan
See [BUSINESS_PLAN.md](BUSINESS_PLAN.md) for the full $10 budget breakdown, $0 hosting setup, payment integration, and 30-day organic launch playbook.
