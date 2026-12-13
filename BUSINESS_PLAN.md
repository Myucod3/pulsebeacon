# PulseBeacon — Founder & $10 Launch Playbook

## 1. Why This SaaS Idea Wins on a $10 Budget
- **Zero marginal cost (~98% gross margin):** Unlike AI wrappers, HTTP/SSL/Cron monitoring runs on a single lightweight Python + SQLite process with virtually $0 per-user cost.
- **Painful, recurring B2B problem:** Every indie founder, agency, and developer needs uptime monitoring, SSL expiry warnings, backup cron monitoring, and a customer-facing status page. Competitors charge $20–$54/month.
- **Built-in viral acquisition loop (free distribution):**
  1. Every free user gets a live SVG uptime badge (`![Status](https://yourdomain/badge/slug.svg)`) for their GitHub README and site footer.
  2. Every free public status page (`/s/<slug>`) includes a clean `"Powered by PulseBeacon — Launch your free status page in 30s"` badge.
  3. Paying **$9/mo Pro** unlocks 1-minute checks, 30 monitors, 25 cron jobs, and white-label branding removal. **Just 2 Pro subscribers ($18/mo MRR) makes the project profitable in month 1.**

---

## 2. Exact $10 Max Budget Allocation

Choose **Option A (Recommended — Custom Brand Domain + $0 Hosting)** or **Option B (Dedicated VPS + Free Subdomain)**:

### Option A — Best for Trust & Conversions (Total: ~$9.50 / year)
| Item | Provider | Cost | Notes |
|---|---|---:|---|
| Domain name (1 year) | Cloudflare Registrar or Porkbun (`.com` / `.app` / `.dev` / `.xyz`) | **$2.00 – $9.77** | Cloudflare sells at wholesale cost with free DNS & DDoS protection |
| Hosting + HTTPS | Oracle Cloud Always Free ARM VM **or** Render Free **or** Fly.io + Cloudflare Tunnel | **$0.00** | SQLite persists on disk on Oracle Free VM (4 OCPU / 24GB RAM forever free!) or Fly volume |
| Payments & Tax | Stripe Payment Links or LemonSqueezy (Merchant of Record) | **$0.00 upfront** | Pay-as-you-earn transaction fee only when someone buys Pro ($9/mo) |
| Marketing & Ads | Organic launch + built-in badge viral loop | **$0.00** | Zero paid ads needed; use launch templates below |
| **TOTAL** | | **$2.00 – $9.77** | **Under $10 cap** |

### Option B — Ultra-Simple 2-Month Dedicated VPS (Total: ~$8.50)
| Item | Provider | Cost | Notes |
|---|---|---:|---|
| Linux VPS (1 vCPU, 1–2GB RAM) | Hetzner Cloud CX22 (~€3.79/mo) or RackNerd promo (~$10/yr!) | **~$4.20/mo** | Run `docker compose up -d` with included `Caddyfile` for instant auto-HTTPS |
| Free Subdomain (until first customer pays) | `*.duckdns.org` or `*.sslip.io` | **$0.00** | Upgrade to a `.com` after your first 2 Pro customers ($18/mo) |

---

## 3. Step-by-Step Go-Live Checklist (30 Minutes)
1. **Push repo to GitHub** (private or public).
2. **Deploy app:**
   - **VPS:** `cp .env.example .env`, edit domain & secrets, run `docker compose up -d`.
   - **Render:** Connect GitHub repo — `render.yaml` auto-configures Docker + `/healthz`.
   - **Fly.io:** `fly launch` + `fly volumes create pb_data --size 1` + `fly deploy`.
3. **Wire Real Payments ($0 upfront):**
   - Create two products in **Stripe Payment Links** (or **LemonSqueezy**):
     - `PulseBeacon Pro` — `$9/month`
     - `PulseBeacon Team` — `$29/month`
   - Set `STRIPE_CHECKOUT_PRO_URL` and `STRIPE_CHECKOUT_TEAM_URL` in `.env`, and set `PULSEBEACON_SANDBOX_BILLING=false`.
   - Point your billing webhook (or a tiny Cloudflare Worker / Make.com relay) to `POST https://yourdomain/api/webhooks/billing` signed with `X-PulseBeacon-Signature: sha256=<HMAC>` and JSON:
     ```json
     {"provider":"stripe","event_type":"subscription.activated","email":"customer@example.com","plan":"pro","reference_id":"sub_123"}
     ```
4. **Verify live checks:** Create a monitor for your own landing page and confirm `/s/your-slug` and `/badge/your-slug.svg` load cleanly over HTTPS.

---

## 4. 30-Day Zero-Budget Growth & Distribution Plan

### Week 1 — Launch Waves (Free High-Intent Developer Traffic)
Post genuinely (not spammy!) in these communities:
1. **Hacker News (`Show HN`)**
2. **Reddit:** `r/SideProject`, `r/selfhosted`, `r/SaaS`, `r/webdev`, `r/indiehackers`
3. **Product Hunt** (Tuesday–Thursday 00:01 PT)
4. **Indie Hackers & Dev.to** ("How I built a zero-dependency uptime + cron SaaS in pure Python + SQLite")
5. **GitHub / Awesome lists** (submit to awesome-status-pages / indie SaaS directories like Uneed, BetaList, MicroLaunch)

### Ready-to-Use Launch Copy

#### Show HN / Reddit Post
> **Title:** Show HN: PulseBeacon – Zero-bloat uptime, SSL & cron monitoring with instant status pages ($9/mo)
>
> Hey everyone — I got tired of paying $30+/mo across separate tools just to monitor 10 endpoints, track nightly backup cron jobs, watch SSL expiry dates, and host a clean status page.
>
> So I built **PulseBeacon**:
> - HTTP/HTTPS + keyword + automatic SSL certificate expiry checks
> - Dead-man's switch cron heartbeats (`curl -fsS https://.../ping/<token>`)
> - Public status page with 30-day uptime bars, latency sparklines, RSS & JSON feeds
> - Embeddable live SVG badges for GitHub READMEs
> - Discord, Slack, Telegram & HMAC-signed webhooks
>
> Free tier includes 3 monitors, 2 cron heartbeats, and a public status page forever. Pro is $9/mo for 1-minute checks and custom branding.
>
> Live demo status page: `<YOUR_DOMAIN>/s/acme-cloud`
> Would love honest feedback on what's missing!

#### X / Twitter Launch Thread Hook
> I built an uptime + SSL + cron heartbeat monitor with public status pages in pure Python + SQLite — zero bloat, $9/mo instead of $29+.
>
> Paste a URL → get live latency charts, SSL expiry alerts, Discord/Slack webhooks, and a GitHub README SVG badge in 30 seconds.
>
> Free tier available forever 👇 `<YOUR_DOMAIN>`

### Week 2–4 — Compounding Organic Loops
- **Open-source README badge campaign:** Add your own live badge to your GitHub projects and offer free Pro for 3 months to 10 indie devs who put the badge in their README.
- **Programmatic SEO pages (Phase 2):** Add free tool pages like *"Free SSL Certificate Expiry Checker"* and *"Cron Expression Explainer"* linking directly into PulseBeacon signup.
- **Retention & Expansion:** Email users automatically when their first monitor catches a real outage or SSL cert < 14 days — that "saved my bacon" moment converts Free → Pro at 15–25%.

---

## 5. Unit Economics & Target Milestones
- **Break-even:** 1–2 Pro users ($9–$18 MRR) covers the entire $10 budget.
- **Milestone 1 (Month 1):** 50 free workspaces, 5 Pro subscribers = **$45 MRR**.
- **Milestone 2 (Month 3):** 300 free workspaces, 25 Pro + 3 Team = **$312 MRR**.
- **Milestone 3 (Month 6):** 1,200 free workspaces, 80 Pro + 12 Team = **$1,068 MRR** (still runnable on a single $5–$10 VPS!).
