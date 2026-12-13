# PulseBeacon — $0 Free Promotion & First-10-Customers Playbook

Your live URLs:
- **Live SaaS:** https://pulsebeacon.onrender.com
- **Live Demo Status Page:** https://pulsebeacon.onrender.com/s/acme-cloud
- **Open-Source Repo:** https://github.com/Myucod3/pulsebeacon

---

## Step 0: Turn On Free Permanent DB First (5 Minutes, $0)
Before posting publicly, connect **Turso** so Render Free never wipes new signups or paying Stripe users:
1. Sign up free at https://turso.tech (GitHub login, no credit card needed).
2. Create a database named `pulsebeacon`.
3. Click **Connect / Create Token** and copy:
   - **Database URL** (`libsql://pulsebeacon-....turso.io`)
   - **Auth Token** (`eyJ...`)
4. Paste both into **Render Dashboard → `pulsebeacon` → Environment**:
   - `TURSO_DATABASE_URL` = `libsql://...`
   - `TURSO_AUTH_TOKEN` = `eyJ...`
5. Save Changes. Visit `https://pulsebeacon.onrender.com/healthz` — confirm it says `"db_backend": "turso"`.

*(GitHub Actions `.github/workflows/keepalive.yml` also pings `/healthz` every 14 minutes for free so Render stays awake!)*

---

## Step 1: Day 1–3 Launch Waves (100% Free, High-Intent Traffic)

Post **one channel per day** (so you have time to reply to every comment — fast founder replies are what drive signups!).

### 1. Reddit (`r/SideProject`, `r/selfhosted`, `r/SaaS`, `r/indiehackers`, `r/webdev`)
- **Best times:** Tuesday–Thursday, 14:00–17:00 CET (8–11 AM US East).
- **Rule:** Don't sound like an ad. Share the *story* (pure Python, zero dependencies, built to avoid paying €30+/mo).

**Ready-to-post Reddit Template (`r/SideProject` & `r/selfhosted`):**
> **Title:** I built a zero-dependency uptime, SSL & cron heartbeat monitor + public status page in pure Python + SQLite (open-source + hosted free tier)
>
> Hey everyone! I wanted a single lightweight tool for HTTP/keyword monitoring, SSL certificate expiry alerts, dead-man's switch cron heartbeats (`curl` ping), Discord/Slack webhooks, and a clean public status page — without paying €30–€50/mo across three different services.
>
> So I built **PulseBeacon** using **pure Python 3 standard library + SQLite** (zero external runtime dependencies):
> - HTTP/HTTPS uptime, latency sparklines & keyword checks
> - Automatic SSL certificate expiry countdown
> - Cron / backup dead-man's switch (`/ping/<token>`)
> - Public status page with 30-day uptime bars, RSS & JSON feeds
> - Live embeddable SVG status badges for GitHub READMEs
> - Discord, Slack, Telegram & HMAC-signed webhooks
>
> - **Hosted (free tier forever):** https://pulsebeacon.onrender.com
> - **Live Demo Status Page:** https://pulsebeacon.onrender.com/s/acme-cloud
> - **GitHub (MIT, self-host with `python3 run.py` or Docker):** https://github.com/Myucod3/pulsebeacon
>
> Would love honest feedback — what feature would make you actually switch to it?

---

### 2. Hacker News (`Show HN`)
Go to https://news.ycombinator.com/submit:
- **Title:** `Show HN: PulseBeacon – Zero-dependency uptime, SSL and cron monitor in Python`
- **URL:** `https://github.com/Myucod3/pulsebeacon` *(HN loves GitHub links + technical depth!)*
- **First comment (post immediately after submitting):**
  > Hi HN! I built PulseBeacon as a lightweight alternative to juggling separate uptime, cron-monitoring, and status-page tools. It's written purely with Python's stdlib (`http.server`/WSGI, `sqlite3`, `ssl`, `hmac`) with zero runtime pip dependencies, plus an optional Turso HTTP backend and Docker/Caddy self-hosting.
  >
  > Live hosted demo (with pre-seeded Acme Cloud status page): https://pulsebeacon.onrender.com/s/acme-cloud
  >
  > Happy to answer questions about the architecture or hear what's missing!

---

### 3. Product Hunt + Free SaaS Directories (Do These in Week 1)
Submit for **$0** to every directory that sends real developer backlinks & signups:
1. **Product Hunt** (`producthunt.com`) — launch Tuesday/Wednesday at 09:01 CET
2. **Dev.to** & **Hashnode** — write a 3-minute post: *"How I built and launched a zero-dependency Python micro-SaaS for $0"* (include screenshots of your dashboard + live status page!)
3. **Indie Hackers** (`indiehackers.com`) — post in *Show IH* & *Building in Public*
4. **AlternativeTo** (`alternativeto.net`) — list PulseBeacon as a free/open-source alternative to *UptimeRobot*, *Better Stack*, *Statuspage.io*, and *Healthchecks.io* (huge passive SEO traffic!)
5. **Uneed** (`uneed.best`), **MicroLaunch** (`microlaunch.net`), **SimpleLister**, **BetaList**

---

### 4. Built-In Viral Growth Engine (Works While You Sleep)
Every free user is a mini billboard for PulseBeacon:
1. **GitHub README Badge Seeding:** Find 20 active indie devs / small open-source repos on GitHub or X/Discord who have a live web demo. DM them kindly:
   > *"Hey! Saw your project `<project>` — really cool. I built a free uptime + live SVG status badge tool (PulseBeacon). Happy to give you a free Pro upgrade for 3 months if you try it and give me honest feedback!"*
   Every developer who puts `[![Status](https://pulsebeacon.onrender.com/badge/their-slug.svg)](https://pulsebeacon.onrender.com/s/their-slug)` in their README sends free developer clicks back to you every day.
2. **Discord & Telegram Communities:** Share in *Show & Tell* channels of Python, Indie Hackers, Self-Hosted, and Build-in-Public Discords (always follow channel rules!).

---

## Step 2: How to Spend Your $15 Later (Maximum ROI)
Once you have your first 20–50 free signups from the $0 channels above:
1. **~$9.77:** Buy a short `.com` domain on Cloudflare Registrar (e.g. `pulsebeacon.io` / `getpulsebeacon.com` / `pulsebeacon.dev`) — custom domain instantly **2x–3x's Stripe checkout conversion** because buyers trust a custom domain far more than `.onrender.com`.
2. **~$4–$5:** Move to a 24/7 Hetzner / RackNerd VPS (`docker compose up -d`) so 1-minute monitoring runs non-stop with ultra-low latency.
3. **Don't waste $5–$15 on Google/Facebook Ads** — $15 buys only ~10–15 cold ad clicks, whereas one good Reddit/HN/Dev.to post + AlternativeTo listing brings **500–3,000 targeted developer visitors for $0**.
