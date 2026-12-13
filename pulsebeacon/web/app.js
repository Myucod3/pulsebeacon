(function () {
  const state = {
    user: null,
    csrf: null,
    overview: null,
    section: "overview",
  };

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function toast(msg, isError = false) {
    const el = $("toast");
    el.textContent = msg;
    el.className = "toast show" + (isError ? " error" : "");
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.remove("show"), 3600);
  }

  function fmtAgo(ts) {
    if (!ts) return "never";
    const diff = Math.max(0, Math.floor(Date.now() / 1000) - Number(ts));
    if (diff < 60) return `${diff}s ago`;
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return `${Math.floor(diff / 86400)}d ago`;
  }

  async function api(path, opts = {}) {
    const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
    if (state.csrf && opts.method && opts.method !== "GET") {
      headers["X-CSRF-Token"] = state.csrf;
    }
    const res = await fetch(path, {
      method: opts.method || "GET",
      headers,
      body: opts.body ? JSON.stringify(opts.body) : undefined,
      credentials: "same-origin",
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  }

  function switchAuthTab(mode) {
    const isSignup = mode === "signup";
    $("login-form").classList.toggle("hidden", isSignup);
    $("signup-form").classList.toggle("hidden", !isSignup);
    $("tab-login-btn").classList.toggle("btn-primary", !isSignup);
    $("tab-signup-btn").classList.toggle("btn-primary", isSignup);
    $("auth-error").textContent = "";
  }

  function switchSection(name) {
    state.section = name;
    document.querySelectorAll(".side-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.section === name);
    });
    document.querySelectorAll(".panel").forEach((p) => {
      p.classList.toggle("hidden", p.id !== `sec-${name}`);
    });
  }

  function sparklineSvg(checks) {
    if (!checks || !checks.length) return `<span class="muted small">No checks yet</span>`;
    const vals = checks.map((c) => Number(c.latency_ms || 0));
    const maxV = Math.max(100, ...vals);
    const w = 130, h = 28;
    const pts = vals.map((v, i) => {
      const x = vals.length === 1 ? w : (i / (vals.length - 1)) * w;
      const y = h - Math.min(h - 3, (v / maxV) * (h - 4)) - 1;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(" ");
    return `<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}"><polyline fill="none" stroke="#10b981" stroke-width="2" points="${pts}"/></svg>`;
  }

  function statusPill(st) {
    if (st === "up") return `<span class="pill pill-up"><span class="dot dot-up"></span>UP</span>`;
    if (st === "down") return `<span class="pill pill-down"><span class="dot dot-down"></span>DOWN</span>`;
    return `<span class="pill pill-muted"><span class="dot dot-muted"></span>PENDING</span>`;
  }

  function renderOverview() {
    const d = state.overview;
    if (!d) return;
    const { user, kpis, monitors, heartbeats, incidents, alert_channels, alert_logs, billing, api_keys, public_urls } = d;

    $("sidebar-user").innerHTML = `<strong>${esc(user.name)}</strong><br>${esc(user.email)}`;
    $("sidebar-status-link").href = public_urls.status_page;
    $("quick-status-link").href = public_urls.status_page;
    $("plan-badge").textContent = `${billing.current_plan.name} · $${billing.current_plan.price_monthly_usd}/mo`;
    $("overview-subtitle").textContent = `Public status page: ${public_urls.status_page}`;

    $("kpi-uptime").textContent = `${kpis.overall_uptime_30d}%`;
    $("kpi-latency").textContent = `${kpis.avg_latency_ms} ms`;
    $("kpi-monitors").textContent = `${kpis.monitors_up} / ${kpis.monitors_total} UP`;
    $("kpi-ssl-sub").textContent = kpis.expiring_ssl > 0
      ? `⚠ ${kpis.expiring_ssl} SSL expiring within 14d`
      : "All SSL certs healthy";
    $("kpi-incidents").textContent = String(kpis.open_incidents);
    $("kpi-hb-sub").textContent = `${kpis.heartbeats_total} cron jobs tracked`;

    // Overview snapshot
    const snap = $("overview-monitors-list");
    if (!monitors.length) {
      snap.innerHTML = `<div class="muted small">No monitors yet. Click <strong>+ New Monitor</strong> to start tracking your first URL in 10 seconds.</div>`;
    } else {
      snap.innerHTML = monitors.map((m) => `
        <div class="row-between" style="padding: 12px 14px; background: var(--bg); border: 1px solid var(--border); border-radius: 10px;">
          <div>
            <div class="row-gap">
              <strong>${esc(m.name)}</strong>
              ${statusPill(m.current_status)}
              ${m.paused ? `<span class="pill pill-warn">Paused</span>` : ""}
              ${m.ssl_days_left != null ? `<span class="pill ${m.ssl_days_left <= 14 ? "pill-warn" : "pill-muted"}">SSL ${m.ssl_days_left}d</span>` : ""}
            </div>
            <div class="muted small mono" style="margin-top: 3px;">${esc(m.url)} · checked ${fmtAgo(m.last_checked_at)}</div>
          </div>
          <div class="row-gap">
            ${sparklineSvg(m.recent_checks)}
            <div style="text-align:right; min-width: 72px;">
              <strong>${m.uptime_24h != null ? m.uptime_24h + "%" : "--"}</strong>
              <div class="muted small">${m.last_latency_ms != null ? m.last_latency_ms + " ms" : "--"}</div>
            </div>
          </div>
        </div>
      `).join("");
    }

    // Monitors table
    const tbody = $("monitors-tbody");
    tbody.innerHTML = monitors.length ? monitors.map((m) => `
      <tr>
        <td>
          <strong>${esc(m.name)}</strong>
          <div class="small muted mono">${esc(m.method)} ${esc(m.url)}</div>
          ${m.last_error ? `<div class="small" style="color:#f87171;">${esc(m.last_error)}</div>` : ""}
        </td>
        <td>${statusPill(m.current_status)} ${m.paused ? `<div class="small muted">Paused</div>` : ""}</td>
        <td><strong>${m.uptime_24h != null ? m.uptime_24h + "%" : "--"}</strong><div class="small muted">every ${m.interval_sec}s</div></td>
        <td>
          ${m.last_latency_ms != null ? m.last_latency_ms + " ms" : "--"}
          ${m.ssl_days_left != null ? `<div class="small muted">SSL: ${m.ssl_days_left}d left</div>` : ""}
        </td>
        <td>
          <div class="row-gap">
            <button class="btn btn-sm" onclick="PB.checkMonitor(${m.id})">Check</button>
            <button class="btn btn-sm" onclick="PB.togglePause(${m.id}, ${m.paused ? "false" : "true"})">${m.paused ? "Resume" : "Pause"}</button>
            <a class="btn btn-sm" href="/api/v1/monitors/${m.id}/export.csv">CSV</a>
            <button class="btn btn-sm btn-danger" onclick="PB.deleteMonitor(${m.id})">Delete</button>
          </div>
        </td>
      </tr>
    `).join("") : `<tr><td colspan="5" class="muted">No monitors configured yet.</td></tr>`;

    // Heartbeats
    const hbList = $("heartbeats-list");
    hbList.innerHTML = heartbeats.length ? heartbeats.map((h) => `
      <div class="card">
        <div class="row-between">
          <div class="row-gap">
            <strong>${esc(h.name)}</strong>
            ${statusPill(h.current_status)}
            <span class="pill pill-muted">Every ${h.period_sec}s (+${h.grace_sec}s grace)</span>
          </div>
          <div class="row-gap">
            <button class="btn btn-sm" onclick="PB.testPing('${esc(h.token)}')">Simulate Ping</button>
            <button class="btn btn-sm btn-danger" onclick="PB.deleteHeartbeat(${h.id})">Delete</button>
          </div>
        </div>
        <div class="muted small" style="margin: 8px 0;">Pings received: <strong>${h.ping_count}</strong> · Last check-in: ${fmtAgo(h.last_ping_at)}</div>
        <div class="code-box">curl -fsS -m 10 --retry 3 "${esc(h.ping_url)}"</div>
      </div>
    `).join("") : `<div class="card muted small">No cron heartbeats yet. Create one above to monitor nightly backups, queues, or scheduled scripts.</div>`;

    // Incidents
    const incList = $("incidents-list");
    incList.innerHTML = incidents.length ? incidents.map((i) => `
      <div class="card">
        <div class="row-between">
          <div class="row-gap">
            <strong>${esc(i.title)}</strong>
            <span class="pill ${i.resolved_at ? "pill-up" : "pill-down"}">${esc(i.status.toUpperCase())}</span>
            <span class="pill pill-muted">${esc(i.severity)}</span>
          </div>
          <div class="row-gap">
            ${!i.resolved_at ? `<button class="btn btn-sm btn-primary" onclick="PB.resolveIncident(${i.id})">Mark Resolved</button>` : `<span class="small muted">Resolved ${fmtAgo(i.resolved_at)}</span>`}
          </div>
        </div>
        <p class="small muted" style="margin: 8px 0 0;">${esc(i.message || "No details provided.")}</p>
        <div class="small muted" style="margin-top: 6px;">Started ${fmtAgo(i.started_at)}</div>
      </div>
    `).join("") : `<div class="card muted small">No incidents recorded. Smooth sailing!</div>`;

    // Channels & Logs
    $("channels-list").innerHTML = alert_channels.length ? alert_channels.map((c) => `
      <div style="padding: 12px; background: var(--bg); border: 1px solid var(--border); border-radius: 9px;">
        <div class="row-between">
          <div>
            <strong>${esc(c.name)}</strong> <span class="pill pill-muted">${esc(c.channel_type)}</span>
            <div class="small muted mono" style="margin-top: 4px; word-break: break-all;">${esc(c.target_url)}</div>
          </div>
          <div class="row-gap">
            <button class="btn btn-sm" onclick="PB.testChannel(${c.id})">Send Test</button>
            <button class="btn btn-sm btn-danger" onclick="PB.deleteChannel(${c.id})">Remove</button>
          </div>
        </div>
      </div>
    `).join("") : `<div class="muted small">No alert channels yet. Add Discord, Slack, or a webhook to get instant downtime alerts.</div>`;

    $("alert-logs-list").innerHTML = alert_logs.length ? alert_logs.map((l) => `
      <div style="padding: 10px 12px; background: var(--bg); border: 1px solid var(--border); border-radius: 9px;">
        <div class="row-between">
          <span class="small"><strong>${esc(l.subject)}</strong></span>
          <span class="pill ${l.delivered ? "pill-up" : "pill-down"}">${l.delivered ? "Delivered" : "Failed"}</span>
        </div>
        <div class="small muted">${esc(l.channel_name || "Channel")} · ${esc(l.event_type)} · ${fmtAgo(l.created_at)} ${l.error ? "· " + esc(l.error) : ""}</div>
      </div>
    `).join("") : `<div class="muted small">No alerts fired yet.</div>`;

    // Status Page & Badges
    $("set-slug").value = user.status_slug;
    $("set-title").value = user.status_title;
    $("set-subtitle").value = user.status_subtitle;
    $("set-accent").value = user.brand_accent || "#10b981";
    $("set-hide-branding").checked = Boolean(user.hide_branding);
    $("badge-preview").src = public_urls.badge_svg + "?t=" + Date.now();
    $("code-status-url").textContent = public_urls.status_page;
    $("code-badge-md").textContent = `[![Status](${public_urls.badge_svg})](${public_urls.status_page})`;
    $("code-rss-url").textContent = `${public_urls.rss_feed}  |  ${public_urls.status_json}`;

    // Billing plans
    const usage = billing.usage;
    $("billing-plans-grid").innerHTML = billing.plans.map((p) => {
      const isCur = p.id === billing.current_plan.id;
      return `
        <div class="card pricing-card ${p.id === "pro" ? "featured" : ""}">
          <div>
            <div class="row-between">
              <strong>${esc(p.name)}</strong>
              ${isCur ? `<span class="pill pill-up">Current</span>` : ""}
            </div>
            <div class="price-big" style="margin-top: 8px;">$${p.price_monthly_usd}<span>/mo</span></div>
            <ul class="feature-list">
              <li>${p.max_monitors} HTTP/SSL monitors (${p.min_interval_sec}s min)</li>
              <li>${p.max_heartbeats} Cron heartbeats</li>
              <li>${p.max_alert_channels} Alert channels</li>
              <li>${p.retention_days}-day retention</li>
              <li>${p.custom_branding ? "Custom branding (hide footer)" : "PulseBeacon footer badge"}</li>
            </ul>
            ${isCur ? `<div class="small muted" style="margin-top:12px;">Usage: ${usage.monitors}/${p.max_monitors} monitors · ${usage.heartbeats}/${p.max_heartbeats} crons · ${usage.alert_channels}/${p.max_alert_channels} alerts</div>` : ""}
          </div>
          <div>
            ${isCur ? (billing.billing_portal_url && p.id !== "free"
                ? `<a class="btn" style="width:100%;" href="${esc(billing.billing_portal_url)}" target="_blank" rel="noopener">Manage Billing &amp; Invoices ↗</a>`
                : `<button class="btn" disabled style="width:100%; opacity:0.6;">Active Plan</button>`)
              : `<button class="btn ${p.id === "pro" ? "btn-primary" : ""}" style="width:100%;" onclick="PB.selectPlan('${p.id}')">${billing.live_checkout_configured && p.id !== "free" ? "Upgrade via Stripe →" : "Switch to " + esc(p.name)}</button>`}
          </div>
        </div>
      `;
    }).join("");

    // API Keys
    $("apikeys-list").innerHTML = api_keys.length ? api_keys.map((k) => `
      <div class="row-between" style="padding: 10px 12px; background: var(--bg); border: 1px solid var(--border); border-radius: 9px;">
        <div>
          <strong>${esc(k.name)}</strong> <span class="mono small muted">${esc(k.key_prefix)}...</span>
          <div class="small muted">Last used: ${fmtAgo(k.last_used_at)}</div>
        </div>
        <button class="btn btn-sm btn-danger" onclick="PB.revokeKey(${k.id})">Revoke</button>
      </div>
    `).join("") : `<div class="muted small">No API keys created yet.</div>`;
  }

  async function loadOverview() {
    state.overview = await api("/api/v1/overview");
    state.user = state.overview.user;
    renderOverview();
  }

  async function boot() {
    if (location.hash === "#signup") switchAuthTab("signup");
    else switchAuthTab("login");

    try {
      const me = await api("/api/auth/me");
      if (me.authenticated) {
        state.user = me.user;
        state.csrf = me.csrf_token;
        $("auth-view").classList.add("hidden");
        $("app-view").classList.remove("hidden");
        await loadOverview();
        if (new URLSearchParams(location.search).get("upgraded") === "1") {
          toast("Payment received! Your PulseBeacon subscription is active.");
          history.replaceState({}, "", "/app");
          switchSection("billing");
        }
      }
    } catch (e) {
      console.error(e);
    }
  }

  // Global action handlers
  window.PB = {
    async checkMonitor(id) {
      try {
        const res = await api(`/api/v1/monitors/${id}/check`, { method: "POST" });
        toast(res.is_up ? `UP (${res.status_code}) in ${res.latency_ms}ms` : `DOWN: ${res.error}`, !res.is_up);
        await loadOverview();
      } catch (e) { toast(e.message, true); }
    },
    async togglePause(id, paused) {
      try {
        await api(`/api/v1/monitors/${id}`, { method: "PATCH", body: { paused } });
        toast(paused ? "Monitor paused" : "Monitor resumed");
        await loadOverview();
      } catch (e) { toast(e.message, true); }
    },
    async deleteMonitor(id) {
      try {
        await api(`/api/v1/monitors/${id}`, { method: "DELETE" });
        toast("Monitor deleted");
        await loadOverview();
      } catch (e) { toast(e.message, true); }
    },
    async testPing(token) {
      try {
        const res = await fetch(`/ping/${token}`);
        const d = await res.json();
        toast(`Heartbeat ping recorded (#${d.ping_count})`);
        await loadOverview();
      } catch (e) { toast(e.message, true); }
    },
    async deleteHeartbeat(id) {
      try {
        await api(`/api/v1/heartbeats/${id}`, { method: "DELETE" });
        toast("Cron heartbeat deleted");
        await loadOverview();
      } catch (e) { toast(e.message, true); }
    },
    async resolveIncident(id) {
      try {
        await api(`/api/v1/incidents/${id}`, { method: "PATCH", body: { status: "resolved" } });
        toast("Incident marked resolved");
        await loadOverview();
      } catch (e) { toast(e.message, true); }
    },
    async testChannel(id) {
      try {
        const res = await api(`/api/v1/alerts/channels/${id}/test`, { method: "POST" });
        toast(res.delivered ? `Test alert delivered (${res.status_code})` : `Delivery failed: ${res.error}`, !res.delivered);
        await loadOverview();
      } catch (e) { toast(e.message, true); }
    },
    async deleteChannel(id) {
      try {
        await api(`/api/v1/alerts/channels/${id}`, { method: "DELETE" });
        toast("Alert channel removed");
        await loadOverview();
      } catch (e) { toast(e.message, true); }
    },
    async selectPlan(planId) {
      try {
        if (planId !== "free") {
          const checkout = await api("/api/v1/billing/checkout", { method: "POST", body: { plan: planId } });
          if (checkout.checkout_url) {
            window.open(checkout.checkout_url, "_blank", "noopener");
            return;
          }
          if (checkout.mode === "unconfigured") {
            const req = await api("/api/v1/billing/request-upgrade", { method: "POST", body: { plan: planId } });
            toast(req.message);
            await loadOverview();
            return;
          }
        }
        await api("/api/v1/billing/sandbox-plan", { method: "POST", body: { plan: planId } });
        toast(`Switched workspace plan to ${planId.toUpperCase()}`);
        await loadOverview();
      } catch (e) { toast(e.message, true); }
    },
    async revokeKey(id) {
      try {
        await api(`/api/v1/api-keys/${id}`, { method: "DELETE" });
        toast("API key revoked");
        await loadOverview();
      } catch (e) { toast(e.message, true); }
    },
  };

  // Wire DOM events
  $("tab-login-btn").addEventListener("click", () => switchAuthTab("login"));
  $("tab-signup-btn").addEventListener("click", () => switchAuthTab("signup"));
  $("fill-demo-btn").addEventListener("click", () => {
    $("login-email").value = "founder@pulsebeacon.demo";
    $("login-password").value = "DemoPass123!";
  });

  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("auth-error").textContent = "";
    try {
      const res = await api("/api/auth/login", {
        method: "POST",
        body: { email: $("login-email").value, password: $("login-password").value },
      });
      state.user = res.user;
      state.csrf = res.csrf_token;
      $("auth-view").classList.add("hidden");
      $("app-view").classList.remove("hidden");
      await loadOverview();
    } catch (err) {
      $("auth-error").textContent = err.message;
    }
  });

  $("signup-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("auth-error").textContent = "";
    try {
      const res = await api("/api/auth/register", {
        method: "POST",
        body: {
          name: $("signup-name").value,
          email: $("signup-email").value,
          password: $("signup-password").value,
          slug: $("signup-slug").value.trim() || null,
        },
      });
      state.user = res.user;
      state.csrf = res.csrf_token;
      $("auth-view").classList.add("hidden");
      $("app-view").classList.remove("hidden");
      toast("Workspace created! Add your first URL monitor.");
      await loadOverview();
    } catch (err) {
      $("auth-error").textContent = err.message;
    }
  });

  $("logout-btn").addEventListener("click", async () => {
    await api("/api/auth/logout", { method: "POST" });
    location.reload();
  });

  $("refresh-btn").addEventListener("click", () => loadOverview().then(() => toast("Refreshed")));

  document.querySelectorAll(".side-item").forEach((b) => {
    b.addEventListener("click", () => switchSection(b.dataset.section));
  });
  document.querySelectorAll("[data-jump]").forEach((b) => {
    b.addEventListener("click", () => switchSection(b.dataset.jump));
  });

  $("monitor-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/v1/monitors", {
        method: "POST",
        body: {
          name: $("mon-name").value,
          url: $("mon-url").value,
          interval_sec: Number($("mon-interval").value),
          method: $("mon-method").value,
          expected_status: Number($("mon-status").value),
          keyword: $("mon-keyword").value,
          is_public: $("mon-public").checked,
        },
      });
      e.target.reset();
      $("mon-status").value = "200";
      $("mon-public").checked = true;
      toast("Monitor created and first check completed!");
      await loadOverview();
    } catch (err) { toast(err.message, true); }
  });

  $("hb-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/v1/heartbeats", {
        method: "POST",
        body: {
          name: $("hb-name").value,
          period_sec: Number($("hb-period").value),
          grace_sec: Number($("hb-grace").value),
        },
      });
      e.target.reset();
      $("hb-grace").value = "300";
      toast("Cron heartbeat created! Copy the curl snippet into your job.");
      await loadOverview();
    } catch (err) { toast(err.message, true); }
  });

  $("inc-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/v1/incidents", {
        method: "POST",
        body: {
          title: $("inc-title").value,
          severity: $("inc-severity").value,
          message: $("inc-message").value,
        },
      });
      e.target.reset();
      toast("Incident published to status page");
      await loadOverview();
    } catch (err) { toast(err.message, true); }
  });

  $("channel-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/v1/alerts/channels", {
        method: "POST",
        body: {
          name: $("ch-name").value,
          channel_type: $("ch-type").value,
          target_url: $("ch-url").value,
        },
      });
      e.target.reset();
      toast("Alert channel connected");
      await loadOverview();
    } catch (err) { toast(err.message, true); }
  });

  $("settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/v1/settings", {
        method: "PATCH",
        body: {
          status_slug: $("set-slug").value,
          status_title: $("set-title").value,
          status_subtitle: $("set-subtitle").value,
          brand_accent: $("set-accent").value,
          hide_branding: $("set-hide-branding").checked,
        },
      });
      toast("Public status page updated");
      await loadOverview();
    } catch (err) { toast(err.message, true); }
  });

  $("apikey-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/v1/api-keys", {
        method: "POST",
        body: { name: $("apikey-name").value || "API Key" },
      });
      $("apikey-name").value = "";
      const box = $("new-apikey-box");
      box.textContent = `Copy now (shown once): ${res.api_key}`;
      box.classList.remove("hidden");
      toast("API key generated");
      await loadOverview();
    } catch (err) { toast(err.message, true); }
  });

  boot();
})();
