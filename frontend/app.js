const TAB_TITLES = {
  overview: ["Security Overview", "Real-time visibility into internal and external Flint 3 traffic."],
  devices: ["Devices & IPS Quarantine", "Assign friendly names & groups (like Watchlist), inspect timelines, and isolate suspicious MACs."],
  vpn: ["VPN Policy Manager", "Control which devices are allowed to use VPNs on your Flint 3—with Allowlist mode and AdGuard VPN domain blocking."],
  firewall: ["Firewall Policy Manager", "Manage custom OpenWrt fw4 firewall rules, router admin lockout, and live zone policies."],
  dns: ["DNS & Domain Filtering", "Inspect AdGuard Home query logs and push instant domain or IP blocks."],
  threatintel: ["Threat Intelligence & Router IPS", "Real-time botnet/C2/malware matching and atomic nftables blocking on your Flint 3."],
  connections: ["Live Conntrack Connections", "Inspect active internal and outbound flows through the Flint 3."],
  syslog: ["Router Syslog Stream", "Firewall drops, Dropbear SSH auth attempts, DHCP leases, and Wi-Fi events."],
};

const GROUP_META = {
  trusted: { label: "Trusted", cls: "ok" },
  watchlist: { label: "Watchlist", cls: "watchlist" },
  iot: { label: "IoT", cls: "iot" },
  guest: { label: "Guest", cls: "guest" },
  general: { label: "General", cls: "muted" },
};

let currentTab = "overview";
let activeDrawerMac = null;
let activeDrawerTab = "dns";
let cachedAdguardServices = null;
let currentSelectedServices = new Set();

function esc(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}
function escJsAttr(str) {
  return String(str ?? "")
    .replaceAll("\\", "\\\\")
    .replaceAll("'", "\\'")
    .replaceAll("\n", " ")
    .replaceAll("\r", " ")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}
window.esc = esc;

function fmtTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return isNaN(d.getTime()) ? iso : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function fmtDateTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  const datePart = d.toLocaleDateString([], { day: "2-digit", month: "short" });
  const timePart = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  return `${datePart} ${timePart}`;
}
window.fmtDateTime = fmtDateTime;

function groupPill(tag) {
  const meta = GROUP_META[tag] || GROUP_META.general;
  return `<span class="pill ${meta.cls}">${esc(meta.label)}</span>`;
}

function renderDeviceRef(name, ip, mac, groupTag = "") {
  const badge = groupTag === "watchlist" ? ` <span class="pill watchlist" style="font-size:0.68rem;">Watchlist</span>` : "";
  if (mac) {
    const label = name || ip || mac;
    const sub = name && ip ? `<span class="sub-host"><code>${esc(ip)}</code></span>` : "";
    return `<button class="device-link" onclick="openDeviceDrawer('${esc(mac)}')">${esc(label)}</button>${badge}${sub}`;
  }
  return `<code>${esc(ip || "—")}</code>`;
}

function showToast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => el.classList.add("hidden"), 3500);
}

let authRequiredLocked = false;

function showLoginOverlay(msg = "") {
  authRequiredLocked = true;
  const ov = document.getElementById("login-overlay");
  if (ov) ov.classList.remove("hidden");
  const errEl = document.getElementById("login-error");
  if (errEl) {
    if (msg) {
      errEl.textContent = msg;
      errEl.classList.remove("hidden");
    } else {
      errEl.classList.add("hidden");
    }
  }
}

function hideLoginOverlay() {
  authRequiredLocked = false;
  const ov = document.getElementById("login-overlay");
  if (ov) ov.classList.add("hidden");
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  if (res.status === 401 && !path.startsWith("/api/auth/")) {
    showLoginOverlay("Session expired — please sign in.");
    throw new Error("Authentication required");
  }
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      detail = body.detail || detail;
    } catch {}
    throw new Error(detail);
  }
  return res.json();
}

function setPill(id, ok, okText, failText, tooltip = "") {
  const el = document.getElementById(id);
  el.textContent = ok ? okText : failText;
  el.className = `pill ${ok ? "ok" : "warn"}`;
  el.title = ok ? "" : (tooltip || "");
}

function fmtBytes(bytes) {
  const n = Number(bytes || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

async function loadAlertsList() {
  const statusVal = (document.getElementById("alerts-status-filter") || {}).value || "unacked";
  const sev = (document.getElementById("alerts-sev-filter") || {}).value || "";
  const catSel = document.getElementById("alerts-cat-filter");
  const cat = catSel ? catSel.value : "";
  const search = (document.getElementById("alerts-search") || {}).value?.trim() || "";
  const unackedOnly = statusVal !== "all";

  const params = new URLSearchParams({
    limit: "80",
    unacked_only: String(unackedOnly),
    severity: sev,
    category: cat,
    search,
  });
  const res = await api(`/api/alerts?${params.toString()}`);

  if (catSel && Array.isArray(res.categories)) {
    const prev = catSel.value;
    catSel.innerHTML =
      `<option value="">All categories</option>` +
      res.categories.map(c => `<option value="${esc(c.category)}">${esc(c.category)} (${c.unacked} open)</option>`).join("");
    if (res.categories.some(c => c.category === prev)) {
      catSel.value = prev;
    }
  }

  const alertsBox = document.getElementById("alerts-list");
  const list = res.alerts || [];
  if (!list.length) {
    alertsBox.innerHTML = `<p class="muted-text">${unackedOnly ? "No unacknowledged alerts matching these filters." : "No alerts matching these filters."}</p>`;
    return;
  }
  alertsBox.innerHTML = list.map(a => {
    const devBtn = a.resolved_mac
      ? ` · <button class="device-link" onclick="openDeviceDrawer('${esc(a.resolved_mac)}')">${esc(a.device_name || a.src_ip)}</button>`
      : (a.src_ip ? ` · <code>${esc(a.src_ip)}</code>` : "");
    const ackControl = a.acknowledged
      ? `<span class="pill muted">Acked</span>`
      : `<button class="btn-secondary" onclick="ackAlert(${a.id})">Ack</button>`;
    return `
      <div class="alert-item ${esc(a.severity)}">
        <div>
          <strong>${esc(a.title)}</strong>
          <div class="alert-meta">${esc(a.details)}</div>
          <div class="alert-meta">${esc(a.severity)} · ${esc(a.category)} · ${fmtTime(a.ts)}${devBtn}</div>
        </div>
        ${ackControl}
      </div>
    `;
  }).join("");
}

let notifyConfigLoaded = false;

async function loadNotificationConfig(forceInputs = false) {
  const pill = document.getElementById("notify-status-pill");
  const meta = document.getElementById("notify-meta");
  if (!pill) return;
  try {
    const cfg = await api("/api/notifications/config");
    const chans = cfg.configured_channels || [];
    if (cfg.enabled && chans.length) {
      pill.textContent = `On · ${chans.join(", ")} (${cfg.min_severity}+)`;
      pill.className = "pill ok";
    } else if (chans.length) {
      pill.textContent = `Paused · ${chans.join(", ")}`;
      pill.className = "pill warn";
    } else {
      pill.textContent = "Off";
      pill.className = "pill muted";
    }

    if (meta) {
      if (cfg.last_error) {
        meta.textContent = `Last error: ${cfg.last_error}`;
      } else if (cfg.last_sent) {
        meta.textContent = `Last notification sent at ${fmtTime(cfg.last_sent)}`;
      } else {
        meta.textContent = chans.length
          ? `Configured channel(s): ${chans.join(", ")}. Click Send Test to verify delivery.`
          : "Configure any channel above (ntfy, Discord, Slack, Pushover, or Webhook), save, then click Send Test.";
      }
    }

    if (!notifyConfigLoaded || forceInputs) {
      document.getElementById("notify-enabled").checked = Boolean(cfg.enabled);
      document.getElementById("notify-min-sev").value = cfg.min_severity || "high";
      document.getElementById("notify-ntfy-url").value = cfg.ntfy_url || "";
      document.getElementById("notify-ntfy-token").value = "";
      document.getElementById("notify-ntfy-token").placeholder = cfg.has_ntfy_token ? "Token saved (leave blank to keep)" : "Optional Bearer token";
      document.getElementById("notify-webhook-url").value = cfg.webhook_url || "";
      document.getElementById("notify-pushover-user").value = cfg.pushover_user || "";
      document.getElementById("notify-pushover-token").value = "";
      document.getElementById("notify-pushover-token").placeholder = cfg.has_pushover_token ? "Token saved (leave blank to keep)" : "Optional Pushover app token";
      notifyConfigLoaded = true;
    }
  } catch {
    // Non-fatal if overview loads before endpoint
  }
}

function renderDualBarSvg(buckets, primaryKey, secondaryKey, primaryColor, secondaryColor, primaryLabel, secondaryLabel) {
  if (!buckets || !buckets.length) {
    return `<p class="muted-text small">No activity recorded yet.</p>`;
  }
  const W = 440;
  const H = 108;
  const padL = 6;
  const padR = 6;
  const padT = 8;
  const padB = 18;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const maxVal = Math.max(1, ...buckets.map(b => Math.max(b[primaryKey] || 0, b[secondaryKey] || 0)));
  const step = plotW / buckets.length;
  const barW = Math.max(2, Math.min(14, step * 0.68));

  const rects = buckets.map((b, i) => {
    const v1 = b[primaryKey] || 0;
    const v2 = b[secondaryKey] || 0;
    const x = padL + i * step + (step - barW) / 2;
    const h1 = Math.round((v1 / maxVal) * plotH);
    const h2 = Math.round((v2 / maxVal) * plotH);
    const y1 = padT + plotH - h1;
    const y2 = padT + plotH - h2;
    const tip = `${b.label} UTC · ${primaryLabel}: ${v1.toLocaleString()} · ${secondaryLabel}: ${v2.toLocaleString()}`;
    return `
      <g>
        <title>${esc(tip)}</title>
        <rect x="${x.toFixed(1)}" y="${y1}" width="${barW.toFixed(1)}" height="${Math.max(1, h1)}" rx="1.5" fill="${primaryColor}" opacity="0.62" />
        ${v2 > 0 ? `<rect x="${x.toFixed(1)}" y="${y2}" width="${barW.toFixed(1)}" height="${Math.max(2, h2)}" rx="1.5" fill="${secondaryColor}" opacity="0.95" />` : ""}
      </g>
    `;
  }).join("");

  const labelStep = Math.max(1, Math.floor(buckets.length / 5));
  const xLabels = buckets
    .map((b, i) => (i === 0 || i === buckets.length - 1 || i % labelStep === 0
      ? `<text x="${(padL + i * step + step / 2).toFixed(1)}" y="${H - 4}" text-anchor="middle" fill="#8ea0bd" font-size="9">${esc(b.label)}</text>`
      : ""))
    .join("");

  return `
    <svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
      <line x1="${padL}" y1="${padT + plotH}" x2="${W - padR}" y2="${padT + plotH}" stroke="#24324d" stroke-width="1" />
      <line x1="${padL}" y1="${padT + plotH / 2}" x2="${W - padR}" y2="${padT + plotH / 2}" stroke="#24324d" stroke-width="0.6" stroke-dasharray="3 3" />
      ${rects}
      ${xLabels}
    </svg>
  `;
}

let lastTrendsFetchMs = 0;

async function loadActivityTrends(force = false) {
  const now = Date.now();
  if (!force && lastTrendsFetchMs && now - lastTrendsFetchMs < 25000) return;
  const sel = document.getElementById("trends-hours-select");
  const hours = sel ? sel.value : "24";
  try {
    const data = await api(`/api/overview/trends?hours=${encodeURIComponent(hours)}`);
    lastTrendsFetchMs = Date.now();
    const t = data.totals || {};
    const dnsMeta = document.getElementById("trend-dns-meta");
    const ipsMeta = document.getElementById("trend-ips-meta");
    if (dnsMeta) dnsMeta.textContent = `${(t.dns_total || 0).toLocaleString()} total · ${(t.dns_blocked || 0).toLocaleString()} blocked`;
    if (ipsMeta) ipsMeta.textContent = `${(t.ips_blocks || 0).toLocaleString()} IPS blocks · ${(t.alerts_total || 0).toLocaleString()} alerts`;

    const dnsChart = document.getElementById("trend-dns-chart");
    const ipsChart = document.getElementById("trend-ips-chart");
    if (dnsChart) {
      dnsChart.innerHTML = renderDualBarSvg(data.buckets, "dns_total", "dns_blocked", "#38bdf8", "#ef4444", "DNS Queries", "Blocked DNS");
    }
    if (ipsChart) {
      ipsChart.innerHTML = renderDualBarSvg(data.buckets, "ips_blocks", "alerts_total", "#f59e0b", "#ef4444", "IPS Blocks", "Alerts");
    }
  } catch {
    // Non-fatal
  }
}

window.exportActiveDeviceTimeline = (fmt) => {
  if (!activeDrawerMac) return;
  window.location.href = `/api/devices/${encodeURIComponent(activeDrawerMac)}/timeline/export?format=${encodeURIComponent(fmt)}`;
};

async function loadOverview() {
  const data = await api("/api/overview");
  const s = data.stats;

  document.getElementById("kpi-alerts").textContent = (s.unacked_alerts || 0).toLocaleString();
  document.getElementById("kpi-critical").textContent = `${(s.critical_alerts || 0).toLocaleString()} high/critical`;
  document.getElementById("kpi-devices").textContent = s.total_devices;
  document.getElementById("kpi-unknown").textContent = `${s.watchlist_devices || 0} watchlist · ${s.unknown_devices} unknown · ${s.quarantined_devices} quarantined`;
  document.getElementById("kpi-dns").textContent = (s.total_dns_events || 0).toLocaleString();
  document.getElementById("kpi-dns-blocked").textContent = `${(s.blocked_dns_events || 0).toLocaleString()} blocked`;
  document.getElementById("kpi-syslog").textContent = (s.total_syslog_events || 0).toLocaleString();
  const filtNote = data.syslog.filtered ? ` · ${data.syslog.filtered.toLocaleString()} noise skipped` : "";
  document.getElementById("kpi-syslog-port").textContent = `UDP ${data.syslog.port}${filtNote}`;

  setPill("st-router", data.router.ok, "Connected", "Offline", data.router.error);
  setPill("st-adguard", data.adguard.ok, "Connected", "Auth Error", data.adguard.error);
  setPill("st-syslog", data.syslog.running, `UDP ${data.syslog.port}`, "Stopped", data.syslog.error);
  const dbEl = document.getElementById("st-db");
  if (dbEl && typeof data.db_bytes === "number") {
    dbEl.textContent = fmtBytes(data.db_bytes);
    dbEl.className = `pill ${data.db_bytes >= 150 * 1024 * 1024 ? "warn" : "ok"}`;
    dbEl.title = "SQLite database size (manage retention in Router Syslog tab)";
  }

  if (currentTab === "overview") {
    await Promise.all([loadAlertsList(), loadNotificationConfig(false), loadActivityTrends(false)]);
  }

  const topBlocked = document.getElementById("top-blocked");
  topBlocked.innerHTML = s.top_blocked_domains.length
    ? s.top_blocked_domains.map(r => `<div class="bar-row"><code>${esc(r.domain)}</code><span class="pill danger">${r.hits}</span></div>`).join("")
    : `<p class="muted-text small">No blocked domains logged yet.</p>`;

  const topClients = document.getElementById("top-clients");
  topClients.innerHTML = s.top_dns_clients.length
    ? s.top_dns_clients.map(r => {
        const left = r.resolved_mac
          ? `<span><button class="device-link" onclick="openDeviceDrawer('${esc(r.resolved_mac)}')">${esc(r.device_name || r.client_ip)}</button> <span class="muted-text small">(${esc(r.client_ip)})</span></span>`
          : `<code>${esc(r.client_ip)}</code>`;
        return `<div class="bar-row">${left}<span class="pill muted">${r.hits}</span></div>`;
      }).join("")
    : `<p class="muted-text small">No DNS client stats yet.</p>`;
}

async function loadDevices() {
  const grp = encodeURIComponent(document.getElementById("dev-group-filter").value);
  const q = encodeURIComponent(document.getElementById("dev-search").value.trim());
  const activeOnly = document.getElementById("dev-active-only").checked;
  const { devices } = await api(`/api/devices?group_tag=${grp}&search=${q}&active_only=${activeOnly}`);
  const tbody = document.getElementById("devices-tbody");
  if (!devices.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted-text">No devices match this filter.</td></tr>`;
    return;
  }
  tbody.innerHTML = devices.map(d => {
    const statusPill = d.is_quarantined
      ? `<span class="pill danger">Quarantined</span>`
      : !d.is_online
        ? `<span class="pill muted">Offline</span>`
        : d.is_known
          ? `<span class="pill ok">Trusted</span>`
          : `<span class="pill warn">Unknown</span>`;
    const hostBadge = d.is_sentinel_host
      ? ` <span class="pill iot" title="This machine is running Flint Sentinel and is protected from lockout/quarantine">This Host</span>`
      : "";
    const randBadge = d.is_randomized_mac
      ? ` <span class="pill guest" title="Device is using a randomized / private Wi-Fi MAC address">Random MAC</span>`
      : "";
    const metaParts = [];
    if (d.vendor && !d.is_randomized_mac) metaParts.push(d.vendor);
    if (d.friendly_name && d.hostname && d.friendly_name !== d.hostname) metaParts.push(`DHCP: ${d.hostname}`);
    if (d.notes) metaParts.push(d.notes);
    const subHost = metaParts.length ? `<span class="sub-host">${esc(metaParts.join(" · "))}</span>` : "";
    const qBtn = d.is_sentinel_host
      ? `<button class="btn-secondary" disabled title="Protected: cannot quarantine the host running Flint Sentinel" style="opacity:0.55; cursor:not-allowed;">Protected</button>`
      : d.is_quarantined
        ? `<button class="btn-secondary" onclick="toggleQuarantine('${esc(d.mac)}', false)">Release</button>`
        : `<button class="btn-danger" onclick="toggleQuarantine('${esc(d.mac)}', true)">Quarantine</button>`;
    return `
      <tr>
        <td>${statusPill}</td>
        <td>
          <button class="device-link" onclick="openDeviceDrawer('${esc(d.mac)}')">${esc(d.display_name || "Unnamed")}</button>${hostBadge}${randBadge}
          ${subHost}
        </td>
        <td>${groupPill(d.group_tag)}</td>
        <td><code>${esc(d.ip || "—")}</code></td>
        <td><code>${esc(d.mac)}</code></td>
        <td>${fmtTime(d.last_seen)}</td>
        <td style="display:flex; gap:0.4rem;">
          <button class="btn-secondary" onclick="openDeviceDrawer('${esc(d.mac)}')">Inspect</button>
          ${qBtn}
        </td>
      </tr>
    `;
  }).join("");
}

async function loadDns() {
  const search = encodeURIComponent(document.getElementById("dns-search").value.trim());
  const blocked = document.getElementById("dns-blocked-only").checked;
  const [{ events }, rulesRes, antiBypassRes, blockedIpsRes] = await Promise.all([
    api(`/api/dns?limit=120&search=${search}&blocked_only=${blocked}`),
    api("/api/dns/rules"),
    api("/api/router/anti-bypass"),
    api("/api/ips/blocked"),
  ]);

  renderAntiBypass(antiBypassRes);

  const blockedIpsBox = document.getElementById("blocked-ips-list");
  if (blockedIpsBox) {
    const ips = (blockedIpsRes && blockedIpsRes.ips) || [];
    if (!ips.length) {
      blockedIpsBox.innerHTML = `<span class="muted-text small">No manual IP blocks active.</span>`;
    } else {
      blockedIpsBox.innerHTML = ips.map(item => `
        <span class="tag" title="${item.active_on_router ? "Active in Flint 3 nftables" : "Persisted (will sync on reconnect)"}">
          <code>${esc(item.ip)}</code>
          <button title="Unblock IP" onclick="unblockIp('${escJsAttr(item.ip)}')">×</button>
        </span>
      `).join("");
    }
  }

  const rulesBox = document.getElementById("dns-rules-list");
  if (!rulesRes.ok) {
    rulesBox.innerHTML = `<span class="muted-text small">AdGuard API not connected yet (${esc(rulesRes.error || "check .env")})</span>`;
  } else if (!rulesRes.rules.length) {
    rulesBox.innerHTML = `<span class="muted-text small">No custom domain rules yet.</span>`;
  } else {
    rulesBox.innerHTML = rulesRes.rules.map(r => {
      const clean = r.replace(/^\|\|/, "").replace(/\^$/, "");
      return `<span class="tag"><code>${esc(r)}</code><button title="Remove" onclick="unblockDomain('${esc(clean)}')">×</button></span>`;
    }).join("");
  }

  const tbody = document.getElementById("dns-tbody");
  if (!events.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="muted-text">No DNS events logged yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = events.map(e => `
    <tr>
      <td>${fmtTime(e.ts)}</td>
      <td>${renderDeviceRef(e.device_name, e.client_ip, e.resolved_mac, e.device_group)}</td>
      <td><code>${esc(e.domain)}</code></td>
      <td>${esc(e.qtype)}</td>
      <td><span class="pill ${e.status === "blocked" ? "danger" : "ok"}">${esc(e.status)}</span></td>
      <td><button class="btn-danger" onclick="quickBlockDomain('${esc(e.domain)}')">Block</button></td>
    </tr>
  `).join("");
}

let cachedFirewallData = null;

function renderFirewallTable() {
  if (!cachedFirewallData) return;
  const q = (document.getElementById("fw-search").value || "").trim().toLowerCase();
  const mode = cachedFirewallData.default_vpn_mode || "allow";
  document.querySelectorAll(".mode-card").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.fwMode === mode);
  });

  const activeOnly = document.getElementById("fw-active-only").checked;
  const list = (cachedFirewallData.devices || []).filter(d => {
    if (activeOnly && d.is_online === false) return false;
    if (!q) return true;
    return (
      (d.display_name || "").toLowerCase().includes(q) ||
      (d.vendor || "").toLowerCase().includes(q) ||
      (d.ip || "").toLowerCase().includes(q) ||
      (d.mac || "").toLowerCase().includes(q) ||
      (d.group_tag || "").toLowerCase().includes(q)
    );
  });

  const tbody = document.getElementById("fw-devices-tbody");
  if (!list.length) {
    tbody.innerHTML = `<tr><td colspan="4" class="muted-text">No devices match this filter.</td></tr>`;
  } else {
    tbody.innerHTML = list.map(d => {
      const eff = d.effective_vpn;
      const effPill = eff === "allowed"
        ? `<span class="pill ok">VPN Allowed</span>`
        : eff === "blocked_strict"
          ? `<span class="pill danger">Blocked (Strict)</span>`
          : `<span class="pill warn">VPN Blocked</span>`;
      const hasActiveVpn = Boolean(d.active_vpn_tunnels && d.active_vpn_tunnels.length);
      const hasRecentDns = Boolean(d.recent_vpn_dns && d.recent_vpn_dns.length);
      const activeBadge = hasActiveVpn
        ? ` <span class="pill ${eff === "allowed" ? "iot" : "danger"}" title="${esc(d.active_vpn_tunnels.join(" · "))}">VPN Active</span>`
        : (hasRecentDns
          ? ` <span class="pill muted" title="${esc(d.recent_vpn_dns.join(" · "))}">Recent VPN DNS</span>`
          : "");
      const activeDetail = hasActiveVpn
        ? `<span class="sub-host" style="color:#7dd3fc;">Live tunnel: ${esc(d.active_vpn_tunnels.slice(0, 2).join(", "))}</span>`
        : (hasRecentDns
          ? `<span class="sub-host">Recent DNS (no live tunnel): ${esc(d.recent_vpn_dns.slice(0, 2).join(", "))}</span>`
          : "");
      const vp = d.vpn_policy || "inherit";
      const dropBtn = (eff !== "allowed" && hasActiveVpn)
        ? ` <button type="button" class="btn-danger" title="Force-disconnect active VPN flows via conntrack" onclick="dropDeviceActiveVpn('${escJsAttr(d.mac)}', '${escJsAttr(d.display_name || d.mac)}')">Drop Tunnel</button>`
        : "";
      return `
        <tr>
          <td>
            <button class="device-link" onclick="openDeviceDrawer('${esc(d.mac)}')">${esc(d.display_name || d.mac)}</button>${activeBadge}
            <span class="sub-host"><code>${esc(d.ip || "No IP")}</code> · <code>${esc(d.mac)}</code></span>
            ${activeDetail}
          </td>
          <td>${groupPill(d.group_tag)}</td>
          <td>${effPill}</td>
          <td style="display:flex; gap:0.4rem; align-items:center; flex-wrap:wrap;">
            <select onchange="updateDeviceVpnPolicy('${esc(d.mac)}', this.value)">
              <option value="inherit" ${vp === "inherit" ? "selected" : ""}>Inherit Default</option>
              <option value="allow" ${vp === "allow" ? "selected" : ""}>Allow VPN</option>
              <option value="block" ${vp === "block" ? "selected" : ""}>Block VPNs</option>
              <option value="block_strict" ${vp === "block_strict" ? "selected" : ""}>Block VPNs (Strict + UDP/443)</option>
            </select>
            ${dropBtn}
          </td>
        </tr>
      `;
    }).join("");
  }

  const pre = document.getElementById("fw-nft-preview");
  if (pre) {
    pre.textContent = (cachedFirewallData.router_preview || "").trim() || "# No custom policy rules active yet.";
  }
}

async function loadVpnPolicies() {
  cachedFirewallData = await api("/api/firewall/policies");
  renderFirewallTable();
}

let cachedFwRulesData = null;
let cachedRulesetData = null;
let rulesetLoadedOnce = false;
let currentDisplayedRuleset = "";

function filterRulesetText(rawText, query, isUci) {
  const lines = rawText ? rawText.split("\n") : [];
  const q = (query || "").trim().toLowerCase();
  if (!q) {
    return { text: rawText, matchCount: null, totalLines: lines.length };
  }

  const out = [];
  let matchCount = 0;

  if (isUci) {
    let curSection = null;
    let sectionEmitted = false;
    for (const line of lines) {
      if (/^config\s+/.test(line)) {
        curSection = line;
        sectionEmitted = false;
      }
      if (line.toLowerCase().includes(q)) {
        matchCount++;
        if (curSection && !sectionEmitted && line !== curSection) {
          if (out.length) out.push("");
          out.push(curSection);
          sectionEmitted = true;
        } else if (line === curSection) {
          if (out.length) out.push("");
          sectionEmitted = true;
        }
        out.push(line);
      }
    }
    return { text: out.join("\n"), matchCount, totalLines: lines.length };
  }

  let curTable = null;
  let tableEmitted = false;
  let curBlock = null;
  let blockEmitted = false;

  for (const line of lines) {
    if (/^table\s+\S+\s+\S+\s*\{/.test(line)) {
      curTable = line;
      tableEmitted = false;
      curBlock = null;
      blockEmitted = false;
    } else if (/^\s+(?:chain|set|map|flowtable)\s+\S+\s*\{/.test(line)) {
      curBlock = line;
      blockEmitted = false;
    } else if (line === "}") {
      curTable = null;
      curBlock = null;
    } else if (/^\t\}$/.test(line) || /^    \}$/.test(line)) {
      curBlock = null;
    }

    if (line.toLowerCase().includes(q)) {
      matchCount++;
      if (curTable && !tableEmitted && line !== curTable) {
        if (out.length) out.push("");
        out.push(curTable);
        tableEmitted = true;
      } else if (line === curTable) {
        if (out.length) out.push("");
        tableEmitted = true;
      }
      if (curBlock && !blockEmitted && line !== curBlock) {
        out.push(curBlock);
        blockEmitted = true;
      } else if (line === curBlock) {
        blockEmitted = true;
      }
      out.push(line);
    }
  }
  return { text: out.join("\n"), matchCount, totalLines: lines.length };
}

window.selectRulesetTable = (tableId) => {
  const sel = document.getElementById("fwr-ruleset-table");
  if (!sel) return;
  sel.value = tableId;
  renderFirewallRuleset();
};

function renderFirewallRuleset() {
  const pre = document.getElementById("fwr-ruleset-pre");
  const meta = document.getElementById("fwr-ruleset-meta");
  const tableSel = document.getElementById("fwr-ruleset-table");
  const searchEl = document.getElementById("fwr-ruleset-search");
  if (!pre || !meta || !tableSel) return;

  if (!cachedRulesetData) {
    meta.innerHTML = "";
    pre.textContent = "Loading full ruleset from Flint 3...";
    currentDisplayedRuleset = "";
    return;
  }

  if (!cachedRulesetData.ok) {
    tableSel.classList.add("hidden");
    meta.innerHTML = `<span class="pill warn">Router SSH Error</span> <span>${esc(cachedRulesetData.error || "Unable to read ruleset")}</span>`;
    pre.textContent = `# Unable to load full firewall ruleset: ${cachedRulesetData.error || "Router SSH offline"}`;
    currentDisplayedRuleset = "";
    return;
  }

  const tables = cachedRulesetData.tables || [];
  const isUci = cachedRulesetData.source === "uci";

  if (!isUci && tables.length) {
    const prevTable = tableSel.value;
    tableSel.classList.remove("hidden");
    tableSel.innerHTML =
      `<option value="">All tables (${tables.length})</option>` +
      tables.map(t => `<option value="${esc(t.id)}">${esc(t.id)} (${t.chains} chains, ${t.rules} rules)</option>`).join("");
    tableSel.value = tables.some(t => t.id === prevTable) ? prevTable : "";
  } else {
    tableSel.classList.add("hidden");
    tableSel.value = "";
  }

  const selectedTableId = tableSel.value;
  let baseText = cachedRulesetData.raw || "";
  if (selectedTableId && tables.length) {
    const found = tables.find(t => t.id === selectedTableId);
    if (found) baseText = found.text || "";
  }

  const query = searchEl ? searchEl.value.trim() : "";
  const { text, matchCount, totalLines } = filterRulesetText(baseText, query, isUci);
  currentDisplayedRuleset = text;

  const metaParts = [];
  if (!isUci && tables.length) {
    metaParts.push(
      `<button type="button" class="ruleset-table-pill ${!selectedTableId ? "active" : ""}" onclick="selectRulesetTable('')">All (${tables.length})</button>`
    );
    for (const t of tables) {
      metaParts.push(
        `<button type="button" class="ruleset-table-pill ${selectedTableId === t.id ? "active" : ""}" onclick="selectRulesetTable('${esc(t.id)}')">${esc(t.id)} · ${t.rules} rules</button>`
      );
    }
  }
  metaParts.push(`<span class="pill muted">${esc(cachedRulesetData.command || cachedRulesetData.source)}</span>`);
  if (matchCount !== null) {
    metaParts.push(`<span>Showing <strong>${matchCount.toLocaleString()}</strong> matching lines of ${totalLines.toLocaleString()}</span>`);
  } else {
    metaParts.push(`<span>${totalLines.toLocaleString()} lines</span>`);
  }
  if (cachedRulesetData.truncated) {
    metaParts.push(`<span class="pill warn">Truncated at 600 KB (switch to Compact Sets to omit large IP sets)</span>`);
  }
  if (cachedRulesetData.fetched_at) {
    metaParts.push(`<span>Updated ${esc(fmtTime(cachedRulesetData.fetched_at))}</span>`);
  }
  meta.innerHTML = metaParts.join("");

  if (!baseText.trim()) {
    pre.textContent = "# Empty ruleset returned by router.";
  } else if (query && matchCount === 0) {
    pre.textContent = `# No ruleset lines match "${query}".`;
  } else {
    pre.textContent = text;
  }
}

async function loadFirewallRuleset(force = false) {
  if (!force && rulesetLoadedOnce) return;
  const sourceSel = document.getElementById("fwr-ruleset-source");
  const source = sourceSel ? sourceSel.value : "nft_compact";
  const pre = document.getElementById("fwr-ruleset-pre");
  if (pre && !cachedRulesetData) {
    pre.textContent = "Loading full ruleset from Flint 3...";
  }
  try {
    cachedRulesetData = await api(`/api/firewall/ruleset?source=${encodeURIComponent(source)}`);
    rulesetLoadedOnce = true;
    renderFirewallRuleset();
  } catch (err) {
    cachedRulesetData = { ok: false, source, error: err.message };
    renderFirewallRuleset();
  }
}

function renderFirewallAdminTable() {
  if (!cachedFwRulesData) return;
  const activeOnly = document.getElementById("fwadmin-active-only").checked;
  const list = (cachedFwRulesData.devices || []).filter(d => !activeOnly || d.is_online !== false);
  const tbody = document.getElementById("fwadmin-tbody");
  if (!list.length) {
    tbody.innerHTML = `<tr><td colspan="3" class="muted-text">No active devices found.</td></tr>`;
    return;
  }
  tbody.innerHTML = list.map(d => {
    const hostBadge = d.is_sentinel_host
      ? ` <span class="pill iot" title="This machine is running Flint Sentinel and cannot be locked out">This Host</span>`
      : "";
    const controlCell = d.is_sentinel_host
      ? `<label class="checkbox-label" title="Self-protection: cannot lock out the host running Flint Sentinel">
           <input type="checkbox" disabled />
           <span class="pill ok">Protected (This Host)</span>
         </label>`
      : `<label class="checkbox-label">
           <input type="checkbox" ${d.block_router_admin ? "checked" : ""} onchange="toggleDeviceAdminBlock('${escJsAttr(d.mac)}', '${escJsAttr(d.display_name || d.mac)}', this.checked, this)" />
           <span class="pill ${d.block_router_admin ? "danger" : "ok"}">${d.block_router_admin ? "Blocked" : "Allowed"}</span>
         </label>`;
    return `
    <tr>
      <td>
        <button class="device-link" onclick="openDeviceDrawer('${esc(d.mac)}')">${esc(d.display_name || d.mac)}</button>${hostBadge}
        <span class="sub-host"><code>${esc(d.ip || "—")}</code></span>
      </td>
      <td>${groupPill(d.group_tag)}</td>
      <td>${controlCell}</td>
    </tr>
  `;
  }).join("");
}

let selectedFwRuleMacs = [];
let draggedFwRuleId = null;
let fwRuleReordering = false;
let editingFwRuleId = null;
let editingFwRuleSrcIp = "";

function renderSelectedFwRuleDevices() {
  const chipsEl = document.getElementById("fwr-src-devices-chips");
  const devSelect = document.getElementById("fwr-src-device");
  const devices = (cachedFwRulesData && cachedFwRulesData.devices) || [];
  const devByMac = {};
  devices.forEach(d => { devByMac[(d.mac || "").toLowerCase()] = d; });

  if (devSelect) {
    const selectedSet = new Set(selectedFwRuleMacs);
    devSelect.innerHTML = `<option value="">+ Add source device (${selectedFwRuleMacs.length ? `${selectedFwRuleMacs.length} selected` : "blank = entire source zone"})...</option>` +
      devices
        .filter(d => !selectedSet.has((d.mac || "").toLowerCase()))
        .map(d => `<option value="${esc((d.mac || "").toLowerCase())}">${esc(d.display_name || d.mac)} (${esc(d.ip || d.mac)})</option>`)
        .join("");
    devSelect.value = "";
  }

  if (!chipsEl) return;
  if (!selectedFwRuleMacs.length) {
    chipsEl.innerHTML = `<span class="muted-text small">Scope: entire source zone (all devices)</span>`;
    return;
  }
  const chips = selectedFwRuleMacs.map(mac => {
    const d = devByMac[mac];
    const label = d ? `${d.display_name || mac} (${d.ip || mac})` : mac;
    return `<span class="tag" title="${esc(mac)}">${esc(label)} <button type="button" aria-label="Remove device" onclick="removeSelectedFwRuleDevice('${escJsAttr(mac)}')">×</button></span>`;
  }).join("");
  const clearBtn = selectedFwRuleMacs.length > 1
    ? `<button type="button" class="fwr-clear-chips-btn" onclick="clearSelectedFwRuleDevices()">Clear all</button>`
    : "";
  chipsEl.innerHTML = chips + clearBtn;
}

window.removeSelectedFwRuleDevice = (mac) => {
  const target = (mac || "").toLowerCase();
  selectedFwRuleMacs = selectedFwRuleMacs.filter(m => m !== target);
  renderSelectedFwRuleDevices();
};

window.clearSelectedFwRuleDevices = () => {
  selectedFwRuleMacs = [];
  renderSelectedFwRuleDevices();
};

async function saveCustomFwRuleOrder(newOrderIds) {
  if (fwRuleReordering || !Array.isArray(newOrderIds) || !newOrderIds.length) return;
  fwRuleReordering = true;
  showToast("Saving firewall rule order on Flint 3...");
  try {
    const res = await api("/api/firewall/rules/reorder", {
      method: "POST",
      body: JSON.stringify({ rule_ids: newOrderIds }),
    });
    renderFirewallRulesPage({ ...cachedFwRulesData, ...res });
    loadFirewallRuleset(true);
    showToast("Firewall rule order updated & active on Flint 3");
  } catch (err) {
    if (cachedFwRulesData) renderFirewallRulesPage(cachedFwRulesData);
    showToast(`Reorder failed: ${err.message}`);
  } finally {
    fwRuleReordering = false;
  }
}

window.moveCustomFwRule = (ruleId, delta) => {
  if (!cachedFwRulesData || fwRuleReordering) return;
  const ids = (cachedFwRulesData.custom_rules || []).map(r => r.id);
  const idx = ids.indexOf(ruleId);
  const nextIdx = idx + delta;
  if (idx < 0 || nextIdx < 0 || nextIdx >= ids.length) return;
  const [item] = ids.splice(idx, 1);
  ids.splice(nextIdx, 0, item);
  saveCustomFwRuleOrder(ids);
};

function formatHitBytes(bytes) {
  const b = Number(bytes) || 0;
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  if (b < 1024 * 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MB`;
  return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function renderRuleHitsCell(r) {
  if (!r.enabled) return `<div class="rule-hits-wrap"><span class="muted-text small" title="Rule is paused">—</span></div>`;
  const pkts = Number(r.hit_packets) || 0;
  const bytes = Number(r.hit_bytes) || 0;
  if (pkts <= 0) return `<div class="rule-hits-wrap"><span class="muted-text small">0</span></div>`;
  const cls = r.target === "ACCEPT" ? "ok" : "warn";
  return `<div class="rule-hits-wrap"><span class="pill ${cls}" title="${pkts.toLocaleString()} packets / ${bytes.toLocaleString()} bytes matched since last fw4 reload">${pkts.toLocaleString()} pkts</span><span class="rule-hits-bytes">${esc(formatHitBytes(bytes))}</span></div>`;
}

function setFwRuleEditMode(rule) {
  const card = document.getElementById("fwr-builder-card");
  const titleEl = document.getElementById("fwr-form-title");
  const subEl = document.getElementById("fwr-form-subtitle");
  const submitBtn = document.getElementById("fwr-submit-btn");
  const cancelBtn = document.getElementById("fwr-cancel-edit-btn");

  if (!rule) {
    editingFwRuleId = null;
    editingFwRuleSrcIp = "";
    if (card) card.classList.remove("card-editing");
    if (titleEl) titleEl.textContent = "Create Custom Firewall Rule (OpenWrt fw4)";
    if (subEl) subEl.innerHTML = `Validated with <code>fw4 check</code> before applying and persisted across router reboots. Stock GL.iNet rules are never modified.`;
    if (submitBtn) submitBtn.textContent = "Add Firewall Rule to Flint 3";
    if (cancelBtn) cancelBtn.classList.add("hidden");
    return;
  }

  editingFwRuleId = rule.id;
  editingFwRuleSrcIp = rule.src_ip || "";
  const cleanName = (rule.name || "").replace(/^FS:\s*/, "");
  document.getElementById("fwr-name").value = cleanName;
  document.getElementById("fwr-target").value = (rule.target || "REJECT").toUpperCase();
  document.getElementById("fwr-src").value = (rule.src || "lan").toLowerCase();
  document.getElementById("fwr-dest").value = (rule.dest || "router").toLowerCase() || "router";
  document.getElementById("fwr-proto").value = (rule.proto || "tcp udp").toLowerCase();
  document.getElementById("fwr-ports").value = rule.dest_port || "";
  document.getElementById("fwr-dest-ip").value = rule.dest_ip || "";
  document.getElementById("fwr-log").checked = !!rule.log;

  const macList = (Array.isArray(rule.src_macs) && rule.src_macs.length)
    ? rule.src_macs
    : (rule.src_mac ? rule.src_mac.split(/\s+/).filter(Boolean) : []);
  selectedFwRuleMacs = macList.map(m => m.toLowerCase());
  renderSelectedFwRuleDevices();

  if (card) card.classList.add("card-editing");
  if (titleEl) titleEl.textContent = `Edit Custom Firewall Rule — ${cleanName}`;
  if (subEl) subEl.innerHTML = `Amending <code>${esc(rule.id)}</code> in place. Priority order and Active/Paused status are preserved.`;
  if (submitBtn) submitBtn.textContent = "Save Rule Changes";
  if (cancelBtn) cancelBtn.classList.remove("hidden");
}

window.editCustomFwRule = (sectionId) => {
  if (!cachedFwRulesData) return;
  const rule = (cachedFwRulesData.custom_rules || []).find(r => r.id === sectionId);
  if (!rule) return;
  setFwRuleEditMode(rule);
  renderFirewallRulesPage(cachedFwRulesData);
  const card = document.getElementById("fwr-builder-card");
  if (card) card.scrollIntoView({ behavior: "smooth", block: "start" });
  showToast(`Editing "${(rule.name || "").replace(/^FS:\s*/, "")}" — adjust fields and click Save Rule Changes`);
};

window.cancelEditCustomFwRule = (silent = false) => {
  setFwRuleEditMode(null);
  selectedFwRuleMacs = [];
  document.getElementById("fwr-name").value = "";
  document.getElementById("fwr-target").value = "REJECT";
  document.getElementById("fwr-src").value = "lan";
  document.getElementById("fwr-dest").value = "wan";
  document.getElementById("fwr-proto").value = "tcp udp";
  document.getElementById("fwr-ports").value = "";
  document.getElementById("fwr-dest-ip").value = "";
  document.getElementById("fwr-log").checked = true;
  renderSelectedFwRuleDevices();
  if (cachedFwRulesData) renderFirewallRulesPage(cachedFwRulesData);
  if (!silent) showToast("Cancelled editing rule");
};

window.refreshFirewallRuleHits = async () => {
  try {
    await loadFirewallRulesPage();
    showToast("Firewall rule hit counters refreshed");
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
};

function renderFirewallRulesPage(data) {
  cachedFwRulesData = data;

  // Quick-fill template buttons
  const tplBox = document.getElementById("fwr-templates");
  tplBox.innerHTML = `<span class="muted-text small" style="align-self:center;">Quick Templates:</span>` +
    (data.templates || []).map(t => `
      <button type="button" class="btn-secondary" title="${esc(t.description)}" onclick="applyFwTemplate('${esc(t.id)}')">+ ${esc(t.name)}</button>
    `).join("");

  // Populate multi-device Source Device picker & chips
  renderSelectedFwRuleDevices();

  const schedDevSelect = document.getElementById("sched-device");
  if (schedDevSelect) {
    const prevSched = schedDevSelect.value;
    schedDevSelect.innerHTML = `<option value="">Entire source zone (all devices)</option>` +
      (data.devices || [])
        .filter(d => !d.is_sentinel_host)
        .map(d => `<option value="${esc(d.mac)}">${esc(d.display_name || d.mac)} (${esc(d.ip || d.mac)})</option>`)
        .join("");
    if (prevSched) schedDevSelect.value = prevSched;
  }

  const devByMac = {};
  (data.devices || []).forEach(d => { devByMac[(d.mac || "").toLowerCase()] = d; });

  // Scheduled Curfews table
  const schedTbody = document.getElementById("fwr-sched-tbody");
  if (schedTbody) {
    const schedules = data.scheduled_rules || [];
    if (!schedules.length) {
      schedTbody.innerHTML = `<tr><td colspan="7" class="muted-text">No scheduled curfews yet. Pick a preset or device above to create one.</td></tr>`;
    } else {
      schedTbody.innerHTML = schedules.map(r => {
        const mac = (r.src_mac || "").toLowerCase();
        const dev = mac ? devByMac[mac] : null;
        const targetLabel = dev
          ? `${dev.display_name || mac} (${dev.ip || mac})`
          : (mac ? `${r.src} (MAC ${mac})` : `All ${r.src}`);
        const cleanName = (r.name || "").replace(/^FS Curfew:\s*/, "");
        const startShort = (r.start_time || "").slice(0, 5);
        const stopShort = (r.stop_time || "").slice(0, 5);
        const portNote = r.dest_port ? `<span class="sub-host">Ports: ${esc(r.dest_port)}</span>` : "";
        return `
          <tr>
            <td><span class="pill ${r.enabled ? "ok" : "muted"}">${r.enabled ? "Active" : "Paused"}</span></td>
            <td><strong>${esc(cleanName)}</strong>${portNote}</td>
            <td><code>${esc(targetLabel)}</code></td>
            <td><code>${esc(startShort)} → ${esc(stopShort)}</code></td>
            <td>${esc(r.weekdays || "Every day")}</td>
            <td>${renderRuleHitsCell(r)}</td>
            <td>
              <div class="rule-actions">
                <button class="btn-secondary" onclick="toggleCustomFwRule('${esc(r.id)}', ${!r.enabled})">${r.enabled ? "Pause" : "Enable"}</button>
                <button class="btn-danger" onclick="deleteCustomFwRule('${escJsAttr(r.id)}', '${escJsAttr(cleanName)}')">Delete</button>
              </div>
            </td>
          </tr>
        `;
      }).join("");
    }
  }

  // Custom rules table (supports drag-and-drop priority ordering + multi-device display)
  const customTbody = document.getElementById("fwr-custom-tbody");
  const custom = data.custom_rules || [];
  if (!custom.length) {
    customTbody.innerHTML = `<tr><td colspan="9" class="muted-text">No custom Flint Sentinel firewall rules yet. Use a Quick Template or the form above to add one.</td></tr>`;
  } else {
    customTbody.innerHTML = custom.map((r, idx) => {
      const macList = (Array.isArray(r.src_macs) && r.src_macs.length)
        ? r.src_macs
        : (r.src_mac ? r.src_mac.split(/\s+/).filter(Boolean) : []);
      let srcHtml = "";
      if (macList.length) {
        const labels = macList.map(m => {
          const d = devByMac[m.toLowerCase()];
          return d ? `${d.display_name || m}` : m;
        });
        const macSummary = macList.join(", ");
        srcHtml = `<code title="${esc(macSummary)}">${esc(r.src)}: ${esc(labels.join(", "))}</code>` +
          `<span class="sub-host">${esc(macList.length > 2 ? `${macList.length} MACs` : macSummary)}</span>`;
      } else {
        const srcDesc = r.src_ip ? `${r.src} (${r.src_ip})` : r.src;
        srcHtml = `<code>${esc(srcDesc)}</code>`;
      }
      const dstDesc = r.dest_ip ? `${r.dest || "any"} (${r.dest_ip})` : (r.dest || "router");
      const actCls = r.target === "ACCEPT" ? "ok" : "danger";
      const isFirst = idx === 0;
      const isLast = idx === custom.length - 1;
      const isEditingRow = editingFwRuleId && editingFwRuleId === r.id;
      return `
        <tr class="fwr-draggable-row${isEditingRow ? " fwr-editing-row" : ""}" draggable="true" data-rule-id="${esc(r.id)}">
          <td>
            <div class="rule-order-cell">
              <span class="drag-handle" title="Grab and drag to reorder">⋮⋮</span>
              <span class="rule-order-num">#${idx + 1}</span>
              <button type="button" class="rule-move-btn" title="Move up" ${isFirst ? "disabled" : ""} onclick="moveCustomFwRule('${escJsAttr(r.id)}', -1)">▲</button>
              <button type="button" class="rule-move-btn" title="Move down" ${isLast ? "disabled" : ""} onclick="moveCustomFwRule('${escJsAttr(r.id)}', 1)">▼</button>
            </div>
          </td>
          <td><span class="pill ${r.enabled ? "ok" : "muted"}">${r.enabled ? "Active" : "Paused"}</span></td>
          <td><strong>${esc(r.name.replace(/^FS:\s*/, ""))}</strong></td>
          <td>${srcHtml}</td>
          <td><code>${esc(dstDesc)}</code></td>
          <td><code>${esc(r.proto)}${r.dest_port ? ` : ${esc(r.dest_port)}` : ""}</code></td>
          <td><span class="pill ${actCls}">${esc(r.target)}</span></td>
          <td>${renderRuleHitsCell(r)}</td>
          <td>
            <div class="rule-actions">
              <button class="btn-secondary" onclick="editCustomFwRule('${escJsAttr(r.id)}')">Edit</button>
              <button class="btn-secondary" onclick="toggleCustomFwRule('${esc(r.id)}', ${!r.enabled})">${r.enabled ? "Pause" : "Enable"}</button>
              <button class="btn-danger" onclick="deleteCustomFwRule('${escJsAttr(r.id)}', '${escJsAttr(r.name)}')">Delete</button>
            </div>
          </td>
        </tr>
      `;
    }).join("");
  }

  // Zones table
  const zonesTbody = document.getElementById("fwr-zones-tbody");
  zonesTbody.innerHTML = (data.zones || []).map(z => `
    <tr>
      <td><strong>${esc(z.name)}</strong></td>
      <td><span class="pill ${z.input === "ACCEPT" ? "ok" : "warn"}">${esc(z.input)}</span></td>
      <td><span class="pill ${z.output === "ACCEPT" ? "ok" : "warn"}">${esc(z.output)}</span></td>
      <td><span class="pill ${z.forward === "ACCEPT" ? "ok" : "warn"}">${esc(z.forward)}</span></td>
      <td>${z.log ? `<span class="pill ok">On</span>` : `<span class="pill muted">Off</span>`}</td>
    </tr>
  `).join("");

  // System rules table (read-only)
  const sysTbody = document.getElementById("fwr-system-tbody");
  sysTbody.innerHTML = (data.system_rules || []).map(r => `
    <tr>
      <td>${esc(r.name)}</td>
      <td><span class="pill muted">${esc(r.type)}</span></td>
      <td><code>${esc(r.src)} → ${esc(r.dest || "router")}</code></td>
      <td><code>${esc(r.proto)}${r.dest_port ? ` : ${esc(r.dest_port)}` : ""}</code></td>
      <td><span class="pill ${r.target === "ACCEPT" ? "ok" : "warn"}">${esc(r.target || "—")}</span></td>
    </tr>
  `).join("");

  renderFirewallAdminTable();
}

async function loadFirewallRulesPage() {
  const data = await api("/api/firewall/rules");
  renderFirewallRulesPage(data);
  if (!rulesetLoadedOnce) {
    loadFirewallRuleset(false);
  }
}

window.applyFwTemplate = (tplId) => {
  if (!cachedFwRulesData) return;
  const t = (cachedFwRulesData.templates || []).find(x => x.id === tplId);
  if (!t) return;
  document.getElementById("fwr-name").value = t.name;
  document.getElementById("fwr-src").value = t.src;
  document.getElementById("fwr-dest").value = t.dest;
  document.getElementById("fwr-target").value = t.target;
  document.getElementById("fwr-proto").value = t.proto;
  document.getElementById("fwr-ports").value = t.dest_port || "";
  document.getElementById("fwr-dest-ip").value = "";
  showToast("Template filled — optionally pick a specific Source Device, then click Add Firewall Rule");
};

window.toggleCustomFwRule = async (sectionId, enable) => {
  showToast(enable ? "Enabling rule on Flint 3..." : "Pausing rule on Flint 3...");
  try {
    const res = await api(`/api/firewall/rules/${encodeURIComponent(sectionId)}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled: enable }),
    });
    renderFirewallRulesPage({ ...cachedFwRulesData, ...res });
    loadFirewallRuleset(true);
    showToast(enable ? "Firewall rule enabled" : "Firewall rule paused");
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
};

window.deleteCustomFwRule = async (sectionId, name) => {
  if (!confirm(`Delete firewall rule "${name}" from your Flint 3?`)) return;
  try {
    const res = await api(`/api/firewall/rules/${encodeURIComponent(sectionId)}`, { method: "DELETE" });
    if (editingFwRuleId === sectionId) {
      setFwRuleEditMode(null);
      selectedFwRuleMacs = [];
    }
    renderFirewallRulesPage({ ...cachedFwRulesData, ...res });
    loadFirewallRuleset(true);
    showToast("Firewall rule deleted from Flint 3");
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
};

window.setGlobalVpnMode = async (mode) => {
  if (mode !== "allow" && !confirm("Switch to Deny VPNs by Default? Make sure you set your own trusted devices to 'Allow VPN' if you use VPNs on them!")) {
    return;
  }
  showToast("Updating global VPN policy on Flint 3...");
  try {
    const res = await api("/api/firewall/global-mode", {
      method: "POST",
      body: JSON.stringify({ default_vpn_mode: mode }),
    });
    await loadVpnPolicies();
    const dropped = (res.sync && res.sync.terminated_flows) || 0;
    showToast(
      dropped > 0
        ? `Global VPN policy synced — terminated ${dropped} active tunnel flow(s)`
        : "Global VPN policy synced to Flint 3"
    );
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
};

window.updateDeviceVpnPolicy = async (mac, vpnPolicy) => {
  const syncDomains = document.getElementById("fw-sync-domains").checked;
  showToast(
    vpnPolicy === "block" || vpnPolicy === "block_strict"
      ? "Blocking VPN & terminating active tunnel flows on Flint 3..."
      : "Applying VPN policy on Flint 3..."
  );
  try {
    const res = await api(`/api/firewall/devices/${encodeURIComponent(mac)}`, {
      method: "PUT",
      body: JSON.stringify({ vpn_policy: vpnPolicy, sync_vpn_domains: syncDomains }),
    });
    await loadVpnPolicies();
    const dropped = (res.sync && res.sync.terminated_flows) || 0;
    const dropNote = dropped > 0 ? ` — terminated ${dropped} active flow(s)` : "";
    if (res.domain_sync_error) {
      showToast(`Router updated${dropNote} (AdGuard domain note: ${res.domain_sync_error})`);
    } else {
      showToast("VPN policy applied to Flint 3" + (syncDomains && vpnPolicy !== "inherit" ? " + AdGuard" : "") + dropNote);
    }
  } catch (err) {
    showToast(`Error: ${err.message}`);
    await loadVpnPolicies();
  }
};

window.dropDeviceActiveVpn = async (mac, name) => {
  showToast(`Force-disconnecting active VPN on ${name}...`);
  try {
    const res = await api(`/api/firewall/devices/${encodeURIComponent(mac)}/drop-vpn`, { method: "POST" });
    await loadVpnPolicies();
    const dropped = (res.sync && res.sync.terminated_flows) || 0;
    showToast(
      dropped > 0
        ? `Terminated ${dropped} active VPN flow(s) for ${name}`
        : `Refreshed VPN block rules for ${name} (no active flows left in conntrack)`
    );
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
};

window.toggleDeviceAdminBlock = async (mac, name, enable, checkboxEl) => {
  if (enable && !confirm(`Block ${name} from reaching your Flint 3 SSH, Admin Panel, and AdGuard UI? (Do NOT enable this on the Mac running Flint Sentinel!)`)) {
    checkboxEl.checked = false;
    return;
  }
  try {
    await api(`/api/firewall/devices/${encodeURIComponent(mac)}`, {
      method: "PUT",
      body: JSON.stringify({ block_router_admin: enable, sync_vpn_domains: false }),
    });
    if (currentTab === "firewall") {
      await loadFirewallRulesPage();
      loadFirewallRuleset(true);
    }
    showToast(enable ? `Blocked router admin access for ${name}` : `Restored router admin access for ${name}`);
  } catch (err) {
    checkboxEl.checked = !enable;
    showToast(`Error: ${err.message}`);
  }
};

let attackMapRenderer = null;
let worldGeoRequested = false;
let lastAttackMapFetchMs = 0;
let attackMapInFlight = false;
let cachedAttackMapData = null;

function updateAttackMapZoomBadge(zoom) {
  const badge = document.getElementById("ti-map-zoom-level");
  if (badge) badge.textContent = `${(Number(zoom) || 1).toFixed(1)}×`;
}

function ensureAttackMapRenderer() {
  if (attackMapRenderer) return attackMapRenderer;
  const canvas = document.getElementById("ti-attack-map-canvas");
  const tooltip = document.getElementById("ti-attack-map-tooltip");
  if (!canvas || typeof window.AttackMapRenderer !== "function") return null;
  attackMapRenderer = new window.AttackMapRenderer(canvas, tooltip);
  attackMapRenderer.onZoomChange = updateAttackMapZoomBadge;
  updateAttackMapZoomBadge(attackMapRenderer.zoom);
  if (!worldGeoRequested) {
    worldGeoRequested = true;
    api("/api/threat-intel/attack-map/world-geo")
      .then(res => {
        if (res && res.ok && res.topology && attackMapRenderer) {
          attackMapRenderer.setWorldTopoJson(res.topology);
        }
      })
      .catch(() => {});
  }
  return attackMapRenderer;
}

function renderAttackMapBreakdown(data) {
  const meta = document.getElementById("ti-map-meta");
  const countriesBox = document.getElementById("ti-map-countries");
  const tbody = document.getElementById("ti-map-attacks-tbody");
  if (!meta || !countriesBox || !tbody) return;

  const s = data.summary || {};
  const home = data.home || {};
  const attacks = data.attacks || [];
  const countries = data.top_countries || [];

  const homePill = home.detected
    ? `<span class="pill ok">Home: ${esc(home.label || "Detected")}${home.ip ? ` (${esc(home.ip)})` : ""}</span>`
    : `<span class="pill warn">Home location not detected — click "My Location"</span>`;

  const metaParts = [
    homePill,
    `<span class="pill danger">${(s.total_hits || 0).toLocaleString()} blocked hits</span>`,
    `<span class="pill iot">${(s.mapped_ips || 0).toLocaleString()} mapped origins (${(s.countries_count || 0)} countries)</span>`,
  ];
  if (s.outbound_hits) {
    metaParts.push(`<span class="pill watchlist">${s.outbound_hits.toLocaleString()} outbound threat blocks</span>`);
  }
  if (data.ungeolocated_count) {
    metaParts.push(`<span class="muted-text small">${data.ungeolocated_count} pending GeoIP</span>`);
  }
  if (data.fetched_at) {
    metaParts.push(`<span>Updated ${esc(fmtTime(data.fetched_at))}</span>`);
  }
  meta.innerHTML = metaParts.join("");

  if (!countries.length) {
    countriesBox.innerHTML = `<p class="muted-text small">No geolocated blocked attacks in this time window yet.</p>`;
  } else {
    const maxHits = Math.max(1, countries[0].hits || 1);
    countriesBox.innerHTML = countries.slice(0, 8).map(c => {
      const pct = Math.max(6, Math.round((c.hits / maxHits) * 100));
      return `
        <div class="country-bar-item">
          <div class="country-bar-top">
            <span><strong>${esc(c.country || c.country_code)}</strong> <span class="muted-text small">(${c.unique_ips} IP${c.unique_ips === 1 ? "" : "s"})</span></span>
            <span class="pill danger">${(c.hits || 0).toLocaleString()}</span>
          </div>
          <div class="country-bar-track"><div class="country-bar-fill" style="width:${pct}%;"></div></div>
        </div>
      `;
    }).join("");
  }

  if (!attacks.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="muted-text">No blocked attacks logged in this time window. Try switching to "All Blocked WAN Drops" or a wider window.</td></tr>`;
  } else {
    tbody.innerHTML = attacks.slice(0, 35).map(a => {
      const loc = [a.city, a.country_code || a.country].filter(Boolean).join(", ") || "Unknown";
      const sub = a.isp ? `<span class="sub-host">${esc(a.isp)}</span>` : "";
      const ports = (a.ports || []).length ? a.ports.slice(0, 4).join(", ") : "—";
      const kindMeta =
        a.kind === "threat_out" || a.kind === "ip_block_out"
          ? { cls: "danger", label: "Outbound IPS" }
          : a.kind === "wan_drop"
            ? { cls: "watchlist", label: "WAN Probe" }
            : { cls: "danger", label: "Inbound IPS" };
      const lastSeenLabel = fmtDateTime(a.last_ts);
      const firstSub = (a.first_ts && a.first_ts !== a.last_ts)
        ? `<span class="sub-host">First: ${esc(fmtDateTime(a.first_ts))}</span>`
        : "";
      return `
        <tr class="map-attack-row"
            onmouseenter="highlightAttackOnMap('${esc(a.ip)}')"
            onmouseleave="highlightAttackOnMap(null)">
          <td class="attack-ts-cell" title="${esc(a.last_ts || "")}"><code>${esc(lastSeenLabel)}</code>${firstSub}</td>
          <td><code>${esc(a.ip)}</code></td>
          <td><strong>${esc(loc)}</strong>${sub}</td>
          <td><span class="pill ${kindMeta.cls}">${kindMeta.label}</span></td>
          <td><code>${esc(ports)}</code></td>
          <td><strong>${(a.hits || 0).toLocaleString()}</strong></td>
        </tr>
      `;
    }).join("");
  }
}

window.highlightAttackOnMap = (ip) => {
  if (attackMapRenderer) attackMapRenderer.setHighlightIp(ip);
};

async function loadAttackMap(force = false) {
  const renderer = ensureAttackMapRenderer();
  if (renderer) {
    renderer._resize();
    renderer.start();
  }
  const now = Date.now();
  if (!force && lastAttackMapFetchMs && now - lastAttackMapFetchMs < 30000) return;
  if (attackMapInFlight) return;
  attackMapInFlight = true;

  const scope = (document.getElementById("ti-map-scope") || {}).value || "ips";
  const win = (document.getElementById("ti-map-window") || {}).value || "24h";
  try {
    const data = await api(`/api/threat-intel/attack-map?scope=${encodeURIComponent(scope)}&window=${encodeURIComponent(win)}&limit=100`);
    cachedAttackMapData = data;
    lastAttackMapFetchMs = Date.now();
    if (renderer) {
      renderer.setData(data.home, data.attacks || []);
      renderer.start();
    }
    renderAttackMapBreakdown(data);
  } catch (err) {
    const meta = document.getElementById("ti-map-meta");
    if (meta) meta.innerHTML = `<span class="pill warn">Map error</span> <span>${esc(err.message)}</span>`;
  } finally {
    attackMapInFlight = false;
  }
}

async function loadThreatIntel() {
  const data = await api("/api/threat-intel");
  const s = data.summary || {};
  const feeds = data.feeds || [];

  document.getElementById("ti-kpi-ips").textContent = (s.loaded_ip_entries || 0).toLocaleString();
  document.getElementById("ti-kpi-domains").textContent = (s.loaded_domain_entries || 0).toLocaleString();
  document.getElementById("ti-kpi-router").textContent = (s.router_enforced_ips || 0).toLocaleString();
  document.getElementById("ti-kpi-feeds").textContent = feeds.filter(f => f.enabled).length;

  const tbody = document.getElementById("ti-feeds-tbody");
  tbody.innerHTML = feeds.map(f => {
    const errNote = f.last_error ? `<span class="sub-host" style="color:#fca5a5;">Error: ${esc(f.last_error)}</span>` : "";
    const ipsCell = f.kind === "ip"
      ? `<input type="checkbox" ${f.enforce_ips ? "checked" : ""} onchange="toggleThreatFeed('${esc(f.id)}', { enforce_ips: this.checked })" />`
      : `<span class="muted-text small">IDS only</span>`;
    return `
      <tr>
        <td>
          <strong>${esc(f.name)}</strong>
          <span class="sub-host">${esc(f.description)}</span>
          ${errNote}
        </td>
        <td><span class="pill ${f.kind === "ip" ? "iot" : "watchlist"}">${esc(f.kind.toUpperCase())}</span></td>
        <td><code>${(f.entry_count || 0).toLocaleString()}</code></td>
        <td>${f.last_updated ? fmtTime(f.last_updated) : (f.enabled ? "Not fetched yet" : "Disabled")}</td>
        <td><input type="checkbox" ${f.enabled ? "checked" : ""} onchange="toggleThreatFeed('${esc(f.id)}', { enabled: this.checked })" /></td>
        <td>${ipsCell}</td>
      </tr>
    `;
  }).join("");

  loadAttackMap(false);
}

window.toggleThreatFeed = async (feedId, patch) => {
  try {
    await api(`/api/threat-intel/feeds/${encodeURIComponent(feedId)}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    });
    showToast("Threat feed setting updated");
    await loadThreatIntel();
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
};

async function loadConnections() {
  const q = encodeURIComponent(document.getElementById("conn-search").value.trim());
  const { connections } = await api(`/api/connections?search=${q}`);
  const tbody = document.getElementById("conn-tbody");
  if (!connections.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="muted-text">No connections captured yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = connections.map(c => `
    <tr>
      <td><span class="pill muted">${esc(c.proto)}</span></td>
      <td>${renderDeviceRef(c.device_name, c.src_ip, c.resolved_mac, c.device_group)}</td>
      <td>${c.dst_resolved_mac ? renderDeviceRef(c.dst_device_name, c.dst_ip, c.dst_resolved_mac) : `<code>${esc(c.dst_ip)}</code>`}</td>
      <td><code>${esc(c.dst_port ?? "—")}</code></td>
      <td>${esc(c.state || "—")}</td>
    </tr>
  `).join("");
}

let retentionInputsPopulated = false;

async function loadStorageStats(forceInputs = false) {
  const meta = document.getElementById("db-storage-meta");
  if (!meta) return;
  try {
    const st = await api("/api/maintenance/storage");
    const c = st.counts || {};
    const parts = [
      `<span class="pill ${st.total_bytes >= 150 * 1024 * 1024 ? "warn" : "ok"}">DB: ${esc(fmtBytes(st.total_bytes))}</span>`,
      `<span class="pill muted">Syslog: ${(c.syslog_events || 0).toLocaleString()}</span>`,
      `<span class="pill muted">DNS: ${(c.dns_events || 0).toLocaleString()}</span>`,
      `<span class="pill muted">Alerts: ${(c.alerts || 0).toLocaleString()}</span>`,
      `<span class="pill muted">GeoIP Cache: ${(c.ip_geo_cache || 0).toLocaleString()}</span>`,
    ];
    if (st.noisy_syslog_rows > 0) {
      parts.push(`<span class="pill warn">${st.noisy_syslog_rows.toLocaleString()} noisy ICMP rows ready to purge</span>`);
    }
    if (st.syslog_filtered_session > 0) {
      parts.push(`<span class="pill iot">${st.syslog_filtered_session.toLocaleString()} noise packets skipped this session</span>`);
    }
    if (st.last_cleanup) {
      parts.push(`<span>Last cleanup: ${esc(fmtTime(st.last_cleanup))}</span>`);
    }
    meta.innerHTML = parts.join("");

    if ((!retentionInputsPopulated || forceInputs) && st.retention) {
      document.getElementById("ret-syslog-days").value = st.retention.syslog_days;
      document.getElementById("ret-dns-days").value = st.retention.dns_days;
      document.getElementById("ret-alerts-days").value = st.retention.alerts_days;
      retentionInputsPopulated = true;
    }
  } catch (err) {
    meta.textContent = `Unable to load storage stats: ${err.message}`;
  }
}

async function loadSyslog() {
  const q = encodeURIComponent(document.getElementById("syslog-search").value.trim());
  const t = encodeURIComponent(document.getElementById("syslog-type").value);
  const [{ events }] = await Promise.all([
    api(`/api/syslog?limit=150&search=${q}&event_type=${t}`),
    loadStorageStats(false),
  ]);
  const tbody = document.getElementById("syslog-tbody");
  if (!events.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="muted-text">No syslog events received yet. Run ./scripts/enable_syslog.sh to stream live firewall & SSH logs here.</td></tr>`;
    return;
  }
  tbody.innerHTML = events.map(e => `
    <tr>
      <td>${fmtTime(e.ts)}</td>
      <td><span class="pill muted">${esc(e.event_type)}</span></td>
      <td>${esc(e.process)}</td>
      <td>${renderDeviceRef(e.device_name, e.src_ip, e.resolved_mac, e.device_group)}</td>
      <td>${esc(e.message)}</td>
    </tr>
  `).join("");
}

/* ===== DEVICE INSPECTOR DRAWER ===== */
window.openDeviceDrawer = async (mac) => {
  activeDrawerMac = mac;
  document.getElementById("drawer-backdrop").classList.remove("hidden");
  document.getElementById("device-drawer").classList.remove("hidden");
  document.getElementById("device-drawer").setAttribute("aria-hidden", "false");
  await loadDeviceDrawer(mac);
};

window.closeDeviceDrawer = () => {
  activeDrawerMac = null;
  document.getElementById("drawer-backdrop").classList.add("hidden");
  document.getElementById("device-drawer").classList.add("hidden");
  document.getElementById("device-drawer").setAttribute("aria-hidden", "true");
};

async function loadDeviceDrawer(mac) {
  const data = await api(`/api/devices/${encodeURIComponent(mac)}/timeline`);
  const d = data.device;
  const s = data.summary;

  document.getElementById("drawer-title").textContent = d.display_name || d.mac;
  document.getElementById("drawer-subtitle").textContent =
    `${d.ip || "No IP"} · ${d.mac} · Zone: ${d.zone}${d.hostname ? ` · DHCP: ${d.hostname}` : ""}`;

  document.getElementById("prof-name").value = d.friendly_name || "";
  document.getElementById("prof-group").value = d.group_tag || "general";
  document.getElementById("prof-notes").value = d.notes || "";
  document.getElementById("prof-known").checked = Boolean(d.is_known);

  const qBtn = document.getElementById("prof-quarantine-btn");
  if (d.is_sentinel_host) {
    qBtn.textContent = "Protected (This Host)";
    qBtn.className = "btn-secondary";
    qBtn.disabled = true;
    qBtn.title = "Self-protection: cannot quarantine the host running Flint Sentinel";
    qBtn.onclick = null;
  } else {
    qBtn.disabled = false;
    qBtn.title = "";
    qBtn.textContent = d.is_quarantined ? "Release Quarantine" : "Quarantine Device";
    qBtn.className = d.is_quarantined ? "btn-secondary" : "btn-danger";
    qBtn.onclick = async () => {
      await window.toggleQuarantine(d.mac, !d.is_quarantined);
      if (activeDrawerMac === d.mac) await loadDeviceDrawer(d.mac);
    };
  }

  document.getElementById("dkpi-dns").textContent = s.dns_total;
  document.getElementById("dkpi-blocked").textContent = s.dns_blocked;
  document.getElementById("dkpi-conns").textContent = s.active_connections;
  document.getElementById("dkpi-alerts").textContent = s.alerts_open;

  // Top domains
  const topBox = document.getElementById("drawer-top-domains");
  topBox.innerHTML = data.top_domains.length
    ? data.top_domains.map(r => `<span class="tag"><code>${esc(r.domain)}</code><span class="pill ${r.status === "blocked" ? "danger" : "muted"}">${r.hits}</span></span>`).join("")
    : `<span class="muted-text small">No DNS queries recorded for this device yet.</span>`;

  // Recent DNS
  const dnsTbody = document.getElementById("drawer-dns-tbody");
  dnsTbody.innerHTML = data.recent_dns.length
    ? data.recent_dns.map(e => `
        <tr>
          <td>${fmtTime(e.ts)}</td>
          <td><code>${esc(e.domain)}</code></td>
          <td><span class="pill ${e.status === "blocked" ? "danger" : "ok"}">${esc(e.status)}</span></td>
          <td style="display:flex; gap:0.35rem;">
            <button class="btn-danger" title="Block only for this device" onclick="blockDomainForActiveDevice('${esc(e.domain)}')">Device</button>
            <button class="btn-secondary" title="Block for entire network" onclick="quickBlockDomain('${esc(e.domain)}')">All</button>
          </td>
        </tr>
      `).join("")
    : `<tr><td colspan="4" class="muted-text">No recent DNS queries.</td></tr>`;

  await loadDeviceFiltering(mac);

  // Live Connections
  const connTbody = document.getElementById("drawer-conns-tbody");
  connTbody.innerHTML = data.active_connections.length
    ? data.active_connections.map(c => `
        <tr>
          <td><span class="pill muted">${esc(c.proto)}</span></td>
          <td><code>${esc(c.src_ip)}</code></td>
          <td><code>${esc(c.dst_ip)}</code></td>
          <td><code>${esc(c.dst_port ?? "—")}</code></td>
          <td>${esc(c.state || "—")}</td>
        </tr>
      `).join("")
    : `<tr><td colspan="5" class="muted-text">No active connections right now.</td></tr>`;

  // Alerts
  const alertsBox = document.getElementById("drawer-alerts-list");
  alertsBox.innerHTML = data.recent_alerts.length
    ? data.recent_alerts.map(a => `
        <div class="alert-item ${esc(a.severity)}">
          <div>
            <strong>${esc(a.title)}</strong>
            <div class="alert-meta">${esc(a.details)}</div>
            <div class="alert-meta">${esc(a.category)} · ${fmtTime(a.ts)} ${a.acknowledged ? "· Acknowledged" : ""}</div>
          </div>
          ${a.acknowledged ? "" : `<button class="btn-secondary" onclick="ackAlert(${a.id})">Ack</button>`}
        </div>
      `).join("")
    : `<p class="muted-text small">No alerts triggered for this device.</p>`;

  // Syslog
  const sysTbody = document.getElementById("drawer-syslog-tbody");
  sysTbody.innerHTML = data.recent_syslog.length
    ? data.recent_syslog.map(e => `
        <tr>
          <td>${fmtTime(e.ts)}</td>
          <td><span class="pill muted">${esc(e.event_type)}</span></td>
          <td>${esc(e.process)}</td>
          <td>${esc(e.message)}</td>
        </tr>
      `).join("")
    : `<tr><td colspan="4" class="muted-text">No syslog events for this device yet.</td></tr>`;
}

async function ensureServicesLoaded() {
  if (cachedAdguardServices !== null) return cachedAdguardServices;
  const res = await api("/api/adguard/services");
  cachedAdguardServices = res.ok ? res.services : [];
  return cachedAdguardServices;
}

function renderServicesGrid() {
  const box = document.getElementById("drawer-services-grid");
  const filter = (document.getElementById("flt-service-search").value || "").trim().toLowerCase();
  const list = (cachedAdguardServices || []).filter(
    s => !filter || s.name.toLowerCase().includes(filter) || s.id.toLowerCase().includes(filter)
  );
  if (!list.length) {
    box.innerHTML = `<span class="muted-text small">No matching services.</span>`;
    return;
  }
  box.innerHTML = list.map(s => {
    const checked = currentSelectedServices.has(s.id) ? "checked" : "";
    return `
      <label class="service-chip">
        <input type="checkbox" value="${esc(s.id)}" ${checked} onchange="toggleServiceSelection('${esc(s.id)}', this.checked)" />
        <span>${esc(s.name)}</span>
      </label>
    `;
  }).join("");
}

window.toggleServiceSelection = (serviceId, checked) => {
  if (checked) {
    currentSelectedServices.add(serviceId);
    document.getElementById("flt-global-services").checked = false;
  } else {
    currentSelectedServices.delete(serviceId);
  }
};

function renderDeviceFiltering(res) {
  const errEl = document.getElementById("filtering-error");
  if (!res || !res.ok) {
    errEl.textContent = `Could not load AdGuard policy: ${(res && res.error) || "Unknown error"}`;
    errEl.classList.remove("hidden");
    return;
  }
  errEl.classList.add("hidden");
  const p = res.policy;
  document.getElementById("flt-use-global").checked = Boolean(p.use_global_settings);
  document.getElementById("flt-filtering").checked = Boolean(p.filtering_enabled);
  document.getElementById("flt-safebrowsing").checked = Boolean(p.safebrowsing_enabled);
  document.getElementById("flt-parental").checked = Boolean(p.parental_enabled);
  document.getElementById("flt-safesearch").checked = Boolean(p.safesearch_enabled);
  document.getElementById("flt-global-services").checked = Boolean(p.use_global_blocked_services);

  currentSelectedServices = new Set(p.blocked_services || []);
  renderServicesGrid();

  const presetsBox = document.getElementById("drawer-presets");
  presetsBox.innerHTML = (res.presets || []).map(pr => `
    <div class="preset-card ${pr.active ? "active" : ""}">
      <div>
        <strong>${esc(pr.name)}</strong> <span class="pill ${pr.active ? "ok" : "muted"}">${pr.active ? "Active" : "Off"}</span>
        <div class="alert-meta">${esc(pr.description)} (${pr.domain_count} domains)</div>
      </div>
      <button type="button" class="${pr.active ? "btn-secondary" : "btn-danger"}" onclick="toggleDevicePreset('${esc(pr.id)}', ${!pr.active})">
        ${pr.active ? "Disable" : "Enable"}
      </button>
    </div>
  `).join("");

  const domBox = document.getElementById("drawer-device-domains");
  domBox.innerHTML = (res.device_domains || []).length
    ? res.device_domains.map(d => `
        <span class="tag">
          <code>${esc(d)}</code>
          <button title="Unblock for this device" onclick="unblockDomainForActiveDevice('${esc(d)}')">×</button>
        </span>
      `).join("")
    : `<span class="muted-text small">No device-specific domain blocks yet.</span>`;
}

async function loadDeviceFiltering(mac) {
  try {
    await ensureServicesLoaded();
    const res = await api(`/api/devices/${encodeURIComponent(mac)}/filtering`);
    renderDeviceFiltering(res);
  } catch (err) {
    renderDeviceFiltering({ ok: false, error: err.message });
  }
}

window.toggleDevicePreset = async (presetId, enable) => {
  if (!activeDrawerMac) return;
  try {
    const res = await api(`/api/devices/${encodeURIComponent(activeDrawerMac)}/filtering/preset`, {
      method: "POST",
      body: JSON.stringify({ preset_id: presetId, enable }),
    });
    renderDeviceFiltering(res);
    showToast(enable ? "Security pack enabled for this device" : "Security pack disabled for this device");
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
};

window.blockDomainForActiveDevice = async (domain) => {
  if (!activeDrawerMac) return;
  try {
    const res = await api(`/api/devices/${encodeURIComponent(activeDrawerMac)}/filtering/domain`, {
      method: "POST",
      body: JSON.stringify({ domain }),
    });
    renderDeviceFiltering(res);
    showToast(`Blocked ${domain} for this device only`);
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
};

window.unblockDomainForActiveDevice = async (domain) => {
  if (!activeDrawerMac) return;
  try {
    const res = await api(`/api/devices/${encodeURIComponent(activeDrawerMac)}/filtering/domain?domain=${encodeURIComponent(domain)}`, {
      method: "DELETE",
    });
    renderDeviceFiltering(res);
    showToast(`Unblocked ${domain} for this device`);
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
};

document.getElementById("device-filtering-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!activeDrawerMac) return;
  try {
    const res = await api(`/api/devices/${encodeURIComponent(activeDrawerMac)}/filtering`, {
      method: "PUT",
      body: JSON.stringify({
        use_global_settings: document.getElementById("flt-use-global").checked,
        filtering_enabled: document.getElementById("flt-filtering").checked,
        safebrowsing_enabled: document.getElementById("flt-safebrowsing").checked,
        parental_enabled: document.getElementById("flt-parental").checked,
        safesearch_enabled: document.getElementById("flt-safesearch").checked,
        use_global_blocked_services: document.getElementById("flt-global-services").checked,
        blocked_services: Array.from(currentSelectedServices),
      }),
    });
    renderDeviceFiltering(res);
    showToast("Per-device AdGuard policy saved on Flint 3");
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});

document.getElementById("device-domain-block-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const input = document.getElementById("device-domain-input");
  const val = input.value.trim();
  if (!val) return;
  await window.blockDomainForActiveDevice(val);
  input.value = "";
});

document.getElementById("flt-service-search").addEventListener("input", renderServicesGrid);

["flt-filtering", "flt-safebrowsing", "flt-parental", "flt-safesearch"].forEach(id => {
  document.getElementById(id).addEventListener("change", () => {
    document.getElementById("flt-use-global").checked = false;
  });
});

document.getElementById("device-profile-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!activeDrawerMac) return;
  try {
    await api(`/api/devices/${encodeURIComponent(activeDrawerMac)}`, {
      method: "PATCH",
      body: JSON.stringify({
        friendly_name: document.getElementById("prof-name").value.trim(),
        group_tag: document.getElementById("prof-group").value,
        notes: document.getElementById("prof-notes").value.trim(),
        is_known: document.getElementById("prof-known").checked,
      }),
    });
    showToast("Device profile saved");
    await loadDeviceDrawer(activeDrawerMac);
    await refreshActiveTab();
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});

document.querySelectorAll(".subtab-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    activeDrawerTab = btn.dataset.dtab;
    document.querySelectorAll(".subtab-btn").forEach(b => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".dtab-panel").forEach(p => p.classList.toggle("active", p.id === `dtab-${activeDrawerTab}`));
  });
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && activeDrawerMac) window.closeDeviceDrawer();
});

async function refreshActiveTab() {
  try {
    await loadOverview();
    if (currentTab === "devices") await loadDevices();
    if (currentTab === "vpn") await loadVpnPolicies();
    if (currentTab === "firewall") {
      await loadFirewallRulesPage();
      loadFirewallRuleset(true);
    }
    if (currentTab === "dns") await loadDns();
    if (currentTab === "threatintel") await loadThreatIntel();
    if (currentTab === "connections") await loadConnections();
    if (currentTab === "syslog") await loadSyslog();
  } catch (err) {
    console.error(err);
  }
}

window.ackAlert = async (id) => {
  await api(`/api/alerts/${id}/ack`, { method: "POST" });
  showToast("Alert acknowledged");
  await loadOverview();
  if (activeDrawerMac) await loadDeviceDrawer(activeDrawerMac);
};

window.toggleQuarantine = async (mac, enable) => {
  if (enable && !confirm(`Quarantine ${mac}? This will drop its traffic on the Flint 3.`)) return;
  try {
    await api(`/api/devices/${encodeURIComponent(mac)}/quarantine`, {
      method: enable ? "POST" : "DELETE",
    });
    showToast(enable ? `Quarantined ${mac}` : `Released ${mac}`);
    await loadDevices();
    await loadOverview();
  } catch (e) {
    showToast(`Error: ${e.message}`);
  }
};

window.quickBlockDomain = async (domain) => {
  try {
    await api("/api/dns/block", { method: "POST", body: JSON.stringify({ domain }) });
    showToast(`Blocked ${domain}`);
    if (currentTab === "dns") await loadDns();
    if (activeDrawerMac) await loadDeviceDrawer(activeDrawerMac);
  } catch (e) {
    showToast(`Error: ${e.message}`);
  }
};

window.unblockDomain = async (domain) => {
  try {
    await api(`/api/dns/block?domain=${encodeURIComponent(domain)}`, { method: "DELETE" });
    showToast(`Unblocked ${domain}`);
    await loadDns();
  } catch (e) {
    showToast(`Error: ${e.message}`);
  }
};

function renderAntiBypass(res) {
  const box = document.getElementById("anti-bypass-list");
  if (!box) return;
  if (!res || !res.ok) {
    box.innerHTML = `<p class="muted-text small">Could not read Flint 3 firewall rules (${esc((res && res.error) || "SSH offline")}).</p>`;
    return;
  }
  box.innerHTML = (res.rules || []).map(r => `
    <div class="preset-card ${r.active ? "active" : ""}">
      <div>
        <strong>${esc(r.name)}</strong>
        <span class="pill ${r.active ? "ok" : "muted"}">${r.active ? "Active" : "Off"}</span>
        <div class="alert-meta">${esc(r.description)}</div>
      </div>
      <button type="button" class="${r.active ? "btn-secondary" : "btn-danger"}" onclick="toggleAntiBypassRule('${esc(r.id)}', ${!r.active})">
        ${r.active ? "Disable" : "Enable"}
      </button>
    </div>
  `).join("");
}

window.toggleAntiBypassRule = async (ruleId, enable) => {
  showToast(enable ? "Validating & applying rule on Flint 3..." : "Removing rule on Flint 3...");
  try {
    const res = await api("/api/router/anti-bypass", {
      method: "POST",
      body: JSON.stringify({ [ruleId]: enable }),
    });
    renderAntiBypass(res);
    showToast(enable ? "Anti-bypass rule enabled on Flint 3" : "Anti-bypass rule disabled");
  } catch (e) {
    showToast(`Error: ${e.message}`);
  }
};

window.setAllAntiBypass = async (enable) => {
  if (enable && !confirm("Enable all 4 Anti-Bypass DNS rules on your Flint 3? (Validated via fw4 check before reload.)")) return;
  showToast(enable ? "Applying all Anti-Bypass DNS rules..." : "Disabling all Anti-Bypass DNS rules...");
  try {
    const res = await api("/api/router/anti-bypass", {
      method: "POST",
      body: JSON.stringify({
        force_dns: enable,
        block_dot: enable,
        block_doh_ips: enable,
        block_dns_v6: enable,
      }),
    });
    renderAntiBypass(res);
    showToast(enable ? "All Anti-Bypass DNS rules active" : "All Anti-Bypass DNS rules removed");
  } catch (e) {
    showToast(`Error: ${e.message}`);
  }
};

document.querySelectorAll(".nav-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    currentTab = btn.dataset.tab;
    document.querySelectorAll(".nav-btn").forEach(b => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".tab-panel").forEach(p => p.classList.toggle("active", p.id === `tab-${currentTab}`));
    const [title, sub] = TAB_TITLES[currentTab];
    document.getElementById("page-title").textContent = title;
    document.getElementById("page-subtitle").textContent = sub;
    if (currentTab !== "threatintel" && attackMapRenderer) {
      attackMapRenderer.stop();
    }
    refreshActiveTab();
  });
});

document.getElementById("btn-refresh").addEventListener("click", async () => {
  showToast("Polling Flint 3 & AdGuard Home...");
  await api("/api/collect/now", { method: "POST" });
  await refreshActiveTab();
  if (currentTab === "firewall") await loadFirewallRuleset(true);
  if (currentTab === "threatintel") await loadAttackMap(true);
  if (activeDrawerMac) await loadDeviceDrawer(activeDrawerMac);
  showToast("Telemetry updated");
});

document.getElementById("block-domain-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const input = document.getElementById("block-domain-input");
  await window.quickBlockDomain(input.value.trim());
  input.value = "";
});

window.unblockIp = async (ip) => {
  try {
    await api(`/api/ips/block-ip?ip=${encodeURIComponent(ip)}`, { method: "DELETE" });
    showToast(`Unblocked IP ${ip} on Flint 3`);
    await loadDns();
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
};

document.getElementById("block-ip-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const input = document.getElementById("block-ip-input");
  const ipVal = input.value.trim();
  try {
    await api("/api/ips/block-ip", { method: "POST", body: JSON.stringify({ ip: ipVal }) });
    showToast(`Blocked IP ${ipVal} on Flint 3`);
    input.value = "";
    await loadDns();
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});

document.getElementById("dev-filter-btn").addEventListener("click", loadDevices);
document.getElementById("dev-group-filter").addEventListener("change", loadDevices);
document.getElementById("dev-active-only").addEventListener("change", loadDevices);
document.getElementById("dev-prune-btn").addEventListener("click", async () => {
  if (!confirm("Remove offline, unnamed ghost MACs (old stale ARP entries)? Devices with friendly names, hostnames, notes, or custom policies are kept.")) return;
  try {
    const res = await api("/api/devices/prune-stale", { method: "POST" });
    showToast(`Cleaned up ${res.removed} stale unnamed MAC(s)`);
    await refreshActiveTab();
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});
document.getElementById("fw-search").addEventListener("input", renderFirewallTable);
document.getElementById("fw-active-only").addEventListener("change", renderFirewallTable);
document.getElementById("fwadmin-active-only").addEventListener("change", renderFirewallAdminTable);
document.getElementById("fw-sync-btn").addEventListener("click", async () => {
  showToast("Syncing VPN policies to Flint 3...");
  try {
    const res = await api("/api/firewall/sync", { method: "POST" });
    await loadVpnPolicies();
    const dropped = (res.sync && res.sync.terminated_flows) || 0;
    showToast(
      dropped > 0
        ? `VPN policies synced — terminated ${dropped} active tunnel flow(s)`
        : "VPN policies synced to Flint 3"
    );
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});

document.getElementById("fwr-src-device").addEventListener("change", (e) => {
  const mac = (e.target.value || "").trim().toLowerCase();
  if (mac && !selectedFwRuleMacs.includes(mac)) {
    selectedFwRuleMacs.push(mac);
  }
  renderSelectedFwRuleDevices();
});

const fwrCustomTbody = document.getElementById("fwr-custom-tbody");
function clearFwDragIndicators() {
  fwrCustomTbody.querySelectorAll("tr.fwr-draggable-row").forEach(tr => {
    tr.classList.remove("drag-over-top", "drag-over-bottom", "dragging");
  });
}

fwrCustomTbody.addEventListener("dragstart", (e) => {
  if (fwRuleReordering || e.target.closest("button")) {
    e.preventDefault();
    return;
  }
  const row = e.target.closest("tr.fwr-draggable-row");
  if (!row) return;
  draggedFwRuleId = row.dataset.ruleId;
  row.classList.add("dragging");
  if (e.dataTransfer) {
    e.dataTransfer.effectAllowed = "move";
    e.dataTransfer.setData("text/plain", draggedFwRuleId);
  }
});

fwrCustomTbody.addEventListener("dragover", (e) => {
  if (!draggedFwRuleId) return;
  const targetRow = e.target.closest("tr.fwr-draggable-row");
  if (!targetRow || targetRow.dataset.ruleId === draggedFwRuleId) return;
  e.preventDefault();
  if (e.dataTransfer) e.dataTransfer.dropEffect = "move";
  fwrCustomTbody.querySelectorAll("tr.fwr-draggable-row").forEach(tr => {
    if (tr !== targetRow) tr.classList.remove("drag-over-top", "drag-over-bottom");
  });
  const rect = targetRow.getBoundingClientRect();
  const insertBefore = e.clientY < rect.top + rect.height / 2;
  targetRow.classList.toggle("drag-over-top", insertBefore);
  targetRow.classList.toggle("drag-over-bottom", !insertBefore);
});

fwrCustomTbody.addEventListener("dragleave", (e) => {
  const row = e.target.closest("tr.fwr-draggable-row");
  if (row && !row.contains(e.relatedTarget)) {
    row.classList.remove("drag-over-top", "drag-over-bottom");
  }
});

fwrCustomTbody.addEventListener("drop", (e) => {
  if (!draggedFwRuleId) return;
  const targetRow = e.target.closest("tr.fwr-draggable-row");
  e.preventDefault();
  const sourceId = draggedFwRuleId;
  draggedFwRuleId = null;
  if (!targetRow || targetRow.dataset.ruleId === sourceId) {
    clearFwDragIndicators();
    return;
  }
  const draggedRow = fwrCustomTbody.querySelector(`tr[data-rule-id="${CSS.escape(sourceId)}"]`);
  if (!draggedRow) {
    clearFwDragIndicators();
    return;
  }
  const rect = targetRow.getBoundingClientRect();
  const insertBefore = e.clientY < rect.top + rect.height / 2;
  clearFwDragIndicators();
  if (insertBefore) {
    fwrCustomTbody.insertBefore(draggedRow, targetRow);
  } else {
    fwrCustomTbody.insertBefore(draggedRow, targetRow.nextSibling);
  }
  const newOrder = Array.from(fwrCustomTbody.querySelectorAll("tr.fwr-draggable-row"))
    .map(tr => tr.dataset.ruleId)
    .filter(Boolean);
  const oldOrder = ((cachedFwRulesData && cachedFwRulesData.custom_rules) || []).map(r => r.id);
  if (newOrder.length && newOrder.join(",") !== oldOrder.join(",")) {
    saveCustomFwRuleOrder(newOrder);
  }
});

fwrCustomTbody.addEventListener("dragend", () => {
  draggedFwRuleId = null;
  clearFwDragIndicators();
});

document.getElementById("fwr-create-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const isEditing = !!editingFwRuleId;
  showToast(isEditing ? "Validating with fw4 check & saving rule changes..." : "Validating with fw4 check & applying firewall rule...");
  try {
    const payload = {
      name: document.getElementById("fwr-name").value.trim(),
      target: document.getElementById("fwr-target").value,
      src_macs: [...selectedFwRuleMacs],
      src_ip: isEditing ? editingFwRuleSrcIp : "",
      src: document.getElementById("fwr-src").value,
      dest: document.getElementById("fwr-dest").value,
      proto: document.getElementById("fwr-proto").value,
      dest_port: document.getElementById("fwr-ports").value.trim(),
      dest_ip: document.getElementById("fwr-dest-ip").value.trim(),
      log: document.getElementById("fwr-log").checked,
    };
    const url = isEditing
      ? `/api/firewall/rules/${encodeURIComponent(editingFwRuleId)}`
      : "/api/firewall/rules";
    const res = await api(url, {
      method: isEditing ? "PUT" : "POST",
      body: JSON.stringify(payload),
    });
    setFwRuleEditMode(null);
    selectedFwRuleMacs = [];
    renderFirewallRulesPage({ ...cachedFwRulesData, ...res });
    loadFirewallRuleset(true);
    document.getElementById("fwr-name").value = "";
    document.getElementById("fwr-ports").value = "";
    document.getElementById("fwr-dest-ip").value = "";
    showToast(isEditing ? "Firewall rule updated & active on Flint 3" : "Firewall rule added & active on Flint 3");
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});

document.getElementById("fwr-ruleset-source").addEventListener("change", () => {
  loadFirewallRuleset(true);
});
document.getElementById("fwr-ruleset-table").addEventListener("change", renderFirewallRuleset);
document.getElementById("fwr-ruleset-search").addEventListener("input", renderFirewallRuleset);
document.getElementById("fwr-ruleset-refresh-btn").addEventListener("click", async () => {
  showToast("Refreshing full firewall ruleset from Flint 3...");
  await loadFirewallRuleset(true);
  showToast(cachedRulesetData && cachedRulesetData.ok ? "Firewall ruleset updated" : "Could not refresh ruleset");
});
document.getElementById("fwr-ruleset-copy-btn").addEventListener("click", async () => {
  if (!currentDisplayedRuleset) {
    showToast("Nothing to copy yet");
    return;
  }
  try {
    await navigator.clipboard.writeText(currentDisplayedRuleset);
    showToast("Ruleset copied to clipboard");
  } catch {
    showToast("Clipboard copy failed — select text manually");
  }
});
document.getElementById("dns-filter-btn").addEventListener("click", loadDns);
document.getElementById("conn-filter-btn").addEventListener("click", loadConnections);
document.getElementById("syslog-filter-btn").addEventListener("click", loadSyslog);

document.getElementById("ti-refresh-btn").addEventListener("click", async () => {
  showToast("Downloading enabled threat feeds...");
  try {
    await api("/api/threat-intel/refresh", { method: "POST" });
    await loadThreatIntel();
    showToast("Threat feeds updated");
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});

document.getElementById("ti-sync-btn").addEventListener("click", async () => {
  showToast("Syncing threat CIDRs atomically to Flint 3 nftables...");
  try {
    const res = await api("/api/threat-intel/sync-router", { method: "POST" });
    await loadThreatIntel();
    showToast(`Enforcing ${res.router_enforced_ips.toLocaleString()} threat CIDRs on Flint 3`);
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});

document.getElementById("ti-clear-btn").addEventListener("click", async () => {
  if (!confirm("Clear the threat_ips blocklist on the Flint 3? (IDS alerting stays active.)")) return;
  try {
    await api("/api/threat-intel/sync-router", { method: "DELETE" });
    await loadThreatIntel();
    showToast("Cleared threat_ips set on Flint 3");
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});

document.getElementById("ti-lookup-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const q = document.getElementById("ti-lookup-input").value.trim();
  const out = document.getElementById("ti-lookup-result");
  try {
    const res = await api(`/api/threat-intel/lookup?q=${encodeURIComponent(q)}`);
    const feeds = [...(res.ip_feeds || []), ...(res.domain_feeds || [])];
    if (res.matched) {
      out.innerHTML = `<span class="pill danger">MATCH</span> Flagged by: ${esc(feeds.join(", "))}`;
    } else {
      out.innerHTML = `<span class="pill ok">CLEAN</span> Not listed in currently loaded feeds.`;
    }
  } catch (err) {
    out.textContent = `Error: ${err.message}`;
  }
});

document.getElementById("ti-map-scope").addEventListener("change", () => loadAttackMap(true));
document.getElementById("ti-map-window").addEventListener("change", () => loadAttackMap(true));
document.getElementById("ti-map-refresh-btn").addEventListener("click", async () => {
  showToast("Refreshing geolocated attack map...");
  await loadAttackMap(true);
  showToast("Attack map updated");
});
document.getElementById("ti-map-pause-btn").addEventListener("click", (e) => {
  const r = ensureAttackMapRenderer();
  if (!r) return;
  const nextPaused = !r.paused;
  r.setPaused(nextPaused);
  e.target.textContent = nextPaused ? "Resume" : "Pause";
});
document.getElementById("ti-map-zoom-in").addEventListener("click", () => {
  const r = ensureAttackMapRenderer();
  if (r) r.zoomIn();
});
document.getElementById("ti-map-zoom-out").addEventListener("click", () => {
  const r = ensureAttackMapRenderer();
  if (r) r.zoomOut();
});
document.getElementById("ti-map-zoom-level").addEventListener("click", () => {
  const r = ensureAttackMapRenderer();
  if (r) r.resetView();
});
document.getElementById("ti-map-zoom-reset").addEventListener("click", () => {
  const r = ensureAttackMapRenderer();
  if (r) r.resetView();
});
document.getElementById("ti-map-zoom-home").addEventListener("click", () => {
  const r = ensureAttackMapRenderer();
  if (r) r.focusHome(3.2);
});
document.getElementById("ti-map-home-btn").addEventListener("click", () => {
  const form = document.getElementById("ti-map-home-form");
  form.classList.toggle("hidden");
  if (!form.classList.contains("hidden") && cachedAttackMapData && cachedAttackMapData.home) {
    const h = cachedAttackMapData.home;
    document.getElementById("ti-home-label").value = h.label || "";
    document.getElementById("ti-home-lat").value = h.lat ?? "";
    document.getElementById("ti-home-lon").value = h.lon ?? "";
  }
});
document.getElementById("ti-home-cancel-btn").addEventListener("click", () => {
  document.getElementById("ti-map-home-form").classList.add("hidden");
});
document.getElementById("ti-home-autodetect-btn").addEventListener("click", async () => {
  showToast("Auto-detecting your WAN location...");
  try {
    await api("/api/threat-intel/attack-map/home", {
      method: "POST",
      body: JSON.stringify({ auto_detect: true }),
    });
    document.getElementById("ti-map-home-form").classList.add("hidden");
    await loadAttackMap(true);
    showToast("Home location updated");
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});
document.getElementById("ti-map-home-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const lat = parseFloat(document.getElementById("ti-home-lat").value.trim());
  const lon = parseFloat(document.getElementById("ti-home-lon").value.trim());
  const label = document.getElementById("ti-home-label").value.trim();
  if (Number.isNaN(lat) || Number.isNaN(lon)) {
    showToast("Please enter valid numeric Latitude and Longitude");
    return;
  }
  try {
    await api("/api/threat-intel/attack-map/home", {
      method: "POST",
      body: JSON.stringify({ auto_detect: false, lat, lon, label }),
    });
    document.getElementById("ti-map-home-form").classList.add("hidden");
    await loadAttackMap(true);
    showToast("Saved custom home location");
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && currentTab === "threatintel" && attackMapRenderer && !attackMapRenderer.paused) {
    attackMapRenderer.start();
  }
});

["alerts-status-filter", "alerts-sev-filter", "alerts-cat-filter"].forEach(id => {
  const el = document.getElementById(id);
  if (el) el.addEventListener("change", loadAlertsList);
});
const alertsSearchEl = document.getElementById("alerts-search");
if (alertsSearchEl) alertsSearchEl.addEventListener("input", loadAlertsList);

document.getElementById("alerts-ack-low-btn").addEventListener("click", async () => {
  if (!confirm("Acknowledge all unacknowledged LOW-severity alerts?")) return;
  try {
    const res = await api("/api/alerts/ack-bulk", {
      method: "POST",
      body: JSON.stringify({ severity: "low" }),
    });
    showToast(`Acknowledged ${(res.acknowledged || 0).toLocaleString()} low-severity alert(s)`);
    await loadOverview();
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});

document.getElementById("alerts-ack-matching-btn").addEventListener("click", async () => {
  const severity = document.getElementById("alerts-sev-filter").value;
  const category = document.getElementById("alerts-cat-filter").value;
  const search = document.getElementById("alerts-search").value.trim();
  const scopeDesc = [severity && `severity=${severity}`, category && `category=${category}`, search && `search="${search}"`]
    .filter(Boolean)
    .join(", ") || "ALL unacknowledged alerts";
  if (!confirm(`Acknowledge all unacknowledged alerts matching: ${scopeDesc}?`)) return;
  try {
    const res = await api("/api/alerts/ack-bulk", {
      method: "POST",
      body: JSON.stringify({ severity, category, search }),
    });
    showToast(`Acknowledged ${(res.acknowledged || 0).toLocaleString()} alert(s)`);
    await loadOverview();
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});

document.getElementById("db-retention-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/maintenance/cleanup", {
      method: "POST",
      body: JSON.stringify({
        syslog_days: parseInt(document.getElementById("ret-syslog-days").value, 10),
        dns_days: parseInt(document.getElementById("ret-dns-days").value, 10),
        alerts_days: parseInt(document.getElementById("ret-alerts-days").value, 10),
        save_only: true,
      }),
    });
    showToast("Database retention settings saved");
    await loadStorageStats(true);
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});

document.getElementById("db-cleanup-btn").addEventListener("click", async () => {
  showToast("Purging noisy ICMP logs, pruning expired rows & vacuuming DB...");
  try {
    const res = await api("/api/maintenance/cleanup", {
      method: "POST",
      body: JSON.stringify({
        syslog_days: parseInt(document.getElementById("ret-syslog-days").value, 10),
        dns_days: parseInt(document.getElementById("ret-dns-days").value, 10),
        alerts_days: parseInt(document.getElementById("ret-alerts-days").value, 10),
        purge_noise: true,
        vacuum: true,
        save_only: false,
      }),
    });
    showToast(`Purged ${(res.total_deleted || 0).toLocaleString()} rows · Reclaimed ${fmtBytes(res.reclaimed_bytes || 0)}`);
    await loadStorageStats(true);
    await loadOverview();
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});

document.getElementById("notify-config-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/notifications/config", {
      method: "PUT",
      body: JSON.stringify({
        enabled: document.getElementById("notify-enabled").checked,
        min_severity: document.getElementById("notify-min-sev").value,
        ntfy_url: document.getElementById("notify-ntfy-url").value.trim(),
        ntfy_token: document.getElementById("notify-ntfy-token").value.trim(),
        webhook_url: document.getElementById("notify-webhook-url").value.trim(),
        pushover_user: document.getElementById("notify-pushover-user").value.trim(),
        pushover_token: document.getElementById("notify-pushover-token").value.trim(),
      }),
    });
    showToast("Notification settings saved");
    await loadNotificationConfig(true);
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});

document.getElementById("notify-test-btn").addEventListener("click", async () => {
  showToast("Sending test notification...");
  try {
    const res = await api("/api/notifications/test", { method: "POST" });
    const chans = (res.results || []).filter(r => r.ok).map(r => r.channel).join(", ");
    showToast(`Test notification delivered via ${chans || "configured channel"}`);
    await loadNotificationConfig(false);
  } catch (err) {
    showToast(`Test failed: ${err.message}`);
    await loadNotificationConfig(false);
  }
});

window.applyCurfewPreset = (preset) => {
  const days = preset === "weekend" ? new Set(["Fri", "Sat"]) : new Set(["Sun", "Mon", "Tue", "Wed", "Thu"]);
  document.getElementById("sched-name").value = preset === "weekend" ? "Weekend Late Curfew" : "School Night Bedtime";
  document.getElementById("sched-start").value = preset === "weekend" ? "23:30" : "22:00";
  document.getElementById("sched-stop").value = preset === "weekend" ? "08:00" : "07:00";
  document.getElementById("sched-ports").value = "";
  document.querySelectorAll(".sched-day").forEach(cb => {
    cb.checked = days.has(cb.value);
  });
  showToast("Curfew preset filled — choose a Target Device, then click Add Curfew Schedule");
};

document.getElementById("fwr-sched-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const weekdays = Array.from(document.querySelectorAll(".sched-day:checked")).map(cb => cb.value);
  if (!weekdays.length) {
    showToast("Select at least one day of the week");
    return;
  }
  const ports = document.getElementById("sched-ports").value.trim();
  showToast("Validating with fw4 check & saving curfew schedule on Flint 3...");
  try {
    const res = await api("/api/firewall/schedules", {
      method: "POST",
      body: JSON.stringify({
        name: document.getElementById("sched-name").value.trim(),
        src_mac: document.getElementById("sched-device").value,
        src: document.getElementById("sched-src").value,
        dest: "wan",
        start_time: document.getElementById("sched-start").value,
        stop_time: document.getElementById("sched-stop").value,
        weekdays,
        proto: ports ? "tcp udp" : "all",
        dest_port: ports,
        log: document.getElementById("sched-log").checked,
      }),
    });
    renderFirewallRulesPage({ ...cachedFwRulesData, ...res });
    loadFirewallRuleset(true);
    document.getElementById("sched-name").value = "";
    document.getElementById("sched-ports").value = "";
    showToast("Scheduled curfew saved & active on Flint 3");
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});

window.toggleLoginPassword = () => {
  const inp = document.getElementById("login-password");
  const btn = document.getElementById("login-password-toggle");
  if (!inp || !btn) return;
  const reveal = inp.type === "password";
  inp.type = reveal ? "text" : "password";
  btn.textContent = reveal ? "Hide" : "Show";
  btn.setAttribute("aria-label", reveal ? "Hide password" : "Show password");
};

document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const username = document.getElementById("login-username").value.trim();
  const password = document.getElementById("login-password").value;
  try {
    await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    document.getElementById("login-password").value = "";
    hideLoginOverlay();
    document.getElementById("btn-logout").classList.remove("hidden");
    showToast(`Signed in as ${username}`);
    refreshActiveTab();
  } catch (err) {
    showLoginOverlay(err.message || "Invalid credentials");
  }
});

document.getElementById("btn-logout").addEventListener("click", async () => {
  await api("/api/auth/logout", { method: "POST" }).catch(() => {});
  showLoginOverlay("Signed out.");
});

async function initAuthAndStart() {
  try {
    const st = await api("/api/auth/status");
    const logoutBtn = document.getElementById("btn-logout");
    if (st.auth_enabled) {
      logoutBtn.classList.remove("hidden");
      if (!st.authenticated) {
        showLoginOverlay("");
        return;
      }
    } else {
      logoutBtn.classList.add("hidden");
    }
  } catch {
    // Continue if auth status check fails
  }
  refreshActiveTab();
}

document.getElementById("trends-hours-select").addEventListener("change", () => loadActivityTrends(true));

function exportFilteredAlerts(fmt) {
  const statusVal = (document.getElementById("alerts-status-filter") || {}).value || "unacked";
  const sev = (document.getElementById("alerts-sev-filter") || {}).value || "";
  const cat = (document.getElementById("alerts-cat-filter") || {}).value || "";
  const search = (document.getElementById("alerts-search") || {}).value?.trim() || "";
  const params = new URLSearchParams({
    format: fmt,
    unacked_only: String(statusVal !== "all"),
    severity: sev,
    category: cat,
    search,
  });
  window.location.href = `/api/alerts/export?${params.toString()}`;
}
document.getElementById("alerts-export-csv-btn").addEventListener("click", () => exportFilteredAlerts("csv"));
document.getElementById("alerts-export-json-btn").addEventListener("click", () => exportFilteredAlerts("json"));

initAuthAndStart();
setInterval(() => {
  if (!authRequiredLocked) refreshActiveTab();
}, 10000);
