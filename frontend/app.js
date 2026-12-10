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
    .replaceAll('"', "&quot;");
}

function fmtTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return isNaN(d.getTime()) ? iso : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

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

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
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

async function loadOverview() {
  const data = await api("/api/overview");
  const s = data.stats;

  document.getElementById("kpi-alerts").textContent = s.unacked_alerts;
  document.getElementById("kpi-critical").textContent = `${s.critical_alerts} high/critical`;
  document.getElementById("kpi-devices").textContent = s.total_devices;
  document.getElementById("kpi-unknown").textContent = `${s.watchlist_devices || 0} watchlist · ${s.unknown_devices} unknown · ${s.quarantined_devices} quarantined`;
  document.getElementById("kpi-dns").textContent = s.total_dns_events;
  document.getElementById("kpi-dns-blocked").textContent = `${s.blocked_dns_events} blocked`;
  document.getElementById("kpi-syslog").textContent = s.total_syslog_events;
  document.getElementById("kpi-syslog-port").textContent = `UDP ${data.syslog.port}`;

  setPill("st-router", data.router.ok, "Connected", "Offline", data.router.error);
  setPill("st-adguard", data.adguard.ok, "Connected", "Auth Error", data.adguard.error);
  setPill("st-syslog", data.syslog.running, `UDP ${data.syslog.port}`, "Stopped", data.syslog.error);

  const alertsBox = document.getElementById("alerts-list");
  if (!data.recent_alerts.length) {
    alertsBox.innerHTML = `<p class="muted-text">No active unacknowledged alerts. Everything looks quiet.</p>`;
  } else {
    alertsBox.innerHTML = data.recent_alerts.map(a => {
      const devBtn = a.resolved_mac
        ? ` · <button class="device-link" onclick="openDeviceDrawer('${esc(a.resolved_mac)}')">${esc(a.device_name || a.src_ip)}</button>`
        : (a.src_ip ? ` · <code>${esc(a.src_ip)}</code>` : "");
      return `
        <div class="alert-item ${esc(a.severity)}">
          <div>
            <strong>${esc(a.title)}</strong>
            <div class="alert-meta">${esc(a.details)}</div>
            <div class="alert-meta">${esc(a.category)} · ${fmtTime(a.ts)}${devBtn}</div>
          </div>
          <button class="btn-secondary" onclick="ackAlert(${a.id})">Ack</button>
        </div>
      `;
    }).join("");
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
    const randBadge = d.is_randomized_mac
      ? ` <span class="pill guest" title="Device is using a randomized / private Wi-Fi MAC address">Random MAC</span>`
      : "";
    const metaParts = [];
    if (d.vendor && !d.is_randomized_mac) metaParts.push(d.vendor);
    if (d.friendly_name && d.hostname && d.friendly_name !== d.hostname) metaParts.push(`DHCP: ${d.hostname}`);
    if (d.notes) metaParts.push(d.notes);
    const subHost = metaParts.length ? `<span class="sub-host">${esc(metaParts.join(" · "))}</span>` : "";
    const qBtn = d.is_quarantined
      ? `<button class="btn-secondary" onclick="toggleQuarantine('${esc(d.mac)}', false)">Release</button>`
      : `<button class="btn-danger" onclick="toggleQuarantine('${esc(d.mac)}', true)">Quarantine</button>`;
    return `
      <tr>
        <td>${statusPill}</td>
        <td>
          <button class="device-link" onclick="openDeviceDrawer('${esc(d.mac)}')">${esc(d.display_name || "Unnamed")}</button>${randBadge}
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
  const [{ events }, rulesRes, antiBypassRes] = await Promise.all([
    api(`/api/dns?limit=120&search=${search}&blocked_only=${blocked}`),
    api("/api/dns/rules"),
    api("/api/router/anti-bypass"),
  ]);

  renderAntiBypass(antiBypassRes);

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
      const activeBadge = (d.active_vpn_tunnels && d.active_vpn_tunnels.length)
        ? ` <span class="pill ${eff === "allowed" ? "iot" : "danger"}" title="${esc(d.active_vpn_tunnels.join(" · "))}">VPN Active</span>`
        : "";
      const activeDetail = (d.active_vpn_tunnels && d.active_vpn_tunnels.length)
        ? `<span class="sub-host" style="color:#7dd3fc;">Detected: ${esc(d.active_vpn_tunnels.slice(0, 2).join(", "))}</span>`
        : "";
      const vp = d.vpn_policy || "inherit";
      return `
        <tr>
          <td>
            <button class="device-link" onclick="openDeviceDrawer('${esc(d.mac)}')">${esc(d.display_name || d.mac)}</button>${activeBadge}
            <span class="sub-host"><code>${esc(d.ip || "No IP")}</code> · <code>${esc(d.mac)}</code></span>
            ${activeDetail}
          </td>
          <td>${groupPill(d.group_tag)}</td>
          <td>${effPill}</td>
          <td>
            <select onchange="updateDeviceVpnPolicy('${esc(d.mac)}', this.value)">
              <option value="inherit" ${vp === "inherit" ? "selected" : ""}>Inherit Default</option>
              <option value="allow" ${vp === "allow" ? "selected" : ""}>Allow VPN</option>
              <option value="block" ${vp === "block" ? "selected" : ""}>Block VPNs</option>
              <option value="block_strict" ${vp === "block_strict" ? "selected" : ""}>Block VPNs (Strict + UDP/443)</option>
            </select>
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

function renderFirewallAdminTable() {
  if (!cachedFwRulesData) return;
  const activeOnly = document.getElementById("fwadmin-active-only").checked;
  const list = (cachedFwRulesData.devices || []).filter(d => !activeOnly || d.is_online !== false);
  const tbody = document.getElementById("fwadmin-tbody");
  if (!list.length) {
    tbody.innerHTML = `<tr><td colspan="3" class="muted-text">No active devices found.</td></tr>`;
    return;
  }
  tbody.innerHTML = list.map(d => `
    <tr>
      <td>
        <button class="device-link" onclick="openDeviceDrawer('${esc(d.mac)}')">${esc(d.display_name || d.mac)}</button>
        <span class="sub-host"><code>${esc(d.ip || "—")}</code></span>
      </td>
      <td>${groupPill(d.group_tag)}</td>
      <td>
        <label class="checkbox-label">
          <input type="checkbox" ${d.block_router_admin ? "checked" : ""} onchange="toggleDeviceAdminBlock('${esc(d.mac)}', '${esc(d.display_name || d.mac)}', this.checked, this)" />
          <span class="pill ${d.block_router_admin ? "danger" : "ok"}">${d.block_router_admin ? "Blocked" : "Allowed"}</span>
        </label>
      </td>
    </tr>
  `).join("");
}

function renderFirewallRulesPage(data) {
  cachedFwRulesData = data;

  // Quick-fill template buttons
  const tplBox = document.getElementById("fwr-templates");
  tplBox.innerHTML = `<span class="muted-text small" style="align-self:center;">Quick Templates:</span>` +
    (data.templates || []).map(t => `
      <button type="button" class="btn-secondary" title="${esc(t.description)}" onclick="applyFwTemplate('${esc(t.id)}')">+ ${esc(t.name)}</button>
    `).join("");

  // Populate Source Device dropdown (preserving selection if any)
  const devSelect = document.getElementById("fwr-src-device");
  const prevVal = devSelect.value;
  devSelect.innerHTML = `<option value="">Entire source zone (all devices)</option>` +
    (data.devices || []).map(d =>
      `<option value="${esc(d.mac)}">${esc(d.display_name || d.mac)} (${esc(d.ip || d.mac)})</option>`
    ).join("");
  if (prevVal) devSelect.value = prevVal;

  // Custom rules table
  const customTbody = document.getElementById("fwr-custom-tbody");
  const custom = data.custom_rules || [];
  if (!custom.length) {
    customTbody.innerHTML = `<tr><td colspan="7" class="muted-text">No custom Flint Sentinel firewall rules yet. Use a Quick Template or the form above to add one.</td></tr>`;
  } else {
    customTbody.innerHTML = custom.map(r => {
      const srcDesc = r.src_mac ? `${r.src} (MAC ${r.src_mac})` : (r.src_ip ? `${r.src} (${r.src_ip})` : r.src);
      const dstDesc = r.dest_ip ? `${r.dest || "any"} (${r.dest_ip})` : (r.dest || "router");
      const actCls = r.target === "ACCEPT" ? "ok" : "danger";
      return `
        <tr>
          <td><span class="pill ${r.enabled ? "ok" : "muted"}">${r.enabled ? "Active" : "Paused"}</span></td>
          <td><strong>${esc(r.name.replace(/^FS:\s*/, ""))}</strong></td>
          <td><code>${esc(srcDesc)}</code></td>
          <td><code>${esc(dstDesc)}</code></td>
          <td><code>${esc(r.proto)}${r.dest_port ? ` : ${esc(r.dest_port)}` : ""}</code></td>
          <td><span class="pill ${actCls}">${esc(r.target)}</span></td>
          <td style="display:flex; gap:0.35rem;">
            <button class="btn-secondary" onclick="toggleCustomFwRule('${esc(r.id)}', ${!r.enabled})">${r.enabled ? "Pause" : "Enable"}</button>
            <button class="btn-danger" onclick="deleteCustomFwRule('${esc(r.id)}', '${esc(r.name)}')">Delete</button>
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
    showToast(enable ? "Firewall rule enabled" : "Firewall rule paused");
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
};

window.deleteCustomFwRule = async (sectionId, name) => {
  if (!confirm(`Delete firewall rule "${name}" from your Flint 3?`)) return;
  try {
    const res = await api(`/api/firewall/rules/${encodeURIComponent(sectionId)}`, { method: "DELETE" });
    renderFirewallRulesPage({ ...cachedFwRulesData, ...res });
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
    await api("/api/firewall/global-mode", {
      method: "POST",
      body: JSON.stringify({ default_vpn_mode: mode }),
    });
    await loadVpnPolicies();
    showToast("Global VPN policy synced to Flint 3");
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
};

window.updateDeviceVpnPolicy = async (mac, vpnPolicy) => {
  const syncDomains = document.getElementById("fw-sync-domains").checked;
  showToast("Applying VPN policy on Flint 3...");
  try {
    const res = await api(`/api/firewall/devices/${encodeURIComponent(mac)}`, {
      method: "PUT",
      body: JSON.stringify({ vpn_policy: vpnPolicy, sync_vpn_domains: syncDomains }),
    });
    await loadVpnPolicies();
    if (res.domain_sync_error) {
      showToast(`Router updated (AdGuard domain note: ${res.domain_sync_error})`);
    } else {
      showToast("VPN policy applied to Flint 3" + (syncDomains && vpnPolicy !== "inherit" ? " + AdGuard" : ""));
    }
  } catch (err) {
    showToast(`Error: ${err.message}`);
    await loadVpnPolicies();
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
    if (currentTab === "firewall") await loadFirewallRulesPage();
    showToast(enable ? `Blocked router admin access for ${name}` : `Restored router admin access for ${name}`);
  } catch (err) {
    checkboxEl.checked = !enable;
    showToast(`Error: ${err.message}`);
  }
};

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

async function loadSyslog() {
  const q = encodeURIComponent(document.getElementById("syslog-search").value.trim());
  const t = encodeURIComponent(document.getElementById("syslog-type").value);
  const { events } = await api(`/api/syslog?limit=150&search=${q}&event_type=${t}`);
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
  qBtn.textContent = d.is_quarantined ? "Release Quarantine" : "Quarantine Device";
  qBtn.className = d.is_quarantined ? "btn-secondary" : "btn-danger";
  qBtn.onclick = async () => {
    await window.toggleQuarantine(d.mac, !d.is_quarantined);
    if (activeDrawerMac === d.mac) await loadDeviceDrawer(d.mac);
  };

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
    if (currentTab === "firewall") await loadFirewallRulesPage();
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
    refreshActiveTab();
  });
});

document.getElementById("btn-refresh").addEventListener("click", async () => {
  showToast("Polling Flint 3 & AdGuard Home...");
  await api("/api/collect/now", { method: "POST" });
  await refreshActiveTab();
  if (activeDrawerMac) await loadDeviceDrawer(activeDrawerMac);
  showToast("Telemetry updated");
});

document.getElementById("block-domain-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const input = document.getElementById("block-domain-input");
  await window.quickBlockDomain(input.value.trim());
  input.value = "";
});

document.getElementById("block-ip-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const input = document.getElementById("block-ip-input");
  try {
    await api("/api/ips/block-ip", { method: "POST", body: JSON.stringify({ ip: input.value.trim() }) });
    showToast(`Blocked IP ${input.value.trim()} on Flint 3`);
    input.value = "";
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
    await api("/api/firewall/sync", { method: "POST" });
    await loadVpnPolicies();
    showToast("VPN policies synced to Flint 3");
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});

document.getElementById("fwr-create-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  showToast("Validating with fw4 check & applying firewall rule...");
  try {
    const res = await api("/api/firewall/rules", {
      method: "POST",
      body: JSON.stringify({
        name: document.getElementById("fwr-name").value.trim(),
        target: document.getElementById("fwr-target").value,
        src_mac: document.getElementById("fwr-src-device").value,
        src: document.getElementById("fwr-src").value,
        dest: document.getElementById("fwr-dest").value,
        proto: document.getElementById("fwr-proto").value,
        dest_port: document.getElementById("fwr-ports").value.trim(),
        dest_ip: document.getElementById("fwr-dest-ip").value.trim(),
        log: document.getElementById("fwr-log").checked,
      }),
    });
    renderFirewallRulesPage({ ...cachedFwRulesData, ...res });
    document.getElementById("fwr-name").value = "";
    document.getElementById("fwr-ports").value = "";
    document.getElementById("fwr-dest-ip").value = "";
    showToast("Firewall rule added & active on Flint 3");
  } catch (err) {
    showToast(`Error: ${err.message}`);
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

refreshActiveTab();
setInterval(refreshActiveTab, 10000);
