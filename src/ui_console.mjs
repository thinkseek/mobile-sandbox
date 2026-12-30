// Zero-dependency embedded Web Console for @thinkseek/mobile-sandbox (GET /ui).
// Displays live 5-OS fleet status, CPU/RAM, active leases, one-click claim/release,
// and authenticated on-demand screenshot/SoM inspection without leaking tokens in URLs.

export function renderUiConsoleHtml({ title = "Mobile Sandbox · 5-OS Live Fleet" } = {}) {
  const safeTitle = String(title || "Mobile Sandbox")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>${safeTitle}</title>
<style>
  :root {
    --bg: #0b0e14; --panel: #131822; --panel2: #192130; --border: #253047;
    --text: #e6edf7; --muted: #8b9bb4; --accent: #4f8cff;
    --ok: #22c55e; --warn: #f59e0b; --err: #ef4444; --info: #38bdf8;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--text); font-family: var(--sans); font-size: 14px; }
  header {
    position: sticky; top: 0; z-index: 10; background: rgba(11,14,20,0.92); backdrop-filter: blur(8px);
    border-bottom: 1px solid var(--border); padding: 12px 20px; display: flex; flex-wrap: wrap;
    align-items: center; justify-content: space-between; gap: 12px;
  }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 16px; }
  .pill { font-family: var(--mono); font-size: 12px; padding: 3px 8px; border-radius: 999px; border: 1px solid var(--border); background: var(--panel); color: var(--muted); }
  .pill.ok { color: var(--ok); border-color: rgba(34,197,94,0.35); }
  .pill.warn { color: var(--warn); border-color: rgba(245,158,11,0.35); }
  .pill.err { color: var(--err); border-color: rgba(239,68,68,0.35); }
  .controls { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
  input, button {
    background: var(--panel); color: var(--text); border: 1px solid var(--border);
    border-radius: 6px; padding: 6px 10px; font-size: 13px; font-family: inherit;
  }
  input:focus { outline: 1px solid var(--accent); border-color: var(--accent); }
  button { cursor: pointer; font-weight: 500; }
  button:hover { background: var(--panel2); border-color: var(--accent); }
  button.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
  button.primary:hover { filter: brightness(1.08); }
  button.danger { border-color: rgba(239,68,68,0.5); color: #fca5a5; }
  button:disabled { opacity: 0.45; cursor: not-allowed; }
  main { max-width: 1440px; margin: 0 auto; padding: 18px 20px 40px; }
  .toolbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 16px; }
  .tabs { display: flex; flex-wrap: wrap; gap: 6px; }
  .tab { padding: 5px 12px; border-radius: 999px; font-size: 12px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; }
  .tab.active { background: var(--accent); border-color: var(--accent); color: #fff; }
  .banner { margin-bottom: 14px; padding: 10px 14px; border-radius: 8px; border: 1px solid var(--border); background: var(--panel); display: none; }
  .banner.show { display: block; }
  .banner.err { border-color: rgba(239,68,68,0.5); color: #fecaca; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(310px, 1fr)); gap: 14px; }
  .card {
    background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px;
    display: flex; flex-direction: column; gap: 10px; transition: border-color 0.15s;
  }
  .card:hover { border-color: #3a4c70; }
  .card-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .slot-name { font-family: var(--mono); font-size: 15px; font-weight: 700; display: flex; align-items: center; gap: 8px; }
  .dot { width: 9px; height: 9px; border-radius: 50%; display: inline-block; background: var(--muted); }
  .dot.online { background: var(--ok); box-shadow: 0 0 8px rgba(34,197,94,0.5); }
  .dot.remote { background: var(--info); }
  .dot.offline { background: var(--err); }
  .os-tag { font-size: 12px; color: var(--muted); }
  .metrics { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; font-family: var(--mono); font-size: 12px; }
  .metric { background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.05); border-radius: 6px; padding: 6px 8px; }
  .metric b { display: block; color: var(--text); font-size: 13px; margin-top: 2px; }
  .usage { font-family: var(--mono); font-size: 12px; padding: 6px 8px; border-radius: 6px; background: rgba(34,197,94,0.1); color: #86efac; word-break: break-word; }
  .usage.in-use { background: rgba(245,158,11,0.14); color: #fde68a; }
  .usage.prod { background: rgba(56,189,248,0.12); color: #7dd3fc; }
  .usage.busy { background: rgba(239,68,68,0.14); color: #fca5a5; }
  .usage.muted { background: rgba(139,155,180,0.1); color: var(--muted); }
  .endpoint { font-family: var(--mono); font-size: 11px; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .actions { display: flex; gap: 8px; margin-top: auto; }
  .actions button { flex: 1; padding: 6px 8px; font-size: 12px; }
  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(0,0,0,0.72); display: none; align-items: center;
    justify-content: center; z-index: 50; padding: 20px;
  }
  .modal-backdrop.open { display: flex; }
  .modal {
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px; max-width: 960px;
    width: 100%; max-height: 92vh; overflow: auto; padding: 16px; display: flex; flex-direction: column; gap: 12px;
  }
  .modal-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
  .preview-wrap { background: #05070b; border: 1px solid var(--border); border-radius: 8px; min-height: 220px; display: flex; align-items: center; justify-content: center; overflow: hidden; }
  .preview-wrap img { max-width: 100%; max-height: 62vh; object-fit: contain; display: block; }
  pre.meta { margin: 0; background: #070a0f; border: 1px solid var(--border); border-radius: 8px; padding: 10px; font-family: var(--mono); font-size: 11px; color: #cbd5e1; max-height: 180px; overflow: auto; white-space: pre-wrap; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span>Mobile Sandbox · 5-OS Fleet</span>
    <span id="summaryPill" class="pill">Connecting…</span>
    <span id="authPill" class="pill" style="display:none"></span>
  </div>
  <div class="controls">
    <input id="ownerInput" type="text" placeholder="Your name (optional)" size="18" />
    <input id="tokenInput" type="password" placeholder="API Token" size="18" style="display:none" />
    <button id="saveAuthBtn">Apply</button>
    <button id="autoBtn">Auto: ON</button>
    <button id="refreshBtn" class="primary">Refresh</button>
  </div>
</header>
<main>
  <div id="banner" class="banner"></div>
  <div class="toolbar">
    <div id="tabs" class="tabs"></div>
    <div id="tsText" class="pill"></div>
  </div>
  <div id="grid" class="grid"></div>
</main>
<div id="modal" class="modal-backdrop">
  <div class="modal">
    <div class="modal-head">
      <strong id="modalTitle" style="font-family:var(--mono)">Slot Preview</strong>
      <div class="controls">
        <button id="somToggleBtn">SoM: OFF</button>
        <button id="modalRefreshBtn" class="primary">Capture Fresh</button>
        <button id="modalCloseBtn">Close</button>
      </div>
    </div>
    <div class="preview-wrap"><img id="previewImg" alt="Live screen preview" /></div>
    <pre id="previewMeta" class="meta"></pre>
  </div>
</div>
<script>
(() => {
  const state = {
    owner: sessionStorage.getItem("ms_owner") || "",
    token: sessionStorage.getItem("ms_token") || "",
    filter: "all",
    auto: true,
    slots: [],
    timer: null,
    modalSlot: null,
    som: false,
    objectUrl: null,
  };
  const $ = (id) => document.getElementById(id);
  $("ownerInput").value = state.owner;
  $("tokenInput").value = state.token;

  function authHeaders(json) {
    const h = {};
    if (json) h["Content-Type"] = "application/json";
    if (state.token) h["Authorization"] = "Bearer " + state.token;
    if (state.owner) h["X-Sandbox-Owner"] = state.owner;
    return h;
  }

  function showBanner(msg, isErr) {
    const el = $("banner");
    if (!msg) { el.className = "banner"; el.textContent = ""; return; }
    el.className = "banner show" + (isErr ? " err" : "");
    el.textContent = msg;
  }

  function formatTtl(expMs) {
    if (!expMs) return "";
    const remMin = Math.max(0, Math.round((expMs - Date.now()) / 60000));
    return " · " + remMin + "m left";
  }

  async function apiJson(path, opts) {
    const res = await fetch(path, opts);
    const body = await res.json().catch(() => ({ ok: false, error: "HTTP " + res.status }));
    return { status: res.status, ok: res.ok, body };
  }

  async function checkWhoami() {
    const r = await apiJson("/auth/whoami", { headers: authHeaders(false) });
    const pill = $("authPill");
    if (r.status === 401) {
      $("tokenInput").style.display = "";
      pill.style.display = "";
      pill.className = "pill err";
      pill.textContent = "Auth required";
      return false;
    }
    if (r.ok && r.body) {
      if (r.body.auth_enabled) {
        $("tokenInput").style.display = "";
        pill.style.display = "";
        if (r.body.user) {
          state.owner = r.body.user;
          $("ownerInput").value = state.owner;
          sessionStorage.setItem("ms_owner", state.owner);
        }
        pill.className = "pill ok";
        pill.textContent = r.body.user ? "User: " + r.body.user : "Auth: " + (r.body.role || "ok");
      } else {
        $("tokenInput").style.display = "none";
        pill.style.display = "none";
      }
    }
    return true;
  }

  function renderTabs() {
    const plats = ["all", "android", "ios", "macos", "windows", "linux"];
    const wrap = $("tabs");
    wrap.textContent = "";
    for (const p of plats) {
      const count = p === "all" ? state.slots.length : state.slots.filter((s) => s.platform === p).length;
      const b = document.createElement("button");
      b.className = "tab" + (state.filter === p ? " active" : "");
      b.textContent = p + " (" + count + ")";
      b.onclick = () => { state.filter = p; renderTabs(); renderGrid(); };
      wrap.appendChild(b);
    }
  }

  function isProtected(s) {
    const u = String(s.usage || "");
    return u.startsWith("PA_PROD") || u.startsWith("HOSTS_") || u === "REMOTE_MANAGED";
  }

  function usageClass(s) {
    const u = String(s.usage || "");
    if (s.lease || u.startsWith("IN_USE")) return "usage in-use";
    if (u.startsWith("PA_PROD") || u.startsWith("HOSTS_")) return "usage prod";
    if (u.startsWith("BUSY") || u.startsWith("ACTIVE")) return "usage busy";
    if (u === "IDLE") return "usage";
    return "usage muted";
  }

  function renderGrid() {
    const grid = $("grid");
    grid.textContent = "";
    const list = state.filter === "all" ? state.slots : state.slots.filter((s) => s.platform === state.filter);
    for (const s of list) {
      const card = document.createElement("div");
      card.className = "card";

      const head = document.createElement("div");
      head.className = "card-head";
      const name = document.createElement("div");
      name.className = "slot-name";
      const dot = document.createElement("span");
      const online = ["active", "running", "running*", "ready"].includes(s.state);
      dot.className = "dot " + (online ? "online" : (s.state === "remote" ? "remote" : "offline"));
      name.appendChild(dot);
      name.appendChild(document.createTextNode(s.slot));
      const badge = document.createElement("span");
      badge.className = "pill";
      badge.textContent = s.platform + " · " + s.host;
      head.appendChild(name);
      head.appendChild(badge);
      card.appendChild(head);

      const osEl = document.createElement("div");
      osEl.className = "os-tag";
      osEl.textContent = (s.os || "") + " · " + (s.state || "unknown");
      card.appendChild(osEl);

      const metrics = document.createElement("div");
      metrics.className = "metrics";
      const m1 = document.createElement("div");
      m1.className = "metric";
      m1.appendChild(document.createTextNode("CPU"));
      const b1 = document.createElement("b");
      b1.textContent = s.state === "remote" ? "-" : (Number(s.cpu_pct || 0).toFixed(1) + "%");
      m1.appendChild(b1);
      const m2 = document.createElement("div");
      m2.className = "metric";
      m2.appendChild(document.createTextNode("RAM"));
      const b2 = document.createElement("b");
      b2.textContent = s.state === "remote" ? "-" : (Math.round(Number(s.ram_mib || 0)) + " MiB");
      m2.appendChild(b2);
      metrics.appendChild(m1);
      metrics.appendChild(m2);
      card.appendChild(metrics);

      const usage = document.createElement("div");
      usage.className = usageClass(s);
      usage.textContent = String(s.usage || s.state) + (s.lease ? formatTtl(s.lease.expires_at_ms) : "");
      card.appendChild(usage);

      const ep = document.createElement("div");
      ep.className = "endpoint";
      ep.title = s.endpoint || "";
      ep.textContent = s.endpoint || "";
      card.appendChild(ep);

      const actions = document.createElement("div");
      actions.className = "actions";
      const prot = isProtected(s);

      const prevBtn = document.createElement("button");
      prevBtn.textContent = "Preview";
      prevBtn.disabled = !online || s.state === "remote" || String(s.usage || "").startsWith("HOSTS_");
      prevBtn.onclick = () => openPreview(s.slot);
      actions.appendChild(prevBtn);

      if (s.lease) {
        const relBtn = document.createElement("button");
        relBtn.className = "danger";
        relBtn.textContent = "Release";
        relBtn.onclick = () => doRelease(s.slot, s.lease.by);
        actions.appendChild(relBtn);
      } else {
        const clBtn = document.createElement("button");
        clBtn.textContent = "Claim";
        clBtn.disabled = prot || !online;
        clBtn.onclick = () => doClaim(s.slot);
        actions.appendChild(clBtn);
      }
      card.appendChild(actions);
      grid.appendChild(card);
    }
  }

  async function doClaim(slot) {
    const by = state.owner || prompt("Enter your owner ID (e.g. alice):") || "";
    if (!by.trim()) return;
    state.owner = by.trim();
    $("ownerInput").value = state.owner;
    sessionStorage.setItem("ms_owner", state.owner);
    const purpose = prompt("Purpose for claiming " + slot + ":", "interactive session") || "interactive session";
    const r = await apiJson("/vms/claim", {
      method: "POST", headers: authHeaders(true),
      body: JSON.stringify({ slot, by: state.owner, purpose, ttl_min: 60 }),
    });
    if (!r.ok) showBanner("Claim failed (" + r.status + "): " + (r.body.error || "error"), true);
    else { showBanner("Claimed " + slot + " for " + state.owner, false); loadFleet(true); }
  }

  async function doRelease(slot, currentOwner) {
    const by = state.owner || currentOwner || "";
    const r = await apiJson("/vms/release", {
      method: "POST", headers: authHeaders(true),
      body: JSON.stringify({ slot, by }),
    });
    if (!r.ok) showBanner("Release failed (" + r.status + "): " + (r.body.error || "error"), true);
    else { showBanner("Released " + slot, false); loadFleet(true); }
  }

  async function openPreview(slot) {
    state.modalSlot = slot;
    $("modalTitle").textContent = "Live Preview · " + slot;
    $("modal").classList.add("open");
    await refreshPreview();
  }

  async function refreshPreview() {
    if (!state.modalSlot) return;
    const slot = state.modalSlot;
    $("previewMeta").textContent = "Capturing " + slot + (state.som ? " (SoM)" : "") + "…";
    const q = new URLSearchParams({ slot, fresh: "1" });
    if (state.som) q.set("som", "1");
    const [imgRes, fgRes] = await Promise.all([
      fetch("/vms/frame?" + q.toString(), { headers: authHeaders(false) }),
      apiJson("/vms/action", { method: "POST", headers: authHeaders(true), body: JSON.stringify({ slot, action: "foreground" }) }),
    ]);
    if (imgRes.ok) {
      const blob = await imgRes.blob();
      if (state.objectUrl) URL.revokeObjectURL(state.objectUrl);
      state.objectUrl = URL.createObjectURL(blob);
      $("previewImg").src = state.objectUrl;
      const meta = {
        slot,
        frame: {
          width: imgRes.headers.get("x-frame-width"),
          height: imgRes.headers.get("x-frame-height"),
          viewport: imgRes.headers.get("x-viewport-width") + "x" + imgRes.headers.get("x-viewport-height") + " " + (imgRes.headers.get("x-viewport-unit") || ""),
          som: imgRes.headers.get("x-frame-som") === "1",
          hash: imgRes.headers.get("x-frame-hash"),
        },
        foreground: fgRes.body,
      };
      $("previewMeta").textContent = JSON.stringify(meta, null, 2);
    } else {
      const err = await imgRes.json().catch(() => ({ error: "HTTP " + imgRes.status }));
      $("previewMeta").textContent = JSON.stringify(err, null, 2);
    }
  }

  async function loadFleet(fresh) {
    const authed = await checkWhoami();
    if (!authed) {
      showBanner("Gateway requires API Token. Enter your Bearer token in the top bar and click Apply.", true);
      return;
    }
    const r = await apiJson("/vms" + (fresh ? "?fresh=1" : ""), { headers: authHeaders(false) });
    if (!r.ok) {
      showBanner("Failed to fetch /vms (" + r.status + "): " + (r.body.error || "error"), true);
      return;
    }
    showBanner("", false);
    state.slots = Array.isArray(r.body.slots) ? r.body.slots : [];
    const idle = state.slots.filter((s) => s.usage === "IDLE").length;
    const leased = state.slots.filter((s) => Boolean(s.lease)).length;
    $("summaryPill").className = "pill ok";
    $("summaryPill").textContent = state.slots.length + " slots · " + idle + " idle · " + leased + " leased";
    $("tsText").textContent = "Updated " + new Date(r.body.timestamp || Date.now()).toLocaleTimeString();
    renderTabs();
    renderGrid();
  }

  $("saveAuthBtn").onclick = () => {
    state.owner = $("ownerInput").value.trim();
    state.token = $("tokenInput").value.trim();
    sessionStorage.setItem("ms_owner", state.owner);
    sessionStorage.setItem("ms_token", state.token);
    loadFleet(true);
  };
  $("refreshBtn").onclick = () => loadFleet(true);
  $("autoBtn").onclick = () => {
    state.auto = !state.auto;
    $("autoBtn").textContent = "Auto: " + (state.auto ? "ON" : "OFF");
  };
  $("somToggleBtn").onclick = () => {
    state.som = !state.som;
    $("somToggleBtn").textContent = "SoM: " + (state.som ? "ON" : "OFF");
    refreshPreview();
  };
  $("modalRefreshBtn").onclick = () => refreshPreview();
  $("modalCloseBtn").onclick = () => { $("modal").classList.remove("open"); state.modalSlot = null; };
  $("modal").onclick = (e) => { if (e.target === $("modal")) { $("modal").classList.remove("open"); state.modalSlot = null; } };

  loadFleet(false);
  state.timer = setInterval(() => { if (state.auto && !$("modal").classList.contains("open")) loadFleet(false); }, 3000);
})();
</script>
</body>
</html>`;
}
