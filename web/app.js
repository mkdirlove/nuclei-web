"use strict";

// ---------- utilities ----------
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const SEVS = ["critical", "high", "medium", "low", "info", "unknown"];
const TYPES = ["http", "dns", "tcp", "ssl", "file", "headless", "javascript", "websocket", "whois", "workflow"];
const sevRank = (s) => { const i = SEVS.indexOf(s); return i < 0 ? 9 : i; };
const sevBadge = (s) => `<span class="sev sev-${esc(s || "unknown")}">${esc(s || "unknown")}</span>`;
const fmtTime = (t) => (t ? new Date(t).toLocaleString() : "");
const ago = (t) => {
  const s = Math.round((Date.now() - new Date(t)) / 1000);
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
};
const shellQuote = (s) => (/^[\w@%+=:,./-]+$/.test(s) ? s : `'${String(s).replace(/'/g, `'"'"'`)}'`);

function toast(msg, err = false) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "toast" + (err ? " err" : "");
  t.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => (t.hidden = true), 3500);
}

// ---------- auth + api ----------
(function captureToken() {
  const m = location.hash.match(/token=([A-Za-z0-9]+)/);
  if (m) {
    localStorage.setItem("nw.token", m[1]);
    history.replaceState(null, "", location.pathname + "#/scans");
  }
})();
const token = () => localStorage.getItem("nw.token") || "";

async function api(path, opts = {}) {
  const res = await fetch(path, {
    ...opts,
    headers: { Authorization: "Bearer " + token(), ...(opts.body ? { "Content-Type": "application/json" } : {}), ...(opts.headers || {}) },
  });
  if (res.status === 401) {
    renderLogin();
    throw new Error("unauthorized");
  }
  const ct = res.headers.get("content-type") || "";
  const data = ct.includes("json") ? await res.json() : await res.text();
  if (!res.ok) throw new Error((data && data.error) || res.statusText);
  return data;
}
const withToken = (url) => url + (url.includes("?") ? "&" : "?") + "token=" + encodeURIComponent(token());

function renderLogin() {
  closeOverlays();
  $("#view").innerHTML = `
    <div class="card login stack">
      <h1>Access token required</h1>
      <p class="muted">The server prints a link containing the token on startup (or set it with <code>-token</code> / <code>NUCLEI_WEB_TOKEN</code>).</p>
      <input type="password" id="tok" placeholder="paste token" autocomplete="off">
      <button class="primary" id="tok-go">Continue</button>
    </div>`;
  const go = () => { localStorage.setItem("nw.token", $("#tok").value.trim()); location.hash = "#/scans"; route(); };
  $("#tok-go").onclick = go;
  $("#tok").onkeydown = (e) => e.key === "Enter" && go();
}

// ---------- state ----------
const basket = new Set(JSON.parse(localStorage.getItem("nw.basket") || "[]"));
const saveBasket = () => localStorage.setItem("nw.basket", JSON.stringify([...basket]));
let cleanup = []; // per-view teardown (timers, event sources)
let pendingEditor = null; // YAML to load into the editor

function closeOverlays() {
  $("#drawer").hidden = true;
  $("#modal").hidden = true;
}
document.addEventListener("keydown", (e) => e.key === "Escape" && closeOverlays());
$("#modal").addEventListener("click", (e) => e.target.id === "modal" && closeOverlays());

// ---------- router ----------
async function route() {
  cleanup.forEach((f) => f());
  cleanup = [];
  closeOverlays();
  const parts = (location.hash.replace(/^#\/?/, "") || "scans").split("/");
  $$("nav a").forEach((a) => a.classList.toggle("active", a.dataset.nav === parts[0]));
  const view = $("#view");
  try {
    if (parts[0] === "scans" && parts[1]) await viewScan(view, parts[1]);
    else if (parts[0] === "new") await viewNewScan(view);
    else if (parts[0] === "templates") await viewTemplates(view);
    else if (parts[0] === "editor") await viewEditor(view);
    else await viewScans(view);
  } catch (e) {
    if (e.message !== "unauthorized") view.innerHTML = `<div class="card empty">Error: ${esc(e.message)}</div>`;
  }
}
window.addEventListener("hashchange", route);

async function loadInfo() {
  try {
    const i = await api("/api/info");
    $("#engine-info").innerHTML = `Engine <b>${esc(i.nucleiVersion)}</b><br>${i.indexReady ? `<b>${i.templates.toLocaleString()}</b> templates` : "indexing templates…"}<br><span class="mono">${esc(i.templatesDir)}</span>`;
    if (!i.indexReady) setTimeout(loadInfo, 2000);
  } catch { /* login screen shown */ }
}

// ---------- scans list ----------
function sevCounts(by) {
  return `<span class="sevcounts">${["critical", "high", "medium", "low", "info"]
    .filter((s) => by && by[s])
    .map((s) => `<span class="n c-${s}" title="${s}">${by[s]}</span>`)
    .join("") || '<span class="muted">—</span>'}</span>`;
}

async function viewScans(view) {
  const render = async () => {
    const scans = await api("/api/scans");
    const totals = {};
    let running = 0;
    scans.forEach((s) => {
      if (s.status === "running" || s.status === "queued") running++;
      for (const [k, v] of Object.entries(s.bySeverity || {})) totals[k] = (totals[k] || 0) + v;
    });
    view.innerHTML = `
      <div class="page-head"><div class="grow"><h1>Scans</h1><div class="sub">Launch nuclei scans and review findings.</div></div>
        <a class="btn primary" href="#/new">+ New scan</a></div>
      <div class="tiles">
        <div class="tile"><div class="k">Scans</div><div class="v">${scans.length}</div></div>
        <div class="tile"><div class="k">Running</div><div class="v">${running}</div></div>
        ${["critical", "high", "medium", "low", "info"].map((s) => `<div class="tile ${s}"><div class="k">${s}</div><div class="v">${totals[s] || 0}</div></div>`).join("")}
      </div>
      <div class="card table-wrap">${scans.length ? `
        <table><thead><tr><th>Name</th><th>Status</th><th>Progress</th><th>Findings</th><th>Targets</th><th>Created</th></tr></thead><tbody>
        ${scans.map((s) => `<tr class="click" data-id="${esc(s.id)}">
          <td><b>${esc(s.name)}</b><div class="muted mono">${esc(s.id)}</div></td>
          <td><span class="status ${esc(s.status)}">${esc(s.status)}</span></td>
          <td><div class="progress"><div data-w="${s.stats.percent || 0}"></div></div><div class="muted mono">${s.stats.percent || 0}% · ${s.stats.requests || 0}/${s.stats.total || 0}</div></td>
          <td>${sevCounts(s.bySeverity)}</td>
          <td>${s.targets}</td>
          <td title="${esc(fmtTime(s.createdAt))}">${ago(s.createdAt)}</td></tr>`).join("")}
        </tbody></table>` : `<div class="empty">No scans yet. <a href="#/new">Start your first scan →</a></div>`}
      </div>`;
    $$(".progress > div[data-w]", view).forEach((d) => (d.style.width = d.dataset.w + "%"));
    $$("tr[data-id]", view).forEach((tr) => (tr.onclick = () => (location.hash = "#/scans/" + tr.dataset.id)));
    return running;
  };
  const running = await render();
  const t = setInterval(() => render().catch(() => {}), running ? 2500 : 10000);
  cleanup.push(() => clearInterval(t));
}

// ---------- new scan ----------
async function viewNewScan(view) {
  // "Re-run" on a scan page stashes its request here to prefill the form.
  const rerun = JSON.parse(sessionStorage.getItem("nw.rerun") || "null");
  sessionStorage.removeItem("nw.rerun");
  if (rerun) { (rerun.templates || []).forEach((t) => basket.add(t)); saveBasket(); }
  const tpl = [...basket];
  view.innerHTML = `
    <div class="page-head"><div class="grow"><h1>New scan</h1><div class="sub">Configure targets and templates, then run nuclei.</div></div></div>
    <div class="grid grid-2">
      <div class="card stack">
        <h2>Targets</h2>
        <label class="field"><span>Name (optional)</span><input type="text" id="f-name" placeholder="e.g. staging sweep"></label>
        <label class="field"><span>Targets — one URL, host, IP or CIDR per line</span>
          <textarea id="f-targets" rows="9" placeholder="https://example.com&#10;192.168.1.0/24&#10;scanme.sh"></textarea></label>
        <h2>Templates</h2>
        <div id="f-basket"></div>
        <label class="field"><span>Tags</span><input type="text" id="f-tags" placeholder="cve,exposure,misconfig"></label>
        <label class="field"><span>Exclude tags</span><input type="text" id="f-etags" placeholder="dos,fuzz,intrusive"></label>
        <label class="field"><span>Template IDs (wildcards allowed)</span><input type="text" id="f-ids" placeholder="CVE-2021-44228,tech-detect"></label>
        <div><div class="hint">Severity</div>${SEVS.map((s) => `<label class="check"><input type="checkbox" name="sev" value="${s}">${s}</label>`).join("")}</div>
        <div><div class="hint">Protocol type</div>${TYPES.map((t) => `<label class="check"><input type="checkbox" name="ptype" value="${t}">${t}</label>`).join("")}</div>
      </div>
      <div class="card stack">
        <h2>Options</h2>
        <div class="grid grid-2">
          <label class="field"><span>Rate limit (req/s)</span><input type="number" id="f-rl" min="1" value="150"></label>
          <label class="field"><span>Concurrency (templates)</span><input type="number" id="f-c" min="1" value="25"></label>
          <label class="field"><span>Timeout (s)</span><input type="number" id="f-timeout" min="1" value="10"></label>
          <label class="field"><span>Retries</span><input type="number" id="f-retries" min="0" value="1"></label>
        </div>
        <label class="field"><span>Custom headers / cookies — one per line, <code>Name: value</code></span>
          <textarea id="f-headers" rows="3" placeholder="Authorization: Bearer …&#10;Cookie: session=…"></textarea></label>
        <div>
          <label class="check"><input type="checkbox" id="f-ish">Interactsh (OAST)</label>
          <label class="check"><input type="checkbox" id="f-headless">Headless templates</label>
          <label class="check"><input type="checkbox" id="f-dast">DAST / fuzzing</label>
        </div>
        <h2>Command</h2>
        <div class="cmd" id="f-cmd"></div>
        <div class="warn"><label class="check"><input type="checkbox" id="f-auth">I own these targets or have written permission to test them.</label></div>
        <div class="row"><button class="primary" id="f-go">Start scan</button><span class="muted" id="f-note"></span></div>
      </div>
    </div>`;

  if (rerun) {
    const r = rerun;
    $("#f-name").value = r.name || "";
    $("#f-targets").value = (r.targets || []).join("\n");
    $("#f-tags").value = r.tags || ""; $("#f-etags").value = r.excludeTags || ""; $("#f-ids").value = r.ids || "";
    $$("input[name=sev]", view).forEach((i) => (i.checked = (r.severities || []).includes(i.value)));
    $$("input[name=ptype]", view).forEach((i) => (i.checked = (r.types || []).includes(i.value)));
    $("#f-headers").value = (r.headers || []).join("\n");
    if (r.rateLimit) $("#f-rl").value = r.rateLimit;
    if (r.concurrency) $("#f-c").value = r.concurrency;
    if (r.timeout) $("#f-timeout").value = r.timeout;
    if (r.retries) $("#f-retries").value = r.retries;
    $("#f-ish").checked = !!r.interactsh; $("#f-headless").checked = !!r.headless; $("#f-dast").checked = !!r.dast;
    toast("Loaded settings from previous scan");
  }

  const renderBasket = () => {
    $("#f-basket").innerHTML = tpl.length
      ? `<div class="hint">Selected templates (${tpl.length}) — <a href="#/templates">edit</a></div>
         <div>${tpl.slice(0, 40).map((p) => `<span class="tag" data-rm="${esc(p)}" title="remove">${esc(p)} ×</span>`).join("")}${tpl.length > 40 ? `<span class="muted"> +${tpl.length - 40} more</span>` : ""}</div>`
      : `<div class="hint">No templates picked — the whole library is used, narrowed by the filters below. <a href="#/templates">Browse templates →</a></div>`;
    $$("[data-rm]", view).forEach((el) => (el.onclick = () => {
      tpl.splice(tpl.indexOf(el.dataset.rm), 1);
      basket.delete(el.dataset.rm); saveBasket(); renderBasket(); updateCmd();
    }));
  };

  const collect = () => ({
    name: $("#f-name").value.trim(),
    targets: $("#f-targets").value.split("\n").map((s) => s.trim()).filter(Boolean),
    templates: tpl,
    tags: $("#f-tags").value, excludeTags: $("#f-etags").value, ids: $("#f-ids").value,
    severities: $$("input[name=sev]:checked", view).map((i) => i.value),
    types: $$("input[name=ptype]:checked", view).map((i) => i.value),
    headers: $("#f-headers").value.split("\n").map((s) => s.trim()).filter(Boolean),
    rateLimit: +$("#f-rl").value || 0, concurrency: +$("#f-c").value || 0,
    timeout: +$("#f-timeout").value || 0, retries: +$("#f-retries").value || 0,
    interactsh: $("#f-ish").checked, headless: $("#f-headless").checked, dast: $("#f-dast").checked,
    authorized: $("#f-auth").checked,
  });

  const updateCmd = () => {
    const r = collect();
    const a = ["nuclei"];
    if (r.targets.length === 1) a.push("-u", r.targets[0]); else a.push("-l", "targets.txt");
    r.templates.forEach((t) => a.push("-t", t));
    if (r.tags.trim()) a.push("-tags", r.tags.trim());
    if (r.excludeTags.trim()) a.push("-etags", r.excludeTags.trim());
    if (r.ids.trim()) a.push("-id", r.ids.trim());
    if (r.severities.length) a.push("-s", r.severities.join(","));
    if (r.types.length) a.push("-pt", r.types.join(","));
    r.headers.forEach((h) => a.push("-H", h));
    if (r.rateLimit !== 150) a.push("-rl", r.rateLimit);
    if (r.concurrency !== 25) a.push("-c", r.concurrency);
    if (r.timeout !== 10) a.push("-timeout", r.timeout);
    if (r.retries !== 1) a.push("-retries", r.retries);
    if (!r.interactsh) a.push("-ni");
    if (r.headless) a.push("-headless");
    if (r.dast) a.push("-dast");
    $("#f-cmd").textContent = a.map((x) => shellQuote(String(x))).join(" ");
  };
  view.addEventListener("input", updateCmd); // #view outlives this page, so detach on leave
  cleanup.push(() => view.removeEventListener("input", updateCmd));
  renderBasket();
  updateCmd();

  $("#f-go").onclick = async () => {
    const r = collect();
    if (!r.targets.length) return toast("Add at least one target", true);
    if (!r.authorized) return toast("Confirm you are authorized to scan these targets", true);
    $("#f-go").disabled = true;
    try {
      const { id } = await api("/api/scans", { method: "POST", body: JSON.stringify(r) });
      toast("Scan started");
      location.hash = "#/scans/" + id;
    } catch (e) {
      toast(e.message, true);
      $("#f-go").disabled = false;
    }
  };
}

// ---------- scan detail ----------
async function viewScan(view, id) {
  const scan = await api("/api/scans/" + encodeURIComponent(id));
  const findings = scan.findings || [];
  const log = scan.log || [];
  const ui = { tab: "findings", sev: new Set(), q: "", selected: -1 };

  view.innerHTML = `
    <div class="page-head">
      <div class="grow"><h1>${esc(scan.name)}</h1>
        <div class="sub"><span class="status ${esc(scan.status)}" id="s-status">${esc(scan.status)}</span> · <span class="mono">${esc(scan.id)}</span> · created ${esc(fmtTime(scan.createdAt))}</div></div>
      <button id="s-stop" class="danger">Stop</button>
      <button id="s-rerun">Re-run</button>
      <select id="s-export"><option value="">Export…</option><option value="json">JSON</option><option value="jsonl">JSONL</option><option value="csv">CSV</option><option value="md">Markdown report</option></select>
      <button id="s-del" class="danger">Delete</button>
    </div>
    <div class="progress big"><div id="s-bar"></div></div>
    <div class="tiles" id="s-tiles"></div>
    ${scan.error ? `<div class="warn">nuclei exited with: ${esc(scan.error)} — see the Log tab.</div><br>` : ""}
    <div class="tabs">
      <button data-tab="findings" class="active">Findings <span id="s-fcount"></span></button>
      <button data-tab="log">Log</button>
      <button data-tab="config">Configuration</button>
    </div>
    <div id="s-body"></div>`;

  const setStatus = (st) => {
    scan.status = st;
    const el = $("#s-status");
    el.className = "status " + st; el.textContent = st;
    const active = st === "running" || st === "queued";
    $("#s-stop").hidden = !active;
    $("#s-del").hidden = active;
  };
  const renderStats = () => {
    const s = scan.stats || {};
    $("#s-bar").style.width = (s.percent || 0) + "%";
    const by = {};
    findings.forEach((f) => { const k = f.info?.severity || "unknown"; by[k] = (by[k] || 0) + 1; });
    $("#s-tiles").innerHTML = [
      ["Progress", (s.percent || 0) + "%"], ["Requests", `${s.requests || 0}/${s.total || 0}`], ["RPS", s.rps || 0],
      ["Templates", s.templates || 0], ["Hosts", s.hosts || scan.request.targets.length], ["Errors", s.errors || 0], ["Duration", s.duration || "—"],
    ].map(([k, v]) => `<div class="tile"><div class="k">${k}</div><div class="v">${esc(v)}</div></div>`).join("")
      + ["critical", "high", "medium", "low", "info"].map((k) => `<div class="tile ${k}"><div class="k">${k}</div><div class="v">${by[k] || 0}</div></div>`).join("");
    $("#s-fcount").textContent = `(${findings.length})`;
  };

  const filtered = () => {
    const q = ui.q.toLowerCase();
    return findings
      .map((f, i) => ({ f, i }))
      .filter(({ f }) => (!ui.sev.size || ui.sev.has(f.info?.severity)) &&
        (!q || [f["template-id"], f.info?.name, f["matched-at"], f.host, (f["extracted-results"] || []).join(" ")].join(" ").toLowerCase().includes(q)))
      .sort((a, b) => sevRank(a.f.info?.severity) - sevRank(b.f.info?.severity) || a.i - b.i);
  };

  const renderBody = () => {
    const body = $("#s-body");
    $$(".tabs button", view).forEach((b) => b.classList.toggle("active", b.dataset.tab === ui.tab));
    if (ui.tab === "log") {
      body.innerHTML = `<pre class="code log" id="s-log">${esc(log.join("\n")) || "No log output."}</pre>`;
      return;
    }
    if (ui.tab === "config") {
      const r = scan.request;
      body.innerHTML = `<div class="card stack">
        <h2>Command</h2><div class="cmd">${esc(["nuclei", ...scan.args].map(shellQuote).join(" "))}</div>
        <h2>Targets (${r.targets.length})</h2><pre class="code">${esc(r.targets.join("\n"))}</pre>
        ${r.customTemplate ? `<h2>Custom template</h2><pre class="code">${esc(r.customTemplate)}</pre>` : ""}
      </div>`;
      return;
    }
    const rows = filtered();
    body.innerHTML = `
      <div class="filters">
        <input type="search" id="s-q" placeholder="Filter findings…" value="${esc(ui.q)}">
        ${["critical", "high", "medium", "low", "info"].map((s) => `<button class="chip ${ui.sev.has(s) ? "on" : ""}" data-sev="${s}">${s}</button>`).join("")}
      </div>
      <div class="card table-wrap">${rows.length ? `<table><thead><tr><th>Severity</th><th>Template</th><th>Matched at</th><th>Details</th><th>Time</th></tr></thead><tbody>
        ${rows.map(({ f, i }) => `<tr class="click ${i === ui.selected ? "sel" : ""}" data-i="${i}">
          <td>${sevBadge(f.info?.severity)}</td>
          <td><b>${esc(f.info?.name)}</b><div class="muted mono">${esc(f["template-id"])}${f["matcher-name"] ? ":" + esc(f["matcher-name"]) : ""}</div></td>
          <td class="wrap mono">${esc(f["matched-at"] || f.host)}</td>
          <td class="wrap mono muted">${esc((f["extracted-results"] || []).slice(0, 3).join(", "))}</td>
          <td class="muted">${esc(f.timestamp ? new Date(f.timestamp).toLocaleTimeString() : "")}</td></tr>`).join("")}
        </tbody></table>` : `<div class="empty">${findings.length ? "No findings match the filter." : scan.status === "running" || scan.status === "queued" ? "Scanning… findings will appear here live." : "No findings."}</div>`}
      </div>`;
    const q = $("#s-q");
    q.oninput = () => { ui.q = q.value; renderBody(); const n = $("#s-q"); n.focus(); n.setSelectionRange(n.value.length, n.value.length); };
    $$("[data-sev]", body).forEach((b) => (b.onclick = () => { ui.sev.has(b.dataset.sev) ? ui.sev.delete(b.dataset.sev) : ui.sev.add(b.dataset.sev); renderBody(); }));
    $$("tr[data-i]", body).forEach((tr) => (tr.onclick = () => { ui.selected = +tr.dataset.i; showFinding(findings[ui.selected]); renderBody(); }));
  };

  $$(".tabs button", view).forEach((b) => (b.onclick = () => { ui.tab = b.dataset.tab; renderBody(); }));
  $("#s-stop").onclick = async () => { await api(`/api/scans/${id}/stop`, { method: "POST" }); toast("Stopping scan…"); };
  $("#s-del").onclick = async () => {
    if (!confirm("Delete this scan and its findings?")) return;
    await api(`/api/scans/${id}`, { method: "DELETE" });
    location.hash = "#/scans";
  };
  $("#s-rerun").onclick = () => {
    const r = scan.request;
    if (r.customTemplate) { pendingEditor = { yaml: r.customTemplate, target: r.targets[0] }; location.hash = "#/editor"; return; }
    sessionStorage.setItem("nw.rerun", JSON.stringify(r));
    location.hash = "#/new";
  };
  $("#s-export").onchange = (e) => {
    const f = e.target.value;
    e.target.value = "";
    if (f) location.href = withToken(`/api/scans/${encodeURIComponent(id)}/export?format=${f}`);
  };

  setStatus(scan.status);
  renderStats();
  renderBody();

  if (scan.status === "running" || scan.status === "queued") {
    const es = new EventSource(withToken(`/api/scans/${encodeURIComponent(id)}/events`));
    let pending = false;
    const schedule = () => { if (!pending) { pending = true; requestAnimationFrame(() => { pending = false; renderStats(); if (ui.tab !== "config") renderBodyKeepFocus(); }); } };
    const renderBodyKeepFocus = () => {
      if (ui.tab === "log") { const el = $("#s-log"); if (el) { const atEnd = el.scrollTop + el.clientHeight >= el.scrollHeight - 20; el.textContent = log.join("\n"); if (atEnd) el.scrollTop = el.scrollHeight; } return; }
      const focused = document.activeElement?.id === "s-q";
      renderBody();
      if (focused) { const n = $("#s-q"); n.focus(); n.setSelectionRange(n.value.length, n.value.length); }
    };
    es.addEventListener("finding", (e) => { findings.push(JSON.parse(e.data)); schedule(); });
    es.addEventListener("stats", (e) => { scan.stats = JSON.parse(e.data); schedule(); });
    es.addEventListener("log", (e) => { log.push(JSON.parse(e.data)); if (log.length > 500) log.shift(); if (ui.tab === "log") schedule(); });
    es.addEventListener("status", (e) => setStatus(JSON.parse(e.data)));
    es.addEventListener("end", () => { es.close(); setTimeout(route, 300); });
    es.onerror = () => { if (es.readyState === EventSource.CLOSED) setTimeout(route, 1500); };
    cleanup.push(() => es.close());
  }
}

function showFinding(f) {
  const d = $("#drawer");
  const kv = (k, v) => (v ? `<dt>${k}</dt><dd>${v}</dd>` : "");
  const info = f.info || {};
  const cls = info.classification || {};
  d.innerHTML = `
    <button class="close small" id="d-close">✕ Close</button>
    <div class="row">${sevBadge(info.severity)}<h2 class="mono">${esc(f["template-id"])}</h2></div>
    <h1>${esc(info.name)}</h1>
    <dl>
      ${kv("Matched at", `<span class="mono">${esc(f["matched-at"])}</span>`)}
      ${kv("Host", esc(f.host))}
      ${kv("IP", esc(f.ip))}
      ${kv("Type", esc(f.type))}
      ${kv("Matcher", esc(f["matcher-name"]))}
      ${kv("Extracted", (f["extracted-results"] || []).map((x) => `<code>${esc(x)}</code>`).join("<br>"))}
      ${kv("CVE", esc([].concat(cls["cve-id"] || []).join(", ")))}
      ${kv("CVSS", esc(cls["cvss-score"]))}
      ${kv("Author", esc([].concat(info.author || []).join(", ")))}
      ${kv("Tags", (info.tags || []).map((t) => `<span class="tag">${esc(t)}</span>`).join(""))}
      ${kv("Template", esc(f.template))}
      ${kv("Time", esc(fmtTime(f.timestamp)))}
    </dl>
    ${info.description ? `<h3>Description</h3><p>${esc(info.description)}</p>` : ""}
    ${info.remediation ? `<h3>Remediation</h3><p>${esc(info.remediation)}</p>` : ""}
    ${(info.reference || []).length ? `<h3>References</h3><ul>${[].concat(info.reference).map((r) => `<li class="wrap">${/^https?:\/\//.test(r) ? `<a href="${esc(r)}" target="_blank" rel="noopener noreferrer">${esc(r)}</a>` : esc(r)}</li>`).join("")}</ul>` : ""}
    ${f["curl-command"] ? `<h3>Reproduce <button class="small" data-copy="curl">copy</button></h3><pre class="code">${esc(f["curl-command"])}</pre>` : ""}
    ${f.request ? `<h3>Request <button class="small" data-copy="request">copy</button></h3><pre class="code">${esc(f.request)}</pre>` : ""}
    ${f.response ? `<h3>Response</h3><pre class="code">${esc(f.response.length > 20000 ? f.response.slice(0, 20000) + "\n… (truncated)" : f.response)}</pre>` : ""}
    <h3>Raw JSON</h3><pre class="code">${esc(JSON.stringify({ ...f, request: f.request ? "…" : undefined, response: f.response ? "…" : undefined }, null, 2))}</pre>`;
  d.hidden = false;
  d.scrollTop = 0;
  $("#d-close").onclick = closeOverlays;
  $$("[data-copy]", d).forEach((b) => (b.onclick = () => {
    navigator.clipboard.writeText(b.dataset.copy === "curl" ? f["curl-command"] : f.request).then(() => toast("Copied"));
  }));
}

// ---------- templates ----------
async function viewTemplates(view) {
  const st = { q: "", sev: new Set(), type: "", tag: "", offset: 0, limit: 50 };
  const stats = await api("/api/templates/stats");
  view.innerHTML = `
    <div class="page-head"><div class="grow"><h1>Templates</h1><div class="sub">${stats.ready ? `${stats.total.toLocaleString()} templates indexed` : "Indexing templates… refresh in a moment."}</div></div></div>
    <div class="grid grid-3">
      <div class="card"><h2>By severity</h2><div class="bars" id="t-sevbars"></div></div>
      <div class="card"><h2>By protocol</h2><div class="bars" id="t-typebars"></div></div>
      <div class="card"><h2>Popular tags</h2><div id="t-tags"></div></div>
    </div>
    <br>
    <div class="filters">
      <input type="search" id="t-q" placeholder="Search id, name, CVE, path, author…">
      ${["critical", "high", "medium", "low", "info"].map((s) => `<button class="chip" data-sev="${s}">${s}</button>`).join("")}
      <select id="t-type"><option value="">All protocols</option>${TYPES.map((t) => `<option>${t}</option>`).join("")}</select>
      <span id="t-tagf"></span>
    </div>
    <div class="card table-wrap" id="t-list"></div>
    <div class="pager" id="t-pager"></div>
    <div id="t-basket"></div>`;

  const bars = (obj, order) => {
    const entries = order ? order.filter((k) => obj[k]).map((k) => [k, obj[k]]) : Object.entries(obj).sort((a, b) => b[1] - a[1]);
    const maxV = Math.max(1, ...entries.map((e) => e[1]));
    return entries.map(([k, v]) => `<div class="bar"><span>${esc(k)}</span><div class="track"><div class="fill ${esc(k)}" data-w="${(v / maxV) * 100}"></div></div><span class="num">${v.toLocaleString()}</span></div>`).join("");
  };
  $("#t-sevbars").innerHTML = bars(stats.bySeverity, SEVS);
  $("#t-typebars").innerHTML = bars(stats.byType);
  $$(".fill[data-w]", view).forEach((d) => (d.style.width = d.dataset.w + "%"));
  $("#t-tags").innerHTML = (stats.topTags || []).slice(0, 40).map((t) => `<span class="tag" data-tag="${esc(t.tag)}">${esc(t.tag)} <span class="muted">${t.count}</span></span>`).join("");

  const renderBasket = () => {
    $("#t-basket").innerHTML = basket.size
      ? `<div class="basket"><b>${basket.size}</b><span class="grow">template${basket.size > 1 ? "s" : ""} selected for the next scan</span>
          <button class="small" id="t-clear">Clear</button><a class="btn primary small" href="#/new">Scan with selection →</a></div>`
      : "";
    const c = $("#t-clear");
    if (c) c.onclick = () => { basket.clear(); saveBasket(); load(); };
  };

  const load = async () => {
    const p = new URLSearchParams({ q: st.q, severity: [...st.sev].join(","), type: st.type, tag: st.tag, offset: st.offset, limit: st.limit });
    const res = await api("/api/templates?" + p);
    $("#t-tagf").innerHTML = st.tag ? `<span class="chip on" id="t-untag">tag: ${esc(st.tag)} ✕</span>` : "";
    const u = $("#t-untag"); if (u) u.onclick = () => { st.tag = ""; st.offset = 0; load(); };
    $("#t-list").innerHTML = res.items.length ? `<table><thead><tr><th></th><th>Severity</th><th>Template</th><th>Type</th><th>Tags</th></tr></thead><tbody>
      ${res.items.map((t) => `<tr class="click" data-path="${esc(t.path)}">
        <td><input type="checkbox" data-pick="${esc(t.path)}" ${basket.has(t.path) ? "checked" : ""} title="add to scan"></td>
        <td>${sevBadge(t.severity)}</td>
        <td><b>${esc(t.name)}</b>${t.cvss ? ` <span class="muted">CVSS ${esc(t.cvss)}</span>` : ""}<div class="muted mono">${esc(t.id)} · ${esc(t.path)}</div></td>
        <td class="mono">${esc(t.type)}</td>
        <td>${(t.tags || []).slice(0, 6).map((g) => `<span class="tag" data-tag="${esc(g)}">${esc(g)}</span>`).join("")}</td></tr>`).join("")}
      </tbody></table>` : `<div class="empty">${res.ready ? "No templates match." : "Templates are still being indexed…"}</div>`;
    const pages = Math.ceil(res.total / st.limit), page = Math.floor(st.offset / st.limit) + 1;
    $("#t-pager").innerHTML = `<span class="muted">${res.total.toLocaleString()} results</span>
      <button class="small" id="t-prev" ${page <= 1 ? "disabled" : ""}>‹ Prev</button><span>${page} / ${Math.max(pages, 1)}</span>
      <button class="small" id="t-next" ${page >= pages ? "disabled" : ""}>Next ›</button>
      ${res.total && res.total <= 500 ? `<button class="small" id="t-all">Select all ${res.total}</button>` : ""}`;
    $("#t-prev").onclick = () => { st.offset = Math.max(0, st.offset - st.limit); load(); };
    $("#t-next").onclick = () => { st.offset += st.limit; load(); };
    const all = $("#t-all");
    if (all) all.onclick = async () => {
      const r = await api("/api/templates?" + new URLSearchParams({ q: st.q, severity: [...st.sev].join(","), type: st.type, tag: st.tag, limit: 500 }));
      r.items.forEach((t) => basket.add(t.path)); saveBasket(); load();
    };
    $$("[data-pick]", view).forEach((cb) => {
      cb.onclick = (e) => e.stopPropagation();
      cb.onchange = () => { cb.checked ? basket.add(cb.dataset.pick) : basket.delete(cb.dataset.pick); saveBasket(); renderBasket(); };
    });
    $$("#t-list tr[data-path]", view).forEach((tr) => (tr.onclick = () => showTemplate(tr.dataset.path, load)));
    bindTags();
    renderBasket();
  };
  const bindTags = () => $$("[data-tag]", view).forEach((el) => (el.onclick = (e) => { e.stopPropagation(); st.tag = el.dataset.tag; st.offset = 0; load(); }));

  let deb;
  $("#t-q").oninput = (e) => { clearTimeout(deb); deb = setTimeout(() => { st.q = e.target.value; st.offset = 0; load(); }, 200); };
  $("#t-type").onchange = (e) => { st.type = e.target.value; st.offset = 0; load(); };
  $$(".filters [data-sev]", view).forEach((b) => (b.onclick = () => {
    st.sev.has(b.dataset.sev) ? st.sev.delete(b.dataset.sev) : st.sev.add(b.dataset.sev);
    b.classList.toggle("on"); st.offset = 0; load();
  }));
  await load();
}

async function showTemplate(path, onChange) {
  const src = await api("/api/template?path=" + encodeURIComponent(path));
  const m = $("#modal");
  m.innerHTML = `<div class="box">
    <button class="close small" id="m-close">✕</button>
    <h2 class="mono">${esc(path)}</h2>
    <div class="row"><button class="primary small" id="m-add">${basket.has(path) ? "Remove from scan" : "Add to scan"}</button>
      <button class="small" id="m-edit">Open in editor</button><button class="small" id="m-copy">Copy YAML</button></div><br>
    <pre class="code">${esc(src)}</pre></div>`;
  m.hidden = false;
  $("#m-close").onclick = closeOverlays;
  $("#m-add").onclick = () => { basket.has(path) ? basket.delete(path) : basket.add(path); saveBasket(); closeOverlays(); onChange && onChange(); };
  $("#m-edit").onclick = () => { pendingEditor = { yaml: src }; location.hash = "#/editor"; };
  $("#m-copy").onclick = () => navigator.clipboard.writeText(src).then(() => toast("Copied"));
}

// ---------- editor ----------
const STARTER = `id: my-custom-check

info:
  name: Example - detect exposed .git/config
  author: you
  severity: medium
  description: Checks whether the .git/config file is publicly readable.
  tags: exposure,git,custom

http:
  - method: GET
    path:
      - "{{BaseURL}}/.git/config"

    matchers-condition: and
    matchers:
      - type: word
        part: body
        words:
          - "[core]"

      - type: status
        status:
          - 200
`;

async function viewEditor(view) {
  const init = pendingEditor || { yaml: localStorage.getItem("nw.editor") || STARTER };
  pendingEditor = null;
  view.innerHTML = `
    <div class="page-head"><div class="grow"><h1>Template editor</h1><div class="sub">Write or tweak a nuclei template, validate it, and run it against a target.</div></div>
      <button id="e-reset">Reset to example</button></div>
    <div class="grid grid-2">
      <div class="card"><textarea id="e-yaml" class="editor-area" spellcheck="false"></textarea></div>
      <div class="stack">
        <div class="card stack">
          <h2>Validate</h2>
          <button id="e-validate">Validate template</button>
          <pre class="code" id="e-out">Run validation to check syntax with nuclei -validate.</pre>
        </div>
        <div class="card stack">
          <h2>Run</h2>
          <label class="field"><span>Targets — one per line</span><textarea id="e-targets" rows="3" placeholder="https://example.com"></textarea></label>
          <label class="check"><input type="checkbox" id="e-ish">Interactsh (OAST)</label>
          <div class="warn"><label class="check"><input type="checkbox" id="e-auth">I own these targets or have written permission to test them.</label></div>
          <button class="primary" id="e-run">Run template</button>
        </div>
        <div class="card"><h2>Quick reference</h2><div class="muted">
          Variables: <code>{{BaseURL}}</code> <code>{{RootURL}}</code> <code>{{Hostname}}</code> <code>{{Host}}</code> <code>{{Port}}</code><br>
          Matchers: <code>word</code> <code>regex</code> <code>status</code> <code>size</code> <code>binary</code> <code>dsl</code> <code>xpath</code><br>
          Extractors: <code>regex</code> <code>kval</code> <code>json</code> <code>xpath</code> <code>dsl</code><br>
          Docs: <a href="https://docs.projectdiscovery.io/templates/introduction" target="_blank" rel="noopener noreferrer">docs.projectdiscovery.io/templates</a></div></div>
      </div>
    </div>`;
  const ta = $("#e-yaml");
  ta.value = init.yaml;
  if (init.target) $("#e-targets").value = init.target;
  ta.oninput = () => localStorage.setItem("nw.editor", ta.value);
  ta.onkeydown = (e) => {
    if (e.key === "Tab") {
      e.preventDefault();
      const s = ta.selectionStart;
      ta.setRangeText("  ", s, ta.selectionEnd, "end");
      ta.dispatchEvent(new Event("input"));
    }
  };
  $("#e-reset").onclick = () => { if (confirm("Replace editor contents with the example?")) { ta.value = STARTER; ta.oninput(); } };
  $("#e-validate").onclick = async () => {
    const out = $("#e-out");
    out.textContent = "Validating…";
    try {
      const r = await api("/api/templates/validate", { method: "POST", body: JSON.stringify({ yaml: ta.value }) });
      out.textContent = (r.valid ? "✓ Template is valid\n\n" : "✗ Validation failed\n\n") + (r.output || "").trim();
    } catch (e) { out.textContent = "Error: " + e.message; }
  };
  $("#e-run").onclick = async () => {
    const targets = $("#e-targets").value.split("\n").map((s) => s.trim()).filter(Boolean);
    if (!targets.length) return toast("Add a target", true);
    if (!$("#e-auth").checked) return toast("Confirm you are authorized to scan these targets", true);
    const idm = ta.value.match(/^id:\s*(.+)$/m);
    try {
      const { id } = await api("/api/scans", { method: "POST", body: JSON.stringify({
        name: `editor: ${idm ? idm[1].trim() : "custom"} → ${targets[0]}`, targets, customTemplate: ta.value,
        interactsh: $("#e-ish").checked, authorized: true,
      }) });
      location.hash = "#/scans/" + id;
    } catch (e) { toast(e.message, true); }
  };
}

// ---------- boot ----------
if (!token()) renderLogin();
else { loadInfo(); route(); }
