(() => {
  "use strict";
  const boot = window.GUI_BOOT || {user:{}, programs:[], program_id:null, pages:[], scope_rules:[]};
  const view = document.getElementById("view");
  const title = document.getElementById("page-title");
  const modal = document.getElementById("modal");
  const modalBody = document.getElementById("modal-body");
  const toastEl = document.getElementById("toast");
  let currentPage = (location.hash || "#dashboard").slice(1);
  let currentData = null;
  let activeSubtab = null;
  let scope = "";
  const filters = {};
  const sorts = {};
  const pages = {};
  const PAGE_SIZE = 50;

  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({
    "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const fmt = (v) => v === null || v === undefined || v === "" ? "—" : esc(v);
  const badge = (v) => `<span class="badge ${esc(String(v||"").toLowerCase())}">${fmt(v)}</span>`;
  const panel = (titleText, body, cls="") => `<div class="panel ${cls}">${titleText ? `<h2>${esc(titleText)}</h2>` : ""}${body}</div>`;
  const empty = (msg="No records") => `<div class="empty">${esc(msg)}</div>`;

  function toast(msg, error=false) {
    toastEl.textContent = msg;
    toastEl.className = "toast" + (error ? " error" : "");
    setTimeout(() => toastEl.classList.add("hidden"), 3200);
  }
  async function api(path, options={}) {
    const opts = Object.assign({headers:{}}, options);
    if (opts.body && typeof opts.body !== "string") {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(path, opts);
    if (res.status === 401) { location.href = "/gui/login"; throw new Error("unauthorized"); }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || data.detail || `HTTP ${res.status}`);
    return data;
  }
  function cell(key, value, row) {
    if (["severity","status","risk_level","sla_state","workflow_status","entry_type","kind"].includes(key)) return badge(value);
    if (Array.isArray(value)) return value.length ? esc(value.join(", ")) : "—";
    if (value && typeof value === "object") return `<code>${esc(JSON.stringify(value).slice(0,220))}</code>`;
    return fmt(value);
  }
  function filteredRows(tab) {
    const rows = (tab.result && tab.result.rows) || [];
    const q = (filters[tab.id] || "").toLowerCase();
    let out = q ? rows.filter(r => Object.values(r).join(" ").toLowerCase().includes(q)) : rows.slice();
    const sort = sorts[tab.id];
    if (sort) out.sort((a,b) => String(a[sort.key] ?? "").localeCompare(String(b[sort.key] ?? "")) * (sort.dir === "desc" ? -1 : 1));
    return out;
  }
  function table(tab) {
    const columns = (tab.result && tab.result.columns) || [];
    const all = filteredRows(tab);
    const page = pages[tab.id] || 0;
    const rows = all.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
    if (!all.length) return empty(tab.result?.empty || "No data collected. Run module to collect intelligence.");
    const head = columns.map(c => `<th data-sort="${esc(c[0])}">${esc(c[1])}</th>`).join("");
    const body = rows.map((r,i) => `<tr data-row="${page * PAGE_SIZE + i}">${columns.map(c => `<td>${cell(c[0], r[c[0]], r)}</td>`).join("")}</tr>`).join("");
    const totalPages = Math.max(1, Math.ceil(all.length / PAGE_SIZE));
    return `<div class="table-wrap"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>
      <div class="row spread" style="margin-top:8px"><span class="muted">${all.length} rows</span>
      <span class="row"><button data-page-prev="${tab.id}">Prev</button><span>${page+1}/${totalPages}</span><button data-page-next="${tab.id}">Next</button></span></div>`;
  }
  function resultPanel(tab) {
    return panel(tab.label, `<div class="row" style="margin-bottom:8px"><input data-filter="${esc(tab.id)}" placeholder="Filter ${esc(tab.label)}…" value="${esc(filters[tab.id]||"")}"><button data-clear="${esc(tab.id)}">Clear filters</button></div>${table(tab)}`);
  }
  function charts(list) {
    if (!list || !list.length) return "";
    return `<div class="grid cols-3">${list.map(c => panel(c.name || "Chart", chartSVG(c))).join("")}</div>`;
  }
  function chartSVG(spec) {
    if (!spec || !spec.values || !spec.values.length) return empty("No chart data");
    const values = spec.values.map(Number).map(v => Number.isFinite(v) ? v : 0);
    const labels = spec.labels || values.map((_,i) => i+1);
    const max = Math.max(1, ...values);
    if (spec.type === "donut") {
      const total = values.reduce((a,b) => a+b, 0) || 1;
      let offset = 0;
      const colors = ["#ff4d6d","#ff9f43","#ffd166","#51cf66","#74c0fc","#4c8dff","#6ee7b7"];
      const arcs = values.map((v,i) => {
        const len = v / total * 251.2;
        const seg = `<circle r="40" cx="60" cy="60" fill="none" stroke="${colors[i%colors.length]}" stroke-width="16" stroke-dasharray="${len} ${251.2-len}" stroke-dashoffset="${-offset}"/>`;
        offset += len; return seg;
      }).join("");
      return `<div class="chart"><svg viewBox="0 0 120 120">${arcs}<text x="60" y="64" text-anchor="middle" fill="currentColor" font-size="12">${fmt(total)}</text></svg></div>`;
    }
    if (spec.type === "line") {
      const w = 600, h = 180, pad = 8;
      const step = values.length > 1 ? (w-pad*2)/(values.length-1) : 0;
      const pts = values.map((v,i) => `${pad+i*step},${h-pad-(v/max)*(h-pad*2)}`).join(" ");
      return `<div class="chart"><svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none"><polyline fill="none" stroke="var(--accent)" stroke-width="2" points="${pts}"/></svg></div>`;
    }
    const w = 600, h = 180, pad = 8;
    const bw = values.length ? (w-pad*2)/values.length : w;
    const bars = values.map((v,i) => `<rect x="${pad+i*bw+2}" y="${h-pad-(v/max)*(h-pad*2)}" width="${Math.max(2,bw-4)}" height="${(v/max)*(h-pad*2)}" fill="var(--accent)" rx="2"/>`).join("");
    return `<div class="chart"><svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">${bars}</svg></div>`;
  }
  function graphSVG(graph) {
    const nodes = (graph && graph.nodes || []).slice(0, 40);
    if (!nodes.length) return empty("No graph nodes");
    const w = 720, h = 360, cx = w/2, cy = h/2, r = Math.min(w,h)/2 - 42;
    const pos = new Map();
    nodes.forEach((n,i) => {
      const a = (Math.PI*2*i)/nodes.length - Math.PI/2;
      pos.set(String(n.value || n.asset_value || i), [cx + r*Math.cos(a), cy + r*Math.sin(a)]);
    });
    const edges = (graph.edges || []).slice(0, 160).map(e => {
      const a = pos.get(String(e.source || e.from || ""));
      const b = pos.get(String(e.target || e.to || ""));
      return a && b ? `<line x1="${a[0]}" y1="${a[1]}" x2="${b[0]}" y2="${b[1]}" stroke="var(--line)"/>` : "";
    }).join("");
    const dots = nodes.map((n,i) => {
      const p = pos.get(String(n.value || n.asset_value || i));
      return `<circle cx="${p[0]}" cy="${p[1]}" r="5" fill="var(--accent)"/><text x="${p[0]+8}" y="${p[1]+4}" fill="currentColor" font-size="9">${esc(String(n.value || n.asset_value || i).slice(0,18))}</text>`;
    }).join("");
    return `<div class="chart"><svg viewBox="0 0 ${w} ${h}">${edges}${dots}</svg></div>`;
  }
  function renderConsole(d) {
    const body = document.getElementById("console-body");
    if (!body) return;
    const tasks = (d.status?.tasks || []).slice(0, 12);
    const history = (d.history || []).slice(0, 8);
    const lines = [
      ...tasks.map(t => `[${fmt(t.updated_at||t.created_at||"")}] ${fmt(t.name||"task")} ${badge(t.status||"")} ${fmt(t.error||"")}`),
      ...history.map(h => `[${fmt(h.created_at||"")}] ${fmt(h.event||"event")} ${fmt(h.asset_value||"")} ${fmt(h.source||"")}`),
    ];
    body.innerHTML = lines.length ? lines.map(l => `<div class="console-line">${l}</div>`).join("") : empty("No console events");
  }
  function pageHead(d) {
    return `<div class="row spread" style="margin-bottom:14px"><div><h1 style="margin:0;font-size:20px">${esc(d.label)}</h1><div class="muted">${esc(d.description)}</div></div></div>`;
  }
  function targetOptions() {
    return (boot.programs||[]).map(p => `<option value="${p.id}" ${p.id===boot.program_id?"selected":""}>${esc(p.name)}</option>`).join("") || '<option value="">No programs</option>';
  }
  function controlPanel(d) {
    const buttons = (d.controls||[]).map(c => `<button data-action="${esc(c)}" class="${c==="start"?"primary":""}">${esc(c[0].toUpperCase()+c.slice(1))}</button>`).join("");
    return panel("Controls", `<div class="row">${buttons}</div>`);
  }
  function configPanel(d) {
    const c = d.config || {};
    return panel("Configuration", `<div class="form-grid">
      <div><label>Target</label><input id="cfg-target" value="${esc(c.target||"")}"></div>
      <div><label>Scope</label><input id="cfg-scope" value="${esc(c.scope||scope)}"></div>
      <div><label>Depth</label><input id="cfg-depth" type="number" value="${esc(c.depth??3)}"></div>
      <div><label>Timeout</label><input id="cfg-timeout" type="number" value="${esc(c.timeout??10)}"></div>
      <div><label>Concurrency</label><input id="cfg-concurrency" type="number" value="${esc(c.concurrency??10)}"></div>
      <div><label>Program</label><select id="cfg-program">${targetOptions()}</select></div>
    </div>`);
  }
  function statusPanel(d) {
    const s = d.status || {};
    return panel("Live Status", `<div class="kv">
      <div>State</div><div>${badge(s.state||"idle")}</div>
      <div>Progress</div><div>${fmt(Math.round(s.progress||0))}%</div>
      <div>Jobs running</div><div>${fmt(s.jobs_running??0)}</div>
      <div>Queue position</div><div>${fmt(s.queue_position??"—")}</div>
      <div>Errors</div><div>${fmt(s.errors||"—")}</div>
      <div>Completion</div><div>${fmt(s.completion_time||"—")}</div>
    </div>`);
  }
  function detailsPanel(d) {
    const rows = ((d.subtabs||[]).find(t => t.id === activeSubtab) || {}).result?.rows || [];
    return panel("Details", `<div class="muted">Select a row to inspect complete information, evidence, timeline and related findings.</div><div id="detail-body">${empty("No row selected")}</div>`);
  }
  function evidencePanel(d) {
    const rows = d.evidence || [];
    return panel("Evidence", rows.length ? table({id:"evidence",result:{columns:[["kind","Kind"],["asset","Asset"],["detail","Detail"],["source","Source"],["created_at","Created"]],rows,empty:"No evidence"}}) : empty("No evidence collected"));
  }
  function renderWorkspace(d) {
    const tabs = d.subtabs || [];
    if (!tabs.find(t => t.id === activeSubtab)) activeSubtab = tabs[0]?.id || null;
    const tab = tabs.find(t => t.id === activeSubtab);
    const subnav = tabs.length ? `<div class="pill-row" style="margin-bottom:10px">${tabs.map(t => `<button data-subtab="${esc(t.id)}" class="${t.id===activeSubtab?"primary":""}">${esc(t.label)}</button>`).join("")}</div>` : "";
    return pageHead(d) + controlPanel(d) + `<div class="grid cols-2">${configPanel(d)}${statusPanel(d)}</div>` +
      (d.cards?.length ? `<div class="cards">${d.cards.map(i => `<div class="card"><b>${esc(i.value??0)}</b><span>${esc(i.label)}</span></div>`).join("")}</div>` : "") +
      charts(d.charts) + (d.graph ? panel("Asset Graph", graphSVG(d.graph)) : "") +
      subnav + (tab ? resultPanel(tab) : panel("Results", empty(d.empty||"No data collected. Run module to collect intelligence."))) +
      `<div class="grid cols-2">${detailsPanel(d)}${evidencePanel(d)}</div>` +
      panel("History", table({id:"history",result:{columns:[["asset_value","Asset"],["event","Event"],["source","Source"],["created_at","Created"]],rows:d.history||[],empty:"No history"}}));
  }

  async function loadPage() {
    currentPage = (location.hash || "#dashboard").slice(1);
    const labels = Object.fromEntries((boot.pages||[]).map(p => [p.id,p.label]));
    title.textContent = labels[currentPage] || currentPage;
    document.querySelectorAll(".top-tabs a").forEach(a => a.classList.toggle("active", a.dataset.page === currentPage));
    document.querySelectorAll(".side-link").forEach(a => a.classList.toggle("active", a.dataset.page === currentPage));
    view.innerHTML = `<div class="loading">Loading ${esc(title.textContent)}…</div>`;
    try {
      const data = await api(`/gui/api/workspace/${currentPage}?program_id=${encodeURIComponent(boot.program_id||"")}&scope=${encodeURIComponent(scope)}`);
      currentData = data;
      activeSubtab = null;
      view.innerHTML = renderWorkspace(currentData);
      bindPage();
      renderConsole(currentData);
      const st = document.getElementById("scan-status");
      if (st) st.textContent = currentData.status?.state || "idle";
      const eng = document.getElementById("engagement");
      if (eng) eng.textContent = (boot.programs||[]).find(p => p.id === boot.program_id)?.name || "No engagement";
      const ss = document.getElementById("scope-status");
      if (ss) ss.textContent = scope ? `scope: ${scope}` : "all in scope";
    } catch (e) { view.innerHTML = panel("Error", `<div class="empty">${esc(e.message)}</div>`); }
  }

  function bindPage() {
    document.querySelectorAll("[data-action]").forEach(el => el.onclick = () => runAction(el.dataset.action));
    document.querySelectorAll("[data-subtab]").forEach(el => el.onclick = () => { activeSubtab = el.dataset.subtab; view.innerHTML = renderWorkspace(currentData); bindPage(); });
    document.querySelectorAll("[data-filter]").forEach(el => el.oninput = () => { filters[el.dataset.filter] = el.value; pages[el.dataset.filter] = 0; refreshResults(el.dataset.filter); });
    document.querySelectorAll("[data-clear]").forEach(el => el.onclick = () => { filters[el.dataset.clear] = ""; pages[el.dataset.clear] = 0; view.innerHTML = renderWorkspace(currentData); bindPage(); });
    document.querySelectorAll("[data-page-prev]").forEach(el => el.onclick = () => { const id=el.dataset.pagePrev; pages[id]=Math.max(0,(pages[id]||0)-1); view.innerHTML=renderWorkspace(currentData); bindPage(); });
    document.querySelectorAll("[data-page-next]").forEach(el => el.onclick = () => { const id=el.dataset.pageNext; pages[id]=(pages[id]||0)+1; view.innerHTML=renderWorkspace(currentData); bindPage(); });
    document.querySelectorAll("[data-sort]").forEach(el => el.onclick = () => { const id=activeSubtab; const key=el.dataset.sort; sorts[id]=sorts[id]?.key===key?{key,dir:sorts[id].dir==="asc"?"desc":"asc"}:{key,dir:"asc"}; view.innerHTML=renderWorkspace(currentData); bindPage(); });
    document.querySelectorAll("[data-row]").forEach(el => el.onclick = () => showRow(Number(el.dataset.row)));
    const cfgProgram = document.getElementById("cfg-program");
    if (cfgProgram) cfgProgram.onchange = (e) => { boot.program_id=Number(e.target.value)||null; document.getElementById("program-select").value=boot.program_id||""; loadPage(); };
  }
  function refreshResults(id) {
    const tab = (currentData.subtabs||[]).find(t => t.id === id);
    if (!tab) return;
    const wrap = document.querySelector(`[data-filter="${CSS.escape(id)}"]`)?.closest(".panel");
    if (wrap) {
      const tableWrap = wrap.querySelector(".table-wrap");
      const after = wrap.querySelector(".row.spread");
      if (tableWrap) tableWrap.outerHTML = table(tab);
      if (after) after.outerHTML = table(tab).split("</table>")[1] || "";
    }
  }
  function showRow(index) {
    const tab = (currentData.subtabs||[]).find(t => t.id === activeSubtab);
    const row = tab?.result?.rows?.[index];
    const body = document.getElementById("detail-body");
    if (!body || !row) return;
    const related = (currentData.evidence||[]).filter(e => Object.values(row).some(v => String(v).includes(String(e.asset||""))));
    body.innerHTML = `<div class="kv">${Object.entries(row).map(([k,v]) => `<div>${esc(k)}</div><div>${cell(k,v,row)}</div>`).join("")}</div>` +
      panel("Evidence", related.length ? table({id:"rel",result:{columns:[["kind","Kind"],["asset","Asset"],["detail","Detail"]],rows:related,empty:"No linked evidence"}}) : empty("No linked evidence")) +
      panel("Timeline", table({id:"reltl",result:{columns:[["event","Event"],["source","Source"],["created_at","Created"]],rows:(currentData.history||[]).filter(h => Object.values(row).some(v => String(v).includes(String(h.asset_value||"")))),empty:"No linked timeline"}}));
  }

  async function runAction(action) {
    if (action === "refresh") return loadPage();
    if (action === "export") {
      const blob = new Blob([JSON.stringify(currentData,null,2)], {type:"application/json"});
      const a = document.createElement("a"); a.href=URL.createObjectURL(blob); a.download=`${currentPage}.json`; a.click(); return;
    }
    if (action === "clear") { Object.keys(filters).forEach(k => filters[k]=""); pages[currentPage]={}; view.innerHTML=renderWorkspace(currentData); bindPage(); return; }
    if (action === "history") { openModal(`<h2>${esc(currentData.label)} History</h2>` + table({id:"hist",result:{columns:[["asset_value","Asset"],["event","Event"],["source","Source"],["created_at","Created"]],rows:currentData.history||[],empty:"No history"}})); return; }
    try {
      const r = await api(`/gui/api/workspace/${currentPage}/action`, {method:"POST", body:{
        action,
        program_id:boot.program_id,
        scope,
        root:document.getElementById("cfg-target")?.value||"",
        task_id:currentData.status?.task_id||null
      }});
      toast(`${action}: ${r.task_id || r.status || "ok"}`); setTimeout(loadPage, 500);
    } catch(e) { toast(e.message,true); }
  }

  function openModal(html) { modalBody.innerHTML = html; modal.classList.remove("hidden"); }
  function closeModal() { modal.classList.add("hidden"); modalBody.innerHTML = ""; }
  document.getElementById("modal-close").onclick = closeModal;
  modal.onclick = (e) => { if (e.target === modal) closeModal(); };

  document.querySelectorAll(".side-link").forEach(el => el.onclick = () => { location.hash = `#${el.dataset.page}`; loadPage(); });
  document.getElementById("console-clear").onclick = () => { const b=document.getElementById("console-body"); if (b) b.innerHTML = empty("Console cleared"); };
  document.getElementById("program-select").onchange = (e) => { boot.program_id = Number(e.target.value)||null; loadPage(); };
  document.getElementById("scope-select").onchange = (e) => { scope = e.target.value; loadPage(); };
  document.getElementById("refresh").onclick = loadPage;
  document.getElementById("settings-link").onclick = () => { location.hash = "#settings"; loadPage(); };
  document.getElementById("notifications").onclick = async () => {
    try { const d = await api("/gui/api/notifications"); openModal(`<h2>Notifications</h2>` + table({id:"notif",result:{columns:[["id","ID"],["channel","Channel"],["created_at","Created"]],rows:d.notifications||[],empty:"No notifications"}})); } catch(e) { toast(e.message,true); }
  };
  document.getElementById("global-search").addEventListener("keydown", (e) => { if (e.key === "Enter") runSearch(); });
  document.addEventListener("keydown", (e) => {
    if (e.key === "k" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); document.getElementById("global-search")?.focus(); }
    if (e.key === "/" && !["INPUT","TEXTAREA","SELECT"].includes(document.activeElement?.tagName)) { e.preventDefault(); document.getElementById("global-search")?.focus(); }
  });
  async function runSearch() {
    const q = document.getElementById("global-search").value.trim();
    if (!q) return;
    try {
      const d = await api(`/gui/api/search?q=${encodeURIComponent(q)}&program_id=${encodeURIComponent(boot.program_id||"")}`);
      const r = d.results || {};
      openModal(`<h2>Search: ${esc(q)}</h2>` +
        panel("Targets", table({id:"st",result:{columns:[["value","Asset"],["type","Type"]],rows:r.targets||[],empty:"No targets"}})) +
        panel("Findings", table({id:"sf",result:{columns:[["subdomain","Asset"],["severity","Severity"],["status","Status"]],rows:r.findings||[],empty:"No findings"}})) +
        panel("IPs", table({id:"si",result:{columns:[["ip","IP"],["org","Organization"],["cloud","Cloud"]],rows:r.ips||[],empty:"No IPs"}})) +
        panel("Ports", table({id:"sp",result:{columns:[["port","Port"],["service","Service"],["asset_value","Asset"]],rows:r.ports||[],empty:"No ports"}})) +
        panel("Technologies", table({id:"stech",result:{columns:[["name","Technology"],["category","Category"]],rows:r.technologies||[],empty:"No technologies"}})) +
        panel("Reports", table({id:"sr",result:{columns:[["title","Title"],["format","Format"],["status","Status"]],rows:r.reports||[],empty:"No reports"}})));
    } catch(e) { toast(e.message,true); }
  }
  document.getElementById("logout").onclick = async () => { try { await api("/gui/api/logout",{method:"POST"}); } finally { location.href="/gui/login"; } };
  document.getElementById("theme-toggle").onclick = () => {
    const next = document.body.dataset.theme === "dark" ? "light" : "dark";
    document.body.dataset.theme = next;
    const link = document.getElementById("theme-style");
    if (link) link.href = `/gui/static/theme-${next}.css`;
    localStorage.setItem("gui-theme", next);
  };
  const savedTheme = localStorage.getItem("gui-theme");
  if (savedTheme) {
    document.body.dataset.theme = savedTheme;
    const link = document.getElementById("theme-style");
    if (link) link.href = `/gui/static/theme-${savedTheme}.css`;
  }
  window.addEventListener("hashchange", loadPage);
  setInterval(() => {
    if (modal.classList.contains("hidden") && ["dashboard","crawler","workers","security","findings"].includes(currentPage)) loadPage();
  }, 15000);
  loadPage();
})();