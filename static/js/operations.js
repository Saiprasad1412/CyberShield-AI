(() => {
  const root = document.documentElement;
  const toggle = document.getElementById("theme");
  let theme = "dark";
  try { theme = localStorage.getItem("cybershield-theme") === "light" ? "light" : "dark"; } catch {}
  function apply() {
    root.dataset.theme = theme;
    if (toggle) toggle.setAttribute("aria-pressed", theme === "light" ? "true" : "false");
    if (toggle && !toggle.querySelector("svg") && toggle.firstChild) toggle.firstChild.textContent = theme === "dark" ? "☀ " : "☾ ";
  }
  apply();
  toggle?.addEventListener("click", () => {
    theme = theme === "dark" ? "light" : "dark";
    try { localStorage.setItem("cybershield-theme", theme); } catch {}
    apply();
  });
  for (const form of document.querySelectorAll("form:not(#live-form):not(.delete-summary)")) {
    form.addEventListener("submit", () => {
      const button = form.querySelector("button[type=submit]");
      if (button) { button.dataset.originalText = button.textContent; button.disabled = true; button.textContent = form.querySelector("[name=method]") ? "Analyzing…" : "Please wait…"; }
    });
  }
  window.addEventListener("pageshow", () => {
    for (const button of document.querySelectorAll("button[data-original-text]")) {
      button.disabled = false;
      button.textContent = button.dataset.originalText;
      delete button.dataset.originalText;
    }
  });

  for (const form of document.querySelectorAll(".delete-summary")) {
    form.addEventListener("submit", e => { if (!window.confirm("Delete this saved scan summary?")) e.preventDefault(); });
  }
  const search = document.getElementById("workspace-search"), searchResults = document.getElementById("workspace-search-results");
  if (search && searchResults) {
    const routes = [...document.querySelectorAll("[data-nav-label]")].map(a => ({label:a.dataset.navLabel,href:a.getAttribute("href")}));
    function showSearch() {
      const query=search.value.trim().toLowerCase();
      const matches=routes.filter(item=>!query || item.label.toLowerCase().includes(query));
      const nodes=matches.map(item=>{const a=document.createElement("a");a.href=item.href;a.textContent=item.label;return a;});
      const flowSearch=document.getElementById("flow-filter");
      if(query && flowSearch){const b=document.createElement("button");b.type="button";b.textContent='Filter visible flows: '+search.value.trim();b.addEventListener("click",()=>{flowSearch.value=search.value.trim();flowSearch.dispatchEvent(new Event("input"));searchResults.hidden=true;flowSearch.focus();});nodes.push(b);}
      if(!nodes.length){const p=document.createElement("p");p.textContent="No matching workspace pages.";nodes.push(p);}
      searchResults.replaceChildren(...nodes);searchResults.hidden=false;
    }
    search.addEventListener("focus",showSearch);search.addEventListener("input",showSearch);
    search.addEventListener("keydown",e=>{if(e.key==="Escape"){searchResults.hidden=true;search.blur();}if(e.key==="Enter"){e.preventDefault();searchResults.querySelector("a,button")?.click();}if(e.key==="ArrowDown"){e.preventDefault();searchResults.querySelector("a,button")?.focus();}});
    document.addEventListener("keydown",e=>{if(e.key==="/"&&!e.ctrlKey&&!e.metaKey&&!/INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName)&&!document.activeElement?.isContentEditable){e.preventDefault();search.focus();}if(e.key==="Escape")searchResults.hidden=true;});
    document.addEventListener("click",e=>{if(!e.target.closest(".workspace-search"))searchResults.hidden=true;});
    searchResults.addEventListener("focusout",e=>{if(e.relatedTarget&&!e.relatedTarget.closest(".workspace-search"))searchResults.hidden=true;});
  }
  const historyTable=document.getElementById("history-table");
  if(historyTable){
    const rows=[...historyTable.tBodies[0].rows], buttons=[...document.querySelectorAll("[data-history-range]")], count=document.getElementById("history-count");
    function filterHistory(range){const threshold=range==="all"?-Infinity:Date.now()-Number(range)*86400000;
      let shown=0;rows.forEach(row=>{let stamp=Date.parse(row.dataset.created);row.hidden=range!=="all"&&(!Number.isFinite(stamp)||stamp<threshold);shown+=!row.hidden;});
      count.textContent=shown+" / "+rows.length+" summaries";buttons.forEach(b=>b.setAttribute("aria-pressed",String(b.dataset.historyRange===range)));
    }
    buttons.forEach(b=>b.addEventListener("click",()=>filterHistory(b.dataset.historyRange)));filterHistory("all");
  }
  const table = document.getElementById("flow-table");
  if (table) {
    const filter = document.getElementById("flow-filter");
    const rows = [...table.tBodies[0].rows];
    const verdict = document.getElementById("verdict-filter");
    function applyFilter() {
      const term = filter.value.trim().toLowerCase();
      rows.forEach(row => row.hidden = !row.textContent.toLowerCase().includes(term) || Boolean(verdict.value && row.dataset.verdict !== verdict.value));
    }
    filter.addEventListener("input", applyFilter); verdict.addEventListener("change", applyFilter);
    document.getElementById("export-flows").addEventListener("click", () => {
      const escape = value => '"' + value.replaceAll('"','""') + '"';
      const records = [[...table.tHead.rows[0].cells],...rows.filter(row => !row.hidden).map(row => [...row.cells])];
      const text = records.map(cells => cells.map(cell => escape(cell.textContent.trim())).join(",")).join("\r\n");
      const url = URL.createObjectURL(new Blob([text], {type:"text/csv;charset=utf-8"}));
      const link = document.createElement("a"); link.href=url; link.download="cybershield-visible-flows.csv"; link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
  }
  const live = document.getElementById("live-form");
  if (live) {
    const $ = id => document.getElementById(id);
    let timer = null, sending = false;
    const start = $("start-live"), stop = $("stop-live"), consent = $("live-consent"), status = $("live-status");
    const safe = value => String(value ?? "");
    function draw(state) {
      if (state.error) { status.textContent = state.error; return; }
      const running = state.phase === "running";
      start.disabled = running || sending;
      stop.disabled = !running || sending;
      status.textContent = state.message || (running ? "Capturing local device traffic…" : state.phase === "complete" ? "Capture complete." : state.phase === "error" ? "Capture failed." : "Ready to start.");
      if (!running) consent.checked = false;
      if (!state.result) return;
      $("live-results").hidden = false;
      $("live-phase").textContent = state.phase;
      $("live-packets").textContent = state.result.packets_observed;
      $("live-flows").textContent = state.result.flow_count;
      $("live-skipped").textContent = state.result.packets_skipped;
      $("live-elapsed").textContent = Math.floor(state.elapsed);
      const rows = state.result.flows.map(flow => {
        const row = document.createElement("tr");
        for (const value of [flow.source_ip + ":" + flow.source_port, flow.destination_ip + ":" + flow.destination_port, flow.protocol, flow.total_packets, flow.total_bytes, (flow.verdict || "insufficient_evidence").replaceAll("_"," ")]) {
          const cell = document.createElement("td"); cell.textContent = safe(value); row.append(cell);
        }
        return row;
      });
      $("live-table").replaceChildren(...rows);
    }
    async function poll() {
      try {
        const res = await fetch("/capture/status", {cache:"no-store"});
        if (!res.ok) throw new Error("Capture status unavailable.");
        const state = await res.json(); draw(state);
        if (state.phase === "running") timer = setTimeout(poll, 1000);
      } catch { status.textContent = "Capture connection lost. Reopen this local page to check status."; start.disabled = true; stop.disabled = false; }
    }
    async function action(endpoint, body) {
      if (sending) return;
      sending = true; start.disabled = true; stop.disabled = true;
      clearTimeout(timer);
      try {
        const res = await fetch(endpoint, {method:"POST", headers:{"Content-Type":"application/json","X-CSRF-Token":live.dataset.csrf},body:JSON.stringify(body)});
        const state = await res.json();
        sending = false; draw(state);
        if (state.error) { start.disabled = false; stop.disabled = true; }
        if (state.phase === "running") timer = setTimeout(poll, 700);
      } catch { sending = false; status.textContent = "Capture request failed. Checking session status…"; await poll(); }
    }
    live.addEventListener("submit", e => {
      e.preventDefault();
      if (!live.reportValidity()) return;
      action("/capture/start", {interface:$("adapter").value,duration:Number($("duration").value),consent:consent.checked});
    });
    stop.addEventListener("click", () => action("/capture/stop", {}));
    poll();
  }
})();