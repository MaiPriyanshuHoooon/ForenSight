/* Correlation: why artifacts are linked, grouped by what the person was doing. Filters really filter. */
(function () {
  const I = FS.icon, { F, GROUPS, esc } = D, V = window.VARIANT || "";
  const RANK = { critical: 0, high: 1, medium: 2 };
  const st = { sev: "all", groups: new Set(), acct: null, open: new Set() };
  if (V === "drawer") st.groups.add("Accounts");
  if (V === "filtered") { st.sev = "high"; st.acct = "Priyanshu"; }
  const order = Object.keys(GROUPS);
  const match = (f, skip) => (skip === "sev" || st.sev === "all" || f.sev === st.sev) && (skip === "groups" || !st.groups.size || st.groups.has(f.group)) && (skip === "acct" || !st.acct || f.acct === st.acct);
  const sorted = (l) => l.slice().sort((a, b) => RANK[a.sev] - RANK[b.sev] || a.ms - b.ms);
  const active = () => st.sev !== "all" || st.groups.size || st.acct;

  function render() {
    const shown = F.filter((f) => match(f));
    const sevSeg = [["all", "All", F.filter((f) => match(f, "sev")).length], ...["critical", "high", "medium"].map((k) => [k, D.sevName[k], F.filter((f) => match(f, "sev") && f.sev === k).length])];
    const seg = `<div class="seg" role="group" aria-label="Severity">${sevSeg.map(([k, n, c]) => `<button data-sev="${k}" aria-pressed="${st.sev === k}">${k !== "all" ? `<i class="sevdot ${k}" aria-hidden="true"></i>` : ""}${n} <span class="n">${c}</span></button>`).join("")}</div>`;
    const gchips = order.map((g) => `<button class="chip" data-g="${g}" aria-pressed="${st.groups.has(g)}">${GROUPS[g]} <span class="n c-3">${F.filter((f) => match(f, "groups") && f.group === g).length}</span></button>`).join("");
    const acct = `<button class="chip" id="acct" aria-haspopup="menu" aria-pressed="${!!st.acct}">${I("user")}Account: ${st.acct ? esc(st.acct) : "any"}${st.acct ? `<span class="x" data-clear-acct role="button" aria-label="Clear account filter">${I("x")}</span>` : I("chevron")}</button>`;
    const groups = order.filter((g) => shown.some((f) => f.group === g)).map((g) => {
      const list = sorted(shown.filter((f) => f.group === g)), more = !st.open.has(g) && list.length > 3 && !active();
      const vis = more ? list.slice(0, 3) : list, hi = list.filter((x) => x.sev !== "medium").length;
      return `<section class="card gcard" aria-label="${GROUPS[g]}"><div class="ghead"><h3 class="t-title3" style="margin:0">${GROUPS[g]}</h3><span class="c-3 t-subhead num">${list.length} finding${list.length > 1 ? "s" : ""}${hi ? `, ${hi} High or Critical` : ""}</span></div><div>${vis.map((f) => Find.row(f, { sel: V === "drawer" && f.rule === "ACCTABUSE" })).join("")}</div>${more ? `<div style="padding:4px 12px"><button class="btn ghost" data-more="${g}">Show ${list.length - 3} more${I("chevron")}</button></div>` : ""}</section>`;
    }).join("");
    main.innerHTML = `<div class="filters" style="margin-bottom:var(--s3)">${seg}${acct}${active() ? `<button class="btn ghost" id="clear">Clear filters</button>` : ""}<span class="tb-spacer"></span><span class="t-subhead c-3 num" aria-live="polite">Showing ${shown.length} of ${D.total}, most severe first</span></div><div class="filters">${gchips}</div>
    <div class="stack gap5">${groups || `<div class="card empty">No findings match these filters. <button class="link" id="clear2">Clear filters</button></div>`}</div>`;
    wire();
  }
  function wire() {
    main.querySelectorAll("[data-sev]").forEach((b) => b.onclick = () => { st.sev = b.dataset.sev; render(); main.querySelector(`[data-sev="${st.sev}"]`).focus(); });
    main.querySelectorAll("[data-g]").forEach((b) => b.onclick = () => { st.groups.has(b.dataset.g) ? st.groups.delete(b.dataset.g) : st.groups.add(b.dataset.g); render(); main.querySelector(`[data-g="${b.dataset.g}"]`).focus(); });
    main.querySelectorAll("[data-more]").forEach((b) => b.onclick = () => { st.open.add(b.dataset.more); render(); });
    const clear = () => { st.sev = "all"; st.groups.clear(); st.acct = null; render(); };
    ["clear", "clear2"].forEach((id) => { const e = document.getElementById(id); if (e) e.onclick = clear; });
    const ac = document.getElementById("acct");
    ac.onclick = (e) => { if (e.target.closest("[data-clear-acct]")) { st.acct = null; render(); return; } FS.menu(ac, [["Any account", () => { st.acct = null; render(); }, !st.acct], ...D.ACTORS.map((a) => [a, () => { st.acct = a; render(); }, st.acct === a])]); };
  }
  document.querySelector(".page").innerHTML = `<div class="page-head"><div><h1>Correlation</h1><p>Single artifacts rarely prove an act. These ${D.total} findings link two or more into one thing a person did, and each row shows what the artifacts share.</p></div></div><div id="body"></div>`;
  FS.mount({ page: "correlation" });
  const main = document.getElementById("body");
  render(); Find.wire(main);
  if (V === "drawer") Find.open(F.find((f) => f.rule === "ACCTABUSE"), true);
  window.__ready = true;
})();
