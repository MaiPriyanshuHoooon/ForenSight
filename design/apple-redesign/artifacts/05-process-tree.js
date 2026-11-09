/* Process tree: real parent/child depth, expandable nodes, collapsed identical helpers, flagged branch lit. */
(function () {
  const { esc, ico, av, dd } = B, I = FS.icon;
  // [id, ppid, name, user, cmd, start, rssMB, os, flags[], sev]
  const N = [
    [1, 0, "launchd", "root", "/sbin/launchd", "29 Sep, 18:03", 12, 1], [569, 1, "logd", "root", "", "29 Sep, 18:04", 38, 1], [421, 1, "WindowServer", "_windowserver", "", "29 Sep, 18:04", 410, 1], [993, 1, "rapportd", "priyanshu", "", "29 Sep, 18:05", 21, 1], [812, 1, "Finder", "priyanshu", "", "29 Sep, 18:06", 96, 1],
    [28749, 1, "Brave Browser", "priyanshu", "", "4 Nov, 06:30", 640, 0], [28760, 28749, "Brave Browser Helper (GPU)", "priyanshu", "--type=gpu-process", "4 Nov, 06:30", 310, 0], [28771, 28749, "Brave Browser Helper (Network)", "priyanshu", "--type=utility --utility-sub-type=network.mojom", "4 Nov, 06:30", 88, 0],
    [3001, 1, "Slack", "priyanshu", "", "3 Nov, 09:12", 380, 0], [3011, 3001, "Slack Helper (Renderer)", "priyanshu", "--type=renderer", "3 Nov, 09:12", 220, 0],
    [61010, 1, "Terminal", "priyanshu", "", "5 Nov, 10:30", 118, 1], [61015, 61010, "login", "root", "login -pf priyanshu", "5 Nov, 10:30", 5, 1], [61016, 61015, "zsh", "priyanshu", "-zsh", "5 Nov, 10:30", 9, 1],
    [61022, 61016, "sudo", "root", "sudo dotnet triage.dll scan --module macos.artifacts", "5 Nov, 10:31", 7, 1, [], ""], [61031, 61022, "dotnet", "root", "dotnet ForenSight/triage.dll scan --module macos.artifacts", "5 Nov, 10:31", 214, 0, ["Unverified path"], ""],
    [61087, 61016, ".com.apple.helper", "priyanshu", "/private/tmp/.com.apple.helper -c 203.0.113.50:4444", "5 Nov, 10:44", 31, 0, ["Runs from tmp", "Unverified path", "Known-bad image"], "critical"],
    [61101, 61016, "python3", "priyanshu", "python3 -m http.server 8000", "5 Nov, 10:52", 24, 0, ["Listening on port 8000"], "medium"]
  ];
  for (let k = 0; k < 35; k++) N.push([53200 + k, 28749, "Brave Browser Helper (Renderer)", "priyanshu", "--type=renderer --lang=en-US", "4 Nov, 06:3" + (k % 10), 90 + ((k * 37) % 160), 0, [], "", 1]);
  const nodes = N.map((n) => ({ id: n[0], p: n[1], name: n[2], user: n[3], cmd: n[4], start: n[5], rss: n[6], os: !!n[7], fl: n[8] || [], sev: n[9] || "", rend: !!n[10], kids: [] }));
  const by = Object.fromEntries(nodes.map((n) => [n.id, n])); nodes.forEach((n) => by[n.p] && by[n.p].kids.push(n));
  const open = new Set(window.VARIANT ? [1, 28749, 61010, 61015, 61016, 61022] : [1, 28749, 61010, 61015, 61016, 61022]);
  const st = { user: "all", nonos: false, flag: false, q: "", grp: false };
  const flagged = (n) => n.fl.length || n.sev;
  const self = (n) => (st.user === "all" || n.user === st.user || (st.user === "me" && n.user === "priyanshu")) && (!st.nonos || !n.os) && (!st.flag || flagged(n)) && (!st.q || (n.name + n.cmd).toLowerCase().includes(st.q.toLowerCase()));
  const show = (n) => self(n) || n.kids.some(show);
  const rssMax = 700;
  const row = (n, guides, last, depth, grp) => {
    const kids = n.kids.filter(show), has = kids.length > 0, isOpen = st.q || st.flag || st.nonos ? true : open.has(n.id);
    const ind = guides.map((g) => `<i class="${g ? "v" : ""}"></i>`).join("") + (depth ? `<i class="l ${last ? "" : "m"}"></i>` : "");
    const tw = has ? `<button class="tw ${isOpen ? "o" : ""}" data-tw="${n.id}" aria-label="${isOpen ? "Collapse" : "Expand"}">${I("chevron")}</button>` : `<span class="tw"></span>`;
    let h = `<div class="tr-row ${n.sev ? "s-" + n.sev : ""} click" data-open="${n.id}"><div class="tr-name"><span class="ind">${ind}</span>${tw}<span class="pn">${esc(n.name)}</span><span class="pid">${n.id}</span>${n.cmd && n.cmd !== n.name ? `<span class="cmd">${esc(n.cmd)}</span>` : ""}<span class="fl">${n.fl.map((f) => (f === "Known-bad image" ? `<span class="sev critical ioc" style="height:22px">${ico("target")}Known-bad</span>` : `<span class="pill ${/Unverified|tmp/.test(f) ? "warn" : "line"}">${f}</span>`)).join("")}</span></div><div><span class="pill">${esc(n.user)}</span></div><div class="t-subhead c-2">${n.start}</div><div class="rss"><div class="m"><i style="width:${Math.min(100, n.rss / rssMax * 100)}%"></i></div><span>${n.rss} MB</span></div></div>`;
    if (has && isOpen) {
      const g2 = [...guides, ...(depth ? [!last] : [])]; const rend = kids.filter((k) => k.rend), rest = kids.filter((k) => !k.rend);
      const ordered = [...rest, ...(rend.length >= 20 && !st.grp ? [{ group: rend }] : rend)];
      ordered.forEach((k, i) => { const l = i === ordered.length - 1; if (k.group) { h += `<div class="tr-row click" data-grp><div class="tr-name"><span class="ind">${[...g2, ...[]].map((g) => `<i class="${g ? "v" : ""}"></i>`).join("")}<i class="l ${l ? "" : "m"}"></i></span><span class="tw">${I("chevron")}</span><span class="pn grp">${k.group.length} × Brave Browser Helper (Renderer)</span><span class="cmd" style="margin-left:10px">identical children folded, click to list</span></div><div><span class="pill">priyanshu</span></div><div class="t-subhead c-2">4 Nov, 06:30</div><div class="rss"><div class="m"><i style="width:${Math.min(100, k.group.reduce((a, x) => a + x.rss, 0) / rssMax * 100)}%"></i></div><span>${k.group.reduce((a, x) => a + x.rss, 0).toLocaleString()} MB</span></div></div>`; } else h += row(k, g2, l, depth + 1); });
    }
    return h;
  };
  const count = () => nodes.filter((n) => show(n)).length;
  B.page({
    group: "exec", navItem: ["Running processes", "cpu", 328, "critical"], title: "Running processes", viewName: "Tree", viewIcon: "layers", count: `${nodes.length} processes at capture time`,
    sum: "What was running when the scan was taken, and what started it. Branches with an analyzer finding are marked on their left edge.",
    table: () => ({ cols: ["PID", "Parent PID", "User", "Process", "Command line", "Started", "Memory (MB)", "Flags"], rows: nodes.map((n) => [n.id, n.p, n.user, n.name, n.cmd, n.start, n.rss, n.fl.join("; ")]) }),
    view: (stage, bar) => {
      bar.innerHTML = `<div class="bar"><div class="seg"><button data-f="user" data-v="all">Everyone</button><button data-f="user" data-v="me">priyanshu</button><button data-f="user" data-v="root">root</button></div><button class="chip" data-f="nonos" data-bool>Only non-OS</button><button class="chip" data-f="flag" data-bool>${ico("alert")}Flagged</button><div class="grow"></div><label class="sinput">${I("search")}<input data-q placeholder="Search processes"></label></div>`;
      stage.innerHTML = `<section class="card" id="trc" style="padding:22px 0 14px"><div class="card-head" style="padding:0 24px"><div><h3>Process tree</h3><div class="sub">Rooted at launchd. Left edge: <span style="color:var(--sev-critical)">Critical</span>, <span style="color:var(--sev-medium)">Medium</span> from analyzers. Bar: memory in use, scale to ${rssMax} MB.</div></div>${B.tools("t")}</div><div class="tr-head"><span>Process, ID and what it was asked to do</span><span>User</span><span>Started</span><span>Memory</span></div><div id="trb"></div></section>`;
      const draw = () => { const roots = nodes.filter((n) => !by[n.p] && show(n)); document.getElementById("trb").innerHTML = roots.map((r) => row(r, [], true, 0)).join("") || '<div class="empty">No processes match.</div>'; };
      const depthOpen = (d) => { const walk = (n, k) => { if (n.kids.length) { k < d ? open.add(n.id) : open.delete(n.id); n.kids.forEach((c) => walk(c, k + 1)); } }; nodes.filter((n) => !by[n.p]).forEach((r) => walk(r, 0)); draw(); };
      let lvl = 5; B.wireTools(document.getElementById("trc"), { in: () => depthOpen(++lvl), out: () => depthOpen(lvl = Math.max(1, lvl - 1)), reset: () => { lvl = 5; [...open].forEach((i) => open.delete(i)); [1, 28749, 61010, 61015, 61016, 61022].forEach((i) => open.add(i)); st.grp = false; draw(); } });
      stage.addEventListener("click", (e) => {
        const t = e.target.closest("[data-tw]"); if (t) { const id = +t.dataset.tw; open.has(id) ? open.delete(id) : open.add(id); draw(); e.stopPropagation(); return; }
        if (e.target.closest("[data-grp]")) { st.grp = true; draw(); return; }
        const o = e.target.closest("[data-open]"); if (o) detail(+o.dataset.open, o);
      });
      B.filters(bar, st, draw); draw();
      if (window.VARIANT === "drawer") detail(61087, stage.querySelector('[data-open="61087"]'), true);
    }
  });
  function detail(id, a, inst) {
    const n = by[id], chain = []; for (let x = n; x; x = by[x.p]) chain.unshift(x);
    B.sheet(`${B.head(esc(n.name), `Process ${n.id}, started ${n.start} UTC · ${esc(n.user)}`, n.fl.map((f) => (f === "Known-bad image" ? `<span class="sev critical ioc">${ico("target")}Known-bad image running</span>` : `<span class="pill warn">${f}</span>`)).join(""))}<div class="sheet-body"><h4>What started it</h4><ol class="steps">${chain.map((c, k) => `<li style="color:${k === chain.length - 1 ? (n.sev ? "var(--sev-critical)" : "var(--tint)") : "var(--label-3)"}"><span class="node"></span><div style="color:var(--label-1)"><b class="t-body w6">${esc(c.name)}</b> <span class="t-subhead c-3 num">${c.id}</span><div class="t-subhead c-2">${esc(c.user)}${c.cmd && k === chain.length - 1 ? ", " + esc(c.cmd) : ""}</div></div></li>`).join("")}</ol>
      <h4>Command line</h4><div class="raw">${esc(n.cmd || n.name)}</div>${n.sev ? `<h4>Network connections owned by this process</h4><div class="inset"><dl class="dl"><dt>Remote</dt><dd class="mono">203.0.113.50:4444</dd><dt>State</dt><dd>Established</dd><dt>Since</dt><dd>5 Nov, 10:44 UTC</dd><dt>Known-bad list</dt><dd>Matched</dd></dl></div><h4>Why this is flagged</h4><div class="t-subhead c-2">An executable hidden in /private/tmp matched a known-bad hash and has a live connection to a listed address.</div>` : ""}<h4>Memory</h4><div class="t-subhead c-2">${n.rss} MB resident</div></div><div class="sheet-foot"><button class="btn primary" style="flex:1">Open in Live connections${I("chevron")}</button></div>`, a, { instant: inst || !!window.VARIANT });
  }
  window.__ready = true;
})();
