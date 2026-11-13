/* Machine summary: device facts only. Identity, volumes, accounts, posture, risk software, coverage. */
(function () {
  const I = FS.icon, { sev, F } = D, V = window.VARIANT || "";
  const kv = (k, v, sub) => `<div class="kv"><span class="k">${k}</span><span class="v">${v}${sub ? `<small>${sub}</small>` : ""}</span></div>`;
  const kvb = (attrs, k, v, sub) => `<button class="kv" ${attrs}><span class="k">${k}</span><span class="v rowpill">${v}${I("chevron", "chev").replace("<svg", '<svg style="width:14px;height:14px;color:var(--label-4)"')}${sub ? "" : ""}</span></button>`;
  const defoff = F.find((f) => f.rule === "DEFOFF");
  const sect = (id, title, lead, body) => `<section class="sect" id="${id}" aria-labelledby="h-${id}"><div><h2 id="h-${id}">${title}</h2><p class="lead">${lead}</p></div><div>${body}</div></section>`;
  const sw = [["Tor Browser", "Anonymity browser", "Installed 19 Oct 21:09 UTC", "C:\\Users\\Priyanshu\\Desktop\\Tor Browser", "Run 3 times"], ["VeraCrypt", "Encrypted containers", "Installed 14 Jul 2026", "C:\\Program Files\\VeraCrypt", "Run 19 Oct 21:10 UTC"], ["qBittorrent", "Peer-to-peer client", "Installed 2 Sep 2026", "C:\\Program Files\\qBittorrent", "Run 14 times"], ["Exodus", "Crypto wallet", "Installed 11 Sep 2026", "C:\\Users\\Priyanshu\\AppData\\Local\\exodus", "1 watchlist address in user files"]];
  const body = [
    sect("identity", "Identity", "Who this machine says it is.", [kv("Name", "DESKTOP-69AG4NE"), kv("System", "Windows 11 Pro, build 22631"), kv("Installed", "3 Mar 2025"), kv("Last started", "21 Oct 2026, 08:12 UTC", "13:42 local"), kv("Time zone", "India Standard Time (UTC+5:30)"), kv("Host clock", "4 min 12 s ahead of the reference clock", "Times read from this machine's logs are shown as recorded, not corrected.")].join("")),
    sect("volumes", "Volumes and encryption", "What is encrypted, and whether it is open.", [kvb('data-fde="1"', `<span class="c-1"><b class="w6">C:</b> 476 GB, system disk</span>`, `${sev("critical", "fde")}<span class="c-2">BitLocker on, unlocked</span>`), kv("<b class='w6'>D:</b> 931 GB, external drive", "Not encrypted"), kv("Encrypted containers", "2 files found", "1 confirmed by VeraCrypt's own history, 1 guessed from file contents")].join("")),
    sect("accounts", "Accounts", "Who can sign in.", [kv("<b class='w6'>Priyanshu</b>", "Administrator", "Last signed in 21 Oct 08:14 UTC"), kv("<b class='w6'>p2-admin</b>", "Administrator", "Created 19 Oct 21:08 UTC, inside the scan period. Signed in remotely 21 Oct 12:27."), kv("Guest", "Disabled"), kv("DefaultAccount", "Disabled")].join("")),
    sect("posture", "Security posture", "What protects the machine, and what was switched off.", [kvb(`data-f="${defoff.i}"`, "Microsoft Defender real-time protection", `${sev("medium")}<span class="c-2">Off since 19 Oct 21:07 UTC</span>`), kv("Firewall", "On for private networks, off for public"), kv("Secure Boot", "On"), kv("TPM", "2.0, present"), kv("Windows Update", "Last update 41 days before the scan")].join("")),
    sect("software", "Installed risk software", "Legal programs that can hide or move data. They matter for what they can do, not because they are wrong to own.", sw.map((s) => `<div class="kv" data-tip="${s[3]}"><span class="k"><b class="w6" style="color:var(--label-1)">${s[0]}</b><small class="c-3" style="display:block">${s[1]}</small></span><span class="v">${s[4]}<small>${s[2]}</small></span></div>`).join("")),
    sect("coverage", "Coverage", "What was looked at, and what was not.", `<h3 class="sub-h" style="margin-top:0">Checked, nothing found</h3>${kv("Volume shadow copies", "None on C:")}${kv("YARA rules", "No matches in user folders")}${kv("Known-bad hash list", "2 matches, see Correlation")}<h3 class="sub-h">Not examined</h3>${kv("Memory (RAM)", "Not captured on this scan")}${kv("Deleted-file recovery", "Lab mode only")}${kv("Phones and tablets", "None connected")}<p class="t-footnote c-3" style="margin:12px 0 0">Not examined is not the same as clean. These are gaps in what this scan could see.</p>`)
  ].join("");
  const toc = [["identity", "Identity"], ["volumes", "Volumes and encryption"], ["accounts", "Accounts"], ["posture", "Security posture"], ["software", "Installed risk software"], ["coverage", "Coverage"]];
  document.querySelector(".page").innerHTML = `<div class="page-head"><div><h1>Machine summary</h1><p>The device itself: what it is, what is encrypted, who can sign in, and what was not looked at. What the person did is in Correlation and Story.</p></div></div>
  <div class="layout2"><div>${body}</div><nav class="toc" aria-label="On this page"><h2>On this page</h2>${toc.map((t, i) => `<a href="#${t[0]}" ${i === 0 ? 'aria-current="true"' : ""}>${t[1]}</a>`).join("")}</nav></div>`;
  FS.mount({ page: "machine" });
  Find.wire(document.querySelector(".page"));
  document.querySelector(".page").addEventListener("click", (e) => { if (e.target.closest("[data-fde]")) Find.fde(); });
  FS.tip.bind(document.querySelector(".page"), "[data-tip]", (t) => `<div class="t-footnote c-3">Path</div><div class="mono t-subhead">${t.dataset.tip}</div>`);
  const links = [...document.querySelectorAll(".toc a")];
  const io = new IntersectionObserver((es) => es.forEach((en) => { if (en.isIntersecting) links.forEach((a) => a.setAttribute("aria-current", String(a.getAttribute("href") === "#" + en.target.id))); }), { rootMargin: "-20% 0px -70% 0px" });
  document.querySelectorAll(".sect").forEach((s) => io.observe(s));
  links.forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); document.querySelector(a.getAttribute("href")).scrollIntoView({ behavior: "smooth", block: "start" }); }));
  if (V === "fde") Find.fde(true);
  window.__ready = true;
})();
