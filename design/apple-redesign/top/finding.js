/* Shared finding row and drawer for Dashboard, Correlation and Story. */
window.Find = (function () {
  const I = FS.icon, { esc, sev } = D;
  const byRule = (rule, pick) => D.F.find((f) => f.rule === rule && (!pick || pick(f)));
  const S = (t, label, detail, src, acct, signal) => ({ t, label, detail, src, acct, signal });
  const STEPS = {
    ACCTABUSE: [S("2026-10-19T21:08:17", "Account created", "p2-admin, created by Priyanshu", "Security.evtx #48211, event 4720", "Priyanshu"), S("2026-10-19T21:08:19", "Added to Administrators", "Group: Administrators", "Security.evtx #48214, event 4732", "Priyanshu", "Added to a privileged group"), S("2026-10-19T21:09:03", "Signed in", "Network logon (type 3), from ::1", "Security.evtx #48377, event 4624", "p2-admin")],
    PWGUESS: [S("2026-10-19T21:13:11", "Six failed sign-ins", "21:13:11 to 21:13:16, from ::1", "Security.evtx #48512 to #48517, event 4625", "p2-admin"), S("2026-10-19T21:13:17", "Signed in", "Network logon (type 3), from ::1", "Security.evtx #48518, event 4624", "p2-admin")],
    C2ORIGIN: [S("2026-10-21T12:44:09", "Connection open", "203.0.113.50:443, ESTABLISHED", "Live socket table, PID 4412", "not recorded"), S("2026-08-31T22:10:44", "Owner program set to start at boot", "svchost-update.exe, Run key", "NTUSER.DAT, Run key, written 31 Aug 22:10:44", "Priyanshu"), S("2026-10-21T12:44:09", "Address on the known-bad list", "Matched by address, list entry 87", "sidecar/ioc-addresses.txt line 87", "not recorded", "Live indicator")],
    IOCPROC: [S("2026-10-19T21:10:39", "First run", "SYSHELPER.EXE, run count 1", "Prefetch SYSHELPER.EXE-3A4F1C2B.pf", "Priyanshu"), S("2026-10-21T12:31:08", "Process started", "Still running, PID 5120", "Process list, PID 5120", "Priyanshu"), S("2026-10-21T12:46:02", "Image hash on the known-bad list", "SHA-256 matches list entry 14", "sidecar/hashsets/known-bad.txt line 14", "not recorded", "Live indicator")],
    COVER: [S("2026-10-19T21:08:12", "wevtutil ran", "Command line: wevtutil cl", "Prefetch WEVTUTIL.EXE-7E1B9D40.pf", "Priyanshu"), S("2026-10-19T21:08:14", "Security log cleared", "Event 1102", "Security.evtx #1, event 1102", "Priyanshu"), S("2026-10-19T21:08:14", "Application log cleared", "Event 104", "Application.evtx #1, event 104", "Priyanshu")],
    DEFOFF: [S("2026-10-19T21:07:42", "Real-time protection disabled", "Event 5001", "Windows Defender Operational.evtx #9120, event 5001", "Priyanshu", "Protection turned off"), S("2026-10-19T21:07:42", "Setting written", "DisableRealtimeMonitoring = 1", "SOFTWARE hive, Defender key, written 21:07:42", "Priyanshu")]
  };
  const steps = (f) => STEPS[f.rule] || f.chain.map((c, k) => S(new Date(f.ms + k * 1500).toISOString().slice(0, 19), c, k === 0 ? f.subject : "Same item", `${c}, record #${(f.i + 3) * 411 + k * 7}`, f.acct));
  const OTHER = ["Planned administration or a management tool can look the same. Compare with the owner's account of events.", "Software updates sometimes write the same artifacts."];

  function row(f, o = {}) {
    const t = o.story ? `${D.hm(f.ms)} UTC<small>${D.local(f.t, true)}</small>` : `${D.hm(f.ms)}<small>${D.dm(f.ms)} UTC</small>`;
    return `<button class="frow ${o.story ? "story" : ""} ${o.sel ? "selected" : ""}" data-f="${f.i}" aria-label="${esc(f.title)}, ${D.sevText(f)}. Open details.">
      <span class="ftime">${t}</span>${D.glyph(f)}
      <span><span class="ftitle">${esc(f.title)}</span><span class="fchain"><b>${f.chain.join(" → ")}</b> &nbsp;${f.join} &nbsp;·&nbsp; ${f.steps} steps, ${f.src} source${f.src > 1 ? "s" : ""}</span></span>
      <span class="fact">${esc(f.acct)}</span>${I("chevron", "chev")}</button>`;
  }
  function drawer(f) {
    const st = steps(f);
    return `<div class="sheet-head"><div style="flex:1"><div class="sheet-meta">${sev(f.sev, f.ioc ? "ioc" : "")}<span class="t-footnote c-3">${f.steps} steps, ${f.src} source${f.src > 1 ? "s" : ""}</span></div><h2 class="t-title3 sheet-title">${esc(f.title)}</h2><div class="t-subhead c-3 sheet-sub num">${D.dm(f.ms)} ${D.hms(f.ms)} UTC, ${D.local(f.t, true)}. Account: ${esc(f.acct)}</div></div><button class="btn round" data-close aria-label="Close details">${I("x")}</button></div>
    <div class="sheet-body"><h3 class="sheet-h">Why this matters</h3><p class="t-body c-2 sheet-p">${esc(f.why)}</p>
    <h3 class="sheet-h">How the artifacts connect</h3><div class="inset t-subhead"><b>${f.chain.join(" → ")}</b><div class="c-3">${f.join}</div></div>
    <h3 class="sheet-h">What happened, in order</h3><ol class="steps">${st.map((s) => `<li class="${s.signal ? "sig" : ""}"><span class="node"></span><div><div class="step-top"><b class="t-body w6">${esc(s.label)}</b><span class="t-subhead c-3 num">${D.hms(Date.parse(s.t + "Z"))}</span></div><div class="t-subhead c-2">${esc(s.detail)}</div><div class="step-src t-footnote"><a class="link" href="#">${esc(s.src)}</a><span class="c-3">Account: ${esc(s.acct)}</span>${s.signal ? `<span class="chip chip-sm">${esc(s.signal)}</span>` : ""}</div></div></li>`).join("")}</ol>
    <h3 class="sheet-h">Other explanations to rule out</h3><div class="inset t-subhead c-2">${OTHER.map((o) => `<div class="inset-row">${o}</div>`).join("")}</div></div>
    <div class="sheet-foot"><a class="btn primary grow" href="story.html#f=${f.i}">Show in Story${I("chevron")}</a><a class="btn grow" href="${D.artHref(f.page)}">Open ${esc(f.page)}</a></div>`;
  }
  const open = (f, instant) => FS.sheet.open({ label: f.title, html: drawer(f), instant });
  /* delegated: any [data-f] click opens its drawer */
  function wire(root) { root.addEventListener("click", (e) => { const b = e.target.closest("[data-f]"); if (b) open(D.F[+b.dataset.f]); }); }
  /* the one non-finding critical: full-disk encryption state of C: */
  function fde(instant) {
    const rows = [["Provider", "BitLocker Drive Encryption"], ["Method", "XTS-AES 128"], ["Volume", "C: (476 GB), fully encrypted"], ["Lock state", "Unlocked"], ["Protection", "On"], ["Key protectors", "TPM, recovery password"]];
    return FS.sheet.open({ label: "Full-disk encryption on C:", instant, html: `<div class="sheet-head"><div style="flex:1"><div class="sheet-meta">${sev("critical", "fde")}</div><h2 class="t-title3 sheet-title">Full-disk encryption is active on C:</h2><div class="t-subhead c-3 sheet-sub">Read from the BitLocker volume status at 21 Oct 2026, 12:46 UTC</div></div><button class="btn round" data-close aria-label="Close details">${I("x")}</button></div>
    <div class="sheet-body"><h3 class="sheet-h">What we read</h3><div class="inset t-subhead">${rows.map((r) => `<div class="inset-row" style="display:flex;justify-content:space-between"><span class="c-3">${r[0]}</span><span>${r[1]}</span></div>`).join("")}</div>
    <h3 class="sheet-h">What this means for the seizure</h3><p class="t-body c-2 sheet-p">While the volume is unlocked the data can be read. After shutdown it can only be opened with the recovery password, or by the TPM on this exact machine. The recovery key is often stored in the user's Microsoft account.</p>
    <h3 class="sheet-h">Related</h3><div class="inset t-subhead"><div class="inset-row">BitLocker recovery key found in a file: none in user folders</div><div class="inset-row">2 encrypted containers, VeraCrypt, 1 confirmed</div></div></div>
    <div class="sheet-foot"><a class="btn primary grow" href="#">Open Hardware and volumes</a><button class="btn grow" data-close>Close</button></div>` });
  }
  return { row, drawer, open, wire, steps, fde };
})();
