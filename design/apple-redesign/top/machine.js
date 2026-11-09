/* Machine summary: the examiner's briefing. Conclusions first, machine facts and next steps in the rail. */
(function () {
  const I = FS.icon, { sev, esc } = D;
  const sheetOpen = window.VARIANT === "fde";
  const neutral = (t) => `<span class="chip" style="height:22px;font-size:11.5px">${t}</span>`;
  const tone = { critical: ["var(--sev-critical)", "var(--sev-critical-fill)"], high: ["var(--sev-high)", "var(--sev-high-fill)"], medium: ["var(--sev-medium)", "var(--sev-medium-fill)"] };
  const line = (tag, text, link) => `<div style="padding:16px 0;border-top:1px solid var(--hairline)"><div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px">${tag}${link ? `<a class="link t-footnote" href="#">${link}</a>` : ""}</div><div class="t-body" style="max-width:68ch">${text}</div></div>`;
  const sec = (tier, icon, title, verdict, lines) => `<section class="card" style="padding:28px 28px 12px"><div style="display:flex;align-items:center;gap:14px;margin-bottom:16px"><div style="width:40px;height:40px;border-radius:12px;display:grid;place-items:center;color:${tone[tier][0]};background:${tone[tier][1]}">${I(icon).replace("<svg", '<svg style="width:22px;height:22px"')}</div><div><h3 class="t-title3" style="margin:0">${title}</h3><div class="t-subhead c-3">${verdict}</div></div></div>${lines}</section>`;

  const left = [
    sec("critical", "lock", "Encryption", "Disk encryption is on and unlocked", [
      line(sev("critical", "fde"), "Full-disk encryption is active on <b class='w6'>C:</b> (BitLocker, XTS-AES 128) and the volume is unlocked right now. Acquire memory before powering off; afterwards the disk is unreadable without the recovery key.", "View evidence"),
      line(sev("high"), "2 encrypted containers were found. 1 is confirmed by VeraCrypt's own history; the other is a guess from file contents. Neither can be read without its key.", "Encrypted containers"),
      line(neutral("State"), "BitLocker is off for <b class='w6'>D:</b>, an external 931 GB drive.", "Hardware and volumes")].join("")),
    sec("critical", "target", "Live threats", "Two indicators are active at this moment", [
      line(sev("critical", "ioc"), "A known-bad program is running: <span class='mono'>C:\\Users\\Priyanshu\\AppData\\Local\\Temp\\syshelper.exe</span>, started 21 Oct 12:31 UTC.", "Live connections"),
      line(sev("critical", "ioc"), "A live connection to a known-bad address: <span class='mono'>203.0.113.50:443</span>, opened by svchost-update.exe.", "Live connections"),
      line(sev("high"), "2 files match the known-bad hash list. No YARA rules matched.", "Scanner matches")].join("")),
    sec("high", "link", "What the person did", "23 findings link artifacts into acts", [
      line(sev("high"), "Programs named like Windows components were set to start automatically on 31 Aug and 8 Sep, then used. 2 of 9 findings in this group are High.", "Open in Correlation"),
      line(sev("high"), "On 19 Oct, between 21:08 and 21:10 UTC, two event logs were cleared and an administrator account, p2-admin, was created. A file on the flagged list arrived and was opened.", "Open in Story")].join("")),
    sec("medium", "shield", "Security posture", "Protection was weakened on 19 Oct", [
      line(sev("medium"), "Microsoft Defender real-time protection was turned off at 21:07 UTC on 19 Oct, one minute before the logs were cleared. The firewall is on for private networks and off for public ones.", "Event logs"),
      line(neutral("Accounts"), "4 local accounts. 1 was created within the scan period: <b class='w6'>p2-admin</b>.", "Sign-ins and accounts")].join("")),
    sec("medium", "cloud", "Data movement and money", "Ways data and value can leave", [
      line(sev("medium"), "qBittorrent, a peer-to-peer client, is installed and was run 14 times. A OneDrive folder holds 1,204 files.", "Installed software"),
      line(sev("medium"), "The Exodus crypto wallet is installed, and 1 address in user files is on the watchlist.", "Documents and downloads")].join(""))
  ].join("");

  const step = (n, t, d) => `<li style="display:flex;gap:12px;padding:12px 0;border-top:1px solid var(--hairline)"><span class="num t-subhead c-3" style="width:16px;flex:none;padding-top:1px">${n}</span><div><div class="t-subhead w6">${t}</div><div class="t-footnote c-3" style="margin-top:2px;line-height:17px">${d}</div></div></li>`;
  const right = `
    <div class="card" style="padding:24px"><div class="card-head" style="margin-bottom:14px"><h3>This machine</h3></div>
      <dl class="dl" style="row-gap:11px"><dt>Name</dt><dd>DESKTOP-69AG4NE</dd><dt>System</dt><dd>Windows 11 Pro, 22631</dd><dt>Installed</dt><dd>3 Mar 2025</dd><dt>Last started</dt><dd>21 Oct, 08:12 UTC</dd><dt>Time zone</dt><dd>UTC+5:30</dd><dt>Accounts</dt><dd>4 local</dd><dt>Volumes</dt><dd>C: 476 GB, D: 931 GB</dd><dt>Scan</dt><dd>Elevated, 6 min 42 s</dd></dl></div>
    <div class="card" style="padding:24px 24px 12px"><div class="card-head" style="margin-bottom:6px"><div><h3>Suggested order of work</h3><p class="sub">Because the disk is unlocked and a connection is live</p></div></div>
      <ol style="list-style:none;margin:0;padding:0">${step(1, "Capture memory", "Before shutdown. It may hold the BitLocker key.")}${step(2, "Cut the network link", "Stops the live connection without powering off.")}${step(3, "Image C: while unlocked", "Or collect the recovery key from the account.")}${step(4, "Seize D: and the container", "VeraCrypt volume needs its key or passphrase.")}</ol></div>
    <div class="card" style="padding:24px 24px 14px"><div class="card-head" style="margin-bottom:6px"><div><h3>Not examined</h3><p class="sub">Absence here is not evidence of absence</p></div></div>
      ${[["Memory (RAM)", "Not captured on this scan"], ["Volume shadow copies", "None found on C:"], ["Deleted-file recovery", "Lab mode only"], ["Phones and tablets", "None connected"]].map((x) => `<div style="padding:11px 0;border-top:1px solid var(--hairline);display:flex;justify-content:space-between;gap:12px" class="t-subhead"><span>${x[0]}</span><span class="c-3">${x[1]}</span></div>`).join("")}</div>`;

  const sheet = `<aside class="sheet" aria-label="Encryption evidence"><div class="sheet-head"><div style="flex:1"><div style="margin-bottom:12px">${sev("critical", "fde")}</div><div class="t-title3">Full-disk encryption is active on C:</div><div class="t-subhead c-3" style="margin-top:6px">Read from the BitLocker volume status at 21 Oct 2026, 12:46 UTC</div></div><button class="btn round" aria-label="Close">${I("x")}</button></div>
    <div class="sheet-body"><h4>What we read</h4><div class="inset" style="padding:6px 16px">${[["Provider", "BitLocker Drive Encryption"], ["Method", "XTS-AES 128"], ["Volume", "C: (476 GB), fully encrypted"], ["Lock state", "Unlocked"], ["Protection", "On"], ["Key protectors", "TPM, recovery password"]].map((r, i, all) => `<div class="t-subhead" style="display:flex;justify-content:space-between;padding:11px 0;${i < all.length - 1 ? "border-bottom:1px solid var(--hairline)" : ""}"><span class="c-3">${r[0]}</span><span>${r[1]}</span></div>`).join("")}</div>
    <h4>What this means for the seizure</h4><div class="t-body c-2">While the volume is unlocked the data can be read. After shutdown it can only be opened with the recovery password or the TPM on this exact machine. The recovery key is often stored in the user's Microsoft account.</div>
    <h4>Related</h4><div class="rows" style="margin:0 -8px"><a class="row" href="#"><div class="grow"><div class="title">BitLocker recovery key found in a file</div><div class="meta">None found in user folders</div></div>${I("chevron", "chev")}</a><a class="row" href="#"><div class="grow"><div class="title">2 encrypted containers</div><div class="meta">VeraCrypt, 1 confirmed</div></div>${I("chevron", "chev")}</a></div></div>
    <div class="sheet-foot"><button class="btn primary" style="flex:1">Open Encrypted containers</button><button class="btn" style="flex:1">Copy for notes</button></div></aside>`;

  document.querySelector(".page").innerHTML = `
  <div class="page-head"><div><h1>Machine summary</h1><p>What we concluded about DESKTOP-69AG4NE, in plain language, most urgent first.</p></div><div style="display:flex;gap:8px"><span class="chip">${I("check")}All 11 modules ran</span><button class="btn">${I("download")}Print briefing</button></div></div>
  <div style="display:grid;grid-template-columns:minmax(0,1fr) 376px;gap:24px;align-items:start"><div style="display:flex;flex-direction:column;gap:20px">${left}</div><div style="display:flex;flex-direction:column;gap:20px;position:sticky;top:84px">${right}</div></div>`;
  FS.mount({ page: "machine" });
  if (sheetOpen) { document.body.classList.add("has-sheet"); document.body.insertAdjacentHTML("beforeend", sheet); }
  window.__ready = true;
})();
