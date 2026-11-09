/* Shared mock case data (shapes taken from reports/insight-mockups/data and a real Windows triage). */
window.D = (function () {
  const GROUPS = { Execution: "Programs and persistence", Internet: "Internet and downloads", Accounts: "Accounts and sign-ins", Hiding: "Hiding and cleanup", Matches: "Flagged-file matches" };
  const LANES = ["Arrived", "Opened", "Ran", "Persisted", "Connected", "Hid", "Account"];
  // [id, sev, group, lane, iso time, title, subject, account, stepsDone, stepsTotal, sources]
  const F = [
    ["COR-CHAIN-01", "high", "Execution", "Ran", "2026-08-31T22:10:44", "svchost-update.exe was set to start automatically, then ran", "C:\\Users\\Priyanshu\\AppData\\Roaming\\svchost-update.exe", "Priyanshu", 13, 13, 4],
    ["COR-CHAIN-01", "high", "Internet", "Ran", "2026-08-31T22:12:30", "SQLITE3.EXE ran, arrived, started automatically, then was hidden", "C:\\Users\\Priyanshu\\Downloads\\sqlite3.exe", "Priyanshu", 18, 18, 5],
    ["COR-CHAIN-01", "high", "Execution", "Ran", "2026-09-08T04:27:32", "svchost-helper.exe ran, then was set to start automatically", "C:\\ProgramData\\svchost-helper.exe", "SYSTEM", 8, 8, 3],
    ["COR-SVCUSER-01", "medium", "Execution", "Persisted", "2026-08-31T22:10:44", "A new service runs from a user folder: SeedOutsideSvc", "C:\\Users\\Priyanshu\\AppData\\Local\\Temp\\seedsvc.exe", "not recorded", 2, 2, 2],
    ["COR-COVER-01", "medium", "Hiding", "Hid", "2026-10-19T21:08:14", "The Security event log was cleared", "Security.evtx, event 1102", "Priyanshu", 3, 3, 2],
    ["COR-COVER-01", "medium", "Hiding", "Hid", "2026-10-19T21:08:14", "The Application event log was cleared", "Application.evtx, event 104", "Priyanshu", 3, 3, 2],
    ["COR-ACCTABUSE-01", "high", "Accounts", "Account", "2026-10-19T21:08:17", "A new account, p2-admin, was created and made an administrator", "p2-admin, created by Priyanshu", "Priyanshu", 4, 4, 2],
    ["COR-DROPPER-01", "medium", "Execution", "Arrived", "2026-10-19T21:09:58", "A possible malware dropper arrived: p2-invoice-viewer.exe", "C:\\Users\\Priyanshu\\Downloads\\p2-invoice-viewer.exe", "Priyanshu", 5, 5, 3],
    ["COR-ANON-01", "medium", "Internet", "Hid", "2026-10-19T21:10:00", "Tor Browser was installed and its relay program ran", "C:\\Users\\Priyanshu\\Desktop\\Tor Browser\\...\\tor.exe", "Priyanshu", 4, 4, 3],
    ["COR-DLDEL-01", "medium", "Hiding", "Hid", "2026-10-19T21:10:01", "A downloaded program was deleted soon after: p2-oneshot-setup.exe", "C:\\Users\\Priyanshu\\Downloads\\p2-oneshot-setup.exe", "Priyanshu", 4, 4, 3],
    ["COR-FLAGIN-01", "high", "Matches", "Arrived", "2026-10-19T21:10:02", "A flagged file arrived from the internet: p2-flagged-tool.exe", "C:\\Users\\Priyanshu\\Downloads\\p2-flagged-tool.exe", "Priyanshu", 2, 2, 2],
    ["COR-FLAGOPEN-01", "high", "Matches", "Opened", "2026-10-19T21:10:02", "A flagged file was opened: p2-flagged-tool.exe", "C:\\Users\\Priyanshu\\Downloads\\p2-flagged-tool.exe", "Priyanshu", 3, 3, 3],
    ["COR-FLAGOPEN-01", "medium", "Matches", "Opened", "2026-10-19T21:10:03", "A flagged document was opened: p2-flagged-notes.txt", "C:\\Users\\Priyanshu\\Documents\\p2-flagged-notes.txt", "Priyanshu", 2, 2, 2],
    ["COR-SVCUSER-01", "medium", "Execution", "Persisted", "2026-10-19T21:10:04", "A new service runs from a user folder: Seed User Service", "C:\\Users\\Priyanshu\\AppData\\Local\\Seed\\svc.exe", "not recorded", 3, 3, 2],
    ["COR-ENCHIDE-01", "medium", "Hiding", "Hid", "2026-10-19T21:10:31", "VeraCrypt was run, a way to keep data hidden", "C:\\Program Files\\VeraCrypt\\VeraCrypt.exe", "Priyanshu", 3, 3, 3],
    ["COR-SIGNALS-01", "medium", "Execution", "Ran", "2026-10-19T21:10:34", "Several warning signs on updsvc.exe", "C:\\Users\\Public\\updsvc.exe", "Priyanshu", 6, 6, 4],
    ["COR-TASKUSER-01", "medium", "Execution", "Persisted", "2026-10-19T21:10:37", "A scheduled task runs a program from a user folder", "C:\\Users\\Priyanshu\\AppData\\Roaming\\SeedTask\\sync.exe", "Priyanshu", 2, 2, 2],
    ["COR-SIGNALS-01", "medium", "Execution", "Ran", "2026-10-19T21:10:39", "Several warning signs on syshelper.exe", "C:\\Users\\Priyanshu\\AppData\\Local\\Temp\\syshelper.exe", "Priyanshu", 6, 6, 4],
    ["COR-DLRUN-01", "medium", "Internet", "Ran", "2026-10-19T21:10:42", "A script downloaded a program and ran it: fetched.exe", "C:\\Users\\Priyanshu\\AppData\\Local\\Temp\\fetched.exe", "Priyanshu", 3, 3, 3],
    ["COR-PWGUESS-01", "medium", "Accounts", "Account", "2026-10-19T21:13:17", "Six failed sign-ins for p2-admin, then a success", "p2-admin, from ::1", "p2-admin", 2, 2, 1],
    ["COR-SIGNALS-01", "medium", "Execution", "Ran", "2026-10-19T21:59:04", "Several warning signs on fetched.exe", "C:\\Users\\Priyanshu\\AppData\\Local\\Temp\\fetched.exe", "Priyanshu", 3, 3, 3],
    ["COR-REMOTERUN-01", "medium", "Accounts", "Connected", "2026-10-21T12:27:16", "A remote session ran new programs as p2-admin", "DESKTOP-69AG4NE\\p2-admin", "p2-admin", 3, 3, 2],
    ["COR-C2ORIGIN-01", "high", "Internet", "Connected", "2026-10-21T12:44:09", "A live connection to a flagged address, with its origin", "203.0.113.50:443 from svchost-update.exe", "not recorded", 3, 3, 2]
  ].map((r, i) => ({ i, rule: r[0], sev: r[1], group: r[2], lane: r[3], t: r[4], title: r[5], subject: r[6], acct: r[7], done: r[8], total: r[9], src: r[10] }));
  const MONTHS = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];
  const when = (iso) => { const d = iso.split("T"); const [y, m, dd] = d[0].split("-"); return `${+dd} ${MONTHS[+m - 1]} ${y}, ${d[1].slice(0, 8)}`; };
  const day = (iso) => { const [, m, dd] = iso.slice(0, 10).split("-"); return `${+dd} ${MONTHS[+m - 1]}`; };
  const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;");
  const sevName = { low: "Low", medium: "Medium", high: "High", critical: "Critical" };
  const sev = (s, kind) => kind === "fde" ? `<span class="sev critical fde">${FS.icon("lock")}Critical, encryption</span>` : kind === "ioc" ? `<span class="sev critical ioc">${FS.icon("target")}Critical, live indicator</span>` : `<span class="sev ${s}">${sevName[s]}</span>`;
  return { GROUPS, LANES, F, when, day, esc, sev, sevName };
})();
