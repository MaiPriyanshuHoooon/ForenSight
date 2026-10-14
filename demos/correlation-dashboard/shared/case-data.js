// Fictional case data shared by every design variant. Inline this whole file into your page's first <script>.
window.CASE = (() => {
  const T = s => Date.parse(s);
  const SCAN = T('2026-10-03T10:15:00Z');

  const META = {
    caseNumber: '2026-CF-0042', exhibit: 'DESKTOP-7Q2K', os: 'Windows 11 Pro 23H2', acquired: '03 Oct 2026 10:15 UTC',
    privilege: 'Elevated', tool: 'ForenSight 0.9.7', hostClock: 'GMT Standard Time (UTC+01:00, BST in effect)',
    posture: { verdict: 'High', score: 11, present: ['Tor', 'VeraCrypt', 'BleachBit'] },
    rules: { loaded: 16, leads: 5, noMatch: 9, notEvaluable: 2 },
    tiers: { critical: 0, high: 2, medium: 3, low: 0 },
  };

  // 7 triage groups, named after the artefact (never the intent). Default order is the triage order.
  const GROUPS = [
    { id: 'g1', name: 'Known-File & Keyword Matches', short: 'Matches' },
    { id: 'g2', name: 'Encryption, Hiding & Data Removal', short: 'Hiding & removal' },
    { id: 'g3', name: 'Users & Accounts', short: 'Accounts' },
    { id: 'g4', name: 'Internet, Anonymity & Communications', short: 'Internet & anonymity' },
    { id: 'g5', name: 'Cryptocurrency & Finance', short: 'Crypto & finance' },
    { id: 'g6', name: 'Removable Media & File Transfer', short: 'Removable media' },
    { id: 'g7', name: 'Software Execution & Persistence', short: 'Execution & persistence' },
  ];

  // Leads (correlated findings). groups[0] is the primary group, the rest are secondary tags. short = hull/label name.
  // lines[].join: 'record' = the cited record itself names the lead's item (draw solid / ●);
  //               'value'  = attached only by a shared value — same SHA-1, same folder, image path, volume label (draw dashed / ○).
  const FINDINGS = [
    { id: 'F3', short: 'invoice_0921.exe chain', code: 'COR-DLRUN-01 #1', sev: 'high', groups: ['g7', 'g4'],
      title: 'invoice_0921.exe downloaded, run, set to start at logon, connected to 203.0.113.45',
      score: [['Download', 1], ['Execution', 3], ['Persistence', 3], ['Live network', 4]], types: [4, 4], sources: 5,
      lines: [
        { t: 'Downloaded from cdn-invoice-portal.example (203.0.113.45), 01 Oct 08:57 UTC. Zone.Identifier ZoneId=3 (Internet).', src: 'Browser › Chrome Downloads', join: 'record', el: ['invurl', 'invdl'] },
        { t: "Launched from Downloads by account 'raj', 01 Oct 08:58 UTC.", src: 'Windows Artifacts › UserAssist', join: 'record', el: ['invdl'] },
        { t: 'A copy at AppData\\Roaming\\InvSync\\ has the same SHA-1 (9f2c…7e41).', src: 'Windows Artifacts › Amcache', join: 'value', el: ['invapp'] },
        { t: 'Run key InvoiceSync points to the AppData copy. Key written 01 Oct 08:58 UTC.', src: 'Persistence › Run Keys', join: 'record', el: ['runkey'] },
        { t: 'invoice_0921.exe (pid 6120) ESTABLISHED to 203.0.113.45:443 at acquisition.', src: 'Live IoC › Network Connections', join: 'value', el: ['invpid', 'c2'] },
      ],
      notes: ['<b>Not evaluated:</b> code signature. Binary Integrity runs in Lab mode.'],
      innocent: 'Some business updaters install a Run key and call home on start. Check the publisher and the signature before drawing conclusions.' },
    { id: 'F1', short: 'Tor Browser', code: 'COR-TOR-01 #1', sev: 'high', groups: ['g4', 'g2'],
      title: 'Tor Browser downloaded, tor.exe executed 14×, local proxy listening at acquisition',
      score: [['Download', 1], ['Execution', 3], ['Configuration', 1], ['Live network', 4]], types: [4, 4], sources: 4,
      lines: [
        { t: 'tor-browser-windows-x86_64-portable-13.5.6.exe downloaded from www.torproject.org, 28 Sep 21:40 UTC.', src: 'Browser › Chrome Downloads', join: 'record', el: ['torurl', 'torinst'] },
        { t: 'tor.exe under C:\\Users\\raj\\Desktop\\Tor Browser\\ executed 14×. First run 28 Sep 21:44, last run 02 Oct 22:13 UTC.', src: 'Windows Artifacts › Prefetch', join: 'record', el: ['torexe'] },
        { t: 'Tor data directory last written 02 Oct 22:14 UTC. No bridges configured.', src: 'File Categories › Dark-Web Apps', join: 'value', el: ['tordata'] },
        { t: 'tor.exe (pid 4412) listening on 127.0.0.1:9150 at acquisition.', src: 'Live IoC › Network Connections', join: 'value', el: ['torpid', 'torport'] },
      ],
      notes: ['<b>Not linked:</b> no record ties the installer to tor.exe. Both are listed because rule COR-TOR-01 names a download from torproject.org as corroboration.'],
      innocent: 'Tor is lawful privacy software in most jurisdictions. Using it is not an offence on its own.' },
    { id: 'F2', short: 'VeraCrypt · E:\\backup.hc', code: 'COR-CONT-01 #1', sev: 'medium', groups: ['g2', 'g6'],
      title: 'VeraCrypt used with E:\\backup.hc on removable volume KINGSTON',
      score: [['Execution', 3], ['Container', 2], ['Removable media', 1]], types: [3, 3], sources: 4,
      lines: [
        { t: "VeraCrypt.exe launched by account 'raj' 6×, last 30 Sep 23:05 UTC.", src: 'Windows Artifacts › UserAssist', join: 'record', el: ['vc'] },
        { t: 'VeraCrypt mount history lists E:\\backup.hc. The history records no time.', src: 'Encryption › VeraCrypt History', join: 'record', el: ['hc'] },
        { t: 'Shortcut backup.hc.lnk targets E:\\backup.hc on a removable drive, volume label KINGSTON, 30 Sep 23:07 UTC.', src: 'Windows Artifacts › LNK Files', join: 'record', el: ['hc'] },
        { t: 'USB device Kingston DataTraveler 3.0 (S/N 60A44C3FAE21), volume label KINGSTON, last connected 30 Sep 23:02 UTC.', src: 'OS Metrics › USB Devices', join: 'value', el: ['usb'] },
      ],
      notes: ['<b>Weak join:</b> lines 3 and 4 match on volume label only. The shortcut records no device serial.', '<b>Not found:</b> E:\\backup.hc is not in the scanned scope (C:\\ and volumes attached at acquisition).'],
      innocent: 'Encrypted backups on removable media are common good practice.' },
    { id: 'F4', short: 'svc_backup account', code: 'COR-ACCT-01 #1', sev: 'medium', groups: ['g3'],
      title: 'Account svc_backup created by raj, made administrator, used for 3 remote logons',
      score: [['Account created', 2], ['Privilege', 2], ['Remote logon', 2]], types: [3, 3], sources: 1,
      lines: [
        { t: "Account 'svc_backup' created by account 'raj', 02 Oct 02:14 UTC (event 4720).", src: 'Event Logs › Security', join: 'record', el: ['raj', 'svc'] },
        { t: "'svc_backup' added to Administrators by 'raj', 02 Oct 02:15 UTC (event 4732).", src: 'Event Logs › Security', join: 'record', el: ['svc', 'admins'] },
        { t: "Three Remote Desktop logons as 'svc_backup' from 10.0.0.23, 02:31 to 03:10 UTC (event 4624, type 10).", src: 'Event Logs › Security', join: 'record', el: ['rdp', 'svc'] },
      ],
      notes: ['<b>Single source:</b> all three records come from the Security log.'],
      innocent: 'Administrators create service accounts routinely. Check the organisation’s change records.' },
    { id: 'F5', short: 'Log cleared · BleachBit', code: 'COR-WIPE-01 #1', sev: 'medium', groups: ['g2'],
      title: 'Security log cleared by raj; BleachBit launched by raj 6 minutes earlier',
      score: [['Cleanup tool', 2], ['Log cleared', 3]], types: [2, 2], sources: 2,
      lines: [
        { t: "bleachbit.exe launched by account 'raj' 2×, last 03 Oct 01:52 UTC.", src: 'Windows Artifacts › UserAssist', join: 'record', el: ['bleach'] },
        { t: "Security audit log cleared by account 'raj', 03 Oct 01:58 UTC (event 1102).", src: 'Event Logs › Security', join: 'record', el: ['seclog'] },
      ],
      notes: ['<b>Shown side by side.</b> No record links the two actions. They share the account and the night.'],
      innocent: 'BleachBit is a common disk-cleanup tool. Logs are also cleared during troubleshooting.' },
  ];

  // Entity nodes. type drives icon + shape. rec = source-record fields for the inspector.
  const TYPE_NAME = { account: 'Account', group: 'Group', exe: 'Program', process: 'Process', file: 'File', container: 'Encrypted container', config: 'Configuration',
    endpoint: 'Network endpoint', url: 'Web host', host: 'Remote host', usb: 'USB device', persist: 'Persistence entry', log: 'Event log' };
  const NODES = [
    { id: 'raj', type: 'account', label: 'raj', sub: 'S-1-5-21-3410-…-1001 · local administrator', rec: [['Profile', 'C:\\Users\\raj'], ['Last logon', '03 Oct 08:40 UTC'], ['Logons (30 days)', '41']] },
    { id: 'svc', type: 'account', label: 'svc_backup', sub: 'S-1-5-21-3410-…-1004', rec: [['Created', '02 Oct 02:14 UTC by raj'], ['Groups', 'Administrators, Users'], ['Remote logons', '3']] },
    { id: 'admins', type: 'group', label: 'Administrators', sub: 'Local group S-1-5-32-544', rec: [['Members', 'Administrator, raj, svc_backup']] },
    { id: 'rdp', type: 'host', label: '10.0.0.23', sub: 'Remote workstation (logon source)', rec: [['Logon type', '10 (Remote Desktop)'], ['Logons', '3']] },
    { id: 'seclog', type: 'log', label: 'Security log', sub: 'C:\\Windows\\System32\\winevt\\Logs\\Security.evtx', rec: [['Oldest record after clear', '03 Oct 01:58 UTC'], ['Records', '2,114']] },
    { id: 'bleach', type: 'exe', label: 'bleachbit.exe', sub: 'C:\\Program Files (x86)\\BleachBit\\bleachbit.exe', rec: [['Launches (UserAssist)', '2'], ['Last launch', '03 Oct 01:52 UTC']] },
    { id: 'vc', type: 'exe', label: 'VeraCrypt.exe', sub: 'C:\\Program Files\\VeraCrypt\\VeraCrypt.exe', rec: [['Version', '1.26.7'], ['Launches (UserAssist)', '6'], ['Last launch', '30 Sep 23:05 UTC']] },
    { id: 'hc', type: 'container', label: 'E:\\backup.hc', sub: 'Encrypted container on removable volume', rec: [['Status', 'Not found in scanned scope'], ['Volume label', 'KINGSTON'], ['Drive type', 'Removable']] },
    { id: 'usb', type: 'usb', label: 'Kingston DT 3.0', sub: 'USB mass storage', rec: [['Serial', '60A44C3FAE21'], ['VID / PID', '0951 / 1666'], ['First connected', '14 Jul 2026 18:20 UTC'], ['Last connected', '30 Sep 23:02 UTC']] },
    { id: 'torurl', type: 'url', label: 'www.torproject.org', sub: 'Download source host', rec: [['Downloads from host', '1']] },
    { id: 'torinst', type: 'file', label: 'tor-browser-…-13.5.6.exe', sub: 'C:\\Users\\raj\\Downloads\\tor-browser-windows-x86_64-portable-13.5.6.exe', rec: [['Size', '105.4 MB'], ['Present on disk', 'Yes']] },
    { id: 'torexe', type: 'exe', label: 'tor.exe', sub: 'C:\\Users\\raj\\Desktop\\Tor Browser\\Browser\\TorBrowser\\Tor\\tor.exe', rec: [['Prefetch', 'TOR.EXE-6A1F3B22.pf'], ['Run count', '14'], ['First run', '28 Sep 21:44 UTC'], ['Last run', '02 Oct 22:13 UTC']] },
    { id: 'tordata', type: 'config', label: 'Tor data directory', sub: '…\\Tor Browser\\Browser\\TorBrowser\\Data\\Tor', rec: [['Last written', '02 Oct 22:14 UTC'], ['Bridges', 'None configured'], ['SOCKS port', '9150']] },
    { id: 'torpid', type: 'process', label: 'tor.exe · pid 4412', sub: 'Running at acquisition', rec: [['Parent', 'firefox.exe (pid 3880)'], ['Started', '03 Oct 08:52 UTC']] },
    { id: 'torport', type: 'endpoint', label: '127.0.0.1:9150', sub: 'Local listening port', rec: [['State', 'LISTEN'], ['Owner', 'tor.exe (pid 4412)']] },
    { id: 'invurl', type: 'url', label: 'cdn-invoice-portal.example', sub: 'Download source host', rec: [['Address in record', '203.0.113.45']] },
    { id: 'invdl', type: 'file', label: 'Downloads\\invoice_0921.exe', sub: 'C:\\Users\\raj\\Downloads\\invoice_0921.exe', rec: [['Zone.Identifier', 'ZoneId=3 (Internet)'], ['HostUrl', 'https://cdn-invoice-portal.example/d/0921'], ['SHA-1', '9f2c…7e41']] },
    { id: 'invapp', type: 'file', label: 'InvSync\\invoice_0921.exe', sub: 'C:\\Users\\raj\\AppData\\Roaming\\InvSync\\invoice_0921.exe', rec: [['SHA-1', '9f2c…7e41'], ['Prefetch run count', '3'], ['Last run', '03 Oct 08:41 UTC']] },
    { id: 'runkey', type: 'persist', label: 'Run\\InvoiceSync', sub: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', rec: [['Value data', '"C:\\Users\\raj\\AppData\\Roaming\\InvSync\\invoice_0921.exe" /silent'], ['Key last written', '01 Oct 08:58 UTC']] },
    { id: 'invpid', type: 'process', label: 'invoice_0921.exe · pid 6120', sub: 'Running at acquisition', rec: [['Parent', 'explorer.exe (pid 2210)'], ['Started', '03 Oct 08:41 UTC']] },
    { id: 'c2', type: 'endpoint', label: '203.0.113.45:443', sub: 'Remote endpoint', rec: [['State', 'ESTABLISHED'], ['Local', '192.168.1.40:51822'], ['Owner', 'invoice_0921.exe (pid 6120)']] },
  ];

  // Edges. kind: observed = seen in one record (solid line) · match = joined on a shared value (dashed) · flow = directional record (arrow).
  const EDGES = [
    { id: 'e1', s: 'torurl', t: 'torinst', kind: 'flow', verb: 'downloaded', src: 'Chrome Downloads', f: 'F1', times: [T('2026-09-28T21:40:31Z')], ref: 'History › downloads id 2187', rec: [['Source URL', 'https://www.torproject.org/dist/torbrowser/13.5.6/…'], ['Completed', '28 Sep 21:40:31 UTC']] },
    { id: 'e2', s: 'raj', t: 'torinst', kind: 'observed', verb: 'downloaded in profile', src: 'Chrome', f: 'F1', times: [T('2026-09-28T21:40:31Z')], ref: 'Chrome profile C:\\Users\\raj\\AppData\\Local\\Google\\Chrome\\User Data\\Default', rec: [['Join key', 'Download record sits in the raj profile']] },
    { id: 'e3', s: 'raj', t: 'torexe', kind: 'match', verb: 'path in profile', src: 'Prefetch', f: 'F1', times: [T('2026-09-28T21:44:02Z'), T('2026-10-02T22:13:47Z')], ref: 'TOR.EXE-6A1F3B22.pf', rec: [['Join key', 'Executable path is under C:\\Users\\raj'], ['Run count', '14']] },
    { id: 'e4', s: 'torexe', t: 'tordata', kind: 'match', verb: 'same install folder', src: 'Dark-Web Apps', f: 'F1', times: [T('2026-10-02T22:14:05Z')], ref: 'Tor configuration record', rec: [['Join key', 'Both under …\\Tor Browser\\Browser\\TorBrowser']] },
    { id: 'e5', s: 'torexe', t: 'torpid', kind: 'match', verb: 'image path', src: 'Process Snapshot', f: 'F1', times: [SCAN], ref: 'Process list at acquisition', rec: [['Join key', 'Image path equals tor.exe path']] },
    { id: 'e6', s: 'torpid', t: 'torport', kind: 'observed', verb: 'LISTEN', src: 'Network Connections', f: 'F1', times: [SCAN], ref: 'TCP table at acquisition', rec: [['Local', '127.0.0.1:9150'], ['State', 'LISTEN']] },
    { id: 'e7', s: 'raj', t: 'vc', kind: 'observed', verb: 'ran ×6', src: 'UserAssist', f: 'F2', times: [T('2026-09-30T23:05:41Z')], ref: 'NTUSER.DAT (raj) › UserAssist', rec: [['Run count', '6'], ['Last run', '30 Sep 23:05:41 UTC']] },
    { id: 'e8', s: 'vc', t: 'hc', kind: 'observed', verb: 'mounted', src: 'VeraCrypt history', f: 'F2', times: [], ref: '%APPDATA%\\VeraCrypt\\History.xml (raj)', rec: [['Entry', 'E:\\backup.hc'], ['Time', 'Not recorded by VeraCrypt']] },
    { id: 'e9', s: 'raj', t: 'hc', kind: 'observed', verb: 'opened', src: 'LNK file', f: 'F2', times: [T('2026-09-30T23:07:09Z')], ref: '…\\Recent\\backup.hc.lnk', rec: [['Target', 'E:\\backup.hc'], ['Drive type', 'Removable'], ['Volume label', 'KINGSTON'], ['Volume serial', '7A3C-11F0']] },
    { id: 'e10', s: 'hc', t: 'usb', kind: 'match', verb: 'volume label KINGSTON', src: 'LNK ⇄ USB history', f: 'F2', times: [T('2026-09-30T23:02:18Z')], ref: 'LNK volume label vs USB volume name', rec: [['Join key', 'Volume label only'], ['Strength', 'Weak. No serial in the shortcut']] },
    { id: 'e11', s: 'invurl', t: 'invdl', kind: 'flow', verb: 'downloaded', src: 'Chrome Downloads', f: 'F3', times: [T('2026-10-01T08:57:12Z')], ref: 'History › downloads id 2244', rec: [['Source URL', 'https://cdn-invoice-portal.example/d/0921'], ['Completed', '01 Oct 08:57:12 UTC']] },
    { id: 'e12', s: 'raj', t: 'invdl', kind: 'observed', verb: 'ran ×1', src: 'UserAssist', f: 'F3', times: [T('2026-10-01T08:58:03Z')], ref: 'NTUSER.DAT (raj) › UserAssist', rec: [['Program', 'C:\\Users\\raj\\Downloads\\invoice_0921.exe'], ['Last run', '01 Oct 08:58:03 UTC']] },
    { id: 'e13', s: 'invdl', t: 'invapp', kind: 'match', verb: 'same SHA-1', src: 'Amcache', f: 'F3', times: [T('2026-10-01T08:58:06Z')], ref: 'Amcache.hve › InventoryApplicationFile', rec: [['Join key', 'SHA-1 9f2c…7e41 on both paths']] },
    { id: 'e14', s: 'runkey', t: 'invapp', kind: 'observed', verb: 'launches at logon', src: 'Run key', f: 'F3', times: [T('2026-10-01T08:58:09Z')], ref: 'NTUSER.DAT (raj) › …\\Run', rec: [['Value', 'InvoiceSync'], ['Key written', '01 Oct 08:58:09 UTC']] },
    { id: 'e15', s: 'invapp', t: 'invpid', kind: 'match', verb: 'image path', src: 'Process Snapshot', f: 'F3', times: [SCAN], ref: 'Process list at acquisition', rec: [['Join key', 'Image path equals AppData copy']] },
    { id: 'e16', s: 'invpid', t: 'c2', kind: 'flow', verb: 'ESTABLISHED', src: 'Network Connections', f: 'F3', times: [SCAN], ref: 'TCP table at acquisition', rec: [['Remote', '203.0.113.45:443'], ['State', 'ESTABLISHED']] },
    { id: 'e17', s: 'raj', t: 'svc', kind: 'flow', verb: 'created', src: 'Security 4720', f: 'F4', times: [T('2026-10-02T02:14:37Z')], ref: 'Security.evtx record 88412', rec: [['Subject', 'raj'], ['Target', 'svc_backup']] },
    { id: 'e18', s: 'svc', t: 'admins', kind: 'observed', verb: 'added by raj', src: 'Security 4732', f: 'F4', times: [T('2026-10-02T02:15:02Z')], ref: 'Security.evtx record 88419', rec: [['Subject', 'raj'], ['Member', 'svc_backup'], ['Group', 'Administrators']] },
    { id: 'e19', s: 'rdp', t: 'svc', kind: 'flow', verb: 'RDP logon ×3', src: 'Security 4624', f: 'F4', times: [T('2026-10-02T02:31:55Z'), T('2026-10-02T02:48:20Z'), T('2026-10-02T03:10:06Z')], ref: 'Security.evtx records 88431, 88447, 88466', rec: [['Logon type', '10 (Remote Desktop)'], ['Source', '10.0.0.23']] },
    { id: 'e20', s: 'raj', t: 'bleach', kind: 'observed', verb: 'ran ×2', src: 'UserAssist', f: 'F5', times: [T('2026-10-03T01:52:10Z')], ref: 'NTUSER.DAT (raj) › UserAssist', rec: [['Run count', '2'], ['Last run', '03 Oct 01:52:10 UTC']] },
    { id: 'e21', s: 'raj', t: 'seclog', kind: 'observed', verb: 'cleared', src: 'Security 1102', f: 'F5', times: [T('2026-10-03T01:58:44Z')], ref: 'Security.evtx record 1', rec: [['Subject', 'raj'], ['Event', '1102 audit log cleared']] },
  ];

  // Storyline events cited by leads. lane = source family; acct = account in the record ('none' = not recorded); n = node ids.
  const EVENTS = [
    ['2026-09-28T21:40:31Z', 'web', 'raj', 'F1', ['torurl', 'torinst'], 'Tor Browser installer downloaded from www.torproject.org', 'Chrome Downloads'],
    ['2026-09-28T21:44:02Z', 'exec', 'none', 'F1', ['torexe'], 'tor.exe first run', 'Prefetch'],
    ['2026-09-30T23:02:18Z', 'files', 'none', 'F2', ['usb'], 'Kingston DataTraveler 3.0 last connected', 'USB Devices'],
    ['2026-09-30T23:05:41Z', 'exec', 'raj', 'F2', ['vc'], 'VeraCrypt.exe launched (6th time)', 'UserAssist'],
    ['2026-09-30T23:07:09Z', 'files', 'raj', 'F2', ['hc'], 'E:\\backup.hc opened through a shortcut', 'LNK Files'],
    ['2026-10-01T08:57:12Z', 'web', 'raj', 'F3', ['invurl', 'invdl'], 'invoice_0921.exe downloaded from cdn-invoice-portal.example', 'Chrome Downloads'],
    ['2026-10-01T08:58:03Z', 'exec', 'raj', 'F3', ['invdl'], 'invoice_0921.exe launched from Downloads', 'UserAssist'],
    ['2026-10-01T08:58:09Z', 'persist', 'raj', 'F3', ['runkey'], 'Run key InvoiceSync written', 'Run Keys'],
    ['2026-10-02T02:14:37Z', 'acct', 'raj', 'F4', ['raj', 'svc'], 'Account svc_backup created (4720)', 'Security log'],
    ['2026-10-02T02:15:02Z', 'acct', 'raj', 'F4', ['svc', 'admins'], 'svc_backup added to Administrators (4732)', 'Security log'],
    ['2026-10-02T02:31:55Z', 'acct', 'svc_backup', 'F4', ['rdp', 'svc'], 'Remote Desktop logon from 10.0.0.23 (4624, type 10)', 'Security log'],
    ['2026-10-02T02:48:20Z', 'acct', 'svc_backup', 'F4', ['rdp', 'svc'], 'Remote Desktop logon from 10.0.0.23 (4624, type 10)', 'Security log'],
    ['2026-10-02T03:10:06Z', 'acct', 'svc_backup', 'F4', ['rdp', 'svc'], 'Remote Desktop logon from 10.0.0.23 (4624, type 10)', 'Security log'],
    ['2026-10-02T22:13:47Z', 'exec', 'none', 'F1', ['torexe'], 'tor.exe last run (14th)', 'Prefetch'],
    ['2026-10-02T22:14:05Z', 'files', 'raj', 'F1', ['tordata'], 'Tor data directory last written', 'Dark-Web Apps'],
    ['2026-10-03T01:52:10Z', 'exec', 'raj', 'F5', ['bleach'], 'bleachbit.exe launched', 'UserAssist'],
    ['2026-10-03T01:58:44Z', 'logs', 'raj', 'F5', ['seclog'], 'Security log cleared (1102)', 'Security log'],
    ['2026-10-03T08:41:20Z', 'exec', 'none', 'F3', ['invapp', 'runkey'], 'InvSync\\invoice_0921.exe last run (3rd)', 'Prefetch'],
    ['2026-10-03T10:15:00Z', 'net', 'raj', 'F1', ['torpid', 'torport'], 'tor.exe pid 4412 listening on 127.0.0.1:9150', 'Network Connections'],
    ['2026-10-03T10:15:00Z', 'net', 'raj', 'F3', ['invpid', 'c2'], 'invoice_0921.exe pid 6120 connected to 203.0.113.45:443', 'Network Connections'],
  ].map(([t, lane, acct, f, n, label, src], i) => ({ i, t: T(t), lane, acct, f, n, label, src }));

  const LANES = {
    source: [['web', 'Web & downloads', 'Web'], ['exec', 'Program execution', 'Execution'], ['persist', 'Persistence', 'Persistence'],
      ['files', 'Files & removable media', 'Files & USB'], ['acct', 'Accounts & logons', 'Accounts'], ['logs', 'Event logs', 'Logs'], ['net', 'Network at acquisition', 'Network']],
    account: [['raj', 'raj', 'raj'], ['svc_backup', 'svc_backup', 'svc_backup'], ['none', 'No account in record', 'No account']],
  };

  // Context window for the storyline overview strip, plus background activity per 3 h (deterministic).
  const T0 = T('2026-09-27T12:00:00Z'), T1 = T('2026-10-03T12:00:00Z'), HOUR = 3600e3;
  const BUCKETS = (() => {
    let seed = 7; const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
    const out = [];
    for (let t = T0; t < T1; t += 3 * HOUR) {
      const local = (new Date(t).getUTCHours() + 1) % 24;
      const day = local >= 8 && local < 23 ? 1 : 0.18;
      out.push({ t, n: Math.round((180 + 900 * day) * (0.6 + 0.8 * rnd())) });
    }
    EVENTS.forEach(e => { const b = out[Math.floor((e.t - T0) / (3 * HOUR))]; if (b) b.n += 240; });
    return out;
  })();

  const ACCOUNTS = [
    { name: 'raj', type: 'Local · Administrators', first: '14 Mar 2026', last: '03 Oct 08:41 UTC', remote: 0, leads: ['F3', 'F1', 'F2', 'F4', 'F5'],
      hours: [3, 4, 5, 2, 1, 0, 0, 1, 4, 6, 7, 6, 5, 6, 7, 6, 5, 5, 6, 7, 8, 8, 7, 5] },
    { name: 'svc_backup', type: 'Local · Administrators · created 02 Oct', first: '02 Oct 02:14 UTC', last: '02 Oct 03:10 UTC', remote: 3, leads: ['F4'],
      hours: [0, 0, 0, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] },
    { name: 'Administrator', type: 'Built-in · disabled', first: '—', last: 'never logged on', remote: 0, leads: [], hours: new Array(24).fill(0) },
  ];

  // Coverage & limits. kind: ok | warn | info.
  const COVERAGE = [
    ['ok', '17 of 19 modules ran. Not selected: windows.artifacts.lab, windows.eventlogs.lab.'],
    ['ok', '16 correlation rules loaded (built-in set, SHA-256 4be1…09c2). 5 produced leads, 9 found no match.'],
    ['warn', '2 rules not evaluable: code-signature checks need Binary Integrity (Lab mode); USB-to-file serial matching has no source on this Windows build.'],
    ['warn', '3 sources could not be read: pagefile.sys (locked), hiberfil.sys (locked), 1 OneDrive file (cloud-only placeholder).'],
    ['warn', 'Volume E: (label KINGSTON) was not attached at acquisition. Its contents were not examined.'],
    ['info', 'All times are UTC. Host clock: GMT Standard Time (UTC+01:00, BST in effect).'],
  ];
  const ABSENCE = 'No lead in a group means nothing was found in the scanned scope above. It does not mean the activity never happened on this device.';

  // Collection summary = today's dashboard content, kept as-is (KPI tiles + three charts).
  const COLLECTION = {
    kpis: [['Facts collected', '48,912'], ['Sub-artifacts covered', '61'], ['Elapsed', '6 min 42 s'], ['Items per second', '1,218'], ['Footprint entries logged', '214'], ['Elevation uses', '3']],
    factsPerModule: [['Windows Artifacts', 21480], ['Event Logs', 11240], ['Browser', 6120], ['File Categories', 3870], ['OS Metrics', 2410], ['Live IoC', 1960], ['Deleted Files', 1180], ['Encryption', 412], ['Analyzers', 240]],
    severityMix: { critical: 0, high: 38, medium: 214, low: 48660 },
  };

  return { META, GROUPS, FINDINGS, TYPE_NAME, NODES, EDGES, EVENTS, LANES, T0, T1, HOUR, SCAN, BUCKETS, ACCOUNTS, COVERAGE, ABSENCE, COLLECTION };
})();
