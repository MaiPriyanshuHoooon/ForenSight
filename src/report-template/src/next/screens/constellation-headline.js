// The one-line headline of an artifact row: what the row IS, chosen per artifact type from its own fields. Never a module id, never a rule id.
import { scrubModuleIds } from "../shell/names.js";

const str = (v) => (v == null || typeof v === "object" ? "" : String(v).replace(/[\u0000-\u001f]+/g, " ").trim());
const g = (F, ...ks) => { for (const k of ks) { const v = str(F[k]); if (v && v !== "-") return v; } return ""; };
const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const tail = (p) => { const s = str(p).replace(/^"([^"]*)".*$/, "$1").replace(/[\\/]+$/, ""); return s.split(/[\\/]/).pop() || s; };
const host = (u) => { const s = str(u); if (!s) return ""; if (/^file:/i.test(s)) return tail(decodeURIComponentSafe(s)); try { return new URL(s).host || s; } catch { return s.split("/")[2] ?? s; } };
const dir = (p) => { const s = str(p).replace(/^"([^"]*)".*$/, "$1"), t = tail(s), d = s.slice(0, s.length - t.length).replace(/[\\/]+$/, ""); return d; };
const dot = (...a) => a.filter(Boolean).join(" · ");
const who = (F) => g(F, "user", "username", "user_name", "account", "user_account") || tail(g(F, "home_folder"));
// the one-line summary of a long message body: no greeting, links as hosts, first sentence, amounts and codes kept, only a cut ends in "…"
const KEY = /(?:Rs\.?|INR|USD|EUR|GBP|AED|₹|\$|€|£)\s?\d[\d,]*(?:\.\d+)?|\b\d{1,3}(?:,\d{2,3})+(?:\.\d+)?\b|\b\d{4,}\b|\b(?=[A-Z0-9]*\d)(?=[A-Z0-9]*[A-Z])[A-Z0-9]{5,}\b/g;
const ABBR = /(?:^|\s)(?:Rs|Mr|Mrs|Ms|Dr|No|Ref|Sr|Jr|St|vs|approx|Inc|Ltd|a\.m|p\.m|e\.g|i\.e)$/i;
export function summaryLine(text, max = 90) {
  let s = str(text).replace(/\s+/g, " ");
  s = s.replace(/\bhttps?:\/\/[^\s)]+/gi, (u) => host(u.replace(/[.,;:!?]+$/, "")) || u).replace(/\bwww\.[^\s/)]+[^\s)]*/gi, (u) => u.replace(/^www\./i, "").split("/")[0]);
  const rest = s.replace(/^(?:(?:hi|hii+|hello|hey|dear)\b[^,.!:\n]{0,24}[,.!:]\s*|(?:good (?:morning|afternoon|evening))\b[,.!:\s]*|(?:please note(?: that)?|kindly)\s*[,:]?\s*)+/i, "").trim();
  s = rest || s;
  for (const m of s.matchAll(/[.!?]+(?=\s|$)/g)) {
    if (ABBR.test(s.slice(0, m.index)) || m.index < 6) continue;
    s = s.slice(0, m.index + (/^[!?]/.test(m[0]) ? 1 : 0)); break;
  }
  if (s.length <= max) return s;
  let cut = max;
  const lost = [...s.matchAll(KEY)].find((k) => k.index + k[0].length > cut);
  if (lost && lost.index < cut + 40) cut = lost.index + lost[0].length;
  else if (lost) { const head = s.slice(0, Math.max(20, max - lost[0].length - 5)).replace(/\s+\S*$/, ""); return `${head} … ${lost[0]}`; }
  if (cut >= s.length) return s;
  const w = s.slice(0, cut), sp = w.lastIndexOf(" ");
  return `${(s[cut] === " " || sp < 20 ? w : w.slice(0, sp)).replace(/[\s,;:–-]+$/, "")}…`;
}
const dur = (n) => { const x = Math.round(Number(n)); if (!(x > 0)) return ""; const h = Math.floor(x / 3600), m = Math.floor((x % 3600) / 60), r = x % 60; return h ? `${h}h ${m}m` : m ? `${m}m${r ? ` ${r}s` : ""}` : `${r}s`; };
const cap = (s) => s.replace(/^./, (c) => c.toUpperCase());
const MEDIA = { Image: "Photo", Video: "Video", "Voice or audio": "Voice message", Document: "Document", Sticker: "Sticker", Link: "Link", "Deleted for everyone": "Deleted message", Contact: "Contact card", Location: "Location" };

// a message: who it came from or went to, then the gist of the text
function msgLine(F) {
  const them = g(F, "counterpart_name", "sender_chosen_name", "counterpart", "chat_name");
  const out = /^outgoing$/i.test(g(F, "direction"));
  const who = out ? `Sent to ${g(F, "chat_name", "counterpart_name", "counterpart") || "contact"}` : them || "Unknown sender";
  const body = summaryLine(F.body);
  const t = body || MEDIA[g(F, "message_type")] || (/^other \(/.test(g(F, "message_type")) ? "" : g(F, "message_type")) || "Message";
  return `${who}: ${t}`;
}
// a call: the person or number, how it went, and how long it lasted
function callLine(F) {
  const d = g(F, "direction").toLowerCase(), ok = g(F, "answered") !== "false";
  const how = d === "missed" ? "Missed incoming" : d === "rejected" ? "Rejected incoming" : d === "incoming" ? (ok ? "Incoming" : "Incoming · Not answered") : d === "outgoing" ? (ok ? "Outgoing" : "Outgoing · Not answered") : cap(d);
  return dot(g(F, "counterpart_name", "counterpart", "chat_name") || "Unknown number", how, ok && dur(F.duration_seconds));
}
const words = (s) => s.replace(/([a-z0-9])([A-Z])/g, "$1 $2");

const TCC = { SystemPolicyAllFiles: "Full Disk Access", ScreenCapture: "Screen Recording", Accessibility: "Accessibility control", ListenEvent: "Input Monitoring", PostEvent: "Keystroke injection", Camera: "Camera access", Microphone: "Microphone access", AddressBook: "Contacts access", Calendar: "Calendar access", Photos: "Photos access", SystemPolicyDesktopFolder: "Desktop folder access", SystemPolicyDocumentsFolder: "Documents folder access", SystemPolicyDownloadsFolder: "Downloads folder access", SystemPolicyRemovableVolumes: "Removable volume access", SystemPolicyNetworkVolumes: "Network volume access", AppleEvents: "Control of other apps", Reminders: "Reminders access", MediaLibrary: "Media library access" };
const tccName = (s) => { const k = str(s).replace(/^kTCCService/, ""); return TCC[k] ?? words(k); };

// plain names for the personal-data kinds (the matchKind suffix); anything else is split into words
const PII = { ApiKeySecret: "API key", Cvv: "Card security code", Gstin: "GSTIN", Iban: "IBAN", Ifsc: "IFSC code", Imei: "IMEI", IndianAadhaar: "Aadhaar number", IndianPan: "PAN number", IpAddress: "IP address", Jwt: "Login token", MacAddress: "MAC address", SwiftBic: "SWIFT code", UkNino: "UK National Insurance number", UpiId: "UPI ID", UsSsn: "US Social Security number", GpsCoordinates: "GPS location", SimIccid: "SIM number", Email: "Email address", Phone: "Phone number", CreditCard: "Card number", Passport: "Passport number", PrivateKeyBlock: "Private key", PaymentGatewayKey: "Payment gateway key", PaymentGatewayLink: "Payment gateway link", DatabaseCredential: "Database credential", CloudAccessKey: "Cloud access key", OnionAddress: "Onion address", BankAccount: "Bank account number" };
const piiKind = (F) => { const k = str(F.matchKind).replace(/^pii:/i, ""); return PII[k] ?? words(k).replace(/^./, (c) => c.toUpperCase()); };

const EVT = { 4624: "Logon", 4625: "Failed logon", 4634: "Logoff", 4647: "Logoff", 4648: "Logon with explicit credentials", 4672: "Special privileges assigned", 4776: "Credential check", 4688: "Process started", 4103: "PowerShell activity", 4104: "PowerShell script", 800: "PowerShell pipeline run", 4720: "Account created", 4722: "Account enabled", 4724: "Password reset", 4726: "Account deleted", 4728: "Added to group", 4732: "Added to group", 4738: "Account changed", 4781: "Account renamed", 1102: "Event log cleared", 104: "Event log cleared", 7045: "Service installed", 7034: "Service stopped unexpectedly", 5140: "Network share accessed", 21: "Session logon", 24: "Session disconnected" };
const evt = (F) => EVT[g(F, "event_id")] ?? (g(F, "event_id") ? `Event ${g(F, "event_id")}` : "Event");
const acct = (F, ...ks) => tail(g(F, ...ks));
const exe = (F) => tail(g(F, "data_NewProcessName", "data_Image", "data_ProcessName"));

// persistence entry: the program and its folder; a command line or cron entry reads as it is
function persists(subject) {
  const s = str(subject).split("\n").find((l) => l.trim() && !l.trim().startsWith("#")) ?? str(subject);
  if (/^(["']?[A-Za-z]:\\|["']?\/)[^\s]*$/.test(s) || /^"[^"]+"/.test(s)) { const p = s.replace(/^"([^"]*)".*$/, "$1"); return dot(tail(p), dir(p)); }
  const p = s.split(/\s+/).find((x) => /^\/[^\s]+/.test(x)); if (p) return dot(tail(p), dir(p));
  return clip(s.trim(), 400);
}

/** Per artifact type: the fields that state what the row is. A value that is not a string means no headline. */
const BY_SUB = {
  // phone: messages and calls lead with the person, then the content
  "Messages": msgLine,
  "WhatsApp Messages": msgLine,
  "Call Log": callLine,
  "WhatsApp Calls": callLine,
  "Contact Interactions": (F) => { const n = g(F, "chat_name", "counterpart_name", "counterpart"), a = appName(g(F, "app", "bundle_id")), k = g(F, "kind"); return dot(n, `${a} ${k === "message" ? "message" : k === "call" ? "call" : "contact"}`.trim()); },
  "WhatsApp Group Events": (F) => dot(g(F, "chat_name"), (g(F, "affected_members") ? `${g(F, "affected_members")} ` : "") + g(F, "action").replace(/\s*\(type \d+\)/, "").replace(/^./, (c) => c.toLowerCase())),
  "WhatsApp Group Summary": (F) => dot(g(F, "chat_name"), g(F, "current_members_count") && `${g(F, "current_members_count")} member${g(F, "current_members_count") === "1" ? "" : "s"}`),
  "Device": (F) => dot(g(F, "model"), g(F, "os_version")),
  "Contacts": (F) => g(F, "name") || g(F, "phone_numbers").split(/;\s*/)[0] || g(F, "emails", "organisation") || "Contact with no details",
  "Accounts": (F) => { const a = g(F, "account_name"), b = g(F, "application"); return a && b && a !== b ? dot(a, b) : a || b; },
  "Calendar": (F) => g(F, "title") || (g(F, "start_utc") ? `Event on ${g(F, "start_utc").slice(0, 10)}` : ""),
  "Crash Logs": (F) => (g(F, "process") ? `${g(F, "process")} crash` : tail(g(F, "file_name"))),
  "Running Processes": (F) => g(F, "process_name"),
  "Process Activity": (F) => g(F, "process_name", "bundle_id"),
  "App Install History": (F) => dot(g(F, "package"), g(F, "version"), g(F, "action")),
  "Shutdown Delays": (F) => (g(F, "longest_wait_seconds") ? `Shutdown held up ${g(F, "longest_wait_seconds")}s by ${g(F, "lingering_process_count") || "some"} processes` : ""),
  "Media": (F) => g(F, "file_name"),
  "Photos": (F) => g(F, "file_name"),
  "iPhone Wi-Fi Networks": (F) => g(F, "ssid"),
  "Notes": (F) => g(F, "title") || summaryLine(F.body),
  // browser data
  "Browsing History": (F) => dot0(who(F), "visited", /^file:/i.test(str(F.url)) ? g(F, "title") || host(F.url) : host(F.url) || g(F, "title")),
  "Bookmarks": (F) => g(F, "name") || host(F.url),
  "Autofill (Metadata)": (F) => g(F, "field_name"),
  "Cache (Metadata)": (F) => (/^\[/.test(g(F, "domain")) ? `${g(F, "browser")} cache`.trim() : g(F, "domain")),
  "Cookies (Metadata)": (F) => g(F, "host"),
  "Deleted History (Recovered)": (F) => host(F.url) || g(F, "title"),
  "Downloads": (F) => tail(g(F, "target_path")) || host(F.source_url),
  "Extensions": (F) => g(F, "name", "extension_id"),
  "Open Tabs / Sessions": (F) => g(F, "title") || host(F.url) || dot(g(F, "browser"), "tab"),
  "Recoverability Disclosure": (F) => g(F, "browser_family", "scope"),
  "Saved Logins (Metadata)": (F) => dot(g(F, "username_value"), host(F.origin_url)),
  "Search Terms": (F) => g(F, "term"),
  "Sites Missing From History": (F) => g(F, "host") || host(F.url),
  "Top Sites": (F) => host(F.url) || g(F, "title"),
  "Document Content": (F) => tail(g(F, "path")),
  // deleted files
  "APFS Recovery Volume": (F) => g(F, "container"),
  "NTFS $MFT (Deleted)": (F) => g(F, "file_name") || tail(g(F, "path")),
  "Recycle Bin": (F) => tail(g(F, "original_path")) || g(F, "deleted_name"),
  "Trash": (F) => tail(g(F, "original_path")) || g(F, "deleted_name", "trash_name"),
  "ext4 Journal (Deleted)": (F) => tail(g(F, "path", "full_path")) || (g(F, "inode") ? `Inode ${g(F, "inode")}` : "") || (g(F, "dropped_inode_count") ? `${g(F, "dropped_inode_count")} deleted items, names lost` : g(F, "count") ? `${g(F, "count")} items deleted in a burst` : ""),
  // encryption
  "FDE Volume State": (F) => dot0(g(F, "os_provider", "tool"), "on", g(F, "volume")),
  "Volume Header Signature": (F) => (g(F, "signature") && g(F, "signature") !== "none" ? `${g(F, "signature")} on ${g(F, "volume", "device")}` : `No encryption mark on ${g(F, "volume", "device")}`),
  "Active Full-Disk Encryption": (F) => dot0(g(F, "os_provider"), "on", g(F, "volume")),
  // file categories
  "Cloud-Sync": (F) => g(F, "app", "matched_name", "provider") || tail(g(F, "cloud_root", "local_path")),
  "Crypto Wallet Apps": (F) => g(F, "app", "matched_name"),
  "Crypto Wallet Files": (F) => g(F, "app", "matched_name") || tail(g(F, "path")),
  "Dark-Web Apps": (F) => g(F, "app", "matched_name") || (g(F, "record_type") ? words(g(F, "record_type")).replace(/^./, (c) => c.toUpperCase()) : ""),
  "Encryption & Anti-Forensics": (F) => g(F, "tool", "app", "matched_name").replace(/\.app$/i, ""),
  "File Hash": (F) => tail(g(F, "path")),
  "Gaming Apps": (F) => g(F, "app", "matched_name") || dot(g(F, "platform"), g(F, "account_name", "persona_name")),
  "Messaging Apps": (F) => g(F, "app", "matched_name"),
  "P2P Apps": (F) => g(F, "torrent_name", "client"),
  "VPN Apps": (F) => g(F, "app", "matched_name") || dot(g(F, "vpn_type"), g(F, "profile_name")),
  "Virtual Machine Apps": (F) => g(F, "vm_name", "app", "matched_name"),
  "Virtual Machine Disk Files": (F) => tail(g(F, "path")) || g(F, "matched_name"),
  "Wallet Contents": (F) => g(F, "app") || tail(g(F, "path")),
  // live system
  "Binary Integrity": (F) => tail(g(F, "path")),
  "Connected Devices (ARP)": (F) => g(F, "ip") ? `${g(F, "ip")}${g(F, "mac") ? ` (${g(F, "mac")})` : ""}` : g(F, "mac"),
  "Firewall": (F) => tail(g(F, "app_path")) || `${g(F, "profile", "backend") ? `${g(F, "profile", "backend")} firewall` : "Firewall"} ${g(F, "state")}`.trim(),
  "Network Connections": (F) => (/^listen/i.test(g(F, "state")) ? dot0(g(F, "owner_command"), "listening on", g(F, "local_address")) : dot0(g(F, "owner_command"), g(F, "owner_command") ? "to" : "", g(F, "remote_address") || g(F, "local_address"))),
  "Persistence (Live Snapshot)": (F) => g(F, "name") || tail(g(F, "target", "source_file")),
  "Process Snapshot": (F) => tail(g(F, "image")) || g(F, "cmdline"),
  // threat signals
  "C2 Endpoint Match": (F) => g(F, "remote_address", "local_address"),
  "Duplicate MAC Address": (F) => g(F, "mac"),
  "Persistence Path Evasion": (F) => persists(F.subject),
  "Binary Integrity Heuristic": (F) => persists(F.subject),
  "Suspicious Command Behaviour": (F) => { const l = String(F.subject ?? "").split("\n").find((x) => /\beval\b|base64|curl|wget|\|\s*(ba)?sh\b|nohup|\/dev\/tcp|\bnc\b/.test(x) && !x.trim().startsWith("#")); if (l) return clip(l.trim(), 400); const what = g(F, "signals").split(/;\s+/).map((x) => x.split(/[:(]/)[0].trim()).filter(Boolean).join(", "), where = String(F.subject ?? "").match(/~\/[\w./-]+/)?.[0]; return dot0(what.replace(/^./, (c) => c.toUpperCase()), where ? "in" : "", where ?? ""); },
  "Hash Match": (F) => tail(g(F, "path")),
  "Crypto Address Watchlist Hit": (F) => dot(g(F, "chain"), g(F, "address")),
  "Keyword Hit": (F) => dot("Keyword", g(F, "matchedValue")),
  "Regex Hit": (F) => dot(g(F, "listName") || "Pattern", g(F, "matchedValue")),
  "PII Hit": (F) => dot(piiKind(F), g(F, "matchedValue")),
  "Executable Download": (F) => g(F, "file_name"),
  "Privacy Grant Risk": (F) => dot0(tccName(g(F, "service")), "for", g(F, "client_app") || tail(g(F, "client"))),
  "Unusual-Hours Activity": (F) => dot0(g(F, "app"), "at", g(F, "local_hour")),
  "Machine Posture": (F) => (g(F, "concealment_indicator_count") ? `${g(F, "concealment_indicator_count")} concealment indicators` : "Machine Posture"),
  // system facts
  "Hardware Footprint": (F) => g(F, "model_name", "system_manufacturer", "model_identifier"),
  "Installed Applications": (F) => g(F, "application", "name"),
  "OS Install Info": (F) => g(F, "os_version", "computer_name"),
  "Recently Logged-On Users": (F) => g(F, "user"),
  "Saved Wi-Fi Networks": (F) => `${g(F, "ssid")}${g(F, "network_type") === "wired" ? " (wired)" : ""}`,
  "USB Device History": (F) => g(F, "product", "volume_name", "physical_device"),
  "User Accounts": (F) => g(F, "username"),
  "RAM Capture Manifest": (F) => g(F, "filename") || tail(g(F, "destination_path")),
  // Linux
  "Audit Log (auditd)": (F) => dot(g(F, "event_type"), tail(g(F, "executable"))),
  "System Journal (journald)": (F) => dot(g(F, "syslog_identifier"), clip(g(F, "message"), 400)),
  "System Log (syslog/messages)": (F) => dot(g(F, "process"), clip(g(F, "message"), 400)),
  "Accounts (passwd/group)": (F) => g(F, "username", "group_name"),
  "Auth / Logons (journald)": (F) => dot(g(F, "user"), g(F, "event_type")) || dot(g(F, "process"), summaryLine(F.raw_line)),
  "Auth / Logons (wtmp/btmp/utmp)": (F) => dot(g(F, "user"), g(F, "remote_host_or_addr", "tty_line")),
  "Mount Config (fstab)": (F) => dot(g(F, "mount_point"), g(F, "device_or_uuid")),
  "Persistence (XDG autostart)": (F) => g(F, "name") || tail(g(F, "exec")),
  "Persistence (cron)": (F) => clip(g(F, "entry"), 400),
  "Persistence (systemd units)": (F) => g(F, "unit_name"),
  "Recent Files (XBEL)": (F) => decodeURIComponentSafe(tail(g(F, "href"))),
  "SSH Keys/Trust": (F) => dot(g(F, "artifact"), g(F, "host", "comment", "name")),
  "Shell Command History": (F) => clip(g(F, "command"), 400),
  "Container Log Summary": (F) => dot(g(F, "runtime"), g(F, "container_id").slice(0, 12)),
  "Docker Container": (F) => g(F, "name").replace(/^\//, "") || g(F, "container_id").slice(0, 12),
  "Docker Daemon Socket": (F) => g(F, "path"),
  "Docker Volume": (F) => g(F, "name"),
  "Podman Container": (F) => g(F, "names").replace(/^\//, "") || g(F, "container_id").slice(0, 12),
  "Podman Volume": (F) => g(F, "name"),
  "Podman Container Changes": (F) => tail(g(F, "path")),
  "Podman Deleted File (Whiteout)": (F) => tail(g(F, "deleted_path")),
  "Podman Volume Content": (F) => tail(g(F, "path")),
  // macOS
  "Spotlight Store": (F) => g(F, "file_name"),
  "Unified Logs": (F) => g(F, "summary", "event"),
  "Unified Logs (Lab)": (F) => g(F, "summary", "event"),
  "macOS FSEvents": (F) => tail(g(F, "path")),
  "App Intents": (F) => g(F, "intent"),
  "App Usage": (F) => g(F, "app") || appName(g(F, "bundle_id")),
  "App Usage Day": (F) => (g(F, "local_day") ? `App use on ${g(F, "local_day")}` : ""),
  "Download Provenance (Quarantine)": (F) => g(F, "file_name") || dot(host(F.origin_url) || g(F, "origin_domain", "domain"), g(F, "responsible_app_name") && `via ${g(F, "responsible_app_name")}`),
  "Downloads Without Source URL": (F) => g(F, "responsible_app_name") ? `Download by ${g(F, "responsible_app_name")}` : "Download",
  "Gatekeeper Configuration": (F) => (/^(true|1|yes|enabled)$/i.test(g(F, "gatekeeper_enabled")) ? "Gatekeeper on" : "Gatekeeper off"),
  "OS Install Log": (F) => clip(g(F, "message"), 400),
  "Persistence (On-Disk Catalog)": (F) => g(F, "name") || tail(g(F, "program", "source_file")),
  "Privacy Grants (TCC)": (F) => dot0(tccName(g(F, "service")), "for", appName(tail(g(F, "client")))),
  "Recent Items (MRU)": (F) => g(F, "name") || tail(g(F, "path")),
  // Windows
  "File Activity Timeline": (F) => g(F, "file_name") || tail(g(F, "path")),
  "NTFS $UsnJrnl": (F) => g(F, "file_name"),
  "Amcache": (F) => tail(g(F, "path", "key")),
  "BAM/DAM": (F) => tail(g(F, "image_path")),
  "JumpList (CustomDestinations)": (F) => tail(g(F, "target_path")) || g(F, "app_id"),
  "LNK Files": (F) => tail(g(F, "target_path")) || tail(g(F, "source_file")),
  "Page & Hibernation Files": (F) => g(F, "file_name"),
  "Prefetch": (F) => g(F, "executable") || tail(g(F, "pf_file")),
  "Run Keys": (F) => g(F, "name") || tail(g(F, "executable")),
  "Scheduled Tasks": (F) => tail(g(F, "task_name")),
  "ShellBags": (F) => tail(g(F, "resolved_path", "bag_path")) || g(F, "name", "long_name"),
  "Shimcache": (F) => tail(g(F, "path")) || g(F, "package_name"),
  "UserAssist": (F) => tail(g(F, "name_rot13_decoded", "name_raw")),
  // Windows event logs
  "Process Execution": (F) => exe(F) || dot(evt(F), g(F, "data_CommandLine") ? clip(g(F, "data_CommandLine"), 400) : ""),
  "Account Changes": (F) => dot(evt(F), acct(F, "data_TargetUserName", "data_MemberName")),
  "Logon Events": (F) => dot(evt(F), acct(F, "data_TargetUserName", "data_SubjectUserName")),
  "Interactive Sessions": (F) => dot(acct(F, "user_account", "data_User"), "Session"),
  "RDP Sessions": (F) => dot(acct(F, "user_account", "data_User"), g(F, "data_Address") && g(F, "data_Address") !== "LOCAL" ? `from ${g(F, "data_Address")}` : "Remote session"),
  "Log Tampering": (F) => dot(evt(F), acct(F, "data_SubjectUserName") && `by ${acct(F, "data_SubjectUserName")}`),
  "Service Installs": (F) => g(F, "data_ServiceName", "data_param1"),
  "Task Events": (F) => tail(g(F, "data_TaskName")),
  "Event Record": (F) => dot(evt(F), acct(F, "data_SubjectUserName")),
  "Log Integrity": (F) => (g(F, "channel") ? `${g(F, "channel")} log` : "Event log file"),
  // correlation (not shown as artifacts, kept so no id ever leads)
  "Correlated Finding": (F) => g(F, "title"),
  "Activity Day": (F) => dot(g(F, "account"), g(F, "day_utc")),
  "Off-host Evidence": (F) => g(F, "item"),
  "Triage Verdict": () => "Triage Assessment",
  "Correlation Coverage": (F) => (g(F, "dated_acts_counted") ? `${g(F, "dated_acts_counted")} dated acts checked` : "Correlation Coverage"),
};
function dot0(...parts) { const p = parts.filter(Boolean); return p.length > 1 && p[0] && p.slice(1).some((x) => x && !/^(to|on|for|at|visited|from)$/.test(x)) ? p.join(" ") : p.length ? p.join(" ").replace(/\s+(to|on|for|at|visited|from)$/, "") : ""; }
function appName(b) { const s = str(b); if (!s) return ""; const t = s.includes(".") && !/\s/.test(s) && !/\.(app|exe)$/i.test(s) ? s.split(".").pop() : s.replace(/\.app$/i, ""); return t ? t.replace(/^./, (c) => c.toUpperCase()) : s; }
function decodeURIComponentSafe(s) { try { return decodeURIComponent(s); } catch { return s; } }

// generic order for a type not listed above
const FALLBACK = ["title", "name", "display_name", "app", "application", "matchedValue", "file_name", "username", "user", "ssid", "term", "command", "host"];

/** The headline text for one fact: a per-type map first, then the generic fields, then the type name; module ids never show. */
export function headlineOf(f) {
  const F = f.Fields ?? {}, sub = f.SubArtifact ?? "";
  let t = ""; try { t = str(BY_SUB[sub]?.(F)); } catch { t = ""; }
  if (!t) t = g(F, ...FALLBACK) || tail(g(F, "path", "file_path", "target_path", "image_path")) || host(F.url) || g(F, "remote_address");
  if (!t) t = sub || "Record";
  return clip(scrubModuleIds(t.replace(/\s+/g, " ")), 400);
}

// plain one-liners for names a non-technical reader would not know; one map, short and neutral
export const JARGON = {
  "Cache (Metadata)": "Sites whose pages the browser stored, with sizes and times.",
  "Cookies (Metadata)": "Small files websites store in the browser, listed by site.",
  "Saved Logins (Metadata)": "Sites and user names the browser saved logins for.",
  "Process Snapshot": "Programs running when the scan was taken.",
  "Network Connections": "Network connections open when the scan was taken.",
  "Firewall": "Firewall settings and the programs it allows.",
  "Docker Daemon Socket": "The file programs use to control Docker.",
  "Podman Container Changes": "Files changed inside a container.",
  "Container Log Summary": "Summary of container log files.",
  "APFS Recovery Volume": "The macOS recovery partition.",
  "Active Full-Disk Encryption": "Whole-disk encryption that was turned on.",
  "RAM Capture Manifest": "List of the memory capture files and their hashes.",
  "Deleted History (Recovered)": "Browsing history recovered from deleted browser data.",
  "Document Content": "Text read from documents and images.",
  "OS Install Log": "macOS record of system installs and updates.",
  "Persistence Path Evasion": "A program set to start automatically from a folder programs do not normally run from.",
  "Persistence (Live Snapshot)": "Programs and scripts set to start on their own, as found during the scan.",
  "Binary Integrity": "Programs whose file type does not match their name or header.",
  "Binary Integrity Heuristic": "A program started from an unusual folder or with a mismatched file type.",
  "Suspicious Command Behaviour": "A start-up command written to hide what it runs.",
  "C2 Endpoint Match": "A connection to an address on the known-bad list.",
  "Duplicate MAC Address": "One hardware address seen with several network addresses.",
  "Connected Devices (ARP)": "Devices this computer has recently talked to on the local network.",
  "Prefetch": "Windows record of programs that have run, with run counts and times.",
  "Shimcache": "Windows list of program files it has seen, with last-changed times.",
  "Amcache": "Windows record of installed and run programs, with file hashes.",
  "UserAssist": "Windows count of programs a user opened from the desktop.",
  "ShellBags": "Folders a user opened in Windows Explorer, kept after the folder is deleted.",
  "BAM/DAM": "Windows record of when each program last ran for a user.",
  "SRUM": "Windows record of how much each app used the network and processor.",
  "Jump Lists": "Recent files and places Windows lists for each program.",
  "JumpList (CustomDestinations)": "Recent files and places Windows lists for each program.",
  "LNK Files": "Shortcut files Windows creates when a file or folder is opened.",
  "Run Keys": "Programs set to start when a user logs in.",
  "Scheduled Tasks": "Programs set to run at fixed times or on an event.",
  "Page & Hibernation Files": "Windows files that can hold parts of memory.",
  "NTFS $MFT (Deleted)": "Deleted files recovered from the Windows file index.",
  "NTFS $UsnJrnl": "Windows log of file creations, changes and deletions.",
  "File Activity Timeline": "File times taken from the Windows file index.",
  "ext4 Journal (Deleted)": "Deleted files recovered from the Linux file-system journal.",
  "Audit Log (auditd)": "Linux security log of commands, logins and file access.",
  "System Journal (journald)": "Linux system log.",
  "System Log (syslog/messages)": "Linux system log.",
  "Auth / Logons (journald)": "Linux login and sudo records.",
  "Auth / Logons (wtmp/btmp/utmp)": "Linux login and logout records.",
  "Persistence (XDG autostart)": "Programs set to start when a Linux user logs in.",
  "Persistence (cron)": "Commands set to run at fixed times on Linux.",
  "Persistence (systemd units)": "Services set to start on Linux.",
  "SSH Keys/Trust": "Keys and servers this account uses for SSH remote access.",
  "Mount Config (fstab)": "Disks and shares set to attach at start-up.",
  "Accounts (passwd/group)": "User and group accounts on this Linux system.",
  "Recent Files (XBEL)": "Files recently opened in Linux desktop programs.",
  "Unified Logs": "macOS system log of logins, sleep and wake events.",
  "Unified Logs (Lab)": "macOS system log of logins, sleep and wake events.",
  "macOS FSEvents": "macOS log of file and folder changes.",
  "Spotlight Store": "macOS search index of the files on disk.",
  "Privacy Grants (TCC)": "Permissions given to apps, such as camera or full disk access.",
  "Privacy Grant Risk": "App permissions that give wide access to the machine.",
  "Download Provenance (Quarantine)": "Where macOS recorded that a downloaded file came from.",
  "Downloads Without Source URL": "Downloads macOS recorded without a web address.",
  "Gatekeeper Configuration": "The macOS setting that checks programs before they open.",
  "App Intents": "Actions apps performed through Siri and Shortcuts.",
  "Recent Items (MRU)": "Recently opened files, apps and servers on macOS.",
  "Persistence (On-Disk Catalog)": "Launch agents and daemons set to start on their own.",
  "Volume Header Signature": "Disk header marks that show a volume is encrypted.",
  "FDE Volume State": "Whether the whole disk is encrypted.",
  "Document Extraction": "Matches found inside the text of documents and images.",
  "Files With No Findings": "Files that were read and had no matches.",
  "Hash Match": "A file whose hash is on the case hash list.",
  "Regex Hit": "Text that matched a pattern on the case list.",
  "PII Hit": "Personal data found in file text, such as emails or card numbers.",
  "Crypto Address Watchlist Hit": "A cryptocurrency address found on the watchlist.",
  "Executable Download": "A program file that arrived by download.",
  "Unusual-Hours Activity": "App use at hours when this machine is normally quiet.",
  "Autofill (Metadata)": "Form fields the browser saved for autofill.",
  "Sites Missing From History": "Sites found in browser data that are not in the history list.",
  "Recoverability Disclosure": "How much deleted data can still be recovered from the store.",
  "Cloud-Sync": "Folders synced to cloud storage.",
  "Dark-Web Apps": "Software for anonymous browsing, such as Tor.",
  "P2P Apps": "File-sharing software and the files it downloaded.",
  "Encryption & Anti-Forensics": "Tools that encrypt data or erase traces.",
  "Wallet Contents": "Crypto wallet files and what they hold.",
  "File Hash": "A fingerprint of each file's contents.",
  "Process Execution": "Programs started, taken from the Windows event logs.",
  "Account Changes": "Accounts created, changed or added to groups.",
  "Logon Events": "Successful and failed logins.",
  "Interactive Sessions": "Desktop sessions at the screen.",
  "RDP Sessions": "Remote desktop sessions.",
  "Service Installs": "Services installed or changed.",
  "Task Events": "Scheduled task activity.",
  "Log Tampering": "Events showing that a Windows log was cleared.",
  "Log Integrity": "Checks on whether event log files are complete.",
  "Event Record": "Other Windows event log entries.",
  "Podman Deleted File (Whiteout)": "Files deleted inside a container image layer.",
};
export const JARGON_MODULES = {
  "Threat Signals": "Checks for known-bad connections, hidden start-up entries and unusual programs.",
  "Live System": "What was running and connected when the scan was taken.",
  "Windows Live": "Windows records of what ran, what was opened and what starts on its own.",
  "Windows Lab": "Windows records that take longer to read, such as the file index and logs.",
  "Linux Live": "Linux records of logins, commands and what starts on its own.",
  "Linux Lab": "Linux records that take longer to read, such as the audit and system logs.",
  "macOS Live": "macOS records of what ran, what was opened and what starts on its own.",
  "macOS Lab": "macOS records that take longer to read, such as the search index and file changes.",
  "OS Artifacts": "Operating-system records such as installed programs, accounts and Wi-Fi networks.",
  "Event Lab": "Windows event logs read in full, such as logons, services and PowerShell.",
  "Keyword Hits": "Words and values from the case lists found in files.",
  "Encryption Risk": "Signs that a disk or file is encrypted.",
  "Artifact Risk": "Records from other artifacts that were scored for risk.",
  "Carved Files": "Files recovered from unused disk space.",
  "Carved Names": "File names recovered from unused disk space.",
  "Containers Lab": "Docker and Podman container contents.",
  "RAM Capture": "A copy of the machine's memory.",
  "Live Memory": "A copy of the machine's memory.",
  "Sysdiagnose": "Diagnostic bundle taken from an iPhone.",
  "Syslogs": "iPhone system logs.",
};
/** One plain line for a name that needs it: the artifact type first, else its module; null for plain names. */
export const jargonLine = (sub, moduleName, own) => JARGON[sub] ?? JARGON[own] ?? JARGON_MODULES[String(moduleName).replace(/Artifact/g, "Artifact")] ?? null;
