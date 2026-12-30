import { fmtInstant } from "./dom.js";
import { scrubModuleIds } from "../next/shell/names.js";
/**
 * Plain-language column headers and decoded cell values (CLAUDE.md §4A).
 *
 * §4A is explicit: "No raw OS field names or cryptic acronyms — never dwFileAttributes,
 * mft_record_number... Use File Path, Execution Time, User Account, File Size, Source Folder.
 * Decode hex flags, bitmasks and raw epoch timestamps into human-readable values."
 *
 * Every facts table rendered the raw snake_case key as its header, so an examiner read
 * `si_mft_changed_utc` and `is_directory`. That last one was a reported defect and not a cosmetic
 * one: a deleted DIRECTORY record showed a bare name with a `true`/`false` column nobody reads, so
 * a folder was indistinguishable from a file whose extension was missing — a real operator asked
 * what a row called `desktop` with no extension meant, and the answer was "it is a folder".
 *
 * Deliberately presentation-only. `is_directory` is emitted by six collectors across Windows, macOS
 * and Linux; renaming the FIELD would be a data-contract change rippling through all of them and
 * their tests, to fix something that is purely how a header is drawn. facts.json keeps its stable
 * machine-readable keys; only the rendering is human.
 */

/** Explicit headers where prettifying the key is not good enough. */
const FIELD_LABELS = {
  volume_created: "Formatted On",
  reformatted_between: "Reformatted Between",
  system_volume_formatted_utc: "System Drive Formatted",
  system_volume_formatted_note: "Format Date Note",
  remote_computer: "Remote Computer",
  signed_in_as: "Signed In As",
  last_saved_utc: "Last Saved",
  recent_position: "Position in Recent List",
  connected_now: "Connected Now",
  record_written_utc: "Record Last Written",
  first_installed_utc: "First Installed",
  install_count: "Times Installed or Updated",
  last_used_utc: "Last Used",
  package_id: "Package ID",
  newest_modified_utc: "Newest File Modified",
  sourceModuleId: "Source Module",
  raw_xml: "Event Record",
  checksumValid: "Checksum",
  confidence: "Confidence",
  confidenceTier: "Check Result",
  severity_basis: "Severity Basis",
  sourceSubArtifact: "Found In",
  matchKind: "Match Type",
  listName: "List Name",
  fieldName: "Field",
  matchedValue: "Matched Value",
  fullValue: "Full Value",
  seed_phrase: "Seed Phrase",
  master_private_key: "Master Private Key",
  private_keys: "Private Keys",
  decryption_source: "How Recovered",
  crack_hash: "Crack Hash",
  crack_hash_mode: "Hashcat Mode",
  crack_hash_file: "Crack Hash File",
  key_extraction: "Key Extraction",
  keychain_service: "Keychain Service",
  keychain_account: "Keychain Account",
  keychain_access_group: "Keychain Access Group",
  keychain_secret: "Keychain Secret",
  contextSnippet: "Context",
  offset: "Offset",
  occurrenceCount: "Occurrences",
  pages: "Pages",
  firstPage: "First Page",
  occurrences: "Each Place",
  pathCount: "Files",
  recordCount: "Records",
  records: "Found In Records",
  scoredAt: "Also At (Medium or above)",
  alsoFoundAt: "Also Found At",
  foundIn: "Found In",
  sourceHits: "Each Source",
  is_directory: "Item Type",
  imei: "IMEI",
  imsi: "IMSI",
  in_use_at_capture: "In Use at Capture",
  icloud_synced: "iCloud Synced",
  imei_2: "IMEI (SIM 2)",
  meid: "MEID",
  imei_source: "IMEI Source",
  end_rule: "How It Ended",
  collector_end_utc: "End Reported by Phone",
  mdm_profiles: "Mobile Device Management (MDM) Profiles",
  jailbreak_indicators: "Jailbreak Checks",
  // §4A: raw field names never ship as headers. sha256 is the digest of the one file a row names; source_doc_sha256 is the same
  // kind of digest, stamped on every row extracted from a file, and the value that proves two paths hold identical contents.
  sha256: "SHA-256",
  source_doc_sha256: "File SHA-256",
  same_content_as: "Same Content As",
  md5: "MD5",
  // Hash Collected Files: the digest of the file a row names, read after collection.
  file_md5: "File MD5",
  file_sha256: "File SHA-256",
  file_hashed_path: "File Read for Hash",
  file_hashed_size_bytes: "Size Hashed",
  file_hashed_utc: "Hashed At",
  file_hash_status: "File Hash Status",
  file_modified_utc: "Key File Last Changed",
  fingerprint_sha256: "Key Fingerprint (SHA-256)",
  extraction_method: "Text Extraction Method",
  ocr_confidence: "OCR Confidence %",
  content_class: "Content Type",
  content_class_reason: "Classification Reason",
  entity_hits: "Personal Data Found",
  source_root: "Source Folder",
  text_content: "Document Text",
  hex_preview: "Hex Preview",
  container_path: "Found Inside",
  container_depth: "Nesting Depth",
  page_count: "Pages",
  extraction_error: "Extraction Problem",
  file_name: "File Name",
  path: "File Path",
  size_bytes: "File Size",
  allocated_bytes: "Allocated Size",
  extent_count: "Pieces",
  extents: "Piece Files",
  record_number: "Record #",
  parent_record: "Parent Record #",
  parent_record_number: "Parent Record #",
  user_account: "User Account",
  original_path: "Original Path",
  original_size_bytes: "Original Size",
  deleted_utc: "Deleted",
  resident_data: "Content In Record",
  resident_content_base64: "Recovered Content",
  content_clusters: "Content Location",
  content_state: "Content State",
  path_status: "Path Status",
  path_source: "Path Source",
  si_created_utc: "Created",
  si_modified_utc: "Modified",
  si_mft_changed_utc: "Record Changed",
  si_accessed_utc: "Accessed",
  // Unified Logs: prettify() cannot say these plainly.
  approx_size: "Approx. Size",
  followed_by_unlock_s: "Unlocked After (s)",
  logging_process: "Logging Process",
  noise_class: "Exclusion Class",
  noise_reason: "Exclusion Reason",
  change_types: "Change Types",
  record_count: "Records Merged",
  notice_count: "Notices Combined",
  group_created_utc: "Group Created",
  group_created_by: "Created By",
  current_members: "Current Members",
  current_members_count: "Current Member Count",
  admins_count: "Admin Count",
  former_members: "Former Members",
  former_members_count: "Former Member Count",
  system_counterpart: "Other Party (System Log)",
  system_counterpart_name: "Other Party Name (System Log)",
  system_direction: "Direction (System Log)",
  system_answered: "Answered (System Log)",
  // ext4 jbd2 deleted-file recovery. `full_path` and `deleted_time_utc` are the same concepts the
  // $MFT tier above already labels as "File Path" and "Deleted" under different keys — labelled
  // here too so the two deleted-file tiers read identically rather than one saying "Full Path".
  full_path: "File Path",
  trash_drive: "Trash On Drive",
  deleted_time_utc: "Deleted",
  inode: "Inode Number",
  mode_octal: "Permissions (Octal)",
  links_count: "Hard Links",
  path_confidence: "Path Confidence",
  path_note: "Recovery Note",
  path_exists_now: "Path Exists Now",
  name_candidates: "Possible Names",
  modified_utc: "Modified",
  accessed_utc: "Accessed",
  changed_utc: "Record Changed",
  // Carving (Gateway #12; `format`/`offset`/`relative_path` are shared with other modules so carved-files.js labels those itself): `Recovered *` groups and `Carving Summary`.
  relative_path: "Saved In Report Folder As",
  dimensions: "Dimensions",
  camera: "Camera (EXIF)",
  taken: "Photo Taken (EXIF)",
  contents: "Contents",
  name_inside_file: "Name Inside File",
  compressed_on: "Compressed On",
  executables_inside: "Executables Inside",
  occurrence_count: "Copies Found",
  other_offsets: "Other Offsets",
  reassembled: "Reassembled",
  fragment_offsets: "Fragments",
  hash_match: "Hash Set Match",
  original_name: "Original Name",
  name_ceiling: "Naming Caveat",
  name_not_attributed: "Name Not Attributed",
  name_applies_to: "Name Applies To",
  headers_found: "Headers Found",
  failed_validation: "Failed Validation",
  not_relevant: "Not Relevant",
  duplicates: "Duplicates",
  kept: "Kept",
  why_dropped: "Reason Dropped",
  surface_verdict: "Surface Result",
  zero_percent: "Zeroed Blocks %",
  high_entropy_percent: "High-Entropy Blocks %",
  swept_percent: "Surface Swept %",
  stride_bytes: "Probe Step (bytes)",
};

/** Per-field value decoding. A bare true/false says nothing; Folder/File says what the row IS. */
const VALUE_LABELS = {
  is_directory: { true: "Folder", false: "File" },
  resident_data: { true: "Yes, stored in the record", false: "No, stored in clusters" },
  // the keyword hit's own words for where and how it matched
  fieldName: { text_content: "Document Text" },
  confidenceTier: { pattern: "Pattern Only", "pattern+context": "Pattern and Nearby Label", "pattern+checksum": "Valid Checksum", "pattern+checksum+context": "Valid Checksum and Nearby Label" },
  checksumValid: { true: "Passed", false: "Failed" },
  matchKind: { keyword: "Keyword", hash: "Hash", regex: "Pattern", yara: "YARA", "crypto-watchlist": "Crypto Address Watchlist" },
};

/** Title-case a snake_case key, keeping short all-caps tokens (id, utc, sid) readable. */
function prettify(key) {
  return key
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2") // camelCase analyzer keys read as words
    .split(/[_\s]+/)
    .filter(Boolean)
    .map((w) => {
      if (/^(utc|id|sid|uid|gid|ip|os|pid|url|usn|mft|pe|imei|mdm|sim|iccid|mac|usb|md5|dns|ssid|uuid|gps|ocr|exif)$/i.test(w)) return w.toUpperCase();
      if (/^sha\d+$/i.test(w)) return `SHA-${w.slice(3)}`;
      return w.charAt(0).toUpperCase() + w.slice(1);
    })
    .join(" ");
}

// Engine bookkeeping that stays in the data and exports but never shows on screen (docs/manual/23-writing-and-design-standard.md 23.9 rule 18).
const HIDDEN_FIELDS = new Set(["finding_refs", "rule_id", "rule_source", "finding_id"]);
/** True for a field the report never shows: finding references and correlation rule ids. */
export const isHiddenField = (key) => HIDDEN_FIELDS.has(key);

/** The column header for a field key. */
export function fieldLabelFor(key, convertedInstant = false) {
  if (!key) return "";
  // Only a column the report re-renders in the display zone drops "UTC"; the header toggle then states the zone.
  return FIELD_LABELS[key] ?? prettify(((convertedInstant && key.replace(/_utc$/i, "")) || key).replace(/^data_(?=.)/, "")); // event-log "data_" prefix is plumbing
}

/** The displayed value for a field, decoded where the raw form is not human-readable.
 *  Returns the value unchanged when there is no decoding for it. */
export function fieldValueFor(key, value) {
  if (value == null || value === "") return value;
  if (typeof value === "string") value = scrubModuleIds(value);
  if (JSON_LISTS[key] && String(value).startsWith("[")) return jsonList(JSON_LISTS[key], value);
  if (SCANNER_TEXT.test(key) && typeof value === "string") value = easyWords(calmCaps(devFree(value)));
  if (typeof value === "string" && /^\s*[[{]/.test(value) && value.length > 2 && !/text|snippet|content|script|preview/i.test(key)) { const j = plainJson(value); if (j != null) return j; } // rule 28: raw JSON never shows as the value
  if (key === "confidence" && typeof value === "string") { const m = /^(weak|plausible|validated|confirmed):\s*(.*)$/i.exec(value); if (m) return m[1][0].toUpperCase() + m[1].slice(1).toLowerCase() + (m[2] ? ` \u00b7 ${m[2].replace(/ \+ /g, ", ")}` : ""); }
  if (/^(contextSnippet|context)$/.test(key) && typeof value === "string" && /^[A-Za-z0-9+/]{40,}={0,2}\u2026?$/.test(value)) { const d = decodeBase64(value.replace(/\u2026$/, "").replace(/=+$/, "").padEnd(Math.ceil(value.replace(/\u2026$/, "").replace(/=+$/, "").length / 4) * 4, "=")); if (d !== value) return d; }
  if (BASE64_KEY.test(key) && !/^Thumbnail/i.test(key) && typeof value === "string") return decodeBase64(value);
  const map = VALUE_LABELS[key];
  if (key === "fieldName" && typeof value === "string" && !map?.[value]) return FIELD_LABELS[value] ?? (/^[a-z][a-z0-9_]*$/.test(value) ? prettify(value) : value); // the name of the field a match came from reads as that field's label
  if (!map) return prettyEnum(value);
  return map[String(value).toLowerCase()] ?? prettyEnum(value);
}

// Scanner-written explanations (rule 56): capitals used for emphasis read as plain words; extracted evidence is never touched.
const SCANNER_TEXT = /(^|_)(note|ceiling|disclosure|statement|fidelity|meaning|indicator|detail|examination_note|caveat|reason|mechanism|relevance)$/;
// Development references never reach the report (older scans wrote them): drop any bracket or sentence that cites one.
const DEV_REF = /Gateway\s*#\s*\d|§\s*\d|CLAUDE\.md|Planning\.md/i;
const devFree = (t) => t.replace(/\s*\([^()]*\)/g, (m) => (DEV_REF.test(m) ? "" : m)).split(/(?<=[.!?])\s+/).filter((x) => !DEV_REF.test(x)).join(" ");
const easyWords = (t) => t.replace(/\b(not )?probed\b/gi, (_, n) => (n ? "not checked" : "checked"));
const ACRONYMS = new Set(["FDE", "RAM", "USB", "DMI", "SMBIOS", "ARP", "NTFS", "SHA", "LNK", "TCC", "MRU", "SSH", "PII", "UTC", "URL", "DNS", "UUID", "MAC", "IOC", "VSS", "MFT", "USN", "WMI", "PCI", "LEI", "BIOS", "GPS", "SIM", "UPI", "PAN", "API", "VPN", "GUI", "CLI", "APFS", "EFI", "AVML", "UEFI", "IPS", "IPV", "HTTP", "HTTPS", "TLS", "SSD", "HDD", "PDF", "ISO", "XML", "JSON", "CSV", "SQL", "OCR", "EXIF", "RDP", "SID", "UID", "GID", "PID", "BSD", "OS", "IP", "ID"]);
const calmCaps = (t) => t.replace(/\b[A-Z]{2,}\b/g, (w) => (ACRONYMS.has(w) ? w : w.toLowerCase())).replace(/(^|[.!?]\s+)([a-z])/g, (_, a, c) => a + c.toUpperCase());
const scalarText = (v) => (v == null ? "" : typeof v === "object" ? "" : String(v));
/** Raw JSON arrays and objects as short plain text: scalar lists joined, nested lists counted; null when it will not parse or is empty. */
function plainJson(text) {
  let j; try { j = JSON.parse(text); } catch { return null; }
  const count = (n, one, many) => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;
  if (Array.isArray(j)) {
    if (!j.length) return null;
    if (j.every((x) => x == null || typeof x !== "object")) return j.map(scalarText).filter(Boolean).join(" \u00b7 ");
    return count(j.length, "entry", "entries");
  }
  if (j && typeof j === "object") {
    const e = Object.entries(j); if (!e.length) return null;
    return e.map(([k, v]) => (v != null && typeof v === "object" ? `${k} (${Array.isArray(v) ? v.length : Object.keys(v).length})` : `${k}: ${scalarText(v)}`)).join(" \u00b7 ");
  }
  return null;
}
const ENUM_RE = /^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$/;
/** True for a field that only repeats another on the same artifact (the match type says again what the entity type says). */
export const isRedundantField = (key, F) => (key === "confidenceTier" && F?.confidence != null && F.confidence !== "") || key === "matchKind" && /^pii:/i.test(String(F?.matchKind ?? "")) && F?.entityType != null && F.entityType !== "";
const ENUM_NAMES = {
  CRYPTO: "Cryptocurrency Address", IN_AADHAAR: "Aadhaar Number", IN_PAN: "PAN Number", IN_GSTIN: "GST Number", IN_IFSC: "IFSC Code", IN_UPI_ID: "UPI ID", IN_TIN: "Tax Identification Number",
  IBAN_CODE: "Bank Account (IBAN)", BANK_ACCOUNT_NUMBER: "Bank Account Number", SWIFT_CODE: "SWIFT Code", EMAIL_ADDRESS: "Email Address", PHONE_NUMBER: "Phone Number",
  CREDIT_CARD: "Card Number", CARD_SECURITY_CODE: "Card Security Code", IP_ADDRESS: "IP Address", MAC_ADDRESS: "MAC Address", API_KEY: "API Key", SIM_ICCID: "SIM Number",
  CRYPTO_SEED_PHRASE: "Seed Phrase", PRIVATE_KEY: "Private Key", CLOUD_ACCESS_KEY: "Cloud Access Key", DB_CONNECTION_STRING: "Database Connection String",
  PAYMENT_GATEWAY_KEY: "Payment Gateway Key", PAYMENT_GATEWAY_LINK: "Payment Link", PASSPORT_NUMBER: "Passport Number", GPS_COORDINATES: "GPS Coordinates",
  TOR_ONION_ADDRESS: "Tor Onion Address", TELEGRAM_HANDLE: "Telegram Handle", SOCIAL_MEDIA_HANDLE: "Social Media Handle", US_SSN: "US Social Security Number", US_EIN: "US Employer ID",
  UK_NINO: "UK National Insurance Number", EU_VAT_ID: "EU VAT Number", USER_PROCESS: "User Process", BOOT_TIME: "Boot Time",
};
/** Display only: SHOUTING_SNAKE enum values read as plain labels; the raw value stays in exports. */
export const prettyEnum = (v) => (typeof v === "string" && (ENUM_RE.test(v) || Object.hasOwn(ENUM_NAMES, v)) ? (ENUM_NAMES[v] ?? v.toLowerCase().replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase())) : v);

// base64 payload fields read as the text they hold, or as a plain size when they hold bytes
const BASE64_KEY = /base64$/i;
function decodeBase64(b) {
  if (b.length < 4 || !/^[A-Za-z0-9+/=\s]+$/.test(b)) return b;
  let bytes;
  try { bytes = Uint8Array.from(atob(b.replace(/\s+/g, "")), (c) => c.charCodeAt(0)); } catch { return b; }
  const bin = `Binary content, ${bytes.length.toLocaleString("en-US")} bytes`;
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return /[\u0000-\u0008\u000e-\u001f]/.test(text) ? bin : text;
  } catch { return bin; }
}

// The correlation engine stores its finding steps and coverage rules as JSON arrays; shown as numbered lines.
const JSON_LISTS = {
  occurrences: (x) => x.snippet != null && [x.at, fieldName(x.field), x.page && "p." + x.page, plainSnippet(x.snippet)].filter(Boolean).join(" · "),
  sourceHits: (x) => x.src != null && [x.src, x.sev, x.conf, x.at, fieldName(x.field), plainSnippet(x.snippet)].filter(Boolean).join(" · "),
  steps: (x) => x.step && [x.step, fmtInstant(x.act_utc), x.item, x.account].filter(Boolean).join(" · "),
  rules: (x) => x.rule_id && `${x.name ?? ""}: ${x.status ?? ""}${x.found ? ` (${x.found} found)` : ""}`,
};

const fieldName = (f) => (f === "raw_xml" ? "Event Record" : f ? prettify(String(f)) : f);
const plainSnippet = (t) => (t == null ? t : String(t).replace(/<[^>]*>?/g, " ").replace(/^[^<]*?>/, "").replace(/\s+/g, " ").trim());

function jsonList(line, value) {
  let list;
  try { list = JSON.parse(value); } catch { return value; }
  const lines = Array.isArray(list) ? list.map((x) => (x && typeof x === "object" ? line(x) : null)) : [];
  return lines.length && lines.every(Boolean) ? lines.map((t, i) => `${i + 1}. ${t}`).join("\n") : value;
}

// Spotlight property names that occur in hit contexts, as plain labels; anything else is split into words.
const SPOTLIGHT = { DurationSeconds: "Duration (s)", BitsPerSample: "Bits Per Sample", PhotosSceneClassificationConfidences: "Photo Scene Confidence", TextContentLanguage: "Text Language", PrimaryTextEmbedding: "Text Embedding", Authors: "Authors", StaticInterestScore: "Interest Score", KeyphraseConfidences: "Keyphrase Confidence", ContentRating: "Content Rating", PageWidth: "Page Width", PageHeight: "Page Height", NumberOfPages: "Number of Pages", EncodingApplications: "Encoding Application", PhotoEmbedding: "Photo Embedding", AudioBitRate: "Audio Bit Rate", VideoBitRate: "Video Bit Rate", TotalBitRate: "Total Bit Rate", SecurityMethod: "Security Method", Creator: "Creator", FNumber: "F-Number", GPSDestBearing: "GPS Bearing", PixelWidth: "Pixel Width", PixelHeight: "Pixel Height", Copyright: "Copyright", ProfileName: "Colour Profile", SupportFileType: "Support File Type", AudioEncodingApplication: "Audio Encoder", FocalLength35mm: "Focal Length (35mm)", FocalLength: "Focal Length", ContentTypeTree: "Content Type Tree", ISOSpeed: "ISO Speed", ExposureMode: "Exposure Mode", Aperture: "Aperture", Latitude: "Latitude", Longitude: "Longitude", Altitude: "Altitude", ContainerIdentifier: "Container ID", IsShared: "Shared", NamedLocation: "Named Location", Title: "Title", WhiteBalance: "White Balance", ImageDirection: "Image Direction", MeteringMode: "Metering Mode", FlashOnOff: "Flash", Version: "Version", HasAlphaChannel: "Has Alpha Channel", ExposureTimeSeconds: "Exposure Time (s)", RedEyeOnOff: "Red-Eye Reduction", Album: "Album", RecordingYear: "Recording Year", MediaTypes: "Media Types", DataOwnerType: "Data Owner Type", Locked: "Locked", LastUsedDate_Ranking: "Last Used (Ranking)" };
/** Plain name for a kMDItem Spotlight property key (with or without the kMDItem prefix). */
export const spotlightName = (k) => { const b = String(k).replace(/^_?kMDItem/, ""); return SPOTLIGHT[b] ?? b.replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/_/g, " "); };
