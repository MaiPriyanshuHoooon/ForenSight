using System.CommandLine;
using ForenSight.Core;
using ForenSight.Modules;
using ForenSight.Modules.Licensing;

// ForenSight CLI — headless entry point. Every module is invocable here before any GUI
// wiring; the GUI is a thin shell over this same registry + ScanRunner (Planning.md §19
// CLI-first — see ForenSight.Modules.ModuleRegistration and ForenSight.Core.ScanRunner,
// both shared verbatim with ForenSight.Gui, not reimplemented there).

var registry = ModuleRegistry.CreateDefault().RegisterDefaults();

var root = new RootCommand("ForenSight — on-scene DFIR triage (read-only, offline-first).");

// ---- triage list-modules --------------------------------------------------------------
var listCommand = new Command("list-modules", "List modules applicable to this host OS.");
listCommand.SetAction(_ =>
{
    var host = HostOsDetector.Current;
    Console.WriteLine($"Host OS: {host}");
    var modules = registry.ForHost(host);
    if (modules.Count == 0)
    {
        Console.WriteLine("(no modules apply to this host)");
        return 0;
    }

    Console.WriteLine($"{modules.Count} module(s):");
    foreach (var m in modules)
        Console.WriteLine($"  {m.Id,-28} {m.DisplayName}  [{string.Join(",", m.SupportedOs)}]");
    foreach (var kind in new[] { TargetKind.AndroidDevice, TargetKind.IosDevice })
    {
        var phone = registry.ForHost(host, kind);
        if (phone.Count == 0)
            continue;
        Console.WriteLine($"Phone modules ({kind}; scan with --device):");
        foreach (var m in phone)
            Console.WriteLine($"  {m.Id,-28} {m.DisplayName}");
    }
    return 0;
});
root.Subcommands.Add(listCommand);

// ---- triage devices -------------------------------------------------------------------
// Lists phones on the USB bus (Gateways #26/#27). Read-only toward the phone and the host: adb devices /
// getprop and idevice_id / ideviceinfo, nothing else. Never starts a pairing.
var devicesSidecarOption = new Option<string?>("--sidecar") { Description = "Sidecar base holding mobile/adb and mobile/libimobiledevice. Default: auto-resolved like 'scan'." };
var devicesCommand = new Command("devices", "List phones connected over USB (Android via adb, iPhone via libimobiledevice).");
devicesCommand.Options.Add(devicesSidecarOption);
devicesCommand.SetAction(async (parseResult, cancellationToken) =>
{
    var footprint = new FootprintLog();
    var result = await ForenSight.Modules.Mobile.DeviceDiscovery.ListAsync(
        SidecarBase.Resolve(parseResult.GetValue(devicesSidecarOption)), footprint, cancellationToken);
    foreach (var note in result.Notes)
        Console.Error.WriteLine($"Note: {note}");
    if (result.Devices.Count == 0)
        Console.WriteLine("(no phones found)");
    else
    {
        Console.WriteLine($"{result.Devices.Count} phone(s):");
        foreach (var d in result.Devices)
        {
            Console.WriteLine($"  {d.Target,-36} {P(d.Model) ?? "(unknown model)"} · {P(d.OsVersion) ?? "(unknown OS)"} · {d.ConnectedVia}");
            Console.WriteLine($"  {"",-36} {(d.Ready ? "READY" : "NOT READY")}: {d.State}{(d.Action is null ? "" : " — " + d.Action)}");
        }
    }
    // No report folder exists for this command, so its footprint (every adb / idevice* spawn, and what those
    // tools leave on this computer) is printed instead of being discarded.
    Console.Error.WriteLine("Footprint of this command:");
    foreach (var entry in footprint.Snapshot())
        Console.Error.WriteLine($"  [{entry.Kind}] {entry.Detail.Replace('\n', ' ').Replace('\r', ' ')}".Select(c => char.IsControl(c) ? '?' : c).ToArray());
    return 0;
});
root.Subcommands.Add(devicesCommand);

// ---- triage verify-raw-dev -------------------------------------------------------------
// DEV/LAB verification, not a collection surface: the Real-Host Verification Gate's oracle for the
// raw NTFS route. Reads every file in a directory BOTH ways (raw volume + standard file API) and
// compares SHA-256, so LZNT1 decompression of compressed $DATA is proven against the OS's own bytes
// on the files where both routes work, rather than merely "returning something". Writes nothing.
var verifyDirOption = new Option<string>("--dir") { Description = "Directory whose files to read both ways (e.g. C:\\Windows\\System32\\winevt\\Logs).", Required = true };
var verifyPatternOption = new Option<string>("--pattern") { Description = "Filename pattern.", DefaultValueFactory = _ => "*" };
var verifyFootprintOption = new Option<bool>("--footprint") { Description = "Also print the raw reader's footprint disclosures, which name the reason for every refusal." };
var verifyCommand = new Command("verify-raw-dev", "DEV/LAB: read a directory's files by BOTH the raw-volume and file-API routes and compare SHA-256.");
foreach (var o in new Option[] { verifyDirOption, verifyPatternOption, verifyFootprintOption })
    verifyCommand.Options.Add(o);
verifyCommand.SetAction(parseResult =>
{
    var dir = parseResult.GetValue(verifyDirOption)!;
    if (!Directory.Exists(dir))
    {
        Console.Error.WriteLine($"No such directory: {dir}");
        return 1;
    }

    var (files, footprint) = ForenSight.Modules.Windows.RawRouteVerification.Run(dir, parseResult.GetValue(verifyPatternOption)!);
    foreach (var f in files)
    {
        Console.WriteLine($"{Path.GetFileName(f.Path),-52} {f.Bytes,12:N0}  raw={f.RawSha256?[..16] ?? "-",-16} api={f.ApiSha256?[..16] ?? "-",-16} {f.Verdict}");
        if (f.Layout is not null && parseResult.GetValue(verifyFootprintOption))
            Console.WriteLine($"      layout: {f.Layout}");
    }

    if (parseResult.GetValue(verifyFootprintOption))
        foreach (var e in footprint)
            Console.WriteLine($"  [footprint] {e.Detail}");

    var counts = files.GroupBy(f => f.Verdict.Split(new[] { ' ' }, 2)[0]).OrderBy(g => g.Key);
    Console.WriteLine($"\n{files.Count} file(s): {string.Join(", ", counts.Select(g => $"{g.Key}={g.Count()}"))}");
    // A DIFFER is the one outcome that means the raw route produced WRONG bytes — fail loudly.
    return files.Any(f => f.Verdict.StartsWith("DIFFER", StringComparison.Ordinal)) ? 1 : 0;
});
root.Subcommands.Add(verifyCommand);

// ---- triage scan ----------------------------------------------------------------------
var moduleOption = new Option<string?>("--module", "-m")
{
    Description = "Module id to run. Accepts a single id, a comma-separated list, or 'all' " +
                  "(every module the registry exposes for this host OS, in registry order). " +
                  "'all' is standalone — it cannot be combined with explicit ids. Mutually " +
                  "exclusive with --template — supply exactly one.",
};
var templateOption = new Option<string?>("--template")
{
    Description = "A named scan-template id (or a path to a single-template JSON " +
                  "file) that expands to the same -m/--lab/opt-in-flag inputs. Resolution order: " +
                  "a matching id in '<sidecar>/templates/triage_profile.json' (USB override, " +
                  "searched first), then a matching id in the embedded default catalog (quick-" +
                  "triage / full-forensic-sweep / usb-device-focus), then the value as a literal " +
                  "filesystem path to a single-template JSON file. Mutually exclusive with " +
                  "--module/-m — supply exactly one. A template-named module id that isn't " +
                  "entitled by the current licence or isn't supported on this host is skipped " +
                  "and disclosed, never a hard failure of the whole run.",
};
var targetOption = new Option<string?>("--target", "-t") { Description = "Target path/volume to read (read-only). Required for a computer scan; omit it with --device." };
var iosBackupPasswordFileOption = new Option<string?>("--ios-backup-password-file")
{
    Description = "iPhone only: a file whose first line is the owner's EXISTING backup password, for a phone that already " +
                  "encrypts its backups. Read into memory only; never logged. Without it such a phone is not backed up " +
                  "(device info, apps and crash logs still run) and the report says a password is required.",
};
var phoneDataOption = new Option<string?>("--phone-data")
{
    Description = "Phone only: the data categories to collect, as a comma list — iPhone: os, browser, comms, whatsapp, photos, notes; " +
                  "Android: os, comms, photos (the report's phone groups). Omitted = all; 'none' = the Device row only. The Device row is always collected. " +
                  "iPhone: any category takes the encrypted backup.",
};
var deviceOption = new Option<string?>("--device")
{
    Description = "Scan a phone connected over USB instead of this computer: android:<serial> or ios:<udid>, " +
                  "exactly as 'triage devices' prints it (Gateways #26/#27). Mutually exclusive with --target and " +
                  "--template; '-m all' then means every phone module for that platform. The scan changes the phone " +
                  "in the disclosed ways listed in the report's Scan Integrity view.",
};
// Ship plan §4.1a: defaults to <medium root>/cases so an operator need not invent a location, and so
// case data sits beside sidecar/ rather than inside versions/, surviving both an update and a rollback.
var outputOption = new Option<string>("--output", "-o")
{
    Description = "Report output directory — the only path this run writes to. Each run lands in its own " +
                  "<output>/<case-number>/ sub-folder. Default: the 'cases' folder at the tool medium's root " +
                  "(beside sidecar/ and versions/, resolved from the binary's own location, never a hardcoded " +
                  "path), so cases survive `triage update apply` and `triage update rollback`. An explicit " +
                  "--output always wins and is never second-guessed.",
    DefaultValueFactory = _ => ToolMedium.DefaultCasesDirectory(),
};
var labOption = new Option<bool>("--lab", "-l") { Description = "Lab Mode: unlock heavy analysis (default is fast Live Triage)." };
var sidecarOption = new Option<string?>("--sidecar")
{
    Description = "Base directory holding the keywords/, keywords-regex/, hashsets/, yara/, " +
                  "yara-rules/ and encryption/ sidecar folders (keyword lists, hashsets, YARA rules, " +
                  "encryptor-process dictionary + thresholds — always local tool media, never the " +
                  "target or the network). Default: the binary's own directory.",
};
var encryptionFileTriageOption = new Option<bool>("--encryption-file-triage")
{
    Description = "Enable the Encryption/FDE file-triage stage on the File Category walk — EFS " +
                  "bit + archive encryption bit + Shannon-entropy of unclassified large residue. Off " +
                  "by default (no extra file-body reads without it).",
};
var bitlockerKeyOption = new Option<bool>("--bitlocker-recovery-key")
{
    Description = "OPT-IN: read the BitLocker recovery key/protectors the OS already holds (Windows-" +
                  "only, needs elevation, reads a real secret disclosed in the footprint log + report). " +
                  "Off by default → protector presence/type only.",
};
var wifiPasswordsOption = new Option<bool>("--wifi-passwords")
{
    Description = "OPT-IN: read saved Wi-Fi passwords in cleartext (needs elevation, reads a real " +
                  "secret disclosed in the footprint log + report). Off by default because it decrypts a " +
                  "credential store. On macOS this is now done by decrypting the System keychain " +
                  "IN-PROCESS against /private/var/db/SystemKey — no `security` shell-out, so ZERO " +
                  "authorization dialogs on the target and no per-scan cap (the old path raised one dialog " +
                  "per network — 63 on a measured host). Windows uses `netsh`, Linux reads the PSK files; " +
                  "both are non-interactive. Network names, security type, first/last connected and " +
                  "auto-join need no elevation and are always collected without this flag.",
};
var activeNetworkSweepOption = new Option<bool>("--active-network-sweep")
{
    Description = "OPT-IN: active subnet device discovery for Live/IoC. Sends one UDP datagram " +
                  "per candidate host on eligible /24-or-narrower interfaces to make the host's own " +
                  "IP stack ARP-resolve them, then re-reads the passive ARP cache. Emits packets " +
                  "onto the LAN, observable by other machines on that segment — fully footprint-" +
                  "disclosed (subnets + datagram count). Skipped in Lab Mode. Off by default.",
};
var reverseDnsOption = new Option<bool>("--reverse-dns")
{
    Description = "OPT-IN: resolve Live/IoC remote socket endpoints to hostnames (PTR). Each lookup " +
                  "is a DNS query made FROM the target machine using the target's own resolver — " +
                  "outbound traffic the operator cannot recall, visible to that resolver and possibly " +
                  "logged by the suspect's infrastructure. Capped at 256 distinct addresses and fully " +
                  "footprint-disclosed. The raw IP is always kept; the hostname is an extra column. " +
                  "Off by default; when off, a blank hostname means 'not looked up'.",
};
var externalIpOption = new Option<bool>("--external-ip")
{
    Description = "OPT-IN: look up the target's public IP for Live/IoC via one HTTPS GET to " +
                  "api.ipify.org. This is the ONLY outbound request the tool makes — on a seized " +
                  "machine it is egress the operator cannot recall, visible in the suspect's own " +
                  "network logs. Off by default; when off, the footprint log records that the " +
                  "external IP was deliberately not sought.",
};
// Gateway #19 §5 Q3 — recency CLASSIFIER, not a filter, and OFF by default. A default-on age cutoff
// would silently change what every scan reports, and in possession cases the oldest artifact is
// frequently the most probative.
var sinceOption = new Option<int?>("--since")
{
    Description = "OPT-IN: classify facts older than N days as 'stale' so the report hides them behind " +
                  "the noise toggle. It NEVER drops anything — stale facts remain in the report (one " +
                  "click away) and in facts.json in full. Off by default: an age cutoff that ran on " +
                  "every scan would quietly hide the historic tail that possession cases rely on.",
};
var reportCapOption = new Option<int?>("--report-fact-cap")
{
    Description = "Facts per sub-artifact inlined into report.html (default 5000, 0 = unlimited). " +
                  "The cap exists because a full-system scan produced a 177 MB report no browser could " +
                  "open. The cap is ABSOLUTE, findings included: facts scored Medium or above, and every " +
                  "Critical FDE/IoC finding, get FIRST CLAIM on it (most severe, newest first) so they are " +
                  "trimmed last and least, but a table whose findings alone exceed the cap still trims. " +
                  "facts.json is never capped.",
};
var screenshotOption = new Option<bool>("--screenshot")
{
    Description = "OPT-IN: capture a desktop screenshot for Live/IoC, " +
                  "written to --output only. macOS-implemented in v1; Windows/Linux accept the " +
                  "flag but disclose it as inert.",
};
var captureRamOption = new Option<bool>("--capture-ram")
{
    Description = "OPT-IN: capture physical RAM. " +
                  "NEVER in the default pass — it is slow (multi-GB), loads a kernel driver/" +
                  "module on Windows/Linux (fully disclosed in the footprint log), and writes the " +
                  "image ONLY to --output/external media. macOS has no physical image (Apple Silicon) " +
                  "— it collects logical volatile state instead. Off by default.",
};
var contentExtractionOption = new Option<bool>("--content-extraction")
{
    Description = "OPT-IN: Lab-Mode Document + OCR Content Extraction. " +
                  "Requires --lab too — Lab Mode alone does not enable it. Parses " +
                  "PDF/Office/RTF/text/EML/MSG bodies (+bounded-depth attachments) under --target and, " +
                  "for images/scanned PDFs, OCRs via a vendored sidecar tesseract/pdfium CLI. Off by " +
                  "default (no extra file-body reads without it).",
};
var noOcrOption = new Option<bool>("--no-ocr")
{
    Description = "OPT-OUT, only meaningful with --lab --content-extraction: skip OCR. Documents, e-mails and " +
                  "PDFs with a text layer are still read in full; images and scanned/image-only PDF pages are not " +
                  "read for text and the OCR sidecar is never started. OCR is the slowest part of a Lab scan. " +
                  "The footprint log counts what was skipped.",
};
var allEventIdsOption = new Option<bool>("--all-event-ids")
{
    Description = "OPT-OUT: collect EVERY event record from every channel in Lab Mode, not just the " +
                  "investigative target set (logon, process creation, scheduled task, account and group " +
                  "change, Kerberos/NTLM, share access, service install, PowerShell script block, Sysmon, " +
                  "log clearing). The target set is applied by default: measured on a real Windows host " +
                  "the generic 'Event Record' bucket was dominated by app-install, notification and " +
                  "state-repository plumbing no investigation reads. Dismissal is by what the record IS " +
                  "(its own event ID), never by which channel it came from; the exact dismissed count and " +
                  "per-channel breakdown are always disclosed in the footprint log; and any record that " +
                  "maps to a finding bucket — 1102/104 log clearing included — is collected either way.",
};
var allLogRecordsOption = new Option<bool>("--all-log-records")
{
    Description = "OPT-OUT: collect EVERY line from the Linux journald, syslog and package-history " +
                  "walks, not just records that evidence an actor action. The target set is applied by " +
                  "default: measured on a real Ubuntu host the Lab tier collected 197,312 journald facts, " +
                  "96.7% of them routine info-level output from producers no investigation reads (systemd " +
                  "unit lifecycle, kernel boot enumeration, dbus, cups, NetworkManager). Selection is by " +
                  "WHAT PRODUCED the record, never by where it sits, and it is deliberately not a severity " +
                  "filter — a kernel warning is high priority and evidence of nothing, while 'session " +
                  "opened for user root' is info-level and is what an investigation is looking for. " +
                  "Authentication, account/group changes, scheduled execution, package installs, container " +
                  "runtimes, remote access and mounts are collected, and the journal/audit tamper trail is " +
                  "kept unconditionally. Dismissed counts are always disclosed in the footprint log.",
};
var keepServicingOption = new Option<bool>("--keep-servicing-artifacts")
{
    Description = "OPT-OUT: report the machine-generated files the three whole-volume NTFS walks suppress " +
                  "by default — (a) Windows component-store/servicing artifacts (.cat/.manifest/.mum/.mui/" +
                  ".cdf-ms, and vendor component identities like '~31bf3856ad364e35~arm64~~10.0.26100'), " +
                  "(b) framework and build payload (.dll/.winmd/.pdb/.pckgdep/.metadata/.pri/.pak/" +
                  ".regtrans-ms/.log1/.log2, and machine-generated temp names like 'APPX1A2B.tmp'), and " +
                  "(c) an installed application's own assets (.js/.css/.svg/.xml/.json/.png resolving under " +
                  "Program Files, ProgramData, a walked \\Windows subtree or a profile's AppData — never " +
                  "under a user's own folders). Measured on real Windows sweeps: (a) alone was 99.97% of the " +
                  "deleted-record walk, consuming its entire 200,000 cap before it reached a single user " +
                  "document, plus 62% of the $MFT timeline and 54% of the $UsnJrnl; (b) and (c) were a " +
                  "further 46% of the deleted records and roughly a third of the timeline. Suppression is by " +
                  "what the file provably IS, never by where it sits alone and never by whether the record's " +
                  "path resolved — an unlocated record is always kept. The application's PRESENCE is still " +
                  "reported in full by Installed Applications, and files hidden here are still hashed and " +
                  "scanned for malware. Exact suppressed counts are always disclosed in the footprint log.",
};

var includeSystemDeletionsOption = new Option<bool>("--include-system-deletions")
{
    Description = "OPT-OUT: report EVERY deleted $MFT record, including the ones the operating system " +
                  "deleted while maintaining itself. By default the deleted-record walk runs in " +
                  "USER-DELETED-ONLY mode and reports what a PERSON deleted: it drops records resolving " +
                  "under \\Windows, \\Program Files, \\Program Files (x86), \\ProgramData and " +
                  "\\System Volume Information, and keeps an UNLOCATED record (one whose parent chain " +
                  "no longer resolves) only when its name is a user document, script or archive type. " +
                  "Measured on a real Windows 11 host that nobody had deleted anything on, the walk " +
                  "still produced tens of thousands of records that were purely Windows Update and the " +
                  "component store removing their own files. Every folder a person made is still in " +
                  "scope, including one at the volume root such as \\Work — the mode drops the five " +
                  "named vendor trees rather than keeping only a blessed list. USE THIS FLAG when an " +
                  "intruder staging and deleting payload inside a system tree is the subject of the " +
                  "examination: the default mode does NOT report that. Dropped counts are always " +
                  "disclosed in the footprint log.",
};

var allFilesystemRecordsOption = new Option<bool>("--all-filesystem-records")
{
    Description = "OPT-OUT: enumerate EVERY record on the target volume in the three NTFS walks ($MFT " +
                  "timeline, $MFT deleted-record walk, $UsnJrnl), instead of the declared Gateway #24 §7 " +
                  "collection scope. By default an OPERATING-SYSTEM volume (one carrying \\Windows\\System32) " +
                  "is walked only under the roots that record an actor's actions — the volume root itself, " +
                  "Users, ProgramData, Program Files, $Recycle.Bin, and the specific Windows subtrees holding " +
                  "execution, persistence, registry, event-log, print, SRUM and device evidence. Everything " +
                  "else under \\Windows is vendor payload (the component store, driver store, servicing and " +
                  "update caches), which records what Microsoft shipped rather than what a person did. A " +
                  "volume with no \\Windows\\System32 is a data volume and is walked in FULL either way. The " +
                  "roots actually walked are always listed verbatim in the footprint log, and a record whose " +
                  "path could not be resolved is always kept. Use this when the OS payload itself is the " +
                  "subject of the exam.",
};

var allContainerLogsOption = new Option<bool>("--all-container-logs")
{
    Description = "OPT-OUT: collect EVERY line of every container's stdout/stderr, uncapped, instead of " +
                  "the enumerated security-indicator ruleset. By default a container log line is collected " +
                  "only when it matches one of nine rules — credential/private-key exposure, authentication " +
                  "failure, privilege escalation, container escape, shell or interpreter execution, web " +
                  "attack and administrative endpoints, persistence, exfiltration channels, and errors/faults " +
                  "— and the rule that matched is recorded on the fact as 'matched_rule'. Matching lines are " +
                  "then capped at 5,000 per container, OLDEST dropped first. Every log also gets a " +
                  "'Container Log Summary' fact naming the file's absolute path on the target, its size, its " +
                  "total line count and exactly what was dropped. THE LIMITATION: the keyword/PII/hash " +
                  "analyzers run over collected facts, so an unmatched line is never offered to them and " +
                  "nothing else reads the container storage root — use this flag when the log body itself is " +
                  "the subject of the exam. Container identity, lifecycle, image, bind mounts, privilege and " +
                  "network posture, volumes, the writable upper layer and its whiteouts are collected in full " +
                  "either way and are unaffected by this flag.",
};

var hashAllOption = new Option<bool>("--hash-all")
{
    Description = "OPT-IN: widen collection-time hashing. Requires --lab too. Does two things: (1) widens " +
                  "the sweep from Downloads/Desktop/removable media to EVERY readable file on the fixed " +
                  "volume(s) — stock system directories included, deliberately, since that is where a " +
                  "planted binary blends in best — narrowable with --hash-scope; and (2) hands that sweep to " +
                  "SIZE-LESS known-bad sets as well. The 500MB per-file cap still applies: this widens WHERE " +
                  "we look, never how big one file may be. Without it, a size-less set (a plain hash-per-line " +
                  "list, e.g. the abuse.ch export) is scoped to catalog-matched files only — because it " +
                  "cannot prefilter, so every candidate given to it is opened, measured at 6.12GB across " +
                  "three directories on a real host. A SIZED set always gets the full sweep in both modes: " +
                  "it rejects non-candidates from directory metadata alone, at zero read cost.",
};
var hashScopeOption = new Option<string[]>("--hash-scope")
{
    Description = "Repeatable. Narrows the --hash-all malware sweep to the named root(s) — a mounted " +
                  "volume OR any directory, e.g. --hash-scope /Users --hash-scope /Applications, or " +
                  "--hash-scope /Volumes/EVIDENCE. Omit it and every fixed volume on the host is swept. " +
                  "This is a COST control, never a relevance filter: a root left out is simply not " +
                  "examined, and every omitted fixed volume is named in the footprint log so its silence " +
                  "is never read as a clean result. Inert without --hash-all.",
    AllowMultipleArgumentsPerToken = true,
};
var deletedScopeOption = new Option<string[]>("--deleted-scope")
{
    Description = "Repeatable. Report only deleted files whose ORIGINAL location was under the named folder(s), " +
                  "e.g. --deleted-scope /Users/alice/Desktop --deleted-scope /Users/alice/Downloads. An output filter, " +
                  "not a speed control: recovery still reads the whole volume. Files whose original location was " +
                  "never recorded are kept, and the footprint log counts what was filtered out.",
    AllowMultipleArgumentsPerToken = true,
};
var hideUnknownDeletedOption = new Option<bool>("--hide-unknown-deleted")
{
    Description = "OPT-IN: drop deleted-file records no recovery tier could resolve an original folder for, " +
                  "instead of reporting them alongside the ones it could. OFF by default — on a busy Windows " +
                  "volume these can run to thousands of rows. Independent of --deleted-scope: a " +
                  "known location outside the chosen folders is still dropped by that filter instead. The " +
                  "hidden count is disclosed in the footprint log either way.",
};
var contentScopeOption = new Option<string[]>("--content-scope")
{
    Description = "Repeatable. Narrows Document Text (--content-extraction) to the named folder(s) instead of " +
                  "the whole --target, e.g. --content-scope /Users/alice/Documents --content-scope /Volumes/USB. " +
                  "A COST control, never a relevance filter: everything else under the target is not read, and " +
                  "the footprint log says so. Inert without --content-extraction.",
    AllowMultipleArgumentsPerToken = true,
};
var carveUnallocatedOption = new Option<bool>("--carve-unallocated")
{
    Description = "OPT-IN, Lab Mode only (needs --lab): recover deleted files from FREE SPACE. Reads the " +
                  "volume's allocation map (FAT16/FAT32/exFAT, NTFS, ext4, APFS; bare, MBR or GPT) and scans " +
                  "only the unallocated clusters for file signatures, carving bodies (no filenames) into " +
                  "--output/carved/, each hashed. File slack and allocated space are NOT scanned -- use " +
                  "--carve-whole-disk for that. If the allocation map cannot be read, the carve falls back " +
                  "to the whole disk and the footprint log says so. Slow; off by default.",
};
var carveWholeDiskOption = new Option<bool>("--carve-whole-disk")
{
    Description = "OPT-IN, Lab Mode only (needs --lab): carve the WHOLE disk -- allocated space, file slack " +
                  "and volume slack as well as free space. Turns carving on by itself; --carve-unallocated " +
                  "is not needed too. Much slower than the free-space carve and re-finds live files, but " +
                  "nothing on the surface is skipped.",
};
var noCarveOption = new Option<bool>("--no-carve")
{
    Description = "Turn carving OFF -- both --carve-unallocated and --carve-whole-disk -- even when the chosen --template asks for it. " +
                  "Template flags are otherwise OR-ed with the command line, so before this there was " +
                  "no way to decline the carve in full-forensic-sweep: an operator wanting the sweep's " +
                  "module set on-scene was forced into a multi-hour pass over every unallocated cluster " +
                  "of the target. Carving is the one forced flag with an open-ended runtime, which is " +
                  "why it alone gets an override -- RAM capture is bounded by the size of RAM and is " +
                  "the volatile evidence that cannot be collected later, so it stays non-negotiable. " +
                  "The footprint records that carving was declined, so a report with no Recovered * " +
                  "rows can never be mistaken for a carve that found nothing.",
};
var recoverFileVaultSnapshotsOption = new Option<bool>("--recover-filevault-snapshots")
{
    Description = "OPT-IN: macOS APFS FileVault snapshot mount-and-diff (Gateway #11 amendment). " +
                  "Mounts a local Time Machine snapshot READ-ONLY (a reversible, non-disk-persistent " +
                  "target mount-table mutation, fully disclosed) ONLY when the zero-footprint raw-device " +
                  "tier — which always runs first — recovered nothing. NOT folded into --lab. Off by " +
                  "default; never runs in the default pass.",
};
var recoverMemorySwapFilesOption = new Option<bool>("--recover-memory-swap-files")
{
    Description = "OPT-IN: Windows Lab-Mode raw export of pagefile.sys/hiberfil.sys/swapfile.sys " +
                  "(Gateway #15 amendment W8) to --output/memory-artifacts/, streamed via the raw-" +
                  "volume route with a SHA-256 computed on write. Requires --lab too. hiberfil.sys is " +
                  "exported STILL Xpress-Huffman COMPRESSED (not decompressed in-process). A genuinely " +
                  "large, evidentially sensitive export of every process's paged/hibernated memory " +
                  "content; off by default, never runs in the default pass.",
};
var parallelModulesOption = new Option<int?>("--parallel-modules")
{
    Description = "How many collector modules may run at the same time (default 4). 1 runs them one at a " +
                  "time in registry order (a physical RAM capture always runs first, alone); at most this machine's logical cores. When omitted, " +
                  "a target disk that reports itself as rotational (an HDD) gets 1 automatically; the cap " +
                  "used and why is stated in the footprint log and the report's scan settings.",
};
var workersOption = new Option<int?>("--workers")
{
    Description = "Worker threads each module may use for its inner work — file hashing, YARA scanning and " +
                  "$MFT deleted-file hashing — and an upper limit on loops that already scale with the core " +
                  "count. A cost control: lower it to leave the machine responsive, raise it on a many-core " +
                  "workstation. 1 to twice this machine's logical cores (larger values are lowered to that). When omitted: logical cores minus " +
                  "one, capped at 16, or 2 when the target disk reports itself as rotational (an HDD). The " +
                  "value used and why is stated in the footprint log and the report's scan settings.",
};
var caseNumberOption = new Option<string?>("--case-number")
{
    // REQUIRED, matching the GUI: a forensic scan should never produce a report that cannot be
    // attributed to a case. It remains pure metadata — it never affects module selection,
    // entitlement, or scope — but the run is refused without one.
    Description = "REQUIRED chain-of-custody case identifier (e.g. '2026-CF-0042') stamped into the " +
                  "report header. Pure metadata: it never affects module selection, entitlement, or " +
                  "scope. Cannot contain characters that are illegal in a file name, since it is " +
                  "echoed into exported file names.",
    Required = true,
};
var timezoneOption = new Option<string?>("--timezone")
{
    Description = "IANA time zone the report opens in, e.g. 'Asia/Kolkata', 'Europe/London' or 'UTC'. Default: the " +
                  "system time zone of the machine running ForenSight. Display only: the report has a one-click UTC " +
                  "switch, and facts.json, case.sqlite and every export keep the collected UTC values. Unknown ids are refused.",
};
var noDbOption = new Option<bool>("--no-db")
{
    Description = "Do not export the case database. By default the run's final fact list is also written as " +
                  "'case.sqlite' beside report.html (same facts as facts.json), inside --output only.",
};
var licenseOption = new Option<string?>("--license")
{
    Description = "Path to the signed USB-bound licence file. REQUIRED " +
                  "to run any module: the launch-time gate verifies the Ed25519 signature + device " +
                  "binding + entitlements offline against the embedded public key. Any failure ⇒ the " +
                  "scan is refused entirely (strict — no degraded free tier).",
};

var exportIndexOption = new Option<bool>("--export-index")
{
    Description = "OPT-IN (Lab Mode only): after the scan, export a persistent full-text SEARCH INDEX " +
                  "as a single encrypted 'content-index.fts.db' " +
                  "beside report.html. Re-open + query it later with 'triage search'. Requires --lab. " +
                  "Encryption is always on: supply --index-passphrase OR --index-license-bound. The .db " +
                  "holds extracted evidence content at rest — a conscious, disclosed choice.",
};
var indexPassphraseOption = new Option<string?>("--index-passphrase")
{
    Description = "Passphrase to encrypt the exported index (Argon2id KDF — the portable default: any " +
                  "reviewer with the passphrase can open it on any machine). Mutually exclusive with " +
                  "--index-license-bound.",
};
var indexLicenseBoundOption = new Option<bool>("--index-license-bound")
{
    Description = "Encrypt the exported index bound to the licence + this USB's controller serial (HKDF) " +
                  "— stricter: the index is unreadable off the creating stick. Reuses the " +
                  "--license already supplied. Mutually exclusive with --index-passphrase.",
};
var indexSoftCapOption = new Option<int?>("--index-soft-cap-mb")
{
    Description = "Soft cap (MiB) on total indexed TEXT before a footprint-log warning. No hard cap; " +
                  "indexing continues past it. Default 1024.",
};

var scanCommand = new Command("scan", "Run a module against a target and write collected facts.");
scanCommand.Options.Add(moduleOption);
scanCommand.Options.Add(templateOption);
scanCommand.Options.Add(targetOption);
scanCommand.Options.Add(deviceOption);
scanCommand.Options.Add(phoneDataOption);
scanCommand.Options.Add(iosBackupPasswordFileOption);
scanCommand.Options.Add(outputOption);
scanCommand.Options.Add(labOption);
scanCommand.Options.Add(sidecarOption);
scanCommand.Options.Add(encryptionFileTriageOption);
scanCommand.Options.Add(bitlockerKeyOption);
scanCommand.Options.Add(wifiPasswordsOption);
scanCommand.Options.Add(activeNetworkSweepOption);
scanCommand.Options.Add(externalIpOption);
scanCommand.Options.Add(reverseDnsOption);
scanCommand.Options.Add(sinceOption);
scanCommand.Options.Add(reportCapOption);
scanCommand.Options.Add(screenshotOption);
scanCommand.Options.Add(captureRamOption);
scanCommand.Options.Add(contentExtractionOption);
scanCommand.Options.Add(noOcrOption);
scanCommand.Options.Add(hashAllOption);
scanCommand.Options.Add(hashScopeOption);
scanCommand.Options.Add(contentScopeOption);
scanCommand.Options.Add(deletedScopeOption);
scanCommand.Options.Add(hideUnknownDeletedOption);
scanCommand.Options.Add(keepServicingOption);
scanCommand.Options.Add(allFilesystemRecordsOption);
scanCommand.Options.Add(includeSystemDeletionsOption);
scanCommand.Options.Add(allContainerLogsOption);
scanCommand.Options.Add(allEventIdsOption);
scanCommand.Options.Add(allLogRecordsOption);
scanCommand.Options.Add(carveUnallocatedOption);
scanCommand.Options.Add(noCarveOption);
scanCommand.Options.Add(carveWholeDiskOption);
scanCommand.Options.Add(recoverFileVaultSnapshotsOption);
scanCommand.Options.Add(recoverMemorySwapFilesOption);
scanCommand.Options.Add(parallelModulesOption);
scanCommand.Options.Add(workersOption);
scanCommand.Options.Add(caseNumberOption);
scanCommand.Options.Add(timezoneOption);
scanCommand.Options.Add(noDbOption);
scanCommand.Options.Add(licenseOption);
scanCommand.Options.Add(exportIndexOption);
scanCommand.Options.Add(indexPassphraseOption);
scanCommand.Options.Add(indexLicenseBoundOption);
scanCommand.Options.Add(indexSoftCapOption);

scanCommand.SetAction(async (parseResult, cancellationToken) =>
{
    try
    {
        var moduleSpec = parseResult.GetValue(moduleOption);
        var templateArg = parseResult.GetValue(templateOption);
        var target = parseResult.GetValue(targetOption);
        var deviceSpec = parseResult.GetValue(deviceOption);
        var output = parseResult.GetValue(outputOption)!;
        var lab = parseResult.GetValue(labOption);
        var sidecar = parseResult.GetValue(sidecarOption);
        var encryptionFileTriage = parseResult.GetValue(encryptionFileTriageOption);
        var bitlockerKey = parseResult.GetValue(bitlockerKeyOption);
        var wifiPasswords = parseResult.GetValue(wifiPasswordsOption);
        var activeNetworkSweep = parseResult.GetValue(activeNetworkSweepOption);
        var externalIp = parseResult.GetValue(externalIpOption);
        var reverseDns = parseResult.GetValue(reverseDnsOption);
        var sinceDays = parseResult.GetValue(sinceOption);
        var reportFactCap = parseResult.GetValue(reportCapOption) ?? ReportBudget.DefaultPerSubArtifactCap;
        var screenshot = parseResult.GetValue(screenshotOption);
        var captureRam = parseResult.GetValue(captureRamOption);
        var contentExtraction = parseResult.GetValue(contentExtractionOption);
        var noOcr = parseResult.GetValue(noOcrOption);
        var hashAll = parseResult.GetValue(hashAllOption);
        var hashScopeRoots = parseResult.GetValue(hashScopeOption) ?? Array.Empty<string>();
        var contentScopeRoots = parseResult.GetValue(contentScopeOption) ?? Array.Empty<string>();
        var deletedScopeRoots = parseResult.GetValue(deletedScopeOption) ?? Array.Empty<string>();
        var hideUnknownDeleted = parseResult.GetValue(hideUnknownDeletedOption);
        var keepServicing = parseResult.GetValue(keepServicingOption);
        var allFilesystemRecords = parseResult.GetValue(allFilesystemRecordsOption);
        var includeSystemDeletions = parseResult.GetValue(includeSystemDeletionsOption);
        var allContainerLogs = parseResult.GetValue(allContainerLogsOption);
        var allEventIds = parseResult.GetValue(allEventIdsOption);
        var allLogRecords = parseResult.GetValue(allLogRecordsOption);
        var carveUnallocated = parseResult.GetValue(carveUnallocatedOption);
        var noCarve = parseResult.GetValue(noCarveOption);
        var carveWholeDisk = parseResult.GetValue(carveWholeDiskOption);
        var recoverFileVaultSnapshots = parseResult.GetValue(recoverFileVaultSnapshotsOption);
        var recoverMemorySwapFiles = parseResult.GetValue(recoverMemorySwapFilesOption);
        var caseNumber = parseResult.GetValue(caseNumberOption);
        // Same rule the GUI enforces, from the same place — a case number the GUI would reject must
        // not slip in through the CLI. `Required = true` above only guarantees the flag is present;
        // this rejects a present-but-unusable value (blank, or illegal in a file name).
        if (ForenSight.Core.CaseNumber.Validate(caseNumber) is { } caseNumberError)
        {
            Console.Error.WriteLine($"--case-number: {caseNumberError}");
            return 1;
        }

        var timezone = parseResult.GetValue(timezoneOption);
        if (timezone is not null && DisplayTimeZone.Validate(timezone) is { } timezoneError)
        {
            Console.Error.WriteLine($"--timezone: {timezoneError}");
            return 1;
        }
        var saveCaseDatabase = !parseResult.GetValue(noDbOption);

        var parallelModules = parseResult.GetValue(parallelModulesOption);
        if (parallelModules is < 1)
        {
            Console.Error.WriteLine("--parallel-modules: must be 1 or more.");
            return 1;
        }
        var workerThreads = parseResult.GetValue(workersOption);
        if (workerThreads is < 1)
        {
            Console.Error.WriteLine("--workers: must be 1 or more.");
            return 1;
        }

        var license = parseResult.GetValue(licenseOption);
        var exportIndex = parseResult.GetValue(exportIndexOption);
        var indexPassphrase = parseResult.GetValue(indexPassphraseOption);
        var indexLicenseBound = parseResult.GetValue(indexLicenseBoundOption);
        var indexSoftCapMb = parseResult.GetValue(indexSoftCapOption);

        // Gateway #18 §6.1 point 3 / project brief: --template and --module/-m are mutually
        // exclusive at the CLI level — a template is a pre-processing/input-expansion layer in
        // front of the same -m/--lab/flag inputs, not a second one composed on top. Fail clearly,
        // never a silent override (same posture as --index-passphrase/--index-license-bound below).
        var hasModuleSpec = !string.IsNullOrWhiteSpace(moduleSpec);
        var hasTemplate = !string.IsNullOrWhiteSpace(templateArg);
        if (hasModuleSpec && hasTemplate)
        {
            Console.Error.WriteLine("--template and --module/-m are mutually exclusive — supply exactly one.");
            return 1;
        }
        if (!hasModuleSpec && !hasTemplate)
        {
            Console.Error.WriteLine("Supply either --module/-m or --template to select what to run.");
            return 1;
        }

        // Exactly one evidence source: a path/volume on this computer, or a phone on the USB bus.
        DeviceTarget? device = null;
        if (!string.IsNullOrWhiteSpace(deviceSpec))
        {
            if (!string.IsNullOrWhiteSpace(target))
            {
                Console.Error.WriteLine("--device and --target are mutually exclusive — a scan reads this computer or a phone, not both.");
                return 1;
            }
            if (hasTemplate)
            {
                Console.Error.WriteLine("--template selects computer modules; with --device use -m all or -m mobile.<platform>.");
                return 1;
            }
            device = DeviceTarget.TryParse(deviceSpec, out var deviceError);
            if (device is null)
            {
                Console.Error.WriteLine($"--device: {deviceError}");
                return 1;
            }
            target = device.ToString();
        }
        else if (string.IsNullOrWhiteSpace(target))
        {
            Console.Error.WriteLine("Supply --target <path/volume> for this computer, or --device android:<serial>|ios:<udid> for a phone.");
            return 1;
        }
        var targetKind = device?.Kind ?? TargetKind.Computer;
        string? iosBackupPassword = null;
        if (parseResult.GetValue(iosBackupPasswordFileOption) is { } pwFile)
        {
            if (device?.Kind != TargetKind.IosDevice)
            {
                Console.Error.WriteLine("--ios-backup-password-file applies only to --device ios:<udid>.");
                return 1;
            }
            try { iosBackupPassword = File.ReadLines(pwFile).FirstOrDefault()?.TrimEnd('\r'); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"--ios-backup-password-file: cannot read '{pwFile}': {ex.Message}");
                return 1;
            }
            if (string.IsNullOrEmpty(iosBackupPassword))
            {
                Console.Error.WriteLine("--ios-backup-password-file: the file's first line is empty.");
                return 1;
            }
        }

        IReadOnlySet<string>? phoneCategories = null;
        if (parseResult.GetValue(phoneDataOption) is { } phoneData)
        {
            phoneCategories = PhoneDataCategories.Parse(targetKind, phoneData, out var phoneDataError);
            if (phoneCategories is null)
            {
                Console.Error.WriteLine($"--phone-data: {phoneDataError}");
                return 1;
            }
        }

        var footprint = new FootprintLog();

        // Launch-time licence gate (docs/gateways/licensing.md §7 Q7, LOCKED strict): verify BEFORE any
        // module resolves/executes. Any failure ⇒ refuse the whole run — zero feature access, no
        // degraded free tier. The same gate is passed to ScanRunner for the Q8 per-dispatch re-check.
        var gate = await ForenSight.Modules.Licensing.LicenseService.CreateGateAsync(license, footprint, cancellationToken, scanTargetPath: device is null ? target : null);
        var decision = gate.Decision;
        if (!decision.IsValid)
        {
            Console.Error.WriteLine($"LICENCE REFUSED [{decision.Status}]: {decision.FailureReason}");
            foreach (var d in decision.Disclosures)
                Console.Error.WriteLine($"  - {d}");
            Console.Error.WriteLine("No module may run without a valid licence. Use 'triage license status --license <file>' to inspect.");
            return 2;
        }
        Console.Error.WriteLine($"Licence OK: {decision.Licensee} / tier {decision.Tier} / expires {decision.ExpiryUtc:u}" +
            (decision.ClockRollbackSuspected ? " [CLOCK ROLLBACK SUSPECTED — see report]" : ""));

        // Probed only after the licence passes, so a refused run touches nothing on the host.
        // A phone scan reads nothing on this computer's disks, so macOS Full Disk Access is irrelevant to it.
        var fdaDenied = device is null && FullDiskAccess.Check() == FullDiskAccessStatus.Denied;
        FullDiskAccess.DrainInto(footprint);
        if (fdaDenied)
        {
            Console.Error.WriteLine($"WARNING: {FullDiskAccess.Warning}");
            footprint.Record(FootprintKind.Other, "scan", FullDiskAccess.Warning);
        }

        // 'all' = every collector the registry exposes for this host AND entitled by the licence
        // (Q6 registry gate), in registry order; otherwise a single id or a comma-separated list. Any
        // unknown id fails the whole run (same error path as a single unknown id always did).
        //
        // A --template value (Gateway #18) is different: it resolves to a curated id list that is
        // expanded through this SAME registry gate, but an unentitled/unsupported id from a template
        // is SKIPPED + DISCLOSED rather than failing the whole run (§4 point 2) — a template is
        // authored ahead of time and reused across hosts/licence tiers, unlike a hand-typed -m id
        // (almost certainly a typo, so that path still hard-fails).
        List<ICollectorModule> modules;
        ScanTemplate? resolvedTemplate = null;
        if (hasTemplate)
        {
            var embeddedCatalogJson = ForenSight.Modules.Common.ScanTemplateCatalogSource.ReadEmbeddedJson();
            var resolution = TemplateResolver.Resolve(templateArg!, sidecar, embeddedCatalogJson);
            if (!resolution.Ok)
            {
                Console.Error.WriteLine($"Template error: {resolution.ErrorMessage}");
                return 1;
            }
            resolvedTemplate = resolution.Template!;

            var expansion = TemplateResolver.Expand(resolvedTemplate, registry, HostOsDetector.Current, decision);
            modules = expansion.Runnable.ToList();
            foreach (var skippedId in expansion.SkippedIds)
            {
                var note = $"Template '{resolvedTemplate.Id}': module '{skippedId}' skipped — not entitled by " +
                    $"the current licence and/or not supported on this host OS ({HostOsDetector.Current}), or " +
                    "not a module id this build recognizes. The run proceeds with the rest of the template's " +
                    "entitled + supported modules.";
                footprint.Record(FootprintKind.Other, resolvedTemplate.Id, note);
                Console.Error.WriteLine($"Note: {note}");
            }

            // A template's lab/flag values OR with whatever the operator also passed explicitly on
            // the CLI — a template never silently turns OFF something the operator explicitly asked for.
            lab = lab || resolvedTemplate.Lab;
            encryptionFileTriage = encryptionFileTriage || resolvedTemplate.Flag("encryptionFileTriage");
            bitlockerKey = bitlockerKey || resolvedTemplate.Flag("bitlockerRecoveryKey");
            wifiPasswords = wifiPasswords || resolvedTemplate.Flag("wifiPasswords");
            activeNetworkSweep = activeNetworkSweep || resolvedTemplate.Flag("activeNetworkSweep");
            externalIp = externalIp || resolvedTemplate.Flag("externalIp");
            screenshot = screenshot || resolvedTemplate.Flag("screenshot");
            captureRam = captureRam || resolvedTemplate.Flag("captureRam");
            contentExtraction = contentExtraction || resolvedTemplate.Flag("contentExtraction");
            hashAll = hashAll || resolvedTemplate.Flag("hashAll");
            carveUnallocated = carveUnallocated || resolvedTemplate.Flag("carveUnallocated");
            carveWholeDisk = carveWholeDisk || resolvedTemplate.Flag("carveWholeDisk");
            recoverFileVaultSnapshots = recoverFileVaultSnapshots || resolvedTemplate.Flag("recoverFileVaultSnapshots");
            recoverMemorySwapFiles = recoverMemorySwapFiles || resolvedTemplate.Flag("recoverMemorySwapFiles");
            exportIndex = exportIndex || resolvedTemplate.Flag("exportIndex");

            // Keyword-rule handoff (§6.1 point 4 / project brief point 6): NOT consumed at scan
            // time — no new keyword-matching engine. Just point at the existing Gateway #13
            // Smart Filter/Match engine, which the operator runs post-scan against facts.json.
            if (resolvedTemplate.KeywordRulesOrEmpty.Count > 0)
            {
                Console.Error.WriteLine(
                    $"Template '{resolvedTemplate.Id}' keyword rules to apply post-scan: " +
                    $"{string.Join(", ", resolvedTemplate.KeywordRulesOrEmpty)} — run 'triage filter --facts " +
                    "<output>/facts.json --smart \"<rule>\"' for each one after this scan completes.");
            }
        }
        else if (string.Equals(moduleSpec, "all", StringComparison.OrdinalIgnoreCase))
        {
            modules = registry.ForHost(HostOsDetector.Current, decision, targetKind).ToList();
        }
        else
        {
            modules = new List<ICollectorModule>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var id in moduleSpec!.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var m = registry.Find(id);
                if (m is null)
                {
                    Console.Error.WriteLine($"Unknown module '{id}'. Run 'list-modules' to see available ids.");
                    return 1;
                }
                if (m.TargetKind != targetKind)
                {
                    Console.Error.WriteLine(targetKind == TargetKind.Computer
                        ? $"Module '{m.Id}' reads a phone; pass --device android:<serial>|ios:<udid> (see 'triage devices')."
                        : $"Module '{m.Id}' does not read this kind of device ({targetKind}). For a phone, pass '-m all' to run the " +
                          "module that matches it (mobile.android or mobile.ios); 'triage devices' lists what is attached.");
                    return 1;
                }
                // A comma-list may name the same collector twice ('a,a' or 'A,a') — dedupe on the
                // RESOLVED id (registry.Find is case-insensitive), preserving first-seen order.
                // Running it twice would silently double its facts and its ModuleRun entry.
                if (seen.Add(m.Id))
                    modules.Add(m);
            }
        }

        // One shared empty guard for BOTH branches: 'all' on a host with no applicable modules,
        // and a separator-only spec ('-m ","' / '-m " "') that resolves to zero ids. Either way
        // there is nothing to run — fail loudly rather than emit a silent, successful 0-fact report.
        if (modules.Count == 0)
        {
            Console.Error.WriteLine("No modules to run. Run 'list-modules' to see available ids.");
            return 1;
        }

        // Run in the REGISTRY's declared order, never the order the operator happened to type.
        // Collection order is what the report narrates in — ReportGenerator orders modules by
        // first-seen fact — so '-m windows.artifacts,crossplatform.osmetrics' put Windows Live above
        // OS Artifacts in the sidebar while '-m crossplatform.osmetrics,windows.artifacts' did not.
        // Two scans of the SAME machine came out in two different orders, decided by argument
        // typing. ModuleRegistration.RegisterDefaults is the single place that order is declared
        // (CLAUDE.md "one composition root"), and the 'all' and --template branches already honoured
        // it; only the comma-list did not. An id the registry does not rank sorts last rather than
        // being dropped — this reorders the operator's selection, it never changes what is in it.
        var canonicalOrder = registry.All
            .Select((m, i) => (m.Id, Index: i))
            .ToDictionary(x => x.Id, x => x.Index, StringComparer.OrdinalIgnoreCase);
        modules = modules
            .OrderBy(m => canonicalOrder.TryGetValue(m.Id, out var at) ? at : int.MaxValue)
            .ToList();

        // Lab-gated like --content-extraction/--carve-unallocated: lifting the hashing cap is a
        // deliberate lab-bench decision, never something an on-scene pass should do by accident.
        // Accepted, but says so when there is no OCR to turn off; the report's scan settings mark it inert too.
        if (noOcr && !(lab && contentExtraction))
            Console.Error.WriteLine("Note: --no-ocr has no effect without --lab --content-extraction; it is recorded as inert.");

        if (hashAll && !lab)
        {
            Console.Error.WriteLine("--hash-all requires --lab (lifting the per-file hashing cap is Lab-Mode-only).");
            return 1;
        }

        var progress = new ProgressBroadcaster();
        // Deduped on the whole line: a collector now reports its activity per sub-artifact, per walked
        // directory and per carved object, so printing every event verbatim would be a scrolling wall
        // of the same text. One line per genuine change is what makes a long module legible.
        var lastProgressLine = "";
        progress.Updated += p =>
        {
            var line = p.Activity.Length > 0
                ? $"[{p.Phase} — {p.Activity}] items={p.ItemsProcessed} hits={p.Hits}"
                : $"[{p.Phase}] items={p.ItemsProcessed} hits={p.Hits}";
            if (Interlocked.Exchange(ref lastProgressLine, line) != line)
                Console.Error.WriteLine(line);
        };

        foreach (var m in modules)
            if (!m.SupportedOs.Contains(HostOsDetector.Current))
                Console.Error.WriteLine($"Note: '{m.Id}' does not apply to {HostOsDetector.Current}; it will return no facts.");

        // Gateway #10 content-index exporter (docs/gateways/content-search-index.md §6). Constructed
        // ONLY on --export-index (Q3 opt-in), and only in Lab Mode (Q3 Lab-gated). Encryption is always
        // on (Q7): exactly one of --index-passphrase / --index-license-bound must be chosen.
        IContentIndexExporter? indexExporter = null;
        if (exportIndex)
        {
            if (!lab)
            {
                Console.Error.WriteLine("--export-index requires --lab (the persistent search index is Lab-Mode-only).");
                return 1;
            }
            var hasPass = !string.IsNullOrEmpty(indexPassphrase);
            if (hasPass && indexLicenseBound)
            {
                Console.Error.WriteLine("--index-passphrase and --index-license-bound are mutually exclusive — choose one key source.");
                return 1;
            }
            if (!hasPass && !indexLicenseBound)
            {
                Console.Error.WriteLine("Index encryption is always on: supply --index-passphrase (portable) or --index-license-bound (USB-bound).");
                return 1;
            }
            long? softCap = indexSoftCapMb is int mb and > 0 ? mb * 1024L * 1024L : null;
            if (indexLicenseBound)
            {
                var (indexKey, keyDecision) = await ForenSight.Modules.Licensing.LicenseService.DeriveIndexKeyAsync(license, footprint, cancellationToken);
                if (indexKey is null)
                {
                    Console.Error.WriteLine($"Cannot derive a licence-bound index key ({keyDecision.Status}: {keyDecision.FailureReason}).");
                    return 2;
                }
                indexExporter = ForenSight.Modules.Search.ContentIndexExporter.WithLicenceKey(indexKey, softCap);
            }
            else
            {
                indexExporter = ForenSight.Modules.Search.ContentIndexExporter.WithPassphrase(indexPassphrase!, softCap);
            }
        }

        // --no-carve VETOES the carve, whether it came from a template, --carve-unallocated or --carve-whole-disk.
        // Every other flag merges by OR (a template never turns off what the operator asked for), but
        // carving is the one with an open-ended runtime -- a full-forensic-sweep on a large volume
        // spends hours on unallocated clusters, and before this there was no way to decline it without
        // abandoning the template's whole module set. Applied here rather than inside the template
        // block so it holds even when no template was named.
        if (noCarve && (carveUnallocated || carveWholeDisk))
        {
            carveUnallocated = carveWholeDisk = false;
            footprint.Record(FootprintKind.Other, "scan",
                "Carving: DECLINED by --no-carve. Signature carving was requested (by --carve-unallocated, " +
                "--carve-whole-disk or the chosen template) and deliberately turned off for this run, so " +
                "NO part of the disk was carved and no Recovered * rows can appear. An absent Recovered * result " +
                "section in this report therefore means the carve was never run, NOT that it ran and recovered " +
                "nothing. RAM capture is unaffected: volatile memory cannot be collected after the fact.");
        }

        // A phone is looked up once before the scan so the report header names it even if collection
        // fails; a phone that is not attached and ready is refused here rather than producing an empty report.
        EvidenceSource? evidenceSource = null;
        if (device is not null)
        {
            var found = await ForenSight.Modules.Mobile.DeviceDiscovery.FindAsync(SidecarBase.Resolve(sidecar), device, footprint, cancellationToken);
            if (found is null)
            {
                Console.Error.WriteLine($"Device {device} is not connected (or its tools are missing). Run 'triage devices' to list what is attached.");
                return 1;
            }
            if (!found.Ready)
            {
                Console.Error.WriteLine($"Device {device} is not ready: {found.State}." + (found.Action is null ? "" : $" {found.Action}, then run the scan again."));
                return 1;
            }
            device = found.Target; // the tools' own spelling of the id (it may differ in case from what was typed)
            evidenceSource = EvidenceSource.ForDevice(device) with
            {
                Model = found.Model, Manufacturer = found.Manufacturer, OsVersion = found.OsVersion,
            };
            Console.Error.WriteLine($"Device: {P(found.Model) ?? "(unknown model)"} · {P(found.OsVersion) ?? "(unknown OS)"} · {device}");
        }

        // Shared with ForenSight.Gui — the actual scan execution lives in ForenSight.Core.ScanRunner,
        // not here, so there is exactly one implementation of "collect, analyze, persist facts,
        // render report". Analyzers come from the registry OS-unfiltered (they are OS-agnostic).
        var result = await ScanRunner.RunAsync(
            modules, registry.Analyzers, target, output, lab, progress, footprint, cancellationToken, sidecar,
            encryptionFileTriage, bitlockerKey, wifiPasswords, activeNetworkSweep, screenshot, captureRam, contentExtraction, gate,
            indexExporter, carveUnallocated, caseNumber: caseNumber, recoverFileVaultSnapshots: recoverFileVaultSnapshots,
            recoverMemorySwapFiles: recoverMemorySwapFiles,
            carveWholeDisk: carveWholeDisk, templateId: resolvedTemplate?.Id, externalIp: externalIp,
            noiseClassifier: ForenSight.Modules.Analyzers.AnalysisPostPass.Apply,
            pdfRenderer: ForenSight.Modules.Common.PdfPageRender.Render,
            volumeRule: ForenSight.Modules.Common.MountBoundary.PathRule,
            staleBefore: sinceDays is > 0 ? DateTimeOffset.UtcNow.AddDays(-sinceDays.Value) : null,
            reportFactCap: reportFactCap,
            hashAll: hashAll,
            keepServicingArtifacts: keepServicing,
            allFilesystemRecords: allFilesystemRecords,
            includeSystemDeletions: includeSystemDeletions,
            allContainerLogs: allContainerLogs,
            allEventIds: allEventIds,
            allLogRecords: allLogRecords,
            reverseDns: reverseDns,
            hashScopeRoots: hashScopeRoots,
            contentScopeRoots: contentScopeRoots,
            deletedScopeRoots: deletedScopeRoots,
            hideUnknownLocationDeleted: hideUnknownDeleted,
            maxParallelModules: parallelModules,
            rotationalMediaProbe: ForenSight.Modules.Common.StorageMediaProbe.ProbeAsync,
            carvePreflight: ForenSight.Modules.Crossplatform.CarvingModule.PreflightAsync,
            displayTimeZone: timezone,
            saveCaseDatabase: saveCaseDatabase,
            workerThreads: workerThreads,
            device: device,
            evidenceSource: evidenceSource,
            iosBackupPassword: iosBackupPassword,
            ocr: !noOcr,
            phoneCategories: phoneCategories);

        Console.WriteLine($"Done: {result.Facts.Count} fact(s), {progress.Snapshot.Hits} hit(s).");
        Console.WriteLine($"  {result.FactsPath}");
        Console.WriteLine($"  {result.FootprintPath}");
        Console.WriteLine($"  {result.ReportPath}");
        var outputDir = Path.GetDirectoryName(result.ReportPath)!;
        if (result.Metadata.CaseDatabaseFile is { } caseDb)
            Console.WriteLine($"  {Path.Combine(outputDir, caseDb)}");
        if (result.HashManifestError is { } manifestError)
            Console.Error.WriteLine($"WARNING: {manifestError}. The report and facts.json are complete; footprint.json predates the manifest and cannot record this.");
        else
            Console.WriteLine($"  {Path.Combine(outputDir, ScanRunner.HashManifestFileName)}  (verify: shasum -a 256 -c {ScanRunner.HashManifestFileName})");
        Console.WriteLine($"  Report time zone: {DisplayTimeZone.Describe(result.Metadata.DisplayTimeZone ?? DisplayTimeZone.Utc)}");
        return 0;
    }
    catch (Exception ex)
    {
        // Contain any failure to stderr + non-zero exit. An unhandled exception would abort
        // the process and let the OS crash reporter (e.g. macOS CrashReporter) write an .ips
        // file onto the target machine — a forbidden write. Write NOTHING but stderr here.
        Console.Error.WriteLine(ex is OperationCanceledException
            ? "scan cancelled before completion — no report was generated for this run."
            : $"scan failed: {ex.GetType().Name}: {ex.Message}");

        // Only this run's case folder (and one run-stamp level) is searched, and nothing at all for a refused --output.
        var partialFootprint = ScanRunner.FindPartialFootprint(parseResult.GetValue(outputOption)!, parseResult.GetValue(caseNumberOption),
            System.Diagnostics.Process.GetCurrentProcess().StartTime.ToUniversalTime());
        if (partialFootprint is not null)
            Console.Error.WriteLine(
                $"PARTIAL footprint log written to {partialFootprint} — it discloses every side effect " +
                "(spawned children, elevation, network emissions) ForenSight had caused up to the moment " +
                "this run stopped, and its final entry marks the run as incomplete. Retain it with the case: " +
                "an interrupted scan still owes a disclosure record.");
        return 1;
    }
});
root.Subcommands.Add(scanCommand);

// ---- triage license -------------------------------------------------------------------
var licenseCommand = new Command("license", "Inspect or (dev) provision USB-bound offline licences.");

// triage license status [--license <file>]
var statusLicenseOption = new Option<string?>("--license") { Description = "Licence file to inspect. Omit to show only this host's device fingerprint." };
var licenseStatusCommand = new Command("status", "Show licence validity, tier, expiry, bound fingerprint, and this host's live fingerprint.");
licenseStatusCommand.Options.Add(statusLicenseOption);
licenseStatusCommand.SetAction(async (parseResult, ct) =>
{
    var footprint = new FootprintLog();
    var licensePath = parseResult.GetValue(statusLicenseOption);

    var (fp, source, note) = await ForenSight.Modules.Licensing.LicenseService.ReadFingerprintAsync(footprint, ct);
    Console.WriteLine($"Host device fingerprint : {fp ?? "UNREADABLE"}  (via {source})");
    if (note is not null)
        Console.WriteLine($"  serial-read note      : {note}");

    if (string.IsNullOrWhiteSpace(licensePath))
    {
        Console.WriteLine("No --license supplied — showing host fingerprint only. This is what a licence must bind to.");
        return 0;
    }

    var gate = await ForenSight.Modules.Licensing.LicenseService.CreateGateAsync(licensePath, footprint, ct);
    var d = gate.Decision;
    Console.WriteLine($"Licence status          : {d.Status}  ({(d.IsValid ? "RUNNABLE" : "REFUSED — no module runs, Q7")})");
    if (!d.IsValid)
        Console.WriteLine($"  reason                : {d.FailureReason}");
    Console.WriteLine($"  licensee              : {d.Licensee ?? "—"}");
    Console.WriteLine($"  feature tier          : {LicenseService.TierLabel(d.Tier)}");
    Console.WriteLine($"  issued / expires      : {d.IssueUtc:u}  /  {d.ExpiryUtc:u}");
    Console.WriteLine($"  days remaining        : {LicenseService.DaysRemainingLabel(d.ExpiryUtc, DateTimeOffset.UtcNow)}");
    Console.WriteLine($"  bound fingerprint     : {d.BoundFingerprint ?? "—"}");
    Console.WriteLine($"  clock rollback        : {(d.ClockRollbackSuspected ? "SUSPECTED" : "no")}");
    if (d.IsValid)
        Console.WriteLine($"  entitled modules      : {string.Join(", ", d.AllowedModuleIds.OrderBy(x => x))}");
    foreach (var line in d.Disclosures)
        Console.WriteLine($"  disclosure            : {line}");
    return d.IsValid ? 0 : 2;
});
licenseCommand.Subcommands.Add(licenseStatusCommand);

// triage license keygen-dev --out-dir <dir> --acquirers-dir <dir>   (DEV/LAB provisioning only)
var keygenOutOption = new Option<string>("--out-dir") { Description = "Directory to write the two dev keypairs + sealed entitlements + signed acquirer manifest (KEEP both private bundles off-repo).", Required = true };
var keygenAcquirersOption = new Option<string>("--acquirers-dir") { Description = "Directory holding the acquirer binaries to pin in the signed manifest: the embedded Linux 'avml'/'avml-aarch64', plus the Windows 'forenram_x64.exe'/'forenram_arm64.exe' built from native/winram. Only the names actually present are pinned.", Required = true };
var keygenCommand = new Command("keygen-dev", "DEV/LAB: generate the two dev Ed25519 keypairs (licence + release), sealed entitlement blob, and release-signed acquirer manifest. NOT the lab keys.");
keygenCommand.Options.Add(keygenOutOption);
keygenCommand.Options.Add(keygenAcquirersOption);
keygenCommand.SetAction(parseResult =>
{
    ForenSight.Modules.Licensing.LicenseService.KeygenDev(parseResult.GetValue(keygenOutOption)!, parseResult.GetValue(keygenAcquirersOption)!);
    Console.WriteLine($"Dev provisioning written to {parseResult.GetValue(keygenOutOption)}. Embed license-pubkey.bin + release-pubkey.bin + " +
                      "entitlements.bin + forensight-acquirers.manifest(.sig) in the binary; keep dev-provisioning.json AND " +
                      "dev-release-provisioning.json OFF-REPO (two files, §17.0(a): the keys are stored apart).");
    return 0;
});
licenseCommand.Subcommands.Add(keygenCommand);

// triage license resign-acquirers --provisioning <bundle> --acquirers-dir <dir> --out-dir <dir>  (DEV/LAB)
// Needed whenever a vendored acquirer is added or replaced (a second architecture, a non-blocklisted
// driver). keygen-dev would mint a NEW keypair and invalidate every issued licence; this reuses the
// existing one and rewrites only the manifest + signature.
var resignBundleOption = new Option<string>("--provisioning") { Description = "The dev-release-provisioning.json bundle whose RELEASE key the manifest is signed with (§17.0(a)).", Required = true };
var resignAcquirersOption = new Option<string>("--acquirers-dir") { Description = "Directory holding the acquirer binaries to pin.", Required = true };
var resignOutOption = new Option<string>("--out-dir") { Description = "Directory to write forensight-acquirers.manifest(.sig) into.", Required = true };
var resignCommand = new Command("resign-acquirers", "DEV/LAB: re-sign the acquirer manifest with the EXISTING key (does not touch licences).");
foreach (var o in new Option[] { resignBundleOption, resignAcquirersOption, resignOutOption })
    resignCommand.Options.Add(o);
resignCommand.SetAction(parseResult =>
{
    var pinned = ForenSight.Modules.Licensing.LicenseService.ResignAcquirerManifest(
        parseResult.GetValue(resignBundleOption)!, parseResult.GetValue(resignAcquirersOption)!, parseResult.GetValue(resignOutOption)!);
    Console.WriteLine($"Acquirer manifest re-signed with the existing RELEASE key. Pinned: {string.Join(", ", pinned)}");
    Console.WriteLine("Existing licences remain valid — only the manifest and its signature changed.");
    return 0;
});
licenseCommand.Subcommands.Add(resignCommand);

// triage license reseal-entitlements-dev --provisioning <bundle> --out-dir <dir>  (DEV/LAB)
// Needed whenever a module's tier placement changes (DevProvisioning.DefaultTable edits). keygen-dev
// would mint a NEW keypair and invalidate every issued licence; this reuses the existing bundle's
// content key and rewrites only entitlements.bin.
var resealBundleOption = new Option<string>("--provisioning") { Description = "The dev-provisioning.json bundle whose content key entitlements.bin is sealed with.", Required = true };
var resealOutOption = new Option<string>("--out-dir") { Description = "Directory to write the re-sealed entitlements.bin into.", Required = true };
var resealCommand = new Command("reseal-entitlements-dev", "DEV/LAB: re-seal ONLY entitlements.bin from the current DefaultTable, reusing the EXISTING key (does not touch licences).");
foreach (var o in new Option[] { resealBundleOption, resealOutOption })
    resealCommand.Options.Add(o);
resealCommand.SetAction(parseResult =>
{
    ForenSight.Modules.Licensing.LicenseService.ResealEntitlementsDev(
        parseResult.GetValue(resealBundleOption)!, parseResult.GetValue(resealOutOption)!);
    Console.WriteLine($"entitlements.bin re-sealed with the existing key into {parseResult.GetValue(resealOutOption)}.");
    Console.WriteLine("Existing licences remain valid — only the entitlement table changed.");
    return 0;
});
licenseCommand.Subcommands.Add(resealCommand);

// triage license issue-dev --provisioning <bundle> --output <lic> [--tier LAB --licensee X --days N]  (DEV/LAB)
var issueBundleOption = new Option<string>("--provisioning") { Description = "The dev-provisioning.json bundle from keygen-dev.", Required = true };
var issueOutputOption = new Option<string>("--output") { Description = "Path to write the signed licence file.", Required = true };
var issueTierOption = new Option<string>("--tier") { Description = "Feature tier (LIVE / LAB). Default LAB.", DefaultValueFactory = _ => "LAB" };
var issueLicenseeOption = new Option<string>("--licensee") { Description = "Licensee id.", DefaultValueFactory = _ => "dev-operator" };
var issueDaysOption = new Option<int>("--days") { Description = "Validity in days from now. Default 365.", DefaultValueFactory = _ => 365 };
var issueCommand = new Command("issue-dev", "DEV/LAB: mint a signed licence bound to THIS host's tool-media fingerprint.");
foreach (var o in new Option[] { issueBundleOption, issueOutputOption, issueTierOption, issueLicenseeOption, issueDaysOption })
    issueCommand.Options.Add(o);
issueCommand.SetAction(async (parseResult, ct) =>
{
    var footprint = new FootprintLog();
    var json = await ForenSight.Modules.Licensing.LicenseService.IssueDevAsync(
        parseResult.GetValue(issueBundleOption)!, parseResult.GetValue(issueTierOption)!,
        parseResult.GetValue(issueLicenseeOption)!, parseResult.GetValue(issueDaysOption), footprint, ct);
    if (json is null)
    {
        Console.Error.WriteLine("Cannot issue: this host's controller serial is unreadable, so the licence cannot be bound.");
        return 1;
    }
    await File.WriteAllTextAsync(parseResult.GetValue(issueOutputOption)!, json, ct);
    Console.WriteLine($"Signed licence written to {parseResult.GetValue(issueOutputOption)} (bound to this host's live fingerprint).");
    return 0;
});
licenseCommand.Subcommands.Add(issueCommand);

// triage license request --out <file>   (CUSTOMER side, ship plan §2.2 L1)
var requestOutOption = new Option<string>("--out")
{
    Description = "Path to write the licence request JSON (e.g. forensight-request.json), to email to the vendor.",
    Required = true,
};
var requestCommand = new Command("request",
    "Write a licence request for the medium THIS BINARY IS RUNNING FROM, to email to the vendor. " +
    "Run it from the USB stick or external drive ForenSight will live on — not from a laptop's internal disk.");
requestCommand.Options.Add(requestOutOption);
requestCommand.SetAction(async (parseResult, ct) =>
{
    var footprint = new FootprintLog();
    var outPath = parseResult.GetValue(requestOutOption)!;
    var medium = await LicenseService.ReadMediumAsync(footprint, ct);

    // The single largest support-ticket category (ship plan §2.2): the licence binds to the medium the
    // binary is running from RIGHT NOW. Said before the file is written, in full, every time.
    Console.WriteLine("ForenSight licence request");
    Console.WriteLine("==========================");
    Console.WriteLine();
    Console.WriteLine($"  This binary is running from : {AppContext.BaseDirectory}");
    Console.WriteLine($"  Storage medium              : {medium.Medium ?? "not reported by this device"}");
    Console.WriteLine($"  Identified via              : {medium.Source}");
    if (medium.Note is not null)
        Console.WriteLine($"  Serial-read note            : {medium.Note}");
    Console.WriteLine();

    if (medium.Fingerprint is null)
    {
        Console.Error.WriteLine("REFUSING TO WRITE A REQUEST — this device's controller serial could not be read.");
        Console.Error.WriteLine();
        Console.Error.WriteLine("A licence binds to the factory serial of the storage medium the tool runs from.");
        Console.Error.WriteLine("Without that serial there is nothing to bind to, and ForenSight will NOT invent a");
        Console.Error.WriteLine("substitute: writing a request with another disk's serial, or with a placeholder,");
        Console.Error.WriteLine("would mint a licence bound to the wrong device. That exact fallback shipped twice");
        Console.Error.WriteLine("before, once on macOS and once on Windows, and is the reason this is a hard stop.");
        Console.Error.WriteLine();
        Console.Error.WriteLine("What to try: move ForenSight onto a different USB stick or external SSD and run this");
        Console.Error.WriteLine("again. Some cheap flash controllers and some USB bridges do not publish a serial at");
        Console.Error.WriteLine("all; such a device cannot be licensed. Send the note above to your vendor if unsure.");
        return 1;
    }

    Console.WriteLine($"  Device fingerprint          : {medium.Fingerprint}");
    Console.WriteLine();
    Console.WriteLine("READ THIS BEFORE YOU SEND THE FILE");
    Console.WriteLine("----------------------------------");
    Console.WriteLine("Your licence will be locked to the storage medium named above, and to nothing else.");
    Console.WriteLine("It is the device this program is sitting on at this moment — not the computer you are");
    Console.WriteLine("using, not the case folder, not your account.");
    Console.WriteLine();
    Console.WriteLine("If the line above does NOT describe the USB stick or external drive you intend to carry");
    Console.WriteLine("ForenSight on, STOP. Copy ForenSight onto that device, run it from there, and generate the");
    Console.WriteLine("request again. A request made from a laptop's internal disk produces a licence that works");
    Console.WriteLine("only on that laptop, and your stick will be refused on every machine.");
    Console.WriteLine();
    Console.WriteLine("The file contains no secret: a one-way fingerprint and a device model. Your drive's actual");
    Console.WriteLine("serial number is not in it and cannot be recovered from it.");
    Console.WriteLine();

    var json = LicenseService.BuildRequestJson(
        medium,
        $"{System.Runtime.InteropServices.RuntimeInformation.OSDescription} " +
        $"{System.Runtime.InteropServices.RuntimeInformation.OSArchitecture}",
        BuildInfo.ToolVersion);
    await File.WriteAllTextAsync(outPath, json, ct);
    Console.WriteLine($"Request written to {Path.GetFullPath(outPath)} — email it to your vendor.");
    return 0;
});
licenseCommand.Subcommands.Add(requestCommand);

// triage license issue --request <file> --out <lic>   (VENDOR side, ship plan §2.2 L2/L3)
// The production twin of issue-dev: same signing path, but the fingerprint comes from the customer's
// request file instead of this host. The request is UNTRUSTED email input — it supplies the fingerprint
// and a description to eyeball, and nothing else. Tier, expiry and the LE flag are these flags.
var issueReqOption = new Option<string>("--request") { Description = "The customer's licence-request JSON from 'license request'.", Required = true };
var issueReqOutOption = new Option<string>("--out") { Description = "Path to write the signed licence file.", Required = true };
var issueReqBundleOption = new Option<string>("--provisioning") { Description = "The provisioning bundle holding the Ed25519 private seed. Signing-station only — this file never touches a networked machine.", Required = true };
var issueReqLicenseeOption = new Option<string>("--licensee") { Description = "Licensee name recorded in the signed licence and the ledger.", Required = true };
var issueReqTierOption = new Option<string>("--tier") { Description = "Feature tier: LIVE (on-scene triage, incl. RAM capture) or LAB (LIVE + every Lab-mode module). Default LAB.", DefaultValueFactory = _ => "LAB" };
var issueReqDaysOption = new Option<int>("--days") { Description = "Validity in days from now. Default 365 — there is no revocation, so a long term cannot be withdrawn.", DefaultValueFactory = _ => 365 };
var issueReqLedgerOption = new Option<string?>("--ledger") { Description = "Append-only issuance ledger CSV. Default: issuance-ledger.csv beside --out. Point it at the signing station's single ledger." };
var issueReqYesOption = new Option<bool>("--yes") { Description = "Skip the confirmation prompt. Only for a scripted signing station — a wrong tier cannot be revoked offline." };
var issueReqCommand = new Command("issue",
    "VENDOR/SIGNING STATION: mint a signed licence bound to the fingerprint in a customer's request file, and record it in the issuance ledger.");
foreach (var o in new Option[]
         {
             issueReqOption, issueReqOutOption, issueReqBundleOption, issueReqLicenseeOption, issueReqTierOption,
             issueReqDaysOption, issueReqLedgerOption, issueReqYesOption,
         })
    issueReqCommand.Options.Add(o);
issueReqCommand.SetAction(async (parseResult, ct) =>
{
    var requestPath = parseResult.GetValue(issueReqOption)!;
    var outPath = parseResult.GetValue(issueReqOutOption)!;
    var tier = parseResult.GetValue(issueReqTierOption)!;
    var days = parseResult.GetValue(issueReqDaysOption);
    var licensee = parseResult.GetValue(issueReqLicenseeOption)!;

    string requestJson;
    try
    {
        requestJson = await File.ReadAllTextAsync(requestPath, ct);
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
    {
        Console.Error.WriteLine($"Request file '{requestPath}' could not be read ({ex.GetType().Name}: {ex.Message}).");
        return 1;
    }

    var (request, error) = LicenseService.ParseRequest(requestJson);
    if (request is null)
    {
        Console.Error.WriteLine($"Refusing to issue — the request file is not valid: {error}");
        Console.Error.WriteLine("Nothing was signed and nothing was written. Ask the customer to re-run " +
                                "'license request' from the medium the tool will live on and send the file again.");
        return 1;
    }

    // Entitlements are the vendor's decision, so the flags are validated here and the file never is.
    if (!LicenseService.KnownTiers.Contains(tier, StringComparer.Ordinal))
    {
        Console.Error.WriteLine($"Unknown tier '{tier}'. Known tiers: {string.Join(", ", LicenseService.KnownTiers)}.");
        return 1;
    }
    if (days is < 1 or > 3650)
    {
        Console.Error.WriteLine($"--days must be between 1 and 3650 (got {days}). There is no revocation: a term " +
                                "you cannot withdraw is the only thing limiting a misused licence.");
        return 1;
    }
    if (string.IsNullOrWhiteSpace(licensee))
    {
        Console.Error.WriteLine("--licensee must name the customer — it is what the ledger is searched by.");
        return 1;
    }

    var expiry = DateTimeOffset.UtcNow.AddDays(days);
    Console.WriteLine("About to sign this licence:");
    Console.WriteLine($"  licensee              : {licensee}");
    Console.WriteLine($"  feature tier          : {tier}");
    Console.WriteLine($"  validity              : {days} day(s), expires {expiry:u}");
    Console.WriteLine($"  bound fingerprint     : {request.Fingerprint}");
    Console.WriteLine($"  medium (as CLAIMED by the request, unverified): {request.Medium}");
    Console.WriteLine($"  customer host OS      : {request.HostOs}");
    Console.WriteLine($"  customer tool version : {request.ToolVersion}");
    Console.WriteLine($"  request written       : {request.RequestedUtc:u}");
    Console.WriteLine($"  licence output        : {Path.GetFullPath(outPath)}");
    Console.WriteLine();
    Console.WriteLine("Check the medium description against what the customer told you they were using. There is");
    Console.WriteLine("no revocation and no online check: once this file is emailed, a wrong tier or a wrong");
    Console.WriteLine("expiry can only be corrected by issuing a replacement, and the wrong one keeps working");
    Console.WriteLine("until it expires.");

    if (!parseResult.GetValue(issueReqYesOption))
    {
        Console.Write("Type 'yes' to sign: ");
        if (!string.Equals(Console.ReadLine()?.Trim(), "yes", StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine("Aborted — nothing signed, nothing written, no ledger row.");
            return 1;
        }
    }

    string licenseJson;
    try
    {
        licenseJson = LicenseService.IssueForFingerprint(
            parseResult.GetValue(issueReqBundleOption)!, request.Fingerprint, tier, licensee, days);
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException or FormatException)
    {
        Console.Error.WriteLine($"Signing failed — the provisioning bundle could not be used ({ex.GetType().Name}: {ex.Message}).");
        return 1;
    }

    await File.WriteAllTextAsync(outPath, licenseJson, ct);

    // Ledger after the licence exists: a row that claims an issuance that did not happen is worse than
    // a missing row, because this CSV is the only record there is (§2.4 — no revocation, no online check).
    var ledgerPath = parseResult.GetValue(issueReqLedgerOption) ?? LicenseService.DefaultLedgerPathFor(outPath);
    Console.WriteLine($"Signed licence written to {Path.GetFullPath(outPath)}.");
    try
    {
        LicenseService.AppendLedger(ledgerPath, licensee, tier, request.Fingerprint,
            request.Medium, expiry, request.ToolVersion);
        Console.WriteLine($"Ledger row appended to {Path.GetFullPath(ledgerPath)}.");
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
    {
        // The licence is already signed and cannot be unsigned, so this is loud rather than fatal: a
        // licence in the field with no ledger row is the one state the ledger exists to prevent.
        Console.Error.WriteLine($"WARNING — the licence WAS signed, but the ledger row could NOT be written " +
                                $"to '{ledgerPath}' ({ex.GetType().Name}: {ex.Message}).");
        Console.Error.WriteLine("RECORD THIS ISSUANCE BY HAND before you send the file. There is no revocation, " +
                                "so the ledger is the only record that this licence exists:");
        Console.Error.WriteLine($"  {DateTimeOffset.UtcNow:u},{licensee},{tier}," +
                                $"{request.Fingerprint},{request.Medium},{expiry:u},{request.ToolVersion}");
    }
    Console.WriteLine("Email the licence file to the customer. They name it license.forensight and put it in the " +
                      "ForenSight folder on the SAME drive the request came from — beside the OS folders, never " +
                      "inside one — then confirm on the Licensing tab, or with " +
                      "'ForenSight-cli license status --license ../../license.forensight' from an OS folder's cli/.");
    return 0;
});
licenseCommand.Subcommands.Add(issueReqCommand);
root.Subcommands.Add(licenseCommand);

// ---- triage update --------------------------------------------------------------------
// Ship plan §1.6 U2/U3 — the OFFLINE route only. `update check` (Route A, HQ) is Phase 2 and is the
// only verb that would ever touch the network; nothing here opens a socket.
root.Subcommands.Add(ForenSight.Cli.UpdateCommand.Create());

// ---- triage search --------------------------------------------------------------------
// The "open a saved index and search it with NO scan running" application mode (Gateway #10 §6 Q11).
// A thin shell over ForenSight.Modules.Search.ContentIndexSession — the same query core the GUI screen
// will use. Verifies integrity + shows the provenance stamp before trusting a re-opened index (Q8).
var searchIndexOption = new Option<string>("--index") { Description = "Path to the persisted content-index.fts.db to open (read-only).", Required = true };
var searchModuleOption = new Option<string[]>("--module", "-m")
{
    Description = "Restrict the search to these module ids. Repeat the flag for several (-m a -m b). Omit " +
                  "to search all indexed modules (scope facet).",
    Arity = ArgumentArity.ZeroOrMore,
    // Deliberately FALSE: with multiple-per-token, `-m <id> <query>` would greedily swallow the
    // positional query token as a second module id. One id per flag keeps the query argument intact.
    AllowMultipleArgumentsPerToken = false,
};
var searchSubArtifactOption = new Option<string[]>("--sub-artifact")
{
    Description = "Restrict the search to these sub-artifacts. Repeat the flag for several. Composes with " +
                  "--module (AND). Omit to search all sub-artifacts (scope facet, amended).",
    Arity = ArgumentArity.ZeroOrMore,
    AllowMultipleArgumentsPerToken = false, // same reason as --module: don't swallow the positional query
};
var searchPassphraseOption = new Option<string?>("--passphrase") { Description = "Passphrase for a passphrase-encrypted index." };
var searchLicenseOption = new Option<string?>("--license") { Description = "Licence file for a licence-bound index (the SAME licence + USB that created it)." };
var searchLimitOption = new Option<int>("--limit") { Description = "Max hits per page (1-500).", DefaultValueFactory = _ => 20 };
var searchOffsetOption = new Option<int>("--offset") { Description = "Page offset (skip this many hits).", DefaultValueFactory = _ => 0 };
var searchEvidenceRootOption = new Option<string?>("--evidence-root")
{
    Description = "OPTIONAL: mount point of the CURRENT evidence. When given, each hit's source file is " +
                  "re-hashed (SHA-256, read-only) and compared to the fingerprint stored at index time to " +
                  "actually determine whether the file changed. Omit it and staleness stays honestly " +
                  "undetermined (the index alone cannot know if evidence changed after it was built).",
};
var searchQueryArgument = new Argument<string>("query") { Description = "FTS5 query: word, \"exact phrase\", AND/OR/NOT, prefix* , NEAR(a b)." };

var searchCommand = new Command("search", "Re-open a persisted content-search index and run an ad-hoc query — no scan running.");
foreach (var o in new Option[] { searchIndexOption, searchModuleOption, searchSubArtifactOption, searchPassphraseOption, searchLicenseOption, searchLimitOption, searchOffsetOption, searchEvidenceRootOption })
    searchCommand.Options.Add(o);
searchCommand.Arguments.Add(searchQueryArgument);
searchCommand.SetAction(async (parseResult, ct) =>
{
    var indexPath = parseResult.GetValue(searchIndexOption)!;
    var scopeModules = parseResult.GetValue(searchModuleOption) ?? Array.Empty<string>();
    var scopeSubArtifacts = parseResult.GetValue(searchSubArtifactOption) ?? Array.Empty<string>();
    var passphrase = parseResult.GetValue(searchPassphraseOption);
    var licensePath = parseResult.GetValue(searchLicenseOption);
    var limit = parseResult.GetValue(searchLimitOption);
    var offset = parseResult.GetValue(searchOffsetOption);
    var evidenceRoot = parseResult.GetValue(searchEvidenceRootOption);
    var query = parseResult.GetValue(searchQueryArgument)!;

    var footprint = new FootprintLog();

    if (!string.IsNullOrEmpty(passphrase) && !string.IsNullOrWhiteSpace(licensePath))
    {
        Console.Error.WriteLine("Supply either --passphrase or --license, not both — the index has exactly one key class.");
        return 1;
    }

    // Licence-bound index: derive the same HKDF key from the licence + this USB. Any licence failure
    // is a refusal (the index is unreadable without a valid, correctly-bound licence).
    byte[]? licenceKey = null;
    if (!string.IsNullOrWhiteSpace(licensePath))
    {
        var (key, decision) = await ForenSight.Modules.Licensing.LicenseService.DeriveIndexKeyAsync(licensePath, footprint, ct);
        if (key is null)
        {
            Console.Error.WriteLine($"LICENCE REFUSED [{decision.Status}]: {decision.FailureReason}");
            return 2;
        }
        licenceKey = key;
    }

    var opened = await ForenSight.Modules.Search.ContentIndexSession.OpenAsync(indexPath, passphrase, licenceKey, footprint, ct);
    // Always surface the integrity + footprint disclosures (§3) — even on refusal.
    foreach (var d in opened.Disclosures)
        Console.Error.WriteLine($"  {d}");
    if (!opened.Ok)
    {
        Console.Error.WriteLine($"INDEX REFUSED: {opened.RefusalReason}");
        Console.Error.WriteLine("A tampered/unverifiable/undecryptable index is never silently trusted.");
        return 2;
    }

    using var session = opened.Session!;

    // Provenance / currency stamp (Q8) — show which scan produced these hits before trusting them.
    Console.WriteLine("Index provenance (currency stamp):");
    foreach (var kv in session.ProvenanceStamp.OrderBy(k => k.Key, StringComparer.Ordinal))
        Console.WriteLine($"  {kv.Key,-20} {kv.Value}");
    Console.WriteLine($"  indexed modules      {string.Join(", ", session.AvailableModules)}");

    // Staleness hook (Q8): with --evidence-root, re-hash each hit's current source file (read-only,
    // resolve-on-demand) and let the core compare it to the stored baseline. Without it, staleness
    // stays honestly undetermined — the plain per-hit reason names why, no false answer forced.
    Func<string, string?>? currentHashLookup = null;
    if (!string.IsNullOrWhiteSpace(evidenceRoot))
    {
        footprint.Record(FootprintKind.Other, "search.contentindex",
            $"Staleness check ON: current evidence re-hashed under '{evidenceRoot}' (read-only; standard-API " +
            "reads touch atime on the re-hashed files — same posture as the original scan — mtime/ctime untouched).");
        Console.WriteLine($"STALENESS: checking each hit against current evidence under '{evidenceRoot}'.");
        currentHashLookup = ForenSight.Modules.Search.ContentIndexSession.EvidenceHashLookup(evidenceRoot!);
    }
    else
    {
        Console.WriteLine("STALENESS: evidence drive not connected to this re-open — per-hit status will say so.");
    }
    Console.WriteLine();

    var response = session.Search(query, scopeModules, scopeSubArtifacts, limit, offset, currentHashLookup);
    if (!response.Ok)
    {
        Console.Error.WriteLine(response.InvalidQueryMessage);
        return 1;
    }

    if (response.Hits.Count == 0)
    {
        Console.WriteLine($"No hits for '{query}'" + (scopeModules.Length > 0 ? $" in [{string.Join(",", scopeModules)}]" : "") + ".");
        return 0;
    }

    Console.WriteLine($"Hits {offset + 1}–{offset + response.Hits.Count} (page size {limit}, BM25-ranked):");
    var n = offset;
    foreach (var h in response.Hits)
    {
        n++;
        var badge = h.ExtractionMethod is null ? "" : $" via {h.ExtractionMethod}";
        if (!string.IsNullOrEmpty(h.OcrConfidence)) badge += $", OCR conf {h.OcrConfidence}";
        if (string.Equals(h.Truncated, "True", StringComparison.OrdinalIgnoreCase)) badge += ", TRUNCATED";
        var sev = string.IsNullOrEmpty(h.Severity) ? "" : $"{h.Severity} · ";
        Console.WriteLine($"[{n}] {sev}{h.ModuleId} / {h.SubArtifact}{badge}");
        if (h.SourcePath is not null)
            Console.WriteLine($"     source: {h.SourcePath}");
        Console.WriteLine($"     {h.Snippet}");
        Console.WriteLine($"     {h.StalenessMessage}");
    }
    Console.WriteLine();
    Console.WriteLine($"Next page: --offset {offset + response.Hits.Count} --limit {limit}");
    return 0;
    // --evidence-root re-rooting + read-only SHA-256 now live in the shared
    // ContentIndexSession.EvidenceHashLookup (one copy for both the CLI and the GUI verify flow).
});
root.Subcommands.Add(searchCommand);

// ---- triage filter --------------------------------------------------------------------
// Gateway #13 — Filter Search (docs/gateways/filter-search-live-triage.md, Option B). The headless,
// CLI-first surface: re-open a completed scan's facts.json (the ephemeral store's exported facts)
// and curate every fact matching a term — filenames, paths, URLs, values, hit descriptions. Reads
// only already-collected facts (no target access, no footprint); the GUI live-scan/results view is
// a thin shell over this SAME FactFilter engine. Distinct from 'search' (Gateway #10 = document
// bodies, persistent index); this is metadata-strings only (§5 hard boundary).
var filterFactsOption = new Option<string>("--facts") { Description = "Path to a completed scan's facts.json (written beside report.html).", Required = true };
var filterSmartOption = new Option<bool>("--smart")
{
    Description = "Smart match: expand each term via the offline stemmer + curated " +
                  "DFIR thesaurus (wallet→crypto/bitcoin/ledger, photos→photo…). Off = the locked literal filter. " +
                  "Every expansion is disclosed so each hit stays explainable.",
};
var filterQueryArgument = new Argument<string>("query")
{
    Description = "Filter term. Case-insensitive substring; multiple whitespace-separated tokens must ALL match (token-AND).",
};
var filterCommand = new Command("filter", "Filter a completed scan's collected facts by term (Live-Triage metadata filter — no re-scan).");
filterCommand.Options.Add(filterFactsOption);
filterCommand.Options.Add(filterSmartOption);
filterCommand.Arguments.Add(filterQueryArgument);
filterCommand.SetAction(async (parseResult, ct) =>
{
    var factsPath = parseResult.GetValue(filterFactsOption)!;
    var smart = parseResult.GetValue(filterSmartOption);
    var query = parseResult.GetValue(filterQueryArgument)!;

    if (!File.Exists(factsPath))
    {
        Console.Error.WriteLine($"No facts file at '{factsPath}'. Point --facts at a completed scan's facts.json.");
        return 1;
    }

    // facts.json is JSON Lines (one Fact per line), so it reads back a line at a time — never the
    // whole 1.18 GB file as one string.
    var facts = new List<Fact>();
    try
    {
        await foreach (var line in File.ReadLinesAsync(factsPath, ct))
        {
            if (line.Length == 0) continue;
            if (System.Text.Json.JsonSerializer.Deserialize(line, ForenSightJsonContext.Default.Fact) is { } fact)
                facts.Add(fact);
        }
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"Could not read facts.json: {ex.GetType().Name}: {ex.Message}");
        return 1;
    }

    // Smart-match disclosure (forensic-defensibility): show exactly what each term expanded to, so
    // every non-literal hit is explainable before it is trusted.
    if (smart)
    {
        foreach (var e in SmartMatch.ExpandQuery(FactFilter.Tokenize(query)))
        {
            var all = e.AllTerms.ToList();
            if (all.Count > 1)
                Console.WriteLine($"  smart: '{e.Token}' → {string.Join(", ", all)}");
        }
    }

    var matches = FactFilter.Apply(facts, query, smart);
    Console.WriteLine($"'{query}'{(smart ? " [smart]" : "")}: {matches.Count} of {facts.Count} fact(s) match.");
    foreach (var f in matches)
    {
        Console.WriteLine($"  {f.ModuleId} / {f.SubArtifact}" + (f.Severity is { } sev ? $" [{sev}]" : ""));
        foreach (var kv in f.Fields)
            if (!string.IsNullOrEmpty(kv.Value))
                Console.WriteLine($"      {kv.Key}: {kv.Value}");
    }
    return 0;
});
root.Subcommands.Add(filterCommand);

// An interrupted scan still owes a disclosure record (see ScanRunner's termination handler, which
// persists a PARTIAL footprint.json on cancellation). System.CommandLine's default
// ProcessTerminationTimeout is 2 SECONDS: on Ctrl-C it cancels the token, waits 2s, then force-kills
// with exit code 130 — so any cancellation path that takes longer than 2s to unwind is destroyed
// mid-write. Confirmed by a real Ctrl-C keypress on the Windows VM (2026-08-16): windows.artifacts
// left `--output` CREATED BUT COMPLETELY EMPTY — no footprint.json at all, every side effect already
// caused on the seized machine recorded nowhere. Isolated repro against the same package: 8s of
// cleanup is LOST at the 2s default and COMPLETES at 30s. macOS masked this because a small scan
// unwinds inside 2s. 30s is chosen to cover writing a large footprint log to slow evidence media.
return await root.Parse(args).InvokeAsync(
    new InvocationConfiguration { ProcessTerminationTimeout = TimeSpan.FromSeconds(30) });

// Phone-supplied strings (getprop / ideviceinfo values) are sanitised before they reach the operator's terminal.
static string? P(string? value) => value is null ? null : ForenSight.Modules.Mobile.DeviceDiscovery.Printable(value);
