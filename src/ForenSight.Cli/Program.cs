using System.CommandLine;
using ForenSight.Core;
using ForenSight.Modules;
using ForenSight.Modules.Licensing;

// ForenSight CLI: headless entry point. The GUI shares this registry and ScanRunner.

var registry = ModuleRegistry.CreateDefault().RegisterDefaults();

var root = new RootCommand("ForenSight: on-scene digital forensic triage. Read-only and offline.");

// ---- triage list-modules --------------------------------------------------------------
var listCommand = new Command("list-modules", "List the modules that apply to this computer's operating system.");
listCommand.SetAction(_ =>
{
    var host = HostOsDetector.Current;
    Console.WriteLine($"Host OS: {host}");
    var modules = registry.ForHost(host);
    if (modules.Count == 0)
    {
        Console.WriteLine("No modules apply to this computer.");
        return 0;
    }

    Console.WriteLine($"{modules.Count} module{(modules.Count == 1 ? "" : "s")}:");
    foreach (var m in modules)
        Console.WriteLine($"  {m.Id,-28} {m.DisplayName}  [{string.Join(",", m.SupportedOs)}]");
    foreach (var kind in new[] { TargetKind.AndroidDevice, TargetKind.IosDevice })
    {
        var phone = registry.ForHost(host, kind);
        if (phone.Count == 0)
            continue;
        Console.WriteLine($"Phone modules ({kind}; use --device to scan):");
        foreach (var m in phone)
            Console.WriteLine($"  {m.Id,-28} {m.DisplayName}");
    }
    return 0;
});
root.Subcommands.Add(listCommand);

// ---- triage devices -------------------------------------------------------------------
// Lists phones on the USB bus. Read-only toward the phone and the host; never starts a pairing.
var devicesSidecarOption = new Option<string?>("--sidecar") { Description = "Sidecar folder holding mobile/adb and mobile/libimobiledevice. Default: found automatically, as for 'scan'." };
var devicesCommand = new Command("devices", "List phones connected over USB (Android through adb, iPhone through libimobiledevice).");
devicesCommand.Options.Add(devicesSidecarOption);
devicesCommand.SetAction(async (parseResult, cancellationToken) =>
{
    var footprint = new FootprintLog();
    var result = await ForenSight.Modules.Mobile.DeviceDiscovery.ListAsync(
        SidecarBase.Resolve(parseResult.GetValue(devicesSidecarOption)), footprint, cancellationToken);
    foreach (var note in result.Notes)
        Console.Error.WriteLine($"Note: {note}");
    if (result.Devices.Count == 0)
        Console.WriteLine("No phones found.");
    else
    {
        Console.WriteLine($"{result.Devices.Count} phone{(result.Devices.Count == 1 ? "" : "s")}:");
        foreach (var d in result.Devices)
        {
            Console.WriteLine($"  {d.Target,-36} {P(d.Model) ?? "Unknown model"} · {P(d.OsVersion) ?? "Unknown OS version"} · {d.ConnectedVia}");
            Console.WriteLine($"  {"",-36} {(d.Ready ? "Ready" : "Not ready")}: {d.State}{(d.Action is null ? "" : " — " + d.Action)}");
        }
    }
    // No report folder exists for this command, so its Scan Activity Log is printed instead.
    Console.Error.WriteLine("Scan Activity Log for this command:");
    foreach (var entry in footprint.Snapshot())
        Console.Error.WriteLine($"  [{entry.Kind}] {entry.Detail.Replace('\n', ' ').Replace('\r', ' ')}".Select(c => char.IsControl(c) ? '?' : c).ToArray());
    return 0;
});
root.Subcommands.Add(devicesCommand);

// ---- triage verify-raw-dev -------------------------------------------------------------
// Development check, not a collection surface: reads each file in a directory by the raw volume and by the file API, and compares SHA-256. Writes nothing.
var verifyDirOption = new Option<string>("--dir") { Description = "Directory whose files are read both ways, for example C:\\Windows\\System32\\winevt\\Logs.", Required = true };
var verifyPatternOption = new Option<string>("--pattern") { Description = "Filename pattern.", DefaultValueFactory = _ => "*" };
var verifyFootprintOption = new Option<bool>("--footprint") { Description = "Also print the raw reader's Scan Activity Log entries, which give the reason for each refusal." };
var verifyCommand = new Command("verify-raw-dev", "Development check: read a directory's files by the raw volume and by the file API, and compare SHA-256.");
foreach (var o in new Option[] { verifyDirOption, verifyPatternOption, verifyFootprintOption })
    verifyCommand.Options.Add(o);
verifyCommand.SetAction(parseResult =>
{
    var dir = parseResult.GetValue(verifyDirOption)!;
    if (!Directory.Exists(dir))
    {
        Console.Error.WriteLine($"Directory not found: {dir}");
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
            Console.WriteLine($"  [activity] {e.Detail}");

    var counts = files.GroupBy(f => f.Verdict.Split(new[] { ' ' }, 2)[0]).OrderBy(g => g.Key);
    Console.WriteLine($"\n{files.Count} files: {string.Join(", ", counts.Select(g => $"{g.Key}={g.Count()}"))}");
    // A DIFFER result means the raw route returned different bytes, so the command fails.
    return files.Any(f => f.Verdict.StartsWith("DIFFER", StringComparison.Ordinal)) ? 1 : 0;
});
root.Subcommands.Add(verifyCommand);

// ---- triage scan ----------------------------------------------------------------------
var moduleOption = new Option<string?>("--module", "-m")
{
    Description = "Module ID to run. Accepts one ID, a comma-separated list, or 'all' (every module available for this operating system, in registry order). 'all' cannot be combined with other IDs. Use either --module or --template.",
};
var templateOption = new Option<string?>("--template")
{
    Description = "Scan template ID, or the path to a single-template JSON file. It expands to the same --module, --lab and option settings. Looked up in '<sidecar>/templates/triage_profile.json' first, then in the built-in templates (quick-triage, full-forensic-sweep, usb-device-focus), then as a file path. Use either --template or --module. A template module that the license does not cover or this computer does not support is skipped and recorded in the Scan Activity Log.",
};
var targetOption = new Option<string?>("--target", "-t") { Description = "Path or volume to read (read-only). Required for a computer scan; leave out with --device." };
var iosBackupPasswordFileOption = new Option<string?>("--ios-backup-password-file")
{
    Description = "iPhone only. A file whose first line is the existing backup password, for a phone that already encrypts its backups. The password is held in memory only and is not recorded. Without it, an encrypted phone is not backed up; device information, apps and crash logs are still collected, and the report states that a password is required.",
};
var walletPasswordFileOption = new Option<string?>("--wallet-password-file")
{
    Description = "Optional. A file of candidate wallet passwords, one per line, that the operator already holds. The wallet deep parse tries each against two kinds of encrypted wallet, browser wallet vaults (such as MetaMask) and Ethereum keystore files, to recover the seed phrase or private key on scene. Electrum, Exodus and Bitcoin Core wallets are not opened with it. Passwords are held in memory only and are not recorded. Without it, an encrypted wallet is not opened on scene; a lab-crackable hash is written to --output/wallet-hashes/ instead.",
};
var phoneDataOption = new Option<string?>("--phone-data")
{
    Description = "Phone only. Comma-separated data categories to collect. iPhone: os, browser, comms, whatsapp, photos, notes, files. Android: os, comms, photos, files. 'files' reads the text of documents saved on the phone (the Files app's On My iPhone, Android Download and Documents). Default: all. 'none' collects the Device row only, which is always collected. On an iPhone, any category uses the encrypted backup.",
};
var deviceOption = new Option<string?>("--device")
{
    Description = "Scan a phone connected over USB instead of this computer: android:<serial> or ios:<udid>, exactly as 'triage devices' prints it. Cannot be combined with --target or --template. '-m all' then runs every module for that phone platform. The changes the scan makes to the phone are listed in the report's Scan Integrity view.",
};
var outputOption = new Option<string>("--output", "-o")
{
    Description = "Report output folder. The scan writes only here. Each scan is saved in its own <output>/<case-number>/ sub-folder. Default: the 'cases' folder at the root of the tool medium (beside sidecar/ and versions/), so cases survive 'triage update apply' and 'triage update rollback'. An explicit --output is always used as given.",
    DefaultValueFactory = _ => ToolMedium.DefaultCasesDirectory(),
};
var labOption = new Option<bool>("--lab", "-l") { Description = "Lab Mode: enable heavy analysis. The default is fast Live Triage." };
var sidecarOption = new Option<string?>("--sidecar")
{
    Description = "Folder holding the keywords/, keywords-regex/, hashsets/, yara/, yara-rules/ and encryption/ sidecar folders (keyword lists, hash sets, YARA rules, and the encryptor process list and thresholds). Always read from the tool medium, never from the target or the network. Default: the program's own folder.",
};
var encryptionFileTriageOption = new Option<bool>("--encryption-file-triage")
{
    Description = "Enable encrypted file detection during the File Types walk: the EFS attribute, the archive encryption flag, and the entropy of large unclassified files. Off by default; no extra file bodies are read without it.",
};
var bitlockerKeyOption = new Option<bool>("--bitlocker-recovery-key")
{
    Description = "Optional. Read the BitLocker recovery key and protectors that Windows already holds. Windows only; needs elevation. It reads a real secret, which is recorded in the Scan Activity Log and the report. Off by default: only protector presence and type are recorded.",
};
var wifiPasswordsOption = new Option<bool>("--wifi-passwords")
{
    Description = "Accepted for compatibility; saved Wi-Fi passwords are always collected.",
};
var activeNetworkSweepOption = new Option<bool>("--active-network-sweep")
{
    Description = "Optional. Active device discovery on the local network. Sends one UDP datagram to each candidate host on eligible /24-or-narrower interfaces so this host resolves them, then re-reads the ARP cache. The packets are visible to other machines on the segment. Subnets and datagram count are recorded in the Scan Activity Log. Skipped in Lab Mode. Off by default.",
};
var reverseDnsOption = new Option<bool>("--reverse-dns")
{
    Description = "Optional. Resolve the remote addresses of live connections to host names (PTR). Each lookup is a DNS query sent from the target machine through its own resolver. It is outbound traffic that cannot be recalled, is visible to that resolver, and can appear in the target's logs. Limited to 256 distinct addresses and recorded in the Scan Activity Log. Every IP address is kept and the host name is an extra column. Off by default; a blank host name then means no lookup was made.",
};
var externalIpOption = new Option<bool>("--external-ip")
{
    Description = "Optional. Look up the target's public IP address with one HTTPS request to api.ipify.org. It is the only outbound internet request the program makes. On a seized machine it is traffic that cannot be recalled and appears in that network's logs. Off by default; the Scan Activity Log then records that the lookup was not made.",
};
// Off by default: an age limit would change what every scan reports, and the oldest artifact can be the most important.
var sinceOption = new Option<int?>("--since")
{
    Description = "Optional. Exclude artifacts older than N days. Excluded artifacts are removed from facts.json and report.html. An artifact is kept when an analyser scored a finding of Medium or above against its path, or when a correlated finding cites it. Off by default, because an age limit would hide older artifacts that possession cases depend on.",
};
var reportCapOption = new Option<int?>("--report-fact-cap")
{
    Description = "Maximum artifacts per artifact type that report.html loads at the start (default 50000, 0 = no limit). The rest are inside report.html too and load from the page of their artifact type; document text and analyser matches past the limit are in facts.json only. It applies to findings too: artifacts scored Medium or above and every Critical encryption or live-indicator finding are carried first (most severe, then newest), so they are trimmed last. facts.json is never limited.",
};
var screenshotOption = new Option<bool>("--screenshot")
{
    Description = "Optional. Capture a desktop screenshot, written to --output only. Available on macOS; Windows and Linux accept the option and record it as having no effect.",
};
var captureRamOption = new Option<bool>("--capture-ram")
{
    Description = "Optional. Capture physical RAM. Never part of the default scan: it is slow (several GB), loads a kernel driver or module on Windows and Linux (recorded in the Scan Activity Log), and writes the image only to --output or external media. macOS on Apple Silicon has no physical image, so logical volatile state is collected instead. Off by default.",
};
var scanMemoryKeysOption = new Option<bool>("--scan-memory-keys")
{
    Description = "Optional. After --capture-ram, search the captured image for encryption keys (BitLocker, VeraCrypt and TrueCrypt AES, LUKS and dm-crypt, other AES key schedules, RSA private keys) and for secret patterns such as seed phrases, in one read of the image. Needs --capture-ram; --lab with --capture-ram turns it on. Keys are checked in memory against the selected volumes only; nothing is mounted. Recovered keys are written to --output/keys/ (handle that folder as evidence). Not available on macOS. Off by default.",
};
var contentExtractionOption = new Option<bool>("--content-extraction")
{
    Description = "Optional. Document and image content extraction. Needs --lab as well. Reads the text of PDF, Office, RTF, text, EML and MSG files (and attachments to a limited depth) under --target, and runs OCR on images and scanned PDFs with the bundled tesseract and pdfium tools. Off by default; no extra file bodies are read without it.",
};
var ocrScreenshotsOption = new Option<bool>("--ocr-screenshots")
{
    Description = "Optional. Phone scans only (--device). Read the text in screenshots and scanned documents on the phone with the bundled OCR (screenshots, image-only PDFs and pictures saved in Files) and search it for seed phrases, keys, card and ID numbers. iPhone: only the pictures Photos marks as screenshots, taken from the backup; one that Photos keeps in iCloud only is not in the backup and is counted as skipped. Android: only the Screenshots folders (DCIM/Screenshots, Pictures/Screenshots), copied read-only to this computer's scratch folder; nothing is written to the phone. Results are the Screenshot Text artifact. --lab turns it on. Needs the Photos category (screenshots) or the Files category (documents) of --phone-data. Off by default in Live Triage.",
};
var noOcrOption = new Option<bool>("--no-ocr")
{
    Description = "Turn OCR off. Applies with --lab --content-extraction and to phone screenshot text (--ocr-screenshots, --lab). Documents, emails and PDFs with a text layer are still read in full. Images and scanned PDF pages are not read for text, and the OCR tool is not started. OCR is the slowest part of a Lab scan. The Scan Activity Log counts what was skipped.",
};
var allEventIdsOption = new Option<bool>("--all-event-ids")
{
    Description = "Collect every event record from every channel in Lab Mode, not only the investigative set (logons, process creation, scheduled tasks, account and group changes, Kerberos and NTLM, share access, service installs, PowerShell script blocks, Sysmon, log clearing). The investigative set applies by default because the generic 'Event Record' bucket was dominated by app-install, notification and state-repository entries that no investigation reads. Records are excluded by their event ID, never by channel. The excluded count and per-channel breakdown are recorded in the Scan Activity Log, and any record that maps to a finding, including log clearing (1102 and 104), is collected either way.",
};
var allLogRecordsOption = new Option<bool>("--all-log-records")
{
    Description = "Collect every line from the Linux journald, syslog and package-history walks, not only records that show an action by a person or account. The narrower set applies by default: on a measured Ubuntu host the Lab tier collected 197,312 journald artifacts, 96.7% of them routine information-level output from sources no investigation reads (systemd unit lifecycle, kernel boot, dbus, cups, NetworkManager). Records are selected by what produced them, not by where they sit or by severity: a kernel warning is high priority and records nothing about a person, while 'session opened for user root' is information-level and is what an examiner looks for. Authentication, account and group changes, scheduled execution, package installs, container runtimes, remote access and mounts are collected, and the journal and audit tamper trail is always kept. Excluded counts are recorded in the Scan Activity Log.",
};
var keepServicingOption = new Option<bool>("--keep-servicing-artifacts")
{
    Description = "Report the machine-generated files that the three whole-volume NTFS walks leave out by default: (a) Windows component store and servicing files (.cat, .manifest, .mum, .mui, .cdf-ms and vendor component identities such as '~31bf3856ad364e35~arm64~~10.0.26100'), (b) framework and build files (.dll, .winmd, .pdb, .pckgdep, .metadata, .pri, .pak, .regtrans-ms, .log1, .log2 and machine-generated temporary names such as 'APPX1A2B.tmp'), and (c) an installed application's own assets (.js, .css, .svg, .xml, .json, .png under Program Files, ProgramData, a walked \\Windows folder or a profile's AppData, never under a user's own folders). On real Windows scans, (a) alone was 99.97% of the deleted-record walk, 62% of the $MFT timeline and 54% of the $UsnJrnl, and used the whole 200,000-record limit before reaching a user document; (b) and (c) added 46% of deleted records and about a third of the timeline. Files are left out by what they provably are, never by location alone, and a record whose path could not be resolved is always kept. Installed Applications still lists each application, and the left-out files are still hashed and scanned for malware. Exact counts are recorded in the Scan Activity Log.",
};

var includeSystemDeletionsOption = new Option<bool>("--include-system-deletions")
{
    Description = "Report every deleted $MFT record, including those Windows deleted while maintaining itself. By default the deleted-record walk reports user-deleted files only: it leaves out records under \\Windows, \\Program Files, \\Program Files (x86), \\ProgramData and \\System Volume Information, and keeps a record whose parent folder no longer resolves only when its name is a document, script or archive type. On a measured Windows 11 host with no user deletions, the walk still returned tens of thousands of Windows Update and component store removals. Every folder a person created is still in scope, including one at the volume root such as \\Work. Use this option when staging and deleting a payload inside a system folder is the subject of the examination; the default mode does not report that. Excluded counts are recorded in the Scan Activity Log.",
};

var allFilesystemRecordsOption = new Option<bool>("--all-filesystem-records")
{
    Description = "Read every record on the target volume in the three NTFS walks ($MFT timeline, $MFT deleted-record walk, $UsnJrnl), instead of the default collection scope. By default an operating-system volume (one with \\Windows\\System32) is walked only under the folders that record a person's actions: the volume root, Users, ProgramData, Program Files, $Recycle.Bin, and the Windows subfolders holding execution, persistence, registry, event log, print, SRUM and device evidence. The rest of \\Windows is vendor files (component store, driver store, servicing and update caches), which record what Microsoft installed. A volume without \\Windows\\System32 is a data volume and is always walked in full. The folders walked are listed in the Scan Activity Log, and a record whose path could not be resolved is always kept. Use this option when the operating system files themselves are the subject of the examination.",
};

var allContainerLogsOption = new Option<bool>("--all-container-logs")
{
    Description = "Collect every line of every container's stdout and stderr, with no limit, instead of the default security rules. By default a container log line is collected only when it matches one of nine rules: credential or private-key exposure, authentication failure, privilege escalation, container escape, shell or interpreter execution, web attack and administrative endpoints, persistence, exfiltration channels, and errors or faults. The matching rule is recorded in 'matched_rule'. Matching lines are limited to 5,000 per container, oldest dropped first. Each log also gets a 'Container Log Summary' artifact with its path on the target, size, line count and what was dropped. Limitation: the keyword, pattern and hash analysers read collected artifacts only, so a line that matched no rule is never checked by them. Use this option when the log text itself is the subject of the examination. Container identity, lifecycle, image, bind mounts, privilege and network settings, volumes, the writable layer and its whiteouts are always collected in full.",
};

var hashAllOption = new Option<bool>("--hash-all")
{
    Description = "Optional. Widen hashing during collection. Needs --lab as well. It does two things: (1) the sweep covers every readable file on the fixed volumes instead of Downloads, Desktop and removable media only, including stock system folders because that is where a planted binary blends in (narrow it with --hash-scope); and (2) known-bad sets without file sizes also receive that sweep. The 500MB per-file limit still applies. Without this option, a set without sizes (a plain list of one hash per line, such as the abuse.ch export) is checked against catalogue-matched files only, because it cannot pre-filter and every candidate file would have to be opened (6.12GB across three folders on a real host). A set with sizes always receives the full sweep, because it rejects non-candidates from folder metadata at no read cost.",
};
var hashScopeOption = new Option<string[]>("--hash-scope")
{
    Description = "Repeatable. Limit the --hash-all sweep to the named roots: a mounted volume or any folder, for example --hash-scope /Users --hash-scope /Applications or --hash-scope /Volumes/EVIDENCE. Without it, every fixed volume is swept. This controls cost and does not filter by relevance: a root left out is not examined, and every omitted fixed volume is named in the Scan Activity Log. No effect without --hash-all.",
    AllowMultipleArgumentsPerToken = true,
};
var deletedScopeOption = new Option<string[]>("--deleted-scope")
{
    Description = "Repeatable. Report only deleted files whose original location was under the named folders, for example --deleted-scope /Users/alice/Desktop --deleted-scope /Users/alice/Downloads. It filters the output and does not speed up recovery, which still reads the whole volume. Files with no recorded original location are kept, and the Scan Activity Log counts what was filtered out.",
    AllowMultipleArgumentsPerToken = true,
};
var hideUnknownDeletedOption = new Option<bool>("--hide-unknown-deleted")
{
    Description = "Optional. Leave out deleted-file records whose original folder no recovery tier could resolve, instead of listing them with the others. Off by default; on a busy Windows volume they can run to thousands of rows. Independent of --deleted-scope: a known location outside the chosen folders is still left out by that filter. The count left out is recorded in the Scan Activity Log either way.",
};
var contentScopeOption = new Option<string[]>("--content-scope")
{
    Description = "Repeatable. Limit Document Text (--content-extraction) to the named folders instead of all of --target, for example --content-scope /Users/alice/Documents --content-scope /Volumes/USB. This controls cost and does not filter by relevance: everything else under the target is not read, and the Scan Activity Log states this. No effect without --content-extraction.",
    AllowMultipleArgumentsPerToken = true,
};
var carveUnallocatedOption = new Option<bool>("--carve-unallocated")
{
    Description = "Optional, Lab Mode only (needs --lab). Recover deleted files from free space. Reads the volume's allocation map (FAT16, FAT32, exFAT, NTFS, ext4, APFS; bare, MBR or GPT) and scans only unallocated clusters for file signatures. Recovered files have no names and are written to --output/carved/ and hashed. File slack and allocated space are not scanned; use --carve-whole-disk for those. If the allocation map cannot be read, the carve covers the whole disk and the Scan Activity Log says so. Slow; off by default.",
};
var carveWholeDiskOption = new Option<bool>("--carve-whole-disk")
{
    Description = "Optional, Lab Mode only (needs --lab). Carve the whole disk: allocated space, file slack and volume slack as well as free space. Turns carving on by itself, so --carve-unallocated is not also needed. Much slower than a free-space carve and finds many live files again, but no part of the surface is skipped.",
};
var noCarveOption = new Option<bool>("--no-carve")
{
    Description = "Turn carving off (both --carve-unallocated and --carve-whole-disk), even when the chosen --template asks for it. Template options are otherwise combined with the command line, so without this there is no way to decline the carve in full-forensic-sweep and keep its modules. Carving is the one forced option with an open-ended run time. RAM capture has no override because it depends on the RAM size and holds volatile evidence that cannot be collected later. The Scan Activity Log records that carving was declined, so a report with no Recovered rows is not read as a carve that found nothing.",
};
var recoverFileVaultSnapshotsOption = new Option<bool>("--recover-filevault-snapshots")
{
    Description = "Optional. macOS APFS FileVault snapshot recovery. Mounts a local Time Machine snapshot read-only (a reversible change to the target's mount table, recorded in the Scan Activity Log) only when the raw-device tier, which always runs first, recovered nothing. Not included in --lab. Off by default.",
};
var recoverMemorySwapFilesOption = new Option<bool>("--recover-memory-swap-files")
{
    Description = "Optional. Windows Lab Mode export of pagefile.sys, hiberfil.sys and swapfile.sys to --output/memory-artifacts/, copied through the raw volume with a SHA-256 taken while writing. Needs --lab as well. hiberfil.sys is exported still compressed (Xpress-Huffman). The export is large and holds the paged and hibernated memory of every process. Off by default.",
};
var parallelModulesOption = new Option<int?>("--parallel-modules")
{
    Description = "How many modules may run at the same time (default 4). 1 runs them one at a time in registry order; a RAM capture always runs first and alone. At most this computer's logical cores. When omitted, a target disk that reports itself as rotational (an HDD) gets 1. The value used and the reason are recorded in the Scan Activity Log and the report's scan settings.",
};
var workersOption = new Option<int?>("--workers")
{
    Description = "Worker threads each module may use for file hashing, YARA scanning and $MFT deleted-file hashing. It also limits loops that scale with the core count. A cost control: lower it to keep the computer responsive, raise it on a many-core workstation. From 1 to twice this computer's logical cores; larger values are lowered to that. When omitted: logical cores minus one, up to 16, or 2 when the target disk is rotational (an HDD). The value used and the reason are recorded in the Scan Activity Log and the report's scan settings.",
};
var caseNumberOption = new Option<string?>("--case-number")
{
    // Required, as in the GUI: every report is attributed to a case. It never changes module selection, entitlement or scope.
    Description = "Required. Case identifier for the chain of custody (for example '2026-CF-0042'), stamped in the report header. It does not change module selection, license cover or scope. It cannot contain characters that are not allowed in file names, because it is used in exported file names.",
    Required = true,
};
var timezoneOption = new Option<string?>("--timezone")
{
    Description = "IANA time zone the report opens in, for example 'Asia/Kolkata', 'Europe/London' or 'UTC'. Default: the system time zone of this computer. Display only: the report has a switch to UTC, and facts.json, case.sqlite and every export keep the collected UTC values. An unknown ID is refused.",
};
var hashCollectedOption = new Option<bool>("--hash-collected")
{
    Description = "Optional. Hash Collected Files. After collection and the exclusion of system activity, read every regular file the final results name, plus each artifact store a module parsed, once, and record its MD5 and SHA-256 (File MD5, File SHA-256 and related fields in facts.json, and hashes/<module>.csv). Works in Live Triage and Lab Mode. Folders, links, pipes, sockets, devices, cloud-only files, network shares, files on other volumes and this scan's own output are never read; files over 500MB are not read. Digests are matched against any known-bad set already loaded. Off by default: the pass adds read time and, on macOS and Windows, can move access times. Every skip is counted in the Scan Activity Log.",
};
var noDbOption = new Option<bool>("--no-db")
{
    Description = "Do not export the case database. By default the final list of artifacts is also written as 'case.sqlite' beside report.html (the same artifacts as facts.json), inside --output only.",
};
var licenseOption = new Option<string?>("--license")
{
    Description = "Path to the signed license file bound to this USB medium. Required to run any module. The Ed25519 signature, device binding and entitlements are checked offline against the embedded public key. If any check fails, the scan is refused; there is no reduced free tier.",
};

var exportIndexOption = new Option<bool>("--export-index")
{
    Description = "Optional, Lab Mode only. After the scan, export a full-text search index as one encrypted 'content-index.fts.db' beside report.html. Open and query it later with 'triage search'. Needs --lab. Encryption is always on: give --index-passphrase or --index-license-bound. The file holds extracted evidence text at rest.",
};
var indexPassphraseOption = new Option<string?>("--index-passphrase")
{
    Description = "Passphrase that encrypts the exported index (Argon2id key derivation). Anyone with the passphrase can open it on any machine. Cannot be combined with --index-license-bound.",
};
var indexLicenseBoundOption = new Option<bool>("--index-license-bound")
{
    Description = "Encrypt the exported index with a key bound to the license and this USB medium's controller serial (HKDF). Stricter: the index cannot be read away from the creating USB medium. Uses the --license already given. Cannot be combined with --index-passphrase.",
};
var indexSoftCapOption = new Option<int?>("--index-soft-cap-mb")
{
    Description = "Soft limit, in MiB, on total indexed text. A warning is recorded in the Scan Activity Log when it is passed; indexing continues. Default 1024.",
};

var scanCommand = new Command("scan", "Run modules against a target and write the report.");
scanCommand.Options.Add(moduleOption);
scanCommand.Options.Add(templateOption);
scanCommand.Options.Add(targetOption);
scanCommand.Options.Add(deviceOption);
scanCommand.Options.Add(phoneDataOption);
scanCommand.Options.Add(iosBackupPasswordFileOption);
scanCommand.Options.Add(walletPasswordFileOption);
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
scanCommand.Options.Add(scanMemoryKeysOption);
scanCommand.Options.Add(ocrScreenshotsOption);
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
scanCommand.Options.Add(hashCollectedOption);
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
        var activeNetworkSweep = parseResult.GetValue(activeNetworkSweepOption);
        var externalIp = parseResult.GetValue(externalIpOption);
        var reverseDns = parseResult.GetValue(reverseDnsOption);
        var sinceDays = parseResult.GetValue(sinceOption);
        var reportFactCap = parseResult.GetValue(reportCapOption) ?? ReportBudget.DefaultPerSubArtifactCap;
        var screenshot = parseResult.GetValue(screenshotOption);
        var captureRam = parseResult.GetValue(captureRamOption);
        var scanMemoryKeys = parseResult.GetValue(scanMemoryKeysOption);
        var ocrScreenshots = parseResult.GetValue(ocrScreenshotsOption);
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
        var hashCollected = parseResult.GetValue(hashCollectedOption);

        var parallelModules = parseResult.GetValue(parallelModulesOption);
        if (parallelModules is < 1)
        {
            Console.Error.WriteLine("--parallel-modules must be 1 or more.");
            return 1;
        }
        var workerThreads = parseResult.GetValue(workersOption);
        if (workerThreads is < 1)
        {
            Console.Error.WriteLine("--workers must be 1 or more.");
            return 1;
        }

        var license = parseResult.GetValue(licenseOption);
        var exportIndex = parseResult.GetValue(exportIndexOption);
        var indexPassphrase = parseResult.GetValue(indexPassphraseOption);
        var indexLicenseBound = parseResult.GetValue(indexLicenseBoundOption);
        var indexSoftCapMb = parseResult.GetValue(indexSoftCapOption);

        // --template and --module are mutually exclusive: a template expands into the same module and option inputs. Fail clearly rather than override silently.
        var hasModuleSpec = !string.IsNullOrWhiteSpace(moduleSpec);
        var hasTemplate = !string.IsNullOrWhiteSpace(templateArg);
        if (hasModuleSpec && hasTemplate)
        {
            Console.Error.WriteLine("--template and --module cannot be used together. Use one.");
            return 1;
        }
        if (!hasModuleSpec && !hasTemplate)
        {
            Console.Error.WriteLine("Use --module or --template to choose what to run.");
            return 1;
        }

        // Exactly one evidence source: a path/volume on this computer, or a phone on the USB bus.
        DeviceTarget? device = null;
        if (!string.IsNullOrWhiteSpace(deviceSpec))
        {
            if (!string.IsNullOrWhiteSpace(target))
            {
                Console.Error.WriteLine("--device and --target cannot be used together. A scan reads this computer or a phone, not both.");
                return 1;
            }
            if (hasTemplate)
            {
                Console.Error.WriteLine("--template selects computer modules. With --device, use -m all or -m mobile.<platform>.");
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
            Console.Error.WriteLine("Use --target <path or volume> for this computer, or --device android:<serial> or ios:<udid> for a phone.");
            return 1;
        }
        var targetKind = device?.Kind ?? TargetKind.Computer;
        string? iosBackupPassword = null;
        if (parseResult.GetValue(iosBackupPasswordFileOption) is { } pwFile)
        {
            if (device?.Kind != TargetKind.IosDevice)
            {
                Console.Error.WriteLine("--ios-backup-password-file applies only with --device ios:<udid>.");
                return 1;
            }
            try { iosBackupPassword = File.ReadLines(pwFile).FirstOrDefault()?.TrimEnd('\r'); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"--ios-backup-password-file: unable to read '{pwFile}': {ex.Message}");
                return 1;
            }
            if (string.IsNullOrEmpty(iosBackupPassword))
            {
                Console.Error.WriteLine("--ios-backup-password-file: the first line of the file is empty.");
                return 1;
            }
        }

        IReadOnlyList<string> walletPasswords = Array.Empty<string>();
        if (parseResult.GetValue(walletPasswordFileOption) is { } walletPwFile)
        {
            try { walletPasswords = File.ReadLines(walletPwFile).Select(l => l.TrimEnd('\r')).Where(l => l.Length > 0).Distinct().ToList(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"--wallet-password-file: unable to read '{walletPwFile}': {ex.Message}");
                return 1;
            }
            if (walletPasswords.Count == 0)
            {
                Console.Error.WriteLine("--wallet-password-file: the file has no non-empty lines.");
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

        // Licence check at launch, before any module resolves. Any failure refuses the whole scan. The same gate is passed to ScanRunner for the per-module re-check.
        var gate = await ForenSight.Modules.Licensing.LicenseService.CreateGateAsync(license, footprint, cancellationToken, scanTargetPath: device is null ? target : null);
        var decision = gate.Decision;
        if (!decision.IsValid)
        {
            Console.Error.WriteLine($"LICENCE REFUSED [{decision.Status}]: {decision.FailureReason}");
            foreach (var d in decision.Disclosures)
                Console.Error.WriteLine($"  - {d}");
            Console.Error.WriteLine("No module runs without a valid license. Use 'triage license status --license <file>' to inspect it.");
            return 2;
        }
        Console.Error.WriteLine($"License accepted: {decision.Licensee} / tier {decision.Tier} / expires {decision.ExpiryUtc:u}" +
            (decision.ClockRollbackSuspected ? " [Clock rollback suspected. See the report.]" : ""));

        // Probed only after the licence passes, so a refused run touches nothing on the host.
        // A phone scan reads nothing on this computer's disks, so macOS Full Disk Access is irrelevant to it.
        var fdaDenied = device is null && FullDiskAccess.Check() == FullDiskAccessStatus.Denied;
        FullDiskAccess.DrainInto(footprint);
        if (fdaDenied)
        {
            Console.Error.WriteLine($"Warning: {FullDiskAccess.Warning}");
            footprint.Record(FootprintKind.Other, "scan", FullDiskAccess.Warning);
        }

        // 'all' means every module the registry exposes for this host and the licence covers, in registry order; otherwise one ID or a comma-separated list. An unknown ID fails the scan.
        // A template expands through the same registry gate, but an uncovered or unsupported ID is skipped and recorded, because templates are written ahead of time and reused across hosts and licence tiers. A typed ID is most likely a typo, so it still fails.
        List<ICollectorModule> modules;
        ScanTemplate? resolvedTemplate = null;
        if (hasTemplate)
        {
            var embeddedCatalogJson = ForenSight.Modules.Common.ScanTemplateCatalogSource.ReadEmbeddedJson();
            var resolution = TemplateResolver.Resolve(templateArg!, sidecar, embeddedCatalogJson);
            if (!resolution.Ok)
            {
                Console.Error.WriteLine($"Unable to use the template: {resolution.ErrorMessage}");
                return 1;
            }
            resolvedTemplate = resolution.Template!;

            var expansion = TemplateResolver.Expand(resolvedTemplate, registry, HostOsDetector.Current, decision);
            modules = expansion.Runnable.ToList();
            foreach (var skippedId in expansion.SkippedIds)
            {
                var note = $"Template '{resolvedTemplate.Id}': module '{skippedId}' skipped. The current license does not cover it, it does not apply to this operating system ({HostOsDetector.Current}), or this build does not recognise it. The scan continues with the remaining modules.";
                footprint.Record(FootprintKind.Other, resolvedTemplate.Id, note);
                Console.Error.WriteLine($"Note: {note}");
            }

            // Template settings combine with the options given on the command line; a template never turns off an option the operator set.
            lab = lab || resolvedTemplate.Lab;
            encryptionFileTriage = encryptionFileTriage || resolvedTemplate.Flag("encryptionFileTriage");
            bitlockerKey = bitlockerKey || resolvedTemplate.Flag("bitlockerRecoveryKey");
            activeNetworkSweep = activeNetworkSweep || resolvedTemplate.Flag("activeNetworkSweep");
            externalIp = externalIp || resolvedTemplate.Flag("externalIp");
            screenshot = screenshot || resolvedTemplate.Flag("screenshot");
            captureRam = captureRam || resolvedTemplate.Flag("captureRam");
            scanMemoryKeys = scanMemoryKeys || resolvedTemplate.Flag("scanMemoryKeys");
            contentExtraction = contentExtraction || resolvedTemplate.Flag("contentExtraction");
            hashAll = hashAll || resolvedTemplate.Flag("hashAll");
            carveUnallocated = carveUnallocated || resolvedTemplate.Flag("carveUnallocated");
            carveWholeDisk = carveWholeDisk || resolvedTemplate.Flag("carveWholeDisk");
            recoverFileVaultSnapshots = recoverFileVaultSnapshots || resolvedTemplate.Flag("recoverFileVaultSnapshots");
            recoverMemorySwapFiles = recoverMemorySwapFiles || resolvedTemplate.Flag("recoverMemorySwapFiles");
            exportIndex = exportIndex || resolvedTemplate.Flag("exportIndex");

            // Keyword rules are not applied during the scan; point the operator to 'triage filter', which runs on facts.json afterwards.
            if (resolvedTemplate.KeywordRulesOrEmpty.Count > 0)
            {
                Console.Error.WriteLine(
                    $"Template '{resolvedTemplate.Id}' keyword rules to apply after the scan: " +
                    $"{string.Join(", ", resolvedTemplate.KeywordRulesOrEmpty)}. Run 'triage filter --facts " +
                    "<output>/facts.json --smart \"<rule>\"' for each one once the scan completes.");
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
                    Console.Error.WriteLine($"Unknown module '{id}'. Run 'list-modules' to see the available IDs.");
                    return 1;
                }
                if (m.TargetKind != targetKind)
                {
                    Console.Error.WriteLine(targetKind == TargetKind.Computer
                        ? $"Module '{m.Id}' reads a phone. Use --device android:<serial> or ios:<udid> (see 'triage devices')."
                        : $"Module '{m.Id}' does not read this kind of device ({targetKind}). For a phone, use '-m all' to run the " +
                          "module for that platform (mobile.android or mobile.ios). 'triage devices' lists the attached devices.");
                    return 1;
                }
                // A comma list can name a module twice; keep the first on the resolved ID so its artifacts are not doubled.
                if (seen.Add(m.Id))
                    modules.Add(m);
            }
        }

        // Shared empty check: 'all' with no applicable modules, or a spec that resolves to no IDs, fails instead of producing an empty report.
        if (modules.Count == 0)
        {
            Console.Error.WriteLine("No modules to run. Run 'list-modules' to see the available IDs.");
            return 1;
        }

        // Run in the registry's order, not the typed order, so two scans of the same machine list modules identically. An ID the registry does not rank sorts last; the selection itself is unchanged.
        var canonicalOrder = registry.All
            .Select((m, i) => (m.Id, Index: i))
            .ToDictionary(x => x.Id, x => x.Index, StringComparer.OrdinalIgnoreCase);
        modules = modules
            .OrderBy(m => canonicalOrder.TryGetValue(m.Id, out var at) ? at : int.MaxValue)
            .ToList();

        if (scanMemoryKeys && !captureRam)
        {
            Console.Error.WriteLine("--scan-memory-keys needs --capture-ram. There is no memory image to search without it.");
            return 1;
        }
        if (ocrScreenshots && device is null)
        {
            Console.Error.WriteLine("--ocr-screenshots applies only to a phone scan (--device). A computer scan reads image text with --lab --content-extraction.");
            return 1;
        }
        // Accepted, but says so when there is no OCR to turn off; the report's scan settings mark it as having no effect.
        if (noOcr && !(lab && contentExtraction) && device is null)
            Console.Error.WriteLine("Note: --no-ocr has no effect without --lab --content-extraction. It is recorded as having no effect.");

        if (hashAll && !lab)
        {
            Console.Error.WriteLine("--hash-all needs --lab. The wider hashing sweep is available in Lab Mode only.");
            return 1;
        }

        var progress = new ProgressBroadcaster();
        // Printed once per change: modules report activity per artifact type, folder and carved file, so every event would repeat.
        var lastProgressLine = "";
        progress.Updated += p =>
        {
            var line = p.Activity.Length > 0
                ? $"[{p.Phase}: {p.Activity}] artifacts {p.ItemsProcessed}, matches {p.Hits}"
                : $"[{p.Phase}] artifacts {p.ItemsProcessed}, matches {p.Hits}";
            if (Interlocked.Exchange(ref lastProgressLine, line) != line)
                Console.Error.WriteLine(line);
        };

        foreach (var m in modules)
            if (!m.SupportedOs.Contains(HostOsDetector.Current))
                Console.Error.WriteLine($"Note: '{m.Id}' does not apply to {HostOsDetector.Current} and will return no artifacts.");

        // Content index exporter: built only with --export-index, and only in Lab Mode. Encryption is always on, so exactly one of --index-passphrase or --index-license-bound is required.
        IContentIndexExporter? indexExporter = null;
        if (exportIndex)
        {
            if (!lab)
            {
                Console.Error.WriteLine("--export-index needs --lab. The search index is available in Lab Mode only.");
                return 1;
            }
            var hasPass = !string.IsNullOrEmpty(indexPassphrase);
            if (hasPass && indexLicenseBound)
            {
                Console.Error.WriteLine("--index-passphrase and --index-license-bound cannot be used together. Choose one key source.");
                return 1;
            }
            if (!hasPass && !indexLicenseBound)
            {
                Console.Error.WriteLine("Index encryption is always on. Use --index-passphrase (portable) or --index-license-bound (bound to the USB medium).");
                return 1;
            }
            long? softCap = indexSoftCapMb is int mb and > 0 ? mb * 1024L * 1024L : null;
            if (indexLicenseBound)
            {
                var (indexKey, keyDecision) = await ForenSight.Modules.Licensing.LicenseService.DeriveIndexKeyAsync(license, footprint, cancellationToken);
                if (indexKey is null)
                {
                    Console.Error.WriteLine($"Unable to derive a license-bound index key ({keyDecision.Status}: {keyDecision.FailureReason}).");
                    return 2;
                }
                indexExporter = ForenSight.Modules.Search.ContentIndexExporter.WithLicenceKey(indexKey, softCap);
            }
            else
            {
                indexExporter = ForenSight.Modules.Search.ContentIndexExporter.WithPassphrase(indexPassphrase!, softCap);
            }
        }

        // --no-carve overrides a carve requested by a template, --carve-unallocated or --carve-whole-disk. Carving has an open-ended run time, so it alone can be declined. Applied here so it holds without a template.
        if (noCarve && (carveUnallocated || carveWholeDisk))
        {
            carveUnallocated = carveWholeDisk = false;
            footprint.Record(FootprintKind.Other, "scan",
                "Carving: declined by --no-carve. Signature carving was requested (by --carve-unallocated, " +
                "--carve-whole-disk or the chosen template) and turned off for this scan, so " +
                "no part of the disk was carved and no Recovered rows can appear. A report with no Recovered " +
                "section means the carve did not run; it does not mean the carve found nothing. " +
                "RAM capture is not affected, because volatile memory cannot be collected later.");
        }

        // The phone is looked up before the scan so the report header names it even if collection fails. A phone that is not attached and ready is refused here instead of producing an empty report.
        EvidenceSource? evidenceSource = null;
        if (device is not null)
        {
            var found = await ForenSight.Modules.Mobile.DeviceDiscovery.FindAsync(SidecarBase.Resolve(sidecar), device, footprint, cancellationToken);
            if (found is null)
            {
                Console.Error.WriteLine($"Device {device} is not connected, or its tools are missing. Run 'triage devices' to list the attached devices.");
                return 1;
            }
            if (!found.Ready)
            {
                Console.Error.WriteLine($"Device {device} is not ready: {found.State}." + (found.Action is null ? "" : $" {found.Action}, then run the scan again."));
                return 1;
            }
            device = found.Target; // the tools' own spelling of the ID, which can differ in case from the typed one
            evidenceSource = EvidenceSource.ForDevice(device) with
            {
                Model = found.Model, Manufacturer = found.Manufacturer, OsVersion = found.OsVersion,
            };
            Console.Error.WriteLine($"Device: {P(found.Model) ?? "Unknown model"} · {P(found.OsVersion) ?? "Unknown OS version"} · {device}");
        }

        // The scan itself runs in ScanRunner, shared with the GUI. Analysers come from the registry without OS filtering.
        var result = await ScanRunner.RunAsync(
            modules, registry.Analyzers, target, output, lab, progress, footprint, cancellationToken, sidecar,
            encryptionFileTriage, bitlockerKey, activeNetworkSweep, screenshot, captureRam, contentExtraction, gate,
            indexExporter, carveUnallocated, caseNumber: caseNumber, recoverFileVaultSnapshots: recoverFileVaultSnapshots,
            recoverMemorySwapFiles: recoverMemorySwapFiles,
            scanMemoryKeys: scanMemoryKeys,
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
            walletPasswords: walletPasswords,
            ocr: !noOcr,
            ocrScreenshots: ocrScreenshots,
            phoneCategories: phoneCategories,
            hashCollectedFiles: hashCollected,
            namedFileHasher: ForenSight.Modules.Common.NamedFileHasher.Run,
            findRetention: ForenSight.Modules.Common.FindRetention.Apply);

        Console.WriteLine($"Done: {result.Facts.Count:N0} artifacts, {progress.Snapshot.Hits:N0} matches.");
        Console.WriteLine($"  {result.FactsPath}");
        Console.WriteLine($"  {result.FootprintPath}");
        Console.WriteLine($"  {result.ReportPath}");
        var outputDir = Path.GetDirectoryName(result.ReportPath)!;
        if (result.Metadata.CaseDatabaseFile is { } caseDb)
            Console.WriteLine($"  {Path.Combine(outputDir, caseDb)}");
        if (result.HashManifestError is { } manifestError)
            Console.Error.WriteLine($"Warning: {manifestError}. The report and facts.json are complete. footprint.json was written before the manifest and cannot record this.");
        else
            Console.WriteLine($"  {Path.Combine(outputDir, ScanRunner.HashManifestFileName)}  (verify: shasum -a 256 -c {ScanRunner.HashManifestFileName})");
        Console.WriteLine($"  Report time zone: {DisplayTimeZone.Describe(result.Metadata.DisplayTimeZone ?? DisplayTimeZone.Utc)}");
        return 0;
    }
    catch (Exception ex)
    {
        // Contain every failure to stderr and a non-zero exit. An unhandled exception would let the OS crash reporter write a file on the target, which is not permitted. Write only to stderr here.
        Console.Error.WriteLine(ex is OperationCanceledException
            ? "Scan cancelled before completion. No report was generated."
            : $"Scan failed: {ex.GetType().Name}: {ex.Message}");

        // Only this run's case folder (and one run-stamp level) is searched, and nothing at all for a refused --output.
        var partialFootprint = ScanRunner.FindPartialFootprint(parseResult.GetValue(outputOption)!, parseResult.GetValue(caseNumberOption),
            System.Diagnostics.Process.GetCurrentProcess().StartTime.ToUniversalTime());
        if (partialFootprint is not null)
            Console.Error.WriteLine(
                $"Partial Scan Activity Log written to {partialFootprint}. It records every side effect " +
                "(child processes, elevation, network traffic) the scan had caused up to the moment it stopped, " +
                "and its final entry marks the scan as incomplete. Keep it with the case: an interrupted scan still needs an activity record.");
        return 1;
    }
});
root.Subcommands.Add(scanCommand);

// ---- triage license -------------------------------------------------------------------
var licenseCommand = new Command("license", "Inspect licenses, or create them for development. Licenses are bound to a USB medium and checked offline.");

// triage license status [--license <file>]
var statusLicenseOption = new Option<string?>("--license") { Description = "License file to inspect. Leave out to show only this computer's device fingerprint." };
var licenseStatusCommand = new Command("status", "Show license validity, tier, expiry, the bound fingerprint and this computer's current fingerprint.");
licenseStatusCommand.Options.Add(statusLicenseOption);
licenseStatusCommand.SetAction(async (parseResult, ct) =>
{
    var footprint = new FootprintLog();
    var licensePath = parseResult.GetValue(statusLicenseOption);

    var (fp, source, note) = await ForenSight.Modules.Licensing.LicenseService.ReadFingerprintAsync(footprint, ct);
    Console.WriteLine($"Host device fingerprint : {fp ?? "Unreadable"}  (via {source})");
    if (note is not null)
        Console.WriteLine($"  serial read note      : {note}");

    if (string.IsNullOrWhiteSpace(licensePath))
    {
        Console.WriteLine("No --license given. Showing the host fingerprint only. A license must be bound to this value.");
        return 0;
    }

    var gate = await ForenSight.Modules.Licensing.LicenseService.CreateGateAsync(licensePath, footprint, ct);
    var d = gate.Decision;
    Console.WriteLine($"License status          : {d.Status}  ({(d.IsValid ? "Valid" : "Refused. No module runs")})");
    if (!d.IsValid)
        Console.WriteLine($"  reason                : {d.FailureReason}");
    Console.WriteLine($"  licensee              : {d.Licensee ?? "—"}");
    Console.WriteLine($"  feature tier          : {LicenseService.TierLabel(d.Tier)}");
    Console.WriteLine($"  issued / expires      : {d.IssueUtc:u}  /  {d.ExpiryUtc:u}");
    Console.WriteLine($"  days remaining        : {LicenseService.DaysRemainingLabel(d.ExpiryUtc, DateTimeOffset.UtcNow)}");
    Console.WriteLine($"  bound fingerprint     : {d.BoundFingerprint ?? "—"}");
    Console.WriteLine($"  clock rollback        : {(d.ClockRollbackSuspected ? "Suspected" : "No")}");
    if (d.IsValid)
        Console.WriteLine($"  entitled modules      : {string.Join(", ", d.AllowedModuleIds.OrderBy(x => x))}");
    foreach (var line in d.Disclosures)
        Console.WriteLine($"  note                  : {line}");
    return d.IsValid ? 0 : 2;
});
licenseCommand.Subcommands.Add(licenseStatusCommand);

// triage license keygen-dev: development provisioning only.
var keygenOutOption = new Option<string>("--out-dir") { Description = "Folder to write the two development key pairs, the sealed entitlements and the signed acquirer manifest to. Keep both private bundles out of the repository.", Required = true };
var keygenAcquirersOption = new Option<string>("--acquirers-dir") { Description = "Folder holding the acquirer programs to pin in the signed manifest: the embedded Linux 'avml' and 'avml-aarch64', and the Windows 'forenram_x64.exe' and 'forenram_arm64.exe' built from native/winram. Only the names present are pinned.", Required = true };
var keygenCommand = new Command("keygen-dev", "Development: generate the two development Ed25519 key pairs (license and release), the sealed entitlement file and the release-signed acquirer manifest. These are not the production keys.");
keygenCommand.Options.Add(keygenOutOption);
keygenCommand.Options.Add(keygenAcquirersOption);
keygenCommand.SetAction(parseResult =>
{
    ForenSight.Modules.Licensing.LicenseService.KeygenDev(parseResult.GetValue(keygenOutOption)!, parseResult.GetValue(keygenAcquirersOption)!);
    Console.WriteLine($"Development provisioning written to {parseResult.GetValue(keygenOutOption)}. Embed license-pubkey.bin, release-pubkey.bin, " +
                      "entitlements.bin and forensight-acquirers.manifest(.sig) in the program. Keep dev-provisioning.json and " +
                      "dev-release-provisioning.json out of the repository; the two keys are stored apart.");
    return 0;
});
licenseCommand.Subcommands.Add(keygenCommand);

// triage license resign-acquirers: development only. Needed when an acquirer is added or replaced. It reuses the existing key and rewrites only the manifest and signature; keygen-dev would create a new key and invalidate every licence.
var resignBundleOption = new Option<string>("--provisioning") { Description = "The dev-release-provisioning.json bundle whose release key signs the manifest.", Required = true };
var resignAcquirersOption = new Option<string>("--acquirers-dir") { Description = "Folder holding the acquirer programs to pin.", Required = true };
var resignOutOption = new Option<string>("--out-dir") { Description = "Folder to write forensight-acquirers.manifest(.sig) to.", Required = true };
var resignCommand = new Command("resign-acquirers", "Development: re-sign the acquirer manifest with the existing key. Licenses are not changed.");
foreach (var o in new Option[] { resignBundleOption, resignAcquirersOption, resignOutOption })
    resignCommand.Options.Add(o);
resignCommand.SetAction(parseResult =>
{
    var pinned = ForenSight.Modules.Licensing.LicenseService.ResignAcquirerManifest(
        parseResult.GetValue(resignBundleOption)!, parseResult.GetValue(resignAcquirersOption)!, parseResult.GetValue(resignOutOption)!);
    Console.WriteLine($"Acquirer manifest re-signed with the existing release key. Pinned: {string.Join(", ", pinned)}");
    Console.WriteLine("Existing licenses remain valid. Only the manifest and its signature changed.");
    return 0;
});
licenseCommand.Subcommands.Add(resignCommand);

// triage license reseal-entitlements-dev: development only. Needed when a module changes tier. It reuses the existing content key and rewrites only entitlements.bin.
var resealBundleOption = new Option<string>("--provisioning") { Description = "The dev-provisioning.json bundle whose content key seals entitlements.bin.", Required = true };
var resealOutOption = new Option<string>("--out-dir") { Description = "Folder to write the re-sealed entitlements.bin to.", Required = true };
var resealCommand = new Command("reseal-entitlements-dev", "Development: re-seal entitlements.bin from the current default table, using the existing key. Licenses are not changed.");
foreach (var o in new Option[] { resealBundleOption, resealOutOption })
    resealCommand.Options.Add(o);
resealCommand.SetAction(parseResult =>
{
    ForenSight.Modules.Licensing.LicenseService.ResealEntitlementsDev(
        parseResult.GetValue(resealBundleOption)!, parseResult.GetValue(resealOutOption)!);
    Console.WriteLine($"entitlements.bin re-sealed with the existing key in {parseResult.GetValue(resealOutOption)}.");
    Console.WriteLine("Existing licenses remain valid. Only the entitlement table changed.");
    return 0;
});
licenseCommand.Subcommands.Add(resealCommand);

// triage license issue-dev: development only.
var issueBundleOption = new Option<string>("--provisioning") { Description = "The dev-provisioning.json bundle from keygen-dev.", Required = true };
var issueOutputOption = new Option<string>("--output") { Description = "Path to write the signed license file.", Required = true };
var issueTierOption = new Option<string>("--tier") { Description = "Feature tier: LIVE or LAB. Default LAB.", DefaultValueFactory = _ => "LAB" };
var issueLicenseeOption = new Option<string>("--licensee") { Description = "Licensee id.", DefaultValueFactory = _ => "dev-operator" };
var issueDaysOption = new Option<int>("--days") { Description = "Validity in days from now. Default 365.", DefaultValueFactory = _ => 365 };
var issueCommand = new Command("issue-dev", "Development: create a signed license bound to this computer's tool medium fingerprint.");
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
        Console.Error.WriteLine("Unable to issue a license: the controller serial of this medium cannot be read, so the license cannot be bound.");
        return 1;
    }
    await File.WriteAllTextAsync(parseResult.GetValue(issueOutputOption)!, json, ct);
    Console.WriteLine($"Signed license written to {parseResult.GetValue(issueOutputOption)} (bound to this computer's current fingerprint).");
    return 0;
});
licenseCommand.Subcommands.Add(issueCommand);

// triage license request: customer side.
var requestOutOption = new Option<string>("--out")
{
    Description = "Path to write the license request to (for example forensight-request.txt), to send to the vendor. A plain-text file, so web forms that refuse .json uploads accept it.",
    Required = true,
};
var requestCommand = new Command("request",
    "Write a license request for the medium this program is running from, to send to the vendor. " +
    "Run it from the USB stick or external drive ForenSight will be kept on, not from a laptop's internal disk.");
requestCommand.Options.Add(requestOutOption);
requestCommand.SetAction(async (parseResult, ct) =>
{
    var footprint = new FootprintLog();
    var outPath = parseResult.GetValue(requestOutOption)!;
    var medium = await LicenseService.ReadMediumAsync(footprint, ct);

    // The licence binds to the medium the program is running from, so this is stated in full before the file is written.
    Console.WriteLine("ForenSight license request");
    Console.WriteLine("==========================");
    Console.WriteLine();
    Console.WriteLine($"  Program running from        : {AppContext.BaseDirectory}");
    Console.WriteLine($"  Storage medium              : {medium.Medium ?? "Not reported by this device"}");
    Console.WriteLine($"  Identified via              : {medium.Source}");
    if (medium.Note is not null)
        Console.WriteLine($"  Serial read note            : {medium.Note}");
    Console.WriteLine();

    if (medium.Fingerprint is null)
    {
        Console.Error.WriteLine("Unable to write a request: the controller serial of this device could not be read.");
        Console.Error.WriteLine();
        Console.Error.WriteLine("A license is bound to the factory serial of the storage medium the program runs from.");
        Console.Error.WriteLine("Without that serial there is nothing to bind to, and a substitute serial would bind the");
        Console.Error.WriteLine("license to the wrong device, so no request is written.");
        Console.Error.WriteLine();
        Console.Error.WriteLine("Copy ForenSight to a different USB stick or external SSD and run this again. Some flash");
        Console.Error.WriteLine("controllers and USB bridges do not publish a serial; such a device cannot be licensed.");
        Console.Error.WriteLine("Send the note above to the vendor if unsure.");
        return 1;
    }

    Console.WriteLine($"  Device fingerprint          : {medium.Fingerprint}");
    Console.WriteLine();
    Console.WriteLine("Check before sending the file");
    Console.WriteLine("-----------------------------");
    Console.WriteLine("The license is bound to the storage medium named above and to nothing else: the device this");
    Console.WriteLine("program is on now, not the computer in use, the case folder or an account.");
    Console.WriteLine();
    Console.WriteLine("If the medium above is not the USB stick or external drive that will carry ForenSight, stop.");
    Console.WriteLine("Copy ForenSight to that device, run it from there and generate the request again. A request made");
    Console.WriteLine("from a laptop's internal disk produces a license that works only on that laptop.");
    Console.WriteLine();
    Console.WriteLine("The file holds no secret: a one-way fingerprint and a device model. The drive's serial number");
    Console.WriteLine("is not in it and cannot be recovered from it.");
    Console.WriteLine();

    var json = LicenseService.BuildRequestJson(
        medium,
        $"{System.Runtime.InteropServices.RuntimeInformation.OSDescription} " +
        $"{System.Runtime.InteropServices.RuntimeInformation.OSArchitecture}",
        BuildInfo.ToolVersion);
    await File.WriteAllTextAsync(outPath, json, ct);
    Console.WriteLine($"Request written to {Path.GetFullPath(outPath)}. Send it to the vendor.");
    return 0;
});
licenseCommand.Subcommands.Add(requestCommand);

// triage license issue: vendor side.
// Same signing path as issue-dev, but the fingerprint comes from the customer's request file. The request is untrusted input: it supplies the fingerprint and a description to check, nothing else. Tier and expiry come from these options.
var issueReqOption = new Option<string>("--request") { Description = "The customer's license request file from 'license request' (.txt, or .json from older versions).", Required = true };
var issueReqOutOption = new Option<string>("--out") { Description = "Path to write the signed license file.", Required = true };
var issueReqBundleOption = new Option<string>("--provisioning") { Description = "The provisioning bundle holding the Ed25519 private seed. For the signing station only; this file must never be on a networked machine.", Required = true };
var issueReqLicenseeOption = new Option<string>("--licensee") { Description = "Licensee name recorded in the signed license and the ledger.", Required = true };
var issueReqTierOption = new Option<string>("--tier") { Description = "Feature tier: LIVE (on-scene triage, including RAM capture) or LAB (LIVE plus every Lab Mode module). Default LAB.", DefaultValueFactory = _ => "LAB" };
var issueReqDaysOption = new Option<int>("--days") { Description = "Validity in days from now. Default 365. A license cannot be revoked, so a long term cannot be withdrawn.", DefaultValueFactory = _ => 365 };
var issueReqLedgerOption = new Option<string?>("--ledger") { Description = "Append-only issuance ledger CSV. Default: issuance-ledger.csv beside --out. Point it at the signing station's one ledger." };
var issueReqYesOption = new Option<bool>("--yes") { Description = "Skip the confirmation prompt. For a scripted signing station only; a wrong tier cannot be revoked offline." };
var issueReqCommand = new Command("issue",
    "Vendor signing station: create a signed license bound to the fingerprint in a customer's request file, and record it in the issuance ledger.");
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
        Console.Error.WriteLine($"Unable to read the request file '{requestPath}' ({ex.GetType().Name}: {ex.Message}).");
        return 1;
    }

    var (request, error) = LicenseService.ParseRequest(requestJson);
    if (request is null)
    {
        Console.Error.WriteLine($"Unable to issue a license: the request file is not valid ({error}).");
        Console.Error.WriteLine("Nothing was signed or written. Ask the customer to run 'license request' again " +
                                "from the medium ForenSight will be kept on and to send the file again.");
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
        Console.Error.WriteLine($"--days must be between 1 and 3650 (got {days}). A license cannot be revoked, " +
                                "so a shorter term is the only limit on a misused license.");
        return 1;
    }
    if (string.IsNullOrWhiteSpace(licensee))
    {
        Console.Error.WriteLine("--licensee must name the customer. The ledger is searched by this name.");
        return 1;
    }

    var expiry = DateTimeOffset.UtcNow.AddDays(days);
    Console.WriteLine("License to be signed:");
    Console.WriteLine($"  licensee              : {licensee}");
    Console.WriteLine($"  feature tier          : {tier}");
    Console.WriteLine($"  validity              : {days} day{(days == 1 ? "" : "s")}, expires {expiry:u}");
    Console.WriteLine($"  bound fingerprint     : {request.Fingerprint}");
    Console.WriteLine($"  medium (stated in the request, not verified): {request.Medium}");
    Console.WriteLine($"  customer host OS      : {request.HostOs}");
    Console.WriteLine($"  customer tool version : {request.ToolVersion}");
    Console.WriteLine($"  request written       : {request.RequestedUtc:u}");
    Console.WriteLine($"  license output        : {Path.GetFullPath(outPath)}");
    Console.WriteLine();
    Console.WriteLine("Check the medium description against what the customer said they are using. A license cannot be");
    Console.WriteLine("revoked and is not checked online. Once the file is emailed, a wrong tier or expiry can be");
    Console.WriteLine("corrected only by issuing a replacement, and the wrong license works until it expires.");

    if (!parseResult.GetValue(issueReqYesOption))
    {
        Console.Write("Type 'yes' to sign: ");
        if (!string.Equals(Console.ReadLine()?.Trim(), "yes", StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine("Cancelled. Nothing was signed or written, and no ledger row was added.");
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
        Console.Error.WriteLine($"Signing failed: the provisioning bundle could not be used ({ex.GetType().Name}: {ex.Message}).");
        return 1;
    }

    await File.WriteAllTextAsync(outPath, licenseJson, ct);

    // The ledger row is added after the licence exists: it is the only record of issuance, and a row for a licence that was never issued is worse than a missing row.
    var ledgerPath = parseResult.GetValue(issueReqLedgerOption) ?? LicenseService.DefaultLedgerPathFor(outPath);
    Console.WriteLine($"Signed license written to {Path.GetFullPath(outPath)}.");
    try
    {
        LicenseService.AppendLedger(ledgerPath, licensee, tier, request.Fingerprint,
            request.Medium, expiry, request.ToolVersion);
        Console.WriteLine($"Ledger row appended to {Path.GetFullPath(ledgerPath)}.");
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
    {
        // The licence is already signed and cannot be unsigned, so this warns instead of failing: a licence in the field with no ledger row is what the ledger exists to prevent.
        Console.Error.WriteLine($"Warning: the license was signed, but the ledger row could not be written " +
                                $"to '{ledgerPath}' ({ex.GetType().Name}: {ex.Message}).");
        Console.Error.WriteLine("Record this issuance by hand before sending the file. A license cannot be revoked, " +
                                "so the ledger is the only record that this license exists:");
        Console.Error.WriteLine($"  {DateTimeOffset.UtcNow:u},{licensee},{tier}," +
                                $"{request.Fingerprint},{request.Medium},{expiry:u},{request.ToolVersion}");
    }
    Console.WriteLine("Email the license file to the customer. They save it as license.forensight in the " +
                      "ForenSight folder on the same drive the request came from, beside the operating system folders and not " +
                      "inside one, then confirm on the Licensing tab or with " +
                      "'ForenSight-cli license status --license ../../license.forensight' from an operating system folder's cli/ folder.");
    return 0;
});
licenseCommand.Subcommands.Add(issueReqCommand);
root.Subcommands.Add(licenseCommand);

// ---- triage update --------------------------------------------------------------------
// Offline route only; nothing here opens a socket.
root.Subcommands.Add(ForenSight.Cli.UpdateCommand.Create());

// ---- triage search --------------------------------------------------------------------
// Opens a saved index and searches it with no scan running. It uses the same ContentIndexSession as the GUI, and checks integrity and shows the provenance stamp before trusting the index.
var searchIndexOption = new Option<string>("--index") { Description = "Path to the saved content-index.fts.db to open (read-only).", Required = true };
var searchModuleOption = new Option<string[]>("--module", "-m")
{
    Description = "Limit the search to these module IDs. Repeat the option for several (-m a -m b). Leave out to search all indexed modules.",
    Arity = ArgumentArity.ZeroOrMore,
    // False on purpose: otherwise `-m <id> <query>` would take the query as a second module ID.
    AllowMultipleArgumentsPerToken = false,
};
var searchSubArtifactOption = new Option<string[]>("--sub-artifact")
{
    Description = "Limit the search to these artifact types. Repeat the option for several. Combines with --module (both must match). Leave out to search all artifact types.",
    Arity = ArgumentArity.ZeroOrMore,
    AllowMultipleArgumentsPerToken = false, // as for --module, so the query is not taken as a value
};
var searchPassphraseOption = new Option<string?>("--passphrase") { Description = "Passphrase for an index encrypted with a passphrase." };
var searchLicenseOption = new Option<string?>("--license") { Description = "License file for a license-bound index (the same license and USB medium that created it)." };
var searchLimitOption = new Option<int>("--limit") { Description = "Maximum results per page (1 to 500).", DefaultValueFactory = _ => 20 };
var searchOffsetOption = new Option<int>("--offset") { Description = "Results to skip before the first one shown.", DefaultValueFactory = _ => 0 };
var searchEvidenceRootOption = new Option<string?>("--evidence-root")
{
    Description = "Optional. Mount point of the current evidence. When given, each result's source file is hashed again (SHA-256, read-only) and compared with the fingerprint stored when the index was built, to show whether the file has changed. Without it, whether a file changed stays undetermined, because the index alone cannot show that.",
};
var searchQueryArgument = new Argument<string>("query") { Description = "FTS5 query: word, \"exact phrase\", AND/OR/NOT, prefix* , NEAR(a b)." };

var searchCommand = new Command("search", "Open a saved content-search index and run a query. No scan runs.");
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
        Console.Error.WriteLine("Use --passphrase or --license, not both. An index has one kind of key.");
        return 1;
    }

    // Licence-bound index: derive the same HKDF key from the licence and this USB medium. Any licence failure is a refusal.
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
    // Always show the integrity and Scan Activity Log entries, even on refusal.
    foreach (var d in opened.Disclosures)
        Console.Error.WriteLine($"  {d}");
    if (!opened.Ok)
    {
        Console.Error.WriteLine($"Index refused: {opened.RefusalReason}");
        Console.Error.WriteLine("An index that is altered, cannot be verified or cannot be decrypted is not used.");
        return 2;
    }

    using var session = opened.Session!;

    // Show which scan produced these results before they are trusted.
    Console.WriteLine("Index provenance:");
    foreach (var kv in session.ProvenanceStamp.OrderBy(k => k.Key, StringComparer.Ordinal))
        Console.WriteLine($"  {kv.Key,-20} {kv.Value}");
    Console.WriteLine($"  indexed modules      {string.Join(", ", session.AvailableModules)}");

    // With --evidence-root, hash each result's current source file (read-only) and compare it with the stored value. Without it, whether the file changed stays undetermined.
    Func<string, string?>? currentHashLookup = null;
    if (!string.IsNullOrWhiteSpace(evidenceRoot))
    {
        footprint.Record(FootprintKind.Other, "search.contentindex",
            $"Change check on: current evidence hashed again under '{evidenceRoot}' (read-only). " +
            "Standard file reads update the access time of the files, as in the original scan; the modified and changed times are not touched.");
        Console.WriteLine($"Change check: comparing each result with the current evidence under '{evidenceRoot}'.");
        currentHashLookup = ForenSight.Modules.Search.ContentIndexSession.EvidenceHashLookup(evidenceRoot!);
    }
    else
    {
        Console.WriteLine("Change check: the evidence drive is not connected, so each result states that it was not checked.");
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
        Console.WriteLine($"No results for '{query}'" + (scopeModules.Length > 0 ? $" in [{string.Join(",", scopeModules)}]" : "") + ".");
        return 0;
    }

    Console.WriteLine($"Results {offset + 1} to {offset + response.Hits.Count} (page size {limit}, ranked by BM25):");
    var n = offset;
    foreach (var h in response.Hits)
    {
        n++;
        var badge = h.ExtractionMethod is null ? "" : $" via {h.ExtractionMethod}";
        if (!string.IsNullOrEmpty(h.OcrConfidence)) badge += $", OCR confidence {h.OcrConfidence}";
        if (string.Equals(h.Truncated, "True", StringComparison.OrdinalIgnoreCase)) badge += ", truncated";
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
});
root.Subcommands.Add(searchCommand);

// ---- triage filter --------------------------------------------------------------------
// Filters a completed scan's facts.json by term: file names, paths, URLs, values and match descriptions. Reads collected artifacts only (no target access); the GUI uses the same FactFilter. Unlike 'search', which queries document text, this searches metadata strings only.
var filterFactsOption = new Option<string>("--facts") { Description = "Path to a completed scan's facts.json (beside report.html).", Required = true };
var filterSmartOption = new Option<bool>("--smart")
{
    Description = "Smart match: expand each term with the offline stemmer and the forensic thesaurus (wallet to crypto, bitcoin, ledger; photos to photo). Without it, the term is matched literally. Every expansion is shown so each match can be explained.",
};
var filterQueryArgument = new Argument<string>("query")
{
    Description = "Search term. Matched as a case-insensitive substring. With several words, all of them must match.",
};
var filterCommand = new Command("filter", "Filter a completed scan's artifacts by term, without scanning again.");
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
        Console.Error.WriteLine($"No facts.json at '{factsPath}'. Set --facts to the facts.json of a completed scan.");
        return 1;
    }

    // facts.json is JSON Lines (one artifact per line), so it is read one line at a time and never as one string.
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
        Console.Error.WriteLine($"Unable to read facts.json: {ex.GetType().Name}: {ex.Message}");
        return 1;
    }

    // Show what each term expanded to, so every non-literal match can be explained.
    if (smart)
    {
        foreach (var e in SmartMatch.ExpandQuery(FactFilter.Tokenize(query)))
        {
            var all = e.AllTerms.ToList();
            if (all.Count > 1)
                Console.WriteLine($"  smart: '{e.Token}' expanded to {string.Join(", ", all)}");
        }
    }

    var matches = FactFilter.Apply(facts, query, smart);
    Console.WriteLine($"'{query}'{(smart ? " [smart]" : "")}: {matches.Count:N0} of {facts.Count:N0} artifacts match.");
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

// An interrupted scan still needs its Scan Activity Log. System.CommandLine waits only 2 seconds after Ctrl-C before ending the process, which can cut the log off mid-write. 30 seconds covers writing a large log to slow evidence media.
return await root.Parse(args).InvokeAsync(
    new InvocationConfiguration { ProcessTerminationTimeout = TimeSpan.FromSeconds(30) });

// Phone-supplied strings (getprop / ideviceinfo values) are sanitised before they reach the operator's terminal.
static string? P(string? value) => value is null ? null : ForenSight.Modules.Mobile.DeviceDiscovery.Printable(value);
