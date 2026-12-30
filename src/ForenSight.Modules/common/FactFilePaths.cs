using ForenSight.Core;
using ForenSight.Modules.Analyzers;

namespace ForenSight.Modules.Common;

/// <summary>
/// Which fields of a collected artifact name a file on the target, for the Hash Collected Files pass.
/// Every artifact type in sub-artifact-briefs.json is either resolved here (<see cref="Objects"/>) or listed in
/// <see cref="NoLiveFile"/> with its reason; a tripwire test fails on any other key. Artifact stores (the file a
/// module parsed) are read from <see cref="StoreFields"/> on every artifact, whatever its type.
/// A field entry is a plain absolute-path field, or "tag:field": uri (file:// URL), volrel (volume-relative NTFS path),
/// fsevents (path relative to the artifact's own volume), live (path valid only while the record says the object is present).
/// </summary>
internal static class FactFilePaths
{
    /// <summary>Fields that name the file a module parsed. "list:" entries hold several paths joined by "; ".</summary>
    internal static readonly string[] StoreFields =
    {
        "source_file", "list:source_log_files", "source_db", "store", "store_path", "config_source", "resume_source", "registry_source",
        "task_file", "log_path", "config_source_file", "hostconfig_source_file", "oci_spec_source_file",
    };

    // ponytail: first acceptable field names the object; a record naming two objects (an LNK target and its folder) stamps one.
    internal static readonly IReadOnlyDictionary<string, string[]> Objects = new Dictionary<string, string[]>(StringComparer.Ordinal)
    {
        ["Downloads"] = new[] { "target_path" },
        ["Crypto Wallet Files"] = new[] { "path" },
        ["Wallet Contents"] = new[] { "path" },
        ["Potential Encrypted Container"] = new[] { "path" },
        ["Potential Encrypted Container (heuristic — not confirmable)"] = new[] { "path" },
        ["Encrypted Container (corroborated by the container tool's own history)"] = new[] { "path" },
        ["Archive Contents"] = new[] { "path" },
        ["Virtual Machine Disk Files"] = new[] { "path" },
        ["Virtual Machine Apps"] = new[] { "config_path" },
        ["File Hash"] = new[] { "path" },
        ["Document Content"] = new[] { "path" },
        ["Binary Integrity"] = new[] { "path" },
        ["Process Snapshot"] = new[] { "image" },
        ["Persistence (Live Snapshot)"] = new[] { "target" },
        ["Persistence (On-Disk Catalog)"] = new[] { "program" },
        ["Firewall"] = new[] { "app_path" },
        ["Keyword Hit"] = new[] { "path" },
        ["PII Hit"] = new[] { "path" },
        ["Seed Phrases"] = new[] { "path" },
        ["Regex Hit"] = new[] { "path" },
        ["YARA Hit"] = new[] { "path" },
        ["Crypto Address Watchlist Hit"] = new[] { "path" },
        ["Hash Match"] = new[] { "path" },
        ["Hash Match (Conflict)"] = new[] { "path" },
        ["Known-Bad Process Image"] = new[] { "path" },
        ["Known-Bad Image (Conflict)"] = new[] { "path" },
        ["Executable Download"] = new[] { "file_path" },
        ["Trash"] = new[] { "content_pointer" },
        ["Recycle Bin"] = new[] { "content_pointer" },
        ["Amcache"] = new[] { "path" },
        ["Shimcache"] = new[] { "path" },
        ["LNK Files"] = new[] { "target_path" },
        ["JumpList (AutomaticDestinations)"] = new[] { "target_path" },
        ["JumpList (CustomDestinations)"] = new[] { "target_path" },
        ["ShellBags"] = new[] { "resolved_path" },
        ["Process Execution"] = new[] { "data_NewProcessName" },
        ["Audit Log (auditd)"] = new[] { "file_path", "executable" },
        ["Recent Files (XBEL)"] = new[] { "uri:href" },
        ["Recent Items (MRU)"] = new[] { "path", "backing_file" },
        ["QuickLook Thumbnail Cache"] = new[] { "source_path" },
        ["Spotlight Store"] = new[] { "live:liveness_checked_at" },
        ["macOS FSEvents"] = new[] { "fsevents:path" },
        ["File Activity Timeline"] = new[] { "volrel:path" },
        ["NTFS $UsnJrnl"] = new[] { "volrel:path" },
    };

    private const string Folder = "names a folder or application bundle, which is never hashed";
    private const string Command = "holds a command line or a registry value, not a file path";
    private const string Deleted = "describes an object that no longer exists on the volume";
    private const string Scan = "describes data this scan produced or a file it wrote into its own output folder";
    private const string Metric = "records system state, not a file";
    private const string Phone = "phone artifact; the data is read from the device, not from a file on this host";
    private const string Inside = "path inside a container or a mounted image, not a path on this host";
    private const string Url = "holds a URL or a web record, not a file path";
    private const string Summary = "analyser summary; the artifacts it summarises are hashed under their own types";
    private const string Unverified = "path field not yet verified against a real host";

    /// <summary>Artifact types whose objects this pass does not read, each with the reason. Their stores are still hashed.</summary>
    internal static readonly IReadOnlyDictionary<string, string> NoLiveFile = Build(
        (Folder, new[] { "Cloud-Sync", "Crypto Wallet Apps", "Dark-Web Apps", "Encryption & Anti-Forensics", "Gaming Apps", "Messaging Apps", "P2P Apps", "VPN Apps",
            "Installed Applications", "User File Counts", "Docker Volume", "Podman Volume", "Podman Container" }),
        (Command, new[] { "Run Keys", "Scheduled Tasks", "Service Installs", "Persistence (systemd units)", "Persistence (XDG autostart)", "Persistence (cron)", "Persistence (rc.local)",
            "Shell Command History", "UserAssist", "BAM/DAM", "Prefetch", "Persistence Path Evasion", "Suspicious Command Behaviour", "Binary Integrity Heuristic", "Account Changes", "Log Tampering" }),
        (Deleted, new[] { "NTFS $MFT (Deleted)", "ext4 Journal (Deleted)", "XFS Log (Deleted)", "Btrfs Backup Roots / Orphaned Leaves (Deleted)", "APFS Snapshot (Deleted)",
            "Deleted History (Recovered)", "Podman Deleted File (Whiteout)", "Recoverability Disclosure", "Sites Missing From History" }),
        (Scan, new[] { "RAM Capture Manifest", "Recovered Encryption Keys", "Memory Pattern Hits", "Memory Key Scan Summary", "Page & Hibernation Files — Export", "Carved File Naming", "Carving Summary", "Recovered Archives", "Recovered Databases", "Recovered Documents",
            "Recovered Media", "Recovered Pictures", "Desktop Screenshot", "Document Extraction", "Files With No Findings", "Collection Blocked" }),
        (Inside, new[] { "Docker Container", "Docker Container Log", "Docker Daemon Socket", "Docker Registry Credentials", "Podman Container Changes", "Podman Container Log", "Podman Image Baseline",
            "Podman Upper Layer", "Podman Volume Content", "Container Log Summary", "Volume Shadow Copies", "APFS Recovery Volume" }),
        (Url, new[] { "Autofill (Metadata)", "Bookmarks", "Browsing History", "Cache (Metadata)", "Cookies (Metadata)", "Extensions", "Open Tabs / Sessions", "Saved Logins (Metadata)",
            "Search Terms", "Top Sites", "Browser Wallet Extensions", "C2 Endpoint Match", "Network Connections", "Connected Devices (ARP)", "Wi-Fi Networks (Visible)", "External IP", "Duplicate MAC Address" }),
        (Summary, new[] { "Correlated Finding", "Activity Day", "Off-host Evidence", "Triage Verdict", "Correlation Coverage", "Unusual-Hours Activity", "Privacy Grant Risk",
            "Active Full-Disk Encryption", "Running Encryptor Process", "Phone Indicator Match", "Phone Indicator Heuristic", "Phone Watchlist Hit", "Known Stalkerware Package", "YARA Scan Result" }),
        (Metric, new[] { "Hardware Footprint", "Hardware Memory", "Memory Pressure", "Memory Statistics", "Process Memory Footprint", "Process Memory Map", "Swap Usage", "OS Install Info", "OS Install Log",
            "Recently Logged-On Users", "Saved Wi-Fi Networks", "USB Device History", "User Accounts", "Accounts (passwd/group)", "Auth / Logons (journald)", "Auth / Logons (wtmp/btmp/utmp)",
            "Auth / Logons (wtmpdb/lastlog2)", "Auth/Sudo Log", "Last Login (lastlog)", "Mount Config (fstab)", "SSH Keys/Trust", "System Journal (journald)", "System Log (syslog/messages)", "Unified Logs",
            "Unified Logs (Lab)", "Package History (dnf/yum)", "Package History (dpkg/apt)", "Package History RPMDB", "Gatekeeper Configuration", "Privacy Grants (TCC)", "App Usage", "App Usage Day",
            "App Intents", "Mapped Network Drives", "Page & Hibernation Files", "Device Events", "Interactive Sessions", "Log Integrity", "Logon Events", "Task Events", "RDP Sessions", "Outgoing RDP Connections", "Application Installs and Removals", "Removed Applications", "AirDrop History", "Event Record",
            "EFS Encrypted File", "Archive Encryption", "BitLocker Recovery Key", "FDE Volume State", "Volume Header Signature" }),
        ("lists every file in the user folders; hashing them all would read the whole disk", new[] { "User File List" }),
        (Unverified, new[] { "Download Provenance (Quarantine)", "Downloads Without Source URL" }),
        (Phone, new[] { "Accounts", "Contact Interactions", "Photos", "iPhone Wi-Fi Networks", "SIM Cards", "Setup and Reset History", "App Permissions", "Notes", "Notifications", "Android Wi-Fi Networks", "Bluetooth Devices", "Calendar", "Call Log", "Contacts", "Crash Logs", "Screenshot Text", "Phone Documents",
            "Shutdown Delays", "Running Processes", "App Install History", "Activation History", "Process Activity", "iPhone Unified Log Events", "Device", "Media", "Messages", "Crash History",
            "Permission Use", "Trusted ADB Keys", "Android Log Events", "Logged Process Starts", "WhatsApp Group Events", "WhatsApp Group Summary", "WhatsApp Messages", "WhatsApp Calls" }));

    private static IReadOnlyDictionary<string, string> Build(params (string Reason, string[] Keys)[] groups)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (reason, keys) in groups)
            foreach (var key in keys)
                map[key] = reason;
        return map;
    }

    /// <summary>True when the artifact type is resolved or listed with a reason; the tripwire test fails on any brief key for which this is false.</summary>
    internal static bool IsDeclared(string subArtifact) => Objects.ContainsKey(subArtifact) || NoLiveFile.ContainsKey(subArtifact);

    /// <summary>A path read from a field, with whether it is the file the artifact was parsed from (a store) or the file it names (an object).</summary>
    internal readonly record struct Named(string Path, bool IsStore);

    /// <summary>Every file the artifact names, objects first. Records of a deleted object and phone artifacts name none.</summary>
    internal static IEnumerable<Named> Resolve(Fact fact, HostOs os, string targetPath)
    {
        if (fact.ModuleId.StartsWith("mobile.", StringComparison.Ordinal))
            yield break;
        var f = fact.Fields;
        string? Get(string key) => f.TryGetValue(key, out var v) && !string.IsNullOrWhiteSpace(v) ? v : null;

        var deleted = KeywordHashAnalyzerModule.IsDeletedFileFact(fact) || Crossplatform.MftDeletedCollector.IsOrphanPath(Get("path"));
        if (!deleted && Objects.TryGetValue(fact.SubArtifact, out var objectFields))
            foreach (var entry in objectFields)
            {
                var (tag, field) = Split(entry);
                if (Get(field) is not { } raw)
                    continue;
                var path = tag switch
                {
                    "uri" => FromUri(raw),
                    "volrel" => VolumeRelative(raw, f.GetValueOrDefault("is_directory"), os, targetPath),
                    "fsevents" => UnderVolume(raw, Get("volume")),
                    "live" => Get("liveness") == "Present" ? raw : null,
                    _ => raw,
                };
                if (Accept(path, os) is { } ok)
                {
                    yield return new Named(ok, false);
                    break;
                }
            }

        foreach (var entry in StoreFields)
        {
            var (tag, field) = Split(entry);
            if (Get(field) is not { } raw)
                continue;
            foreach (var part in tag == "list" ? raw.Split("; ", StringSplitOptions.RemoveEmptyEntries) : new[] { raw })
                if (Accept(part, os) is { } ok)
                    yield return new Named(ok, true);
        }
    }

    private static (string Tag, string Field) Split(string entry) => entry.IndexOf(':') is var i and > 0 ? (entry[..i], entry[(i + 1)..]) : ("", entry);

    private static string? FromUri(string raw)
    {
        if (!raw.StartsWith("file://", StringComparison.OrdinalIgnoreCase))
            return null;
        try { return new Uri(raw).LocalPath; }
        catch (UriFormatException) { return null; }
    }

    // NTFS timeline paths are relative to the volume ("\Users\x\a.txt"); a reference-only or unresolved record has no usable path.
    private static string? VolumeRelative(string raw, string? isDirectory, HostOs os, string targetPath)
    {
        if (os != HostOs.Windows || isDirectory == "true" || raw.Contains('\0') || raw.StartsWith(@"\\", StringComparison.Ordinal) || !raw.StartsWith('\\'))
            return null;
        var root = Path.GetPathRoot(Path.GetFullPath(targetPath));
        return string.IsNullOrEmpty(root) ? null : root.TrimEnd('\\') + raw;
    }

    // FSEvents paths are relative to the volume the log belongs to; the joined path must stay under it.
    // Normalised as POSIX by hand: host Path APIs would turn "/System/..." into "D:\System\..." on a Windows host.
    private static string? UnderVolume(string raw, string? volume)
    {
        if (string.IsNullOrEmpty(volume) || !volume.StartsWith('/'))
            return null;
        var parts = volume.Split('/', StringSplitOptions.RemoveEmptyEntries).ToList();
        var floor = parts.Count;
        foreach (var seg in raw.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (seg == ".")
                continue;
            if (seg != "..")
                parts.Add(seg);
            else if (parts.Count == floor)
                return null;
            else
                parts.RemoveAt(parts.Count - 1);
        }
        return parts.Count > floor ? "/" + string.Join('/', parts) : null;
    }

    /// <summary>One fully-qualified local path, or null: rejects joined lists, URI schemes, device and network forms, pseudo-filesystems and environment variables.</summary>
    internal static string? Accept(string? raw, HostOs os)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return null;
        var p = raw.Trim();
        if (p.Length > 4096 || p.Contains('\n') || p.Contains('\r') || p.Contains('\0') || p.Contains(" | ") || p.StartsWith('(') || p.Contains("://"))
            return null;
        if (os == HostOs.Windows)
        {
            if (p.StartsWith(@"\??\", StringComparison.Ordinal))
                p = p[4..];
            else if (p.StartsWith(@"\\?\", StringComparison.Ordinal))
                p = p[4..];
            if (p.StartsWith(@"\\", StringComparison.Ordinal) || p.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase) || p.StartsWith(@"UNC\", StringComparison.OrdinalIgnoreCase)
                || p.Contains('%') || !(p.Length > 2 && char.IsAsciiLetter(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/')))
                return null;
            return p;
        }
        if (!p.StartsWith('/'))
            return null;
        foreach (var pseudo in new[] { "/proc", "/sys", "/dev" })
            if (p == pseudo || p.StartsWith(pseudo + "/", StringComparison.Ordinal))
                return null;
        return p;
    }
}
