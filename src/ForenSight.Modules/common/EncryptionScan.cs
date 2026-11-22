using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Cross-platform primitives for the Encryption/FDE detection collector
/// (docs/gateways/encryption-fde.md §9.1, Option C). Pure, unit-testable pieces (signature
/// detection over a byte buffer, Shannon entropy over a sample, process-name matching, sidecar
/// dictionary/threshold loading) kept out of the per-OS orchestration in
/// <see cref="ForenSight.Modules.Crossplatform.EncryptionDetectionModule"/> so the parsing/math can
/// be tested against synthetic fixtures without a real device, a real elevated host, or a live
/// FDE volume. Every one of these emits NEUTRAL facts / raw values — no severity is ever assigned
/// here (§0.1 collector/severity split); the <c>EncryptionSeverityAnalyzer</c> maps state→tier.
/// </summary>
internal static class EncryptionScan
{
    /// <summary>Pure Shannon entropy (∑ −p·log₂p over the 256-value byte histogram) of a sample,
    /// in bits/byte on [0, 8]. An empty sample is 0. Microseconds per KB, no dependency
    /// (docs/gateways/encryption-fde.md §2). The container heuristic flags &gt; 7.7/8.</summary>
    public static double ShannonEntropy(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0)
            return 0.0;

        Span<int> counts = stackalloc int[256];
        foreach (var b in data)
            counts[b]++;

        double entropy = 0.0;
        double len = data.Length;
        foreach (var c in counts)
        {
            if (c == 0)
                continue;
            double p = c / len;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    /// <summary>L7 defense-in-depth: strip control characters from any target-derived string
    /// (paths, device names, stderr snippets) BEFORE it is interpolated into a footprint Detail
    /// line, so a hostile filename cannot inject visual/structural spoofing into the evidence log.
    /// The structural newline mitigation is separate; this is the in-cell visual hardening.</summary>
    /// <param name="keepLineBreaks">Keep newline/tab instead of replacing them. Only for fields
    /// whose value is legitimately multi-line (a joined zsh multi-line command); every other caller
    /// keeps the default, where any control character is a corruption or an injection attempt.</param>
    public static string Sanitize(string? s, bool keepLineBreaks = false)
    {
        if (string.IsNullOrEmpty(s))
            return s ?? "";
        var sb = new StringBuilder(s.Length);
        foreach (var c in s)
            sb.Append(char.IsControl(c) && !(keepLineBreaks && c is '\n' or '\t') ? '�' : c);
        return sb.ToString();
    }
}

/// <summary>The FDE-signature verdict of a raw first-sector read. Neutral facts only — the
/// analyzer decides severity.</summary>
internal readonly record struct VolumeSignature(string Name, bool IsFde)
{
    public static readonly VolumeSignature None = new("none", false);
    public static readonly VolumeSignature PlainNtfs = new("NTFS (plain)", false);
    public static readonly VolumeSignature BitLocker = new("BitLocker (-FVE-FS-)", true);
    public static readonly VolumeSignature Luks = new("LUKS", true);
}

/// <summary>
/// Raw partition first-sector FDE-signature reader (docs/gateways/encryption-fde.md §0.2 rows 2/6).
/// Gateway #1's raw-volume reader does NOT exist in this codebase yet (see RESUME-HERE "Deferred"),
/// so this implements the minimal bounded primitive the gateway needs: open the block device
/// read-only, read the first 512 bytes, compare fixed magics. Unelevated / device-unresolvable /
/// unreadable → the surface is skipped with a footprint disclosure and the OS-state query layer
/// carries detection; this never throws and never falls back to a file-API read of a mounted
/// volume root (HONEST CODEBASE REALITIES in the build brief).
/// </summary>
internal static class VolumeSignatureReader
{
    /// <summary>Pure signature match over exactly the first sector (≥ 11 bytes needed). LUKS carries
    /// <c>"LUKS"</c> + <c>0xBA 0xBE</c> at offset 0; BitLocker's NTFS-shaped boot sector carries the
    /// OEM-ID <c>"-FVE-FS-"</c> at offset 3 where a plain NTFS volume shows <c>"NTFS    "</c>.</summary>
    public static VolumeSignature Detect(ReadOnlySpan<byte> sector)
    {
        if (sector.Length >= 6 &&
            sector[0] == (byte)'L' && sector[1] == (byte)'U' && sector[2] == (byte)'K' && sector[3] == (byte)'S' &&
            sector[4] == 0xBA && sector[5] == 0xBE)
            return VolumeSignature.Luks;

        if (sector.Length >= 11)
        {
            var oem = sector.Slice(3, 8);
            if (Matches(oem, "-FVE-FS-"))
                return VolumeSignature.BitLocker;
            if (Matches(oem, "NTFS    "))
                return VolumeSignature.PlainNtfs;
        }
        return VolumeSignature.None;
    }

    private static bool Matches(ReadOnlySpan<byte> bytes, string ascii)
    {
        if (bytes.Length < ascii.Length)
            return false;
        for (int i = 0; i < ascii.Length; i++)
            if (bytes[i] != (byte)ascii[i])
                return false;
        return true;
    }

    /// <summary>Emits one neutral "Volume Header Signature" fact per target-side volume whose first
    /// sector could actually be read. Excludes the tool's own volume + network drives (§6 Q1).</summary>
    public static IReadOnlyList<Fact> ReadAll(string moduleId, CollectionContext context)
    {
        var facts = new List<Fact>();
        // L5: exclude BOTH the binary's own volume AND the sidecar volume from the raw read. With an
        // explicit --sidecar on separate media the two roots differ, and self-flagging either one's
        // high-entropy hashset DBs would trip the container heuristic + dirty the footprint (§6 Q1).
        var toolRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in new[] { TryGetVolumeRoot(context.SidecarBaseDirectory), TryGetVolumeRoot(AppContext.BaseDirectory) })
            if (r is not null)
                toolRoots.Add(r);

        foreach (var drive in SafeGetDrives())
        {
            if (!TryIsReady(drive) || drive.DriveType == DriveType.Network)
                continue;

            var root = drive.RootDirectory.FullName;
            if (toolRoots.Contains(root))
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"ForenSight's own volume was not checked for encryption. Volume '{EncryptionScan.Sanitize(root)}' was excluded from the raw first-sector " +
                    "signature read (never self-flag our own binary/sidecar media).");
                continue;
            }

            var device = ResolveDevicePath(root, context.HostOs);
            if (device is null)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    // Wording matched by report mac-volumes.js fillerMount — keep in sync.
                    $"Encryption/FDE: could not resolve a raw block device for volume '{EncryptionScan.Sanitize(root)}' on " +
                    $"{context.HostOs} — first-sector signature read skipped; relying on the OS-state FDE " +
                    "query for this volume.");
                continue;
            }

            var sector = TryReadFirstSector(device);
            if (sector is null)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Could not read the first sector of volume '{EncryptionScan.Sanitize(root)}' to check for encryption. The raw first-sector read of '{EncryptionScan.Sanitize(device)}' was not " +
                    "possible (unelevated or device unreadable), so it was skipped; relying on the OS-state FDE query. No " +
                    "fallback file-API read of the mounted volume root is attempted.");
                continue;
            }

            var sig = Detect(sector);
            // The first 16 bytes as read. 'none' is the honest answer for an unencrypted volume AND
            // the answer a read that silently returned zeros would give, so the sector's own opening
            // bytes ship with the fact: all-zero here means the read did not reach the device.
            var opening = Convert.ToHexString(sector.AsSpan(0, Math.Min(16, sector.Length)));
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Read the first sector of a volume to check for encryption: signature '{sig.Name}'. Raw read of device '{EncryptionScan.Sanitize(device)}', offset 0, 512 bytes (read-only); first 16 bytes {opening}.");

            facts.Add(new Fact(moduleId, "Volume Header Signature", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["volume"] = root,
                    ["device"] = device,
                    ["signature"] = sig.Name,
                    ["fde_signature"] = sig.IsFde ? "true" : "false",
                    ["first_bytes_hex"] = opening,
                }));
        }
        return facts;
    }

    private static string? ResolveDevicePath(string root, HostOs os) => os switch
    {
        // "C:\" → \\.\C: — the standard Win32 volume device path for a raw handle.
        HostOs.Windows when root.Length >= 2 && root[1] == ':' => $@"\\.\{root[0]}:",
        // Map the mount point to its backing device via /proc/mounts (read-only, no spawn).
        HostOs.Linux => ResolveLinuxDevice(root),
        // macOS mount→/dev/rdiskN mapping needs diskutil (a spawn + plist parse) and the read
        // still needs root; deferred for v1 (known ceiling) — fdesetup/diskutil OS-state query is
        // the primary macOS FDE signal anyway. Return null → caller discloses + relies on it.
        _ => null,
    };

    private static string? ResolveLinuxDevice(string mountRoot)
    {
        try
        {
            foreach (var line in File.ReadLines("/proc/mounts"))
            {
                var parts = line.Split(' ');
                if (parts.Length >= 2 && parts[1] == mountRoot && parts[0].StartsWith("/dev/", StringComparison.Ordinal))
                    return parts[0];
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
        return null;
    }

    private static byte[]? TryReadFirstSector(string device)
    {
        try
        {
            using var stream = new FileStream(device, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var buffer = new byte[512];
            int total = 0;
            while (total < buffer.Length)
            {
                int n = stream.Read(buffer, total, buffer.Length - total);
                if (n == 0)
                    break;
                total += n;
            }
            return total >= 11 ? buffer : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    private static string? TryGetVolumeRoot(string path)
    {
        try { return System.IO.Path.GetPathRoot(System.IO.Path.GetFullPath(path)); }
        catch { return null; }
    }

    private static IEnumerable<DriveInfo> SafeGetDrives()
    {
        try { return DriveInfo.GetDrives(); }
        catch (IOException) { return Array.Empty<DriveInfo>(); }
    }

    private static bool TryIsReady(DriveInfo drive)
    {
        try { return drive.IsReady; }
        catch (IOException) { return false; }
    }
}

/// <summary>
/// Live running-process enumeration against a field-editable encryptor-signature dictionary
/// (docs/gateways/encryption-fde.md §0.2 row 7, §5 #6). The dictionary is a USB sidecar file
/// (<c>encryption/encryptor-processes.txt</c>) merged over a small built-in default set, loaded
/// from tool media — never the target, never the network; its name + SHA-256 goes to the footprint
/// log. Emits neutral facts (process present) — running ≠ severity; the analyzer scores it.
/// </summary>
internal static class EncryptorProcessScan
{
    // Base-name signatures (lower-case, no extension). Kept deliberately small + high-signal;
    // operators extend it via the sidecar file. Matched by exact base-name equality so "gpg" can't
    // sweep in every process — a substring match here would false-positive constantly.
    private static readonly string[] BuiltIn =
    {
        "veracrypt", "truecrypt", "cipher", "cryptsetup", "gpg-agent", "bestcrypt",
        "pgpdesktop", "pgpwde", "diskcryptor", "axcrypt",
    };

    public static IReadOnlyList<Fact> Scan(string moduleId, CollectionContext context)
    {
        var dict = LoadDictionary(moduleId, context);
        var facts = new List<Fact>();

        Process[] processes;
        try { processes = Process.GetProcesses(); }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"The running-program check for encryption tools failed ({ex.GetType().Name}) and was skipped.");
            return facts;
        }

        foreach (var proc in processes)
        {
            string name;
            int pid;
            try { name = proc.ProcessName; pid = proc.Id; }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                continue; // process exited between enumeration and read — skip it
            }
            finally { proc.Dispose(); }

            var normalized = name.ToLowerInvariant();
            if (normalized.EndsWith(".exe", StringComparison.Ordinal))
                normalized = normalized[..^4];

            if (dict.Contains(normalized))
            {
                facts.Add(new Fact(moduleId, "Running Encryptor Process", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["process_name"] = name,
                        ["pid"] = pid.ToString(),
                        ["matched_signature"] = normalized,
                    }));
            }
        }
        return facts;
    }

    /// <summary>Result of <see cref="LoadMergedDictionary"/> — the merged built-in+sidecar name
    /// set plus enough about the load to let a caller disclose it however its own context type
    /// requires (this method itself takes no <see cref="CollectionContext"/>/<see cref="AnalysisContext"/>
    /// so both a collector AND an analyzer can call it — docs/gateways/live-ioc.md task instruction
    /// "reuse Gateway #5's encryptor-process dictionary for the process-signature match").</summary>
    internal readonly record struct EncryptorDictionaryLoad(
        IReadOnlySet<string> Names, string? FilePath, int AddedFromFile, bool Truncated, bool ExceededCap);

    /// <summary>The pure "merge built-in signatures with the sidecar override file" step, with NO
    /// context-type dependency — <see cref="LoadDictionary"/> (the collector-side caller) wraps
    /// this with <see cref="CollectionContext"/> footprint disclosure; <c>LiveIocAnalyzer</c> wraps
    /// the exact same load with its own <see cref="AnalysisContext"/> disclosure. One dictionary,
    /// one merge rule, two disclosure call sites — never two copies of the merge logic itself.</summary>
    internal static EncryptorDictionaryLoad LoadMergedDictionary(string sidecarBaseDirectory)
    {
        var set = new HashSet<string>(BuiltIn, StringComparer.OrdinalIgnoreCase);
        var file = System.IO.Path.Combine(sidecarBaseDirectory, "encryption", "encryptor-processes.txt");
        if (!File.Exists(file))
            return new EncryptorDictionaryLoad(set, null, 0, false, false);

        if (EncryptionSidecar.ReadNameList(file) is not { } read)
            return new EncryptorDictionaryLoad(set, file, 0, false, true); // over the 1MB cap — NOT loaded

        var (names, truncated) = read;
        int added = 0;
        foreach (var name in names)
            if (set.Add(name))
                added++;
        return new EncryptorDictionaryLoad(set, file, added, truncated, false);
    }

    private static IReadOnlySet<string> LoadDictionary(string moduleId, CollectionContext context)
    {
        var load = LoadMergedDictionary(context.SidecarBaseDirectory);
        if (load.ExceededCap)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"The encryption-tool name list '{System.IO.Path.GetFileName(load.FilePath)}' was not loaded. It exceeded the " +
                "1MB sidecar cap; built-in defaults only.");
            return load.Names;
        }
        if (load.FilePath is null)
            return load.Names; // no sidecar override file present — built-in defaults only, nothing to disclose

        // L6: disclose whenever the file was opened/used, even on a partial/truncated read.
        EncryptionSidecar.DiscloseFile(moduleId, context,
            load.Truncated ? "encryptor-process dictionary (partial/truncated at cap)" : "encryptor-process dictionary",
            load.FilePath, load.AddedFromFile);
        return load.Names;
    }
}

/// <summary>Container-heuristic thresholds (docs/gateways/encryption-fde.md §9.2 / §5 #4),
/// overridable via a sidecar <c>encryption/thresholds.txt</c> (<c>key=value</c> lines).</summary>
internal readonly record struct EncryptionThresholds(double MinEntropy, long MinSizeBytes)
{
    public static readonly EncryptionThresholds Default = new(7.7, 5L * 1024 * 1024);
}

/// <summary>Resolves + discloses the <c>encryption/</c> sidecar folder — same USB-sidecar model
/// and footprint-disclosure convention as the Gateway #4 keyword/hashset loaders.</summary>
internal static class EncryptionSidecar
{
    // L4: these sidecar dicts/configs are tiny by nature; a hostile/corrupt file must not be read
    // unbounded. Caps mirror the HashsetLoader precedent (whole-file byte cap + line-count cap),
    // sized generously for the KB-scale files these actually are.
    private const long MaxSidecarBytes = 1L * 1024 * 1024;
    private const int MaxSidecarLines = 10_000;

    public static string Dir(CollectionContext context) =>
        System.IO.Path.Combine(context.SidecarBaseDirectory, "encryption");

    /// <summary>Reads a sidecar text file bounded by <see cref="MaxSidecarBytes"/> /
    /// <see cref="MaxSidecarLines"/>. Returns null if the whole file is over the byte cap (caller
    /// discloses the skip). Otherwise the lines read and whether truncation OR a partial-read
    /// IOException occurred — either way the caller still discloses what it used (L6).</summary>
    public static (List<string> Lines, bool Truncated)? ReadCappedLines(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
                return (new List<string>(), false);
            if (info.Length > MaxSidecarBytes)
                return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (new List<string>(), false);
        }

        var lines = new List<string>();
        var truncated = false;
        try
        {
            foreach (var raw in ReadOnlyOpen.ReadLines(path))
            {
                lines.Add(raw);
                if (lines.Count >= MaxSidecarLines)
                {
                    truncated = true;
                    break;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            truncated = true; // partial read — L6: whatever we already parsed is still disclosed
        }
        return (lines, truncated);
    }

    /// <summary>One lower-case name per line (comments, blanks and a trailing .exe dropped), bounded like <see cref="ReadCappedLines"/>; null when the file is over the byte cap.</summary>
    public static (List<string> Names, bool Truncated)? ReadNameList(string file)
    {
        if (ReadCappedLines(file) is not { } read) return null;
        var names = new List<string>();
        foreach (var raw in read.Lines)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            if (line.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) line = line[..^4];
            names.Add(line.ToLowerInvariant());
        }
        return (names, read.Truncated);
    }

    public static EncryptionThresholds LoadThresholds(string moduleId, CollectionContext context)
    {
        var file = System.IO.Path.Combine(Dir(context), "thresholds.txt");
        if (!File.Exists(file))
            return EncryptionThresholds.Default;

        var read = ReadCappedLines(file);
        if (read is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"The encryption thresholds file '{System.IO.Path.GetFileName(file)}' was not loaded. It exceeded the 1MB sidecar " +
                "cap; built-in defaults used.");
            return EncryptionThresholds.Default;
        }

        var (lines, truncated) = read.Value;
        var (minEntropy, minSize) = (EncryptionThresholds.Default.MinEntropy, EncryptionThresholds.Default.MinSizeBytes);
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
                continue;
            var kv = line.Split('=', 2);
            if (kv.Length != 2)
                continue;
            var key = kv[0].Trim().ToLowerInvariant();
            var val = kv[1].Trim();
            if (key == "entropy_min" && double.TryParse(val, System.Globalization.CultureInfo.InvariantCulture, out var e))
                minEntropy = e;
            else if (key == "min_size_bytes" && long.TryParse(val, out var s))
                minSize = s;
        }

        EncryptionSidecar.DiscloseFile(moduleId, context,
            truncated ? "container-heuristic thresholds (partial/truncated at cap)" : "container-heuristic thresholds", file, entryCount: 0);
        return new EncryptionThresholds(minEntropy, minSize);
    }

    public static void DiscloseFile(string moduleId, CollectionContext context, string kind, string path, int entryCount) =>
        DiscloseFile(moduleId, context.Footprint, kind, path, entryCount);

    public static void DiscloseFile(string moduleId, FootprintLog footprint, string kind, string path, int entryCount, string prefix = "Encryption check")
    {
        string hash;
        try
        {
            using var stream = ReadOnlyOpen.Open(path);
            hash = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            hash = $"(unreadable: {ex.GetType().Name})";
        }

        var count = entryCount > 0 ? $", {entryCount} custom entr{(entryCount == 1 ? "y" : "ies")}" : "";
        footprint.Record(FootprintKind.Other, moduleId,
            $"{prefix}: loaded {kind} '{System.IO.Path.GetFileName(path)}' — sha256={hash}{count} (tool media, never target/network).");
    }
}
