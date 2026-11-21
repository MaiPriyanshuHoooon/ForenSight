using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using ForenSight.Core;

namespace ForenSight.Modules.Mobile.Ios;

/// <summary>
/// Phase 5 (Gateway #27): the compromise check on a sysdiagnose the operator triggered on the phone (both volume buttons + side button, about 1 s).
/// The archive arrives with the crash-report pull. It is read in-process (tar over gzip, streaming); the NEWEST one is parsed, every one is hashed.
/// Files are found by NAME PATTERN anywhere in the archive, never by a fixed path, because iOS versions move them. Writes go only to the case folder.
/// </summary>
internal static class IosSysdiagnose
{
    internal enum Kind { Ps, Shutdown, Install, Activation, Powerlog, Spindump }

    private const long TotalCap = 8L << 30;
    private const long FileCap = 2L << 30;
    private const long TextCap = 512L << 20;

    internal const string NoneFound = "no sysdiagnose on the phone — ask the user to press both volume buttons and the side button together for 1 second " +
        "(the phone buzzes), wait about 10 minutes, then scan again. Shutdown delays, running processes, app install history, activation history, " +
        "process activity and the unified log were not checked.";

    private static readonly Regex NameTime = new(@"sysdiagnose_(?<y>\d{4})\.(?<mo>\d\d)\.(?<d>\d\d)_(?<h>\d\d)-(?<mi>\d\d)-(?<s>\d\d)(?<o>[+-]\d{4})?", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    /// <summary>One sysdiagnose on disk. Local/Offset come from its name; an unnamed one has neither and ranks last.</summary>
    internal sealed record Archive(string Path, string Name, long Size, DateTime? Local, TimeSpan? Offset)
    {
        public DateTimeOffset? Instant => Local is { } l ? new DateTimeOffset(l, Offset ?? TimeSpan.Zero) : null;
    }

    internal sealed record Found(string Rel, string Path, string Sha256, long Size);

    internal sealed class Bundle
    {
        public string Root = "";
        public readonly Dictionary<Kind, List<Found>> Files = new();
        public string? LogArchiveRel, LogArchiveDir, Sha256;
        public int LogArchiveFiles;
        public long LogArchiveBytes, TotalBytes;
        public int Entries, Refused, AppleDouble, OverCap, Duplicates;
        public string? SpindumpHead;
    }

    /// <summary>Every sysdiagnose_*.tar.gz anywhere under the crash-report copy, newest first by the date in its name; an unnamed one never outranks a named one.</summary>
    internal static List<Archive> FindArchives(string folder) => FindArchives(folder, out _);

    /// <summary>Regular files only: a symlink the phone tool recreated is skipped and counted, never opened.</summary>
    internal static List<Archive> FindArchives(string folder, out int skippedLinks) =>
        PhoneFiles.Regular(folder, n => n.StartsWith("sysdiagnose", StringComparison.Ordinal) && n.EndsWith(".tar.gz", StringComparison.Ordinal), recurse: true, out skippedLinks).Select(p =>
        {
            var name = Path.GetFileName(p);
            var size = new FileInfo(p).Length;
            if (NameTime.Match(name) is { Success: true } m && DateTime.TryParseExact($"{m.Groups["y"]}-{m.Groups["mo"]}-{m.Groups["d"]} {m.Groups["h"]}:{m.Groups["mi"]}:{m.Groups["s"]}",
                    "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var local))
                return new Archive(p, name, size, local, ParseOffset(m.Groups["o"].Value));
            return new Archive(p, name, size, null, null);
        }).OrderByDescending(a => a.Instant is not null).ThenByDescending(a => a.Instant).ThenBy(a => a.Name, StringComparer.Ordinal).ToList();

    internal static TimeSpan? ParseOffset(string? o) =>
        o is { Length: 5 } && int.TryParse(o.AsSpan(1, 2), out var h) && int.TryParse(o.AsSpan(3, 2), out var m) && h <= 14
            ? (o[0] == '-' ? -1 : 1) * new TimeSpan(h, m, 0) : null;

    /// <summary>A safe relative path from a tar entry name, or null: absolute paths, ".." segments and backslashes are refused (a colon only matters when writing on Windows).</summary>
    internal static string[]? SafeSegments(string name)
    {
        if (name.Length == 0 || name.StartsWith('/') || name.Contains('\\') || name.Contains('\0'))
            return null;
        var segs = name.Split('/', StringSplitOptions.RemoveEmptyEntries).Where(s => s != ".").ToArray();
        return segs.Length == 0 || segs.Any(s => s == "..") ? null : segs;
    }

    internal static Kind? Classify(string fileName)
    {
        if (fileName.Equals("ps.txt", StringComparison.OrdinalIgnoreCase)) return Kind.Ps;
        if (Regex.IsMatch(fileName, @"^shutdown.*\.log$", RegexOptions.IgnoreCase)) return Kind.Shutdown;
        if (Regex.IsMatch(fileName, @"^mobile_installation\.log(\.\d+)?$", RegexOptions.IgnoreCase)) return Kind.Install;
        if (Regex.IsMatch(fileName, @"^mobileactivationd\.log(\.\d+)?$", RegexOptions.IgnoreCase)) return Kind.Activation;
        if (Regex.IsMatch(fileName, @"^powerlog_.*\.PLSQL$", RegexOptions.IgnoreCase)) return Kind.Powerlog;
        if (Regex.IsMatch(fileName, @"^spindump.*\.txt$", RegexOptions.IgnoreCase)) return Kind.Spindump;
        return null;
    }

    private const long DecompressedCap = 16L << 30;

    // Hashes every byte the decompressor pulls from the file, so the archive is read once.
    private sealed class HashingStream(Stream inner, IncrementalHash hash) : Stream
    {
        public override int Read(byte[] buffer, int offset, int count)
        {
            var n = inner.Read(buffer, offset, count);
            if (n > 0) hash.AppendData(buffer, offset, n);
            return n;
        }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => inner.Length;
        public override long Position { get => inner.Position; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>Streams the archive once into <paramref name="b"/> and writes only what is needed under <c>b.Root</c> (inside the case folder). Throws on a damaged archive.</summary>
    internal static void Extract(string archivePath, bool wantLogArchive, CancellationToken ct, Bundle b)
    {
        if (Directory.Exists(b.Root))
            Directory.Delete(b.Root, true); // this archive's own earlier extraction: derived data, rebuilt so every file is created fresh
        Directory.CreateDirectory(b.Root);
        var rootPrefix = Path.GetFullPath(b.Root).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var archiveHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var fs = new FileStream(archivePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        using (var gz = new GZipStream(new HashingStream(fs, archiveHash), CompressionMode.Decompress))
            foreach (var e in IosTarLite.Read(gz, ct, DecompressedCap))
            {
                ct.ThrowIfCancellationRequested();
                b.Entries++;
                if (e.Type == '5')
                    continue;
                // A link from the phone could point anywhere on this computer: never followed, never created.
                if (e.Type is not ('0' or '\0' or '7'))
                {
                    b.Refused++;
                    continue;
                }
                if (SafeSegments(e.Name) is not { } segs)
                {
                    b.Refused++;
                    continue;
                }
                if (segs.Any(sg => sg.StartsWith("._", StringComparison.Ordinal)))
                {
                    b.AppleDouble++;
                    continue;
                }
                if (segs.Length > 1 && segs[0].StartsWith("sysdiagnose", StringComparison.OrdinalIgnoreCase))
                    segs = segs[1..];
                // A trailing dot or space is dropped by Windows (ps.txt. = ps.txt), and APFS treats NFC and NFD spellings as one name: both would silently overwrite a file already hashed.
                if (segs.Any(sg => sg.EndsWith('.') || sg.EndsWith(' ')))
                {
                    b.Refused++;
                    continue;
                }
                segs = segs.Select(sg => sg.Normalize(NormalizationForm.FormC)).ToArray();
                var rel = string.Join('/', segs);
                var kind = Classify(segs[^1]);
                var inLog = Array.FindIndex(segs, 0, segs.Length - 1, sg => sg.EndsWith(".logarchive", StringComparison.OrdinalIgnoreCase)) is var at and >= 0 ? at : -1;
                if (inLog >= 0)
                {
                    var logRoot = string.Join('/', segs[..(inLog + 1)]);
                    b.LogArchiveRel ??= logRoot;
                    if (logRoot != b.LogArchiveRel)
                        inLog = -1;
                }
                if (kind == Kind.Spindump)
                {
                    // Only the header (it carries the phone's UTC offset) is read; the file is not kept.
                    if (b.SpindumpHead is null)
                    {
                        var buf = new byte[(int)Math.Min(e.Size, 8192)];
                        var n = e.Data.ReadAtLeast(buf, buf.Length, throwOnEndOfStream: false);
                        b.SpindumpHead = Encoding.UTF8.GetString(buf, 0, n);
                    }
                    continue;
                }
                if (kind is null && !(inLog >= 0 && wantLogArchive))
                {
                    // Not written: a log-archive entry is still counted once, for the size disclosure on hosts that cannot decode it.
                    if (inLog >= 0 && seen.Add(rel))
                    {
                        b.LogArchiveFiles++;
                        b.LogArchiveBytes += e.Size;
                    }
                    continue;
                }
                if (OperatingSystem.IsWindows() && rel.Contains(':'))
                {
                    b.Refused++;
                    continue;
                }
                // A repeated or case-only-different name never overwrites the first: its hash would no longer match the manifest.
                if (!seen.Add(rel))
                {
                    b.Duplicates++;
                    continue;
                }
                var dest = Path.GetFullPath(Path.Combine(b.Root, string.Join(Path.DirectorySeparatorChar, segs)));
                if (!dest.StartsWith(rootPrefix, StringComparison.Ordinal))
                {
                    b.Refused++;
                    continue;
                }
                var cap = kind is null or Kind.Powerlog ? FileCap : TextCap;
                if (e.Size > cap || b.TotalBytes + e.Size > TotalCap)
                {
                    b.OverCap++;
                    continue;
                }
                Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                using var sha = kind is null ? null : IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                long size = 0;
                FileStream opened;
                try { opened = new FileStream(dest, FileMode.CreateNew, FileAccess.Write, FileShare.None); }
                catch (IOException) when (File.Exists(dest)) { b.Duplicates++; continue; } // a name that still collides is never overwritten: its first copy's hash stays true
                using (var outFile = opened)
                {
                    var buffer = new byte[81920];
                    int read;
                    // The entry stream is bounded by its declared size, which is already under the cap.
                    while ((read = e.Data.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        outFile.Write(buffer, 0, read);
                        sha?.AppendData(buffer, 0, read);
                        size += read;
                    }
                }
                b.TotalBytes += size;
                if (inLog >= 0)
                {
                    b.LogArchiveFiles++;
                    b.LogArchiveBytes += size;
                }
                if (kind is { } k)
                {
                    if (!b.Files.TryGetValue(k, out var list))
                        b.Files[k] = list = new List<Found>();
                    list.Add(new Found(rel, dest, Convert.ToHexString(sha!.GetHashAndReset()).ToLowerInvariant(), size));
                }
            }
        // The decompressor stops at the end of the gzip member; the rest of the file still belongs in the archive's hash.
        var rest = new byte[81920];
        int more;
        while ((more = fs.Read(rest, 0, rest.Length)) > 0)
            archiveHash.AppendData(rest, 0, more);
        b.Sha256 = Convert.ToHexString(archiveHash.GetHashAndReset()).ToLowerInvariant();
        if (b.LogArchiveRel is { } lr && wantLogArchive)
            b.LogArchiveDir = Path.Combine(b.Root, lr.Replace('/', Path.DirectorySeparatorChar));
    }

    internal static string Sha256Of(string path)
    {
        using var s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return Convert.ToHexString(SHA256.HashData(s)).ToLowerInvariant();
    }

    /// <summary>The phone's UTC offset: the spindump header's own, else the one in the archive name, else none (times then stay local and are never called UTC).</summary>
    internal static (TimeSpan? Offset, string Note) ZoneOf(Bundle b, Archive a)
    {
        if (b.SpindumpHead is { } head && Regex.Match(head, @"Date/Time:\s+\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)? (?<o>[+-]\d{4})") is { Success: true } m
            && ParseOffset(m.Groups["o"].Value) is { } fromHead)
            return (fromHead, $"UTC{Fmt(fromHead)} (from the spindump header at capture)");
        if (a.Offset is { } fromName)
            return (fromName, $"UTC{Fmt(fromName)} (from the archive name at capture)");
        return (null, "unknown (no zone in the archive): local phone times are reported as timestamp_local and are not UTC, so they are not ordered against other evidence");
    }

    private static string Fmt(TimeSpan o) => (o < TimeSpan.Zero ? "-" : "+") + o.Duration().ToString(@"hh\:mm");

    private static string Mb(long bytes) => (bytes / 1048576.0).ToString("N0", CultureInfo.InvariantCulture) + " MB";

    public static async Task<List<Fact>> RunAsync(string moduleId, string crashFolder, string phoneFolder, PhoneEvidenceManifest evidence, FootprintLog footprint,
        HostOs hostOs, string? iosVersion, int workers, CancellationToken ct, string logBinary = IosUnifiedLog.LogBinary)
    {
        void D(string t) => footprint.Record(FootprintKind.Other, moduleId, "Sysdiagnose: " + t);
        var facts = new List<Fact>();
        var ver = iosVersion is { Length: > 0 } v ? v : "this iOS version";
        D("the sysdiagnose is created on the phone by the person holding it (both volume buttons + side button, about 1 s); ForenSight does not trigger it. " +
          "It is copied off with the crash reports, which stay on the phone (-k).");
        var skippedLinks = 0;
        var archives = Directory.Exists(crashFolder) ? FindArchives(crashFolder, out skippedLinks) : new List<Archive>();
        if (Directory.Exists(crashFolder) && skippedLinks > 0)
            D(PhoneFiles.LinkNote(skippedLinks));
        if (archives.Count == 0)
        {
            D(Directory.Exists(crashFolder) ? NoneFound : "the crash-report copy did not run, so any sysdiagnose on the phone was not fetched. " + NoneFound);
            return facts;
        }
        D($"{archives.Count} sysdiagnose archive{(archives.Count == 1 ? "" : "s")} on the phone: {string.Join("; ", archives.Select(a => $"{a.Name} ({a.Size / 1048576:N0} MB)"))}. Newest first; the first readable one is parsed.");

        // The newest readable archive wins; a damaged one is disclosed and the next-newest is tried.
        var wantLog = hostOs == HostOs.MacOS && File.Exists(logBinary);
        Archive? used = null;
        Bundle bundle = new();
        string stem = "";
        var damaged = new Dictionary<string, string>();
        foreach (var a in archives)
        {
            stem = a.Name.EndsWith(".tar.gz", StringComparison.OrdinalIgnoreCase) ? a.Name[..^7] : Path.GetFileNameWithoutExtension(a.Name);
            var attempt = new Bundle { Root = Path.Combine(phoneFolder, "sysdiagnose", stem) };
            try
            {
                Extract(a.Path, wantLog, ct, attempt);
                bundle = attempt;
                used = a;
                break;
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or FormatException)
            {
                damaged[a.Path] = $"{ex.GetType().Name}: {ex.Message}";
                // What was written from a damaged archive is deleted, so no unhashed partial copy is left in the case.
                try { if (Directory.Exists(attempt.Root)) Directory.Delete(attempt.Root, true); } catch (IOException) { /* left as is; disclosed below */ }
                D($"{a.Name} is damaged ({damaged[a.Path]}) after {attempt.Entries:N0} entries; the {attempt.TotalBytes / 1048576:N0} MB extracted from it was deleted" +
                  (a == archives[^1] ? "." : ", falling back to the next-newest archive."));
            }
        }
        foreach (var a in archives)
        {
            var sha = a == used ? bundle.Sha256! : Sha256Of(a.Path);
            var usedFor = a == used ? "Sysdiagnose (parsed)" : damaged.TryGetValue(a.Path, out var why) ? $"Sysdiagnose (damaged, not parsed: {why})" : "Sysdiagnose (listed; an older capture, not parsed)";
            evidence.Add("crash reports (idevicecrashreport)/" + Path.GetRelativePath(crashFolder, a.Path).Replace('\\', '/'), "sysdiagnose archive copied from the phone (kept as received)",
                sha, a.Size, evidence.StoredAs(a.Path), usedFor);
        }
        if (used is null)
        {
            D("no archive could be read; none of the sysdiagnose checks ran. Their sub-artifacts are missing, not empty.");
            return facts;
        }
        var (offset, zoneNote) = ZoneOf(bundle, used);
        var zoneText = (offset ?? used.Offset) is { } zo ? "UTC" + Fmt(zo) : "local time, zone unknown";
        var captured = used.Local is { } cl ? $" (captured {cl:yyyy-MM-dd HH:mm:ss} {zoneText})" : "";
        D($"parsed {used.Name}{captured}; the others are hashed and listed in the evidence manifest but were not read.");
        D($"read {bundle.Entries:N0} archive entries; extracted {Mb(bundle.TotalBytes)} into phone/sysdiagnose/{stem}/ in the case folder (only the files this check parses" +
          (wantLog ? ", and the unified-log archive" : "") + $"). Refused {bundle.Refused:N0} entr{(bundle.Refused == 1 ? "y" : "ies")} (links, unsafe paths, names ending in a dot or space, unsupported types); skipped {bundle.AppleDouble:N0} macOS '._' side files; " +
          $"{bundle.Duplicates:N0} duplicate, case-only-different or Unicode-equivalent name(s) ignored (the first copy was kept); {bundle.OverCap:N0} entr{(bundle.OverCap == 1 ? "y" : "ies")} over the size cap.");
        D($"local times in the phone's own logs have no zone; the zone applied is {zoneNote}. A zone change or daylight-saving shift before the capture would move earlier lines by that difference " +
          "(up to 1 hour), which is why App Install History times are a stated, not exact, instant.");
        foreach (var f in bundle.Files.Values.SelectMany(x => x))
            evidence.Add($"{used.Name}!/{f.Rel}", "file extracted from the sysdiagnose archive", f.Sha256, f.Size, evidence.StoredAs(f.Path), "Sysdiagnose (parsed)");

        List<(string File, IEnumerable<string> Lines)> Texts(Kind k) => bundle.Files.GetValueOrDefault(k)?.OrderBy(f => f.Rel, StringComparer.Ordinal).Select(f => (f.Rel, File.ReadLines(f.Path))).ToList() ?? new();
        string Where(Kind k) => bundle.Files.TryGetValue(k, out var l) ? string.Join(", ", l.Select(f => f.Rel)) : $"not in this bundle ({ver})";
        void Step(string name, Action run)
        {
            try { run(); }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                D($"{name}: failed — {ex.GetType().Name}: {ex.Message}. That sub-artifact is incomplete, not empty.");
            }
        }

        // 1. Shutdown Delays
        Step(PhoneFacts.ShutdownDelays, () =>
        {
            var texts = Texts(Kind.Shutdown);
            if (texts.Count == 0) { D($"{PhoneFacts.ShutdownDelays}: shutdown*.log {Where(Kind.Shutdown)}."); return; }
            var rows = IosParsers.ShutdownDelays(moduleId, texts);
            facts.AddRange(rows);
            D($"{PhoneFacts.ShutdownDelays}: found at {Where(Kind.Shutdown)}; {rows.Count:N0} reboot row{(rows.Count == 1 ? "" : "s")}, {rows.Count(r => r.Fields["risk_indicator"] != "Stock paths only"):N0} with a program outside the stock roots.");
        });

        // 2. Running Processes
        IosParsers.PsResult? ps = null;
        Step(PhoneFacts.RunningProcesses, () =>
        {
            var texts = Texts(Kind.Ps);
            if (texts.Count == 0) { D($"{PhoneFacts.RunningProcesses}: ps.txt {Where(Kind.Ps)}."); return; }
            ps = IosParsers.RunningProcesses(moduleId, texts[0].Lines, texts[0].File);
            facts.AddRange(ps.Rows);
            D($"{PhoneFacts.RunningProcesses}: found at {texts[0].File}; {ps.Lines:N0} process line{(ps.Lines == 1 ? "" : "s")} at capture, every one recorded with a path_class ({string.Join(", ", ps.ByClass.OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => $"{k.Value:N0} {k.Key}"))}); " +
              $"{ps.Malformed:N0} line{(ps.Malformed == 1 ? "" : "s")} not understood. Stock rows are excluded later as system activity unless an indicator match keeps them; jailbreak components are never stock.");
        });

        // 3. App Install History
        Step(PhoneFacts.AppInstallHistory, () =>
        {
            var texts = Texts(Kind.Install);
            if (texts.Count == 0) { D($"{PhoneFacts.AppInstallHistory}: mobile_installation.log.* {Where(Kind.Install)}."); return; }
            var rows = IosParsers.AppInstallHistory(moduleId, texts, offset);
            facts.AddRange(rows);
            string T(Fact r, string n) => r.Fields.GetValueOrDefault(n + "_utc") ?? r.Fields.GetValueOrDefault(n + "_local") ?? "";
            D($"{PhoneFacts.AppInstallHistory}: found at {Where(Kind.Install)}; {rows.Count:N0} act row{(rows.Count == 1 ? "" : "s")} — " +
              string.Join(", ", rows.GroupBy(r => r.Fields["action"]).OrderBy(g => g.Key, StringComparer.Ordinal).Select(g => $"{g.Count():N0} {g.Key}")) +
              (rows.Count > 0 ? $"; journal covers {rows.Min(r => T(r, "started"))} to {rows.Max(r => T(r, "timestamp"))}" : "") + ". Local journal times were converted with the zone above.");
        });

        // 4. Activation History
        Step(PhoneFacts.ActivationHistory, () =>
        {
            var texts = Texts(Kind.Activation);
            if (texts.Count == 0) { D($"{PhoneFacts.ActivationHistory}: mobileactivationd.log.* {Where(Kind.Activation)}."); return; }
            var (rows, lines) = IosParsers.ActivationHistory(moduleId, texts, offset);
            facts.AddRange(rows);
            D($"{PhoneFacts.ActivationHistory}: found at {Where(Kind.Activation)}; {lines:N0} line{(lines == 1 ? "" : "s")} read; {rows.Count:N0} activation, reset or erase event(s) kept" +
              (rows.Count == 0 ? " — nothing person-level in this log (routine start-up state dumps, certificate reissues and carrier checks only), so no rows were made" : "") + ".");
        });

        // 5. Process Activity
        Step(PhoneFacts.ProcessActivity, () =>
        {
            var logs = bundle.Files.GetValueOrDefault(Kind.Powerlog);
            if (logs is null) { D($"{PhoneFacts.ProcessActivity}: powerlog_*.PLSQL {Where(Kind.Powerlog)}."); return; }
            foreach (var log in logs)
            {
                var notes = new List<string>();
                var rows = IosParsers.ProcessActivity(moduleId, log.Path, log.Rel, ps?.StockNames ?? new HashSet<string>(), ps?.AllNames ?? new HashSet<string>(), notes, ct, out var distinct, out var removed);
                facts.AddRange(rows);
                D($"{PhoneFacts.ProcessActivity}: found at {log.Rel}; {string.Join(" | ", notes)}. {distinct:N0} distinct process{(distinct == 1 ? "" : "es")} → {rows.Count:N0} row{(rows.Count == 1 ? "" : "s")} recorded, none removed here; {removed:N0} carry runs_at_stock_path=true (same name running at a stock path in ps.txt" +
                  $"{(ps is null ? " — ps.txt was not available, so none could be flagged" : "")}); those rows are excluded later as system activity unless an indicator match keeps them. This drop is decided by process name: a name that ps.txt also shows at a non-stock path is never treated as stock. The bundle id is never used as a stock signal.");
            }
        });

        // 6. Unified log
        if (bundle.LogArchiveRel is null)
            D($"{PhoneFacts.UnifiedLogEvents}: *.logarchive not in this bundle ({ver}).");
        else if (hostOs != HostOs.MacOS)
            D($"{PhoneFacts.UnifiedLogEvents}: found at {bundle.LogArchiveRel} ({bundle.LogArchiveFiles:N0} files, {Mb(bundle.LogArchiveBytes)}); kept, not decoded on this host OS (it stays inside the sysdiagnose archive, whose SHA-256 is in the evidence manifest) — " +
              "only a Mac can read the tracev3 format today. Open it on a Mac with 'log show --archive'.");
        else if (bundle.LogArchiveDir is null || !Directory.Exists(bundle.LogArchiveDir))
            D($"{PhoneFacts.UnifiedLogEvents}: found at {bundle.LogArchiveRel} but '{logBinary}' is not on this Mac, so it was not decoded.");
        else
        {
            D($"{PhoneFacts.UnifiedLogEvents}: found at {bundle.LogArchiveRel}; extracted {bundle.LogArchiveFiles:N0} files ({Mb(bundle.LogArchiveBytes)}) to phone/sysdiagnose/{stem}/{bundle.LogArchiveRel} " +
              "in the case folder; 'log show --archive' needs a directory. Those files are covered by the archive's SHA-256, not hashed one by one.");
            try
            {
                var rows = await IosUnifiedLog.RunAsync(moduleId, bundle.LogArchiveDir, bundle.LogArchiveRel, footprint, Math.Max(1, workers), ct, logBinary);
                facts.AddRange(rows);
                D($"{PhoneFacts.UnifiedLogEvents}: {rows.Count:N0} curated event row{(rows.Count == 1 ? "" : "s")} (never a full dump) — " +
                  (rows.Count == 0 ? "none matched on this phone" : string.Join(", ", rows.GroupBy(r => r.Fields["event_class"]).Select(g => $"{g.Count():N0} {g.Key}"))) + ".");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                D($"{PhoneFacts.UnifiedLogEvents}: failed — {ex.GetType().Name}: {ex.Message}. That sub-artifact is incomplete, not empty.");
            }
        }
        return facts;
    }
}
