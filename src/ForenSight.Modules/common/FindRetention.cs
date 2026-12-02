using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Mobile;

namespace ForenSight.Modules.Common;

/// <summary>
/// Keep-only-files-with-a-find (Gateway Review 30, Q7 and §10b), one post-analysis step for phones and laptops. A file counts when its row fed a
/// Keys and Secrets item (seed phrase, private key, secret) or an operator keyword or regex list hit. Phone: the scratch copy is kept under phone/documents or
/// phone/screenshots and every other copy is deleted. Laptop: the file is copied (read only, links never followed) to files-with-finds/ under its folder path.
/// </summary>
public static class FindRetention
{
    public const string LaptopFolder = "files-with-finds";
    private const string ManifestName = "evidence-manifest.csv";
    internal const long LaptopPerFileBytes = 50L * 1024 * 1024;
    internal static long LaptopTotalBytes = 1024L * 1024 * 1024; // tests lower it to prove the total cap without writing 1 GB

    private static readonly HashSet<string> SecretKinds = new(StringComparer.Ordinal)
    {
        "pii:SeedPhrase", "pii:PrivateKeyBlock", "pii:CloudAccessKey", "pii:ApiKeySecret", "pii:DatabaseCredential", "pii:Jwt", "pii:PaymentGatewayKey",
    };
    private static readonly string[] PathFields = { "path", "file_path", "full_path", "source_file", "original_path", "image_path" };
    private static readonly Regex Labelled = new(@"^(.*) \([^()]*\)$", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private const int Secret = 2, ListHit = 1;

    private static string? PathOf(Fact f)
    {
        foreach (var k in PathFields)
            if (f.Fields.GetValueOrDefault(k) is { Length: > 0 } v) return v;
        return null;
    }

    private static bool IsFinding(Fact f) => f.ModuleId.StartsWith("analyzers.", StringComparison.Ordinal);

    public static IReadOnlyList<Fact> Apply(IReadOnlyList<Fact> facts, FindRetentionRequest request)
    {
        var clock = System.Diagnostics.Stopwatch.StartNew();
        var rows = facts.Where(f => !IsFinding(f)).ToList();
        var byPath = new Dictionary<string, List<Fact>>(StringComparer.Ordinal);
        foreach (var r in rows)
            if (PathOf(r) is { } p) { if (!byPath.TryGetValue(p, out var l)) byPath[p] = l = new List<Fact>(); l.Add(r); }

        // path of a source row (its container's path for an attachment) -> strongest find
        var found = new Dictionary<string, int>(StringComparer.Ordinal);
        void Note(string raw, int rank)
        {
            var key = byPath.ContainsKey(raw) ? raw : Labelled.Match(raw) is { Success: true } m && byPath.ContainsKey(m.Groups[1].Value) ? m.Groups[1].Value : null;
            if (key is null) return;
            var holder = byPath[key].Select(r => r.Fields.GetValueOrDefault("container_path")).FirstOrDefault(c => !string.IsNullOrEmpty(c) && byPath.ContainsKey(c!)) ?? key;
            found[holder] = Math.Max(found.GetValueOrDefault(holder), rank);
        }
        foreach (var f in facts.Where(IsFinding))
        {
            var rank = f.SubArtifact == "Seed Phrases" || (f.SubArtifact == "PII Hit" && SecretKinds.Contains(f.Fields.GetValueOrDefault("matchKind") ?? "")) ? Secret
                : f.SubArtifact is "Keyword Hit" or "Regex Hit" ? ListHit : 0;
            if (rank == 0) continue;
            if (f.Fields.GetValueOrDefault("path") is { Length: > 0 } p) Note(p, rank);
            if (f.Fields.GetValueOrDefault("alsoFoundAt") is { Length: > 0 } also)
                foreach (var a in also.Split("; ", StringSplitOptions.RemoveEmptyEntries)) Note(a, rank);
        }
        return request.IsPhone ? KeepPhoneCopies(facts, rows, found, request, clock) : CopyLaptopFiles(facts, found, request, clock);
    }

    private static IReadOnlyList<Fact> WithExport(IReadOnlyList<Fact> facts, Func<Fact, (string File, string Sha)?> pick)
    {
        var list = new List<Fact>(facts.Count);
        foreach (var f in facts)
            list.Add(!IsFinding(f) && pick(f) is { } e ? f with { Fields = new Dictionary<string, string?>(f.Fields) { ["export_file"] = e.File, ["export_sha256"] = e.Sha } } : f);
        return list;
    }

    private static readonly HashSet<string> DeviceNames = new(StringComparer.OrdinalIgnoreCase)
        { "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9" };

    internal static string SafeName(string name)
    {
        var clean = new string(System.IO.Path.GetFileName(name.Replace('\\', '/')).Select(c => char.IsControl(c) || System.IO.Path.GetInvalidFileNameChars().Contains(c) ? '_' : c).ToArray()).TrimStart('.').TrimEnd('.', ' ');
        if (clean.Length > 120) clean = clean[^120..].TrimStart('.');
        if (clean.Length == 0) return "file";
        var stem = clean.Split('.')[0].TrimEnd(' ');
        return DeviceNames.Contains(stem) ? "_" + clean : clean; // Windows opens CON, NUL, COM1... (with any extension) as devices
    }

    // ---- phone: scratch copies ----

    private static IReadOnlyList<Fact> KeepPhoneCopies(IReadOnlyList<Fact> facts, List<Fact> rows, Dictionary<string, int> found, FindRetentionRequest request, System.Diagnostics.Stopwatch clock)
    {
        var ledger = PhoneCopyLedger.Snapshot();
        PhoneCopyLedger.Clear();
        if (ledger.Count == 0) return facts;
        bool IsCopyRow(Fact f) => f.ModuleId.StartsWith("mobile.", StringComparison.Ordinal) && f.SubArtifact is PhoneDocuments.SubArtifact or ScreenshotOcr.SubArtifact;
        string FolderOf(Fact f) => f.SubArtifact == PhoneDocuments.SubArtifact ? PhoneCopyLedger.DocumentsFolder : PhoneCopyLedger.ScreenshotsFolder;
        var keptShas = rows.Where(r => IsCopyRow(r) && PathOf(r) is { } p && found.ContainsKey(p) && r.Fields.GetValueOrDefault("sha256") is { Length: > 0 }).Select(r => FolderOf(r) + "|" + r.Fields["sha256"]).ToHashSet(StringComparer.Ordinal);
        var scratchRoot = System.IO.Path.GetFullPath(CollectionContext.ScratchRootFor(request.OutputDirectory)).TrimEnd(System.IO.Path.DirectorySeparatorChar) + System.IO.Path.DirectorySeparatorChar;
        var stored = new Dictionary<string, string>(StringComparer.Ordinal);
        var manifest = new List<string[]>();
        int keptDocs = 0, goneDocs = 0, keptShots = 0, goneShots = 0, failed = 0;
        foreach (var (key, copy) in ledger)
        {
            var sha = copy.Sha;
            var isDoc = copy.Folder == PhoneCopyLedger.DocumentsFolder;
            if (!System.IO.Path.GetFullPath(copy.LocalFile).StartsWith(scratchRoot, PathCmp)) continue; // not this scan's scratch: never moved or deleted
            if (keptShas.Contains(key) && File.Exists(copy.LocalFile))
            {
                try
                {
                    var rel = $"phone/{copy.Folder}/{sha[..12]}-{SafeName(copy.Name)}";
                    var dest = System.IO.Path.Combine(request.OutputDirectory, rel.Replace('/', System.IO.Path.DirectorySeparatorChar));
                    Directory.CreateDirectory(System.IO.Path.GetDirectoryName(dest)!);
                    File.Move(copy.LocalFile, dest, overwrite: true);   // scratch is under the output folder, so this is a rename, not a second write
                    stored[key] = rel;
                    manifest.Add(new[] { copy.Name, "kept copy (the decrypted or pulled bytes ForenSight read)", sha, new FileInfo(dest).Length.ToString(CultureInfo.InvariantCulture), rel, "held keys, secrets or keyword matches" });
                    if (isDoc) keptDocs++; else keptShots++;
                    continue;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { failed++; }
            }
            try { File.Delete(copy.LocalFile); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* the scratch purge removes it */ }
            if (isDoc) goneDocs++; else goneShots++;
        }
        if (stored.Count > 0) WriteManifest(request, System.IO.Path.Combine(request.OutputDirectory, "phone", "retained-copies-manifest.csv"), manifest);
        void Line(string what, int kept, int gone)
        {
            if (kept + gone == 0) return;
            request.Footprint.Record(FootprintKind.Other, "scan", $"{kept:N0} {what} copies kept because they held keys, secrets or keyword matches; {gone:N0} deleted after reading (deleted, not overwritten) in {clock.Elapsed.TotalSeconds:F1} s." +
                (kept > 0 ? $" Kept copies are in phone/{(what == "document" ? "documents" : "screenshots")}/, hashed with SHA-256 and listed in phone/retained-copies-manifest.csv, and their rows carry export_file." : "") +
                (failed > 0 ? $" {failed:N0} could not be kept and were deleted." : ""));
        }
        Line("document", keptDocs, goneDocs);
        Line("screenshot", keptShots, goneShots);
        return WithExport(facts, f => IsCopyRow(f) && f.Fields.GetValueOrDefault("sha256") is { } s && stored.TryGetValue(FolderOf(f) + "|" + s, out var rel) ? (rel, s) : null);
    }

    // ---- laptop: copy out of the volume ----

    private static IReadOnlyList<Fact> CopyLaptopFiles(IReadOnlyList<Fact> facts, Dictionary<string, int> found, FindRetentionRequest request, System.Diagnostics.Stopwatch clock)
    {
        if (request.InSelectedVolume is null)
        {
            request.Footprint.Record(FootprintKind.Other, "scan", $"No file with keys, secrets or keyword matches was copied to {LaptopFolder}/: the selected volume could not be determined, and a copy is never made without knowing it stays on that volume.");
            return facts;
        }
        var ordered = found.OrderByDescending(kv => kv.Value).ThenBy(kv => kv.Key, StringComparer.Ordinal).Select(kv => kv.Key).ToList();
        var identity = ContentIdentity.For(request.Context);
        var own = new OwnRunPaths(request.OutputDirectory);
        var realTarget = RealTarget(request.Target);
        var used = new HashSet<string>(PathCmp == StringComparison.Ordinal ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase) { System.IO.Path.Combine(request.OutputDirectory, LaptopFolder, ManifestName) };
        var stored = new Dictionary<string, (string File, string Sha)>(StringComparer.Ordinal);
        var manifest = new List<string[]>();
        var notCopied = new SortedDictionary<string, int>(StringComparer.Ordinal);
        void Skip(string why) => notCopied[why] = notCopied.GetValueOrDefault(why) + 1;
        long total = 0; var copied = 0; var flagged = 0;
        foreach (var path in ordered)
        {
            request.Ct.ThrowIfCancellationRequested();
            if (!System.IO.Path.IsPathFullyQualified(path)) { Skip("not a file path on this volume"); continue; }
            string full, real;
            try
            {
            full = System.IO.Path.GetFullPath(path);
            if (full.StartsWith(@"\\", StringComparison.Ordinal) || IsNetwork(full)) { Skip("on a network share"); continue; }
            real = OwnRunPaths.RealPath(full); // every folder link on the way is resolved, so a planted link cannot lead off the volume
            if (own.IsOwn(full, count: false) || own.IsOwn(real, count: false) || SystemPathExclusions.IsOwnReportOutput(real)) { Skip("inside this scan's own output"); continue; } // alias- and case-safe
            if (realTarget is not null && !(real + System.IO.Path.DirectorySeparatorChar).StartsWith(realTarget, PathCmp))
            { Skip((full + System.IO.Path.DirectorySeparatorChar).StartsWith(request.Target.TrimEnd(System.IO.Path.DirectorySeparatorChar) + System.IO.Path.DirectorySeparatorChar, PathCmp) ? "reached through a folder link that leaves the selected target" : "outside the selected volume"); continue; }
            if (request.InSelectedVolume is { } rule && (!rule(full) || !rule(real))) { Skip("outside the selected volume"); continue; }
            }
            catch (PathTooLongException) { Skip("path too long for this system"); continue; }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or IOException or UnauthorizedAccessException) { Skip("unreadable"); continue; }
            FileInfo info;
            try
            {
                info = new FileInfo(full);
                if (!info.Exists) { Skip("no longer there"); continue; }
                if (info.LinkTarget is not null || info.Attributes.HasFlag(FileAttributes.ReparsePoint)) { Skip("a link (not followed)"); continue; }
                if ((int)info.Attributes != -1 && ((int)info.Attributes & (0x40000 | 0x400000 | 0x1000)) != 0 && OperatingSystem.IsWindows()) { Skip("a cloud placeholder (reading it would download it)"); continue; }
                if (!OperatingSystem.IsWindows() && HostFileStat.IsDataless(full)) { Skip("a cloud placeholder (reading it would download it)"); continue; }
            }
            catch (PathTooLongException) { Skip("path too long for this system"); continue; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { Skip("unreadable"); continue; }
            if (info.Length > LaptopPerFileBytes || total + info.Length > LaptopTotalBytes) { Skip("limit"); continue; }
            var root = System.IO.Path.GetPathRoot(full) ?? "";
            var rest = full[root.Length..].Split(new[] { '/', '\\' }, StringSplitOptions.RemoveEmptyEntries);
            var segs = new List<string>();
            var drive = new string(root.Where(char.IsLetterOrDigit).ToArray());
            if (drive.Length > 0) segs.Add(drive);
            segs.AddRange(rest.Select(SafeName));
            var rel = LaptopFolder + "/" + string.Join("/", segs);
            var dest = System.IO.Path.Combine(request.OutputDirectory, rel.Replace('/', System.IO.Path.DirectorySeparatorChar));
            var before = identity.CachedSha256(full);
            var temp = System.IO.Path.Combine(System.IO.Path.GetDirectoryName(dest)!, ".copying-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(System.IO.Path.GetDirectoryName(dest)!);
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                long length;
                using (var src = UnlockedFileReader.OpenRegular(real))
                using (var dst = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    length = CopyLimited(src, dst, hash, Math.Min(LaptopPerFileBytes, LaptopTotalBytes - total));
                var sha = Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
                dest = UniqueDestination(dest, sha, used); // two sources never share a destination; a clash gets the digest in its name
                File.Move(temp, dest);
                rel = System.IO.Path.GetRelativePath(request.OutputDirectory, dest).Replace(System.IO.Path.DirectorySeparatorChar, '/');
                total += length; copied++;
                var note = before is not null && before != sha ? "changed while copying (differs from the digest taken earlier in the scan)" : before is not null ? "matches the digest taken earlier in the scan" : "";
                if (note.StartsWith("changed", StringComparison.Ordinal)) flagged++;
                stored[full] = (rel, sha);
                manifest.Add(new[] { full, "copy of the file as it sits on the volume", sha, length.ToString(CultureInfo.InvariantCulture), rel, (found[path] == Secret ? "held a key or secret" : "held a keyword or regex match") + (note.Length > 0 ? "; " + note : "") });
            }
            catch (LimitExceededException)
            {
                try { File.Delete(temp); } catch (Exception) { /* partial copy removal is best effort */ }
                Skip("limit");
            }
            catch (PathTooLongException)
            {
                try { File.Delete(temp); } catch (Exception) { /* partial copy removal is best effort */ }
                Skip("path too long for this system");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                try { File.Delete(temp); } catch (Exception) { /* partial copy removal is best effort */ }
                Skip("could not be read");
            }
        }
        if (copied > 0) WriteManifest(request, System.IO.Path.Combine(request.OutputDirectory, LaptopFolder, ManifestName), manifest);
        request.Footprint.Record(FootprintKind.Other, "scan",
            $"{copied:N0} file{(copied == 1 ? "" : "s")} with keys, secrets or keyword matches {(copied == 1 ? "was" : "were")} copied to {LaptopFolder}/ ({total / (1024.0 * 1024):N1} MB); {notCopied.Values.Sum():N0} not copied ({(notCopied.Count == 0 ? "none" : string.Join(", ", notCopied.Select(kv => $"{kv.Value:N0} {kv.Key}")))}). " +
            (flagged > 0 ? $"{flagged:N0} copied file{(flagged == 1 ? " was" : "s were")} flagged in the manifest as changed while copying (copied, but the bytes differ from the digest taken earlier in the scan). " : "") +
            $"Reading a file to copy it can update its last-access time on macOS and Windows. Each copy was hashed with SHA-256 while copying and is listed in " + LaptopFolder + $"/evidence-manifest.csv; its rows carry export_file. Caps: 50 MB per file and 1 GB in total, files with keys or secrets first. Copy-out finished in {clock.Elapsed.TotalSeconds:F1} s." +
            (copied > 0 && request.Context.RedactSecretsOptIn ? " --redact-secrets covers facts.json, case.sqlite and the report only: the kept copies are the original, unredacted files." : ""));
        if (stored.Count == 0) return facts;
        return WithExport(facts, f => (PathOf(f) is { } p && stored.TryGetValue(p, out var e)) || (f.Fields.GetValueOrDefault("container_path") is { Length: > 0 } c && stored.TryGetValue(c, out e)) ? e : null);
    }

    private sealed class LimitExceededException : Exception { }

    // Copies and hashes at most max bytes: a file that grew past its size check is stopped mid-copy, not trusted to its earlier length.
    internal static long CopyLimited(Stream input, Stream output, IncrementalHash hash, long max)
    {
        var buf = new byte[81920];
        long total = 0;
        int r;
        while ((r = input.Read(buf, 0, buf.Length)) > 0)
        {
            total += r;
            if (total > max) throw new LimitExceededException();
            output.Write(buf, 0, r);
            hash.AppendData(buf.AsSpan(0, r));
        }
        return total;
    }

    private static string UniqueDestination(string dest, string sha, HashSet<string> used)
    {
        var candidate = dest;
        for (var n = 0; used.Contains(candidate) || File.Exists(candidate); n++)
            candidate = System.IO.Path.Combine(System.IO.Path.GetDirectoryName(dest)!, System.IO.Path.GetFileNameWithoutExtension(dest) + "-" + sha[..8] + (n == 0 ? "" : "-" + n) + System.IO.Path.GetExtension(dest));
        used.Add(candidate);
        return candidate;
    }

    private static readonly StringComparison PathCmp = OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;

    // The selected target with links resolved and a trailing separator; null when it is not a usable path.
    private static string? RealTarget(string target)
    {
        try
        {
            if (target.Length == 2 && target[1] == ':') target += System.IO.Path.DirectorySeparatorChar; // "C:" alone means the current folder of drive C
            return OwnRunPaths.RealPath(System.IO.Path.GetFullPath(target)).TrimEnd(System.IO.Path.DirectorySeparatorChar) + System.IO.Path.DirectorySeparatorChar;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or IOException) { return null; }
    }

    private static bool IsNetwork(string full)
    {
        try { return System.IO.Path.GetPathRoot(full) is { Length: > 0 } r && OperatingSystem.IsWindows() && new DriveInfo(r).DriveType == DriveType.Network; }
        catch (Exception ex) when (ex is ArgumentException or IOException) { return false; }
    }

    private static void WriteManifest(FindRetentionRequest request, string file, List<string[]> rows)
    {
        try
        {
            Directory.CreateDirectory(System.IO.Path.GetDirectoryName(file)!);
            var sb = new StringBuilder("Original Path,Object Hashed,SHA-256,Size (bytes),Stored As,Why Kept\r\n");
            foreach (var r in rows.OrderBy(r => r[4], StringComparer.Ordinal))
                sb.Append(string.Join(',', r.Select(CsvCell.Quote))).Append("\r\n");
            File.WriteAllText(file, sb.ToString(), new UTF8Encoding(false));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            request.Footprint.Record(FootprintKind.Other, "scan", $"The manifest of kept copies could not be written ({ex.GetType().Name}: {ex.Message}).");
        }
    }
}
