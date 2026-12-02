using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace ForenSight.Core;

/// <summary>
/// Writes hashes/&lt;module-id&gt;.csv from the run's final fact list: one row per object a module hashed, built only from digests
/// already on the facts (nothing on the target is re-read). Each digest is mapped to the object it actually describes; a digest
/// that is not a hash of a file or byte object (a key fingerprint, a sidecar digest) is counted and left out. The one
/// OS-recorded digest exported is the Amcache SHA-1, labelled as such in its own column. Core cannot reference Modules, so the mapping is keyed on sub-artifact and field names, like KnownDigests.
/// </summary>
internal static class HashExport
{
    public const string FolderName = "hashes";
    public const string ReadmeFileName = "README.txt";

    /// <summary>One exported row: the object a digest describes, where it is, and the digests themselves.</summary>
    internal readonly record struct Row(string ObjectHashed, string? FilePath, string? SizeBytes, string? Md5, string? Sha256, string? RecordOrContainer, string? KnownBad, string? Sha1 = null);

    /// <summary>What a run's export produced: rows per module, and hash-bearing facts left out, keyed by "module / sub-artifact: reason".</summary>
    internal sealed record Outcome(IReadOnlyDictionary<string, int> RowsByModule, IReadOnlyDictionary<string, int> Excluded);

    // Modules whose rows can carry a hashset verdict; every other CSV omits the column rather than ship it empty.
    private static readonly HashSet<string> KnownBadColumnModules = new(StringComparer.Ordinal)
        { "crossplatform.carving", "analyzers.keywordhash", "analyzers.liveioc" };

    // Modules whose rows can carry a SHA-1 (Amcache); same omit-if-empty rule as Known-Bad Match.
    private static readonly HashSet<string> Sha1ColumnModules = new(StringComparer.Ordinal) { "windows.artifacts" };

    // Analyzer findings that restate a source row's file + digest as a hashset hit.
    private static readonly HashSet<string> HashMatchSubs = new(StringComparer.Ordinal)
        { "Hash Match", "Hash Match (Conflict)", "Known-Bad Process Image", "Known-Bad Image (Conflict)" };

    // The same field-name shape the audit grep uses, so a new hash-bearing field is counted as excluded rather than silently absorbed.
    private static readonly Regex HashField = new(@"^(\w*_)?(sha256|sha1|md5)(_\w*)?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex ScratchPrefix = new("^[0-9a-f]{32}_", RegexOptions.CultureInvariant);

    /// <summary>Maps one fact to its exported row, or null with <paramref name="excluded"/> naming why its digest is left out
    /// (null too when the fact carries no digest at all).</summary>
    internal static Row? Map(Fact fact, out string? excluded)
    {
        excluded = null;
        var f = fact.Fields;
        string? Get(string key) => f.TryGetValue(key, out var v) && !string.IsNullOrWhiteSpace(v) ? v : null;
        var md5 = Hex(Get("md5"), 32);
        var sha = Hex(Get("sha256"), 64);
        Row? Obj(string what, string? path, string? size, string? locator = null, string? knownBad = null) =>
            md5 is null && sha is null ? null : new Row(what, path, size, md5, sha, locator, knownBad);

        Row? row = fact.SubArtifact switch
        {
            "File Hash" => Obj("target file, read in full at its path", Get("path"), Get("size_bytes")),
            "Binary Integrity" => Obj("executable of a running process or persistence entry, read at its path", Get("path"), null),
            "NTFS $MFT (Deleted)" => Obj($"deleted file body ({Get("hash_source") ?? "recovered content"})", Get("path"), Get("hashed_bytes"),
                $"$MFT record {Get("record_number")} ({Get("file_name")})"),
            "Amcache" when Hex(Get("sha1"), 40) is { } sha1 =>
                new Row("SHA-1 recorded by Windows Amcache (first 31,457,280 bytes of the file, not computed by this scan)",
                    Get("path"), Get("size_bytes"), null, null, null, null, sha1),
            "Recovered Encryption Keys" when Hex(Get("export_sha256"), 64) is { } keySha && Get("export_file") is { } keyFile =>
                new Row("key file written into this output folder by the memory key scan", keyFile, null, null, keySha, null, null),
            "RAM Capture Manifest" => Obj("RAM image written by this scan", Get("destination_path"), Get("byte_count")),
            "Page & Hibernation Files — Export" => Obj("copy of a page or hibernation file, exported into this output folder", Get("exported_relative_path"),
                Get("byte_count"), Get("source_path") is { } src ? $"copy of {src}" : null),
            _ when fact.ModuleId == "crossplatform.carving" && fact.SubArtifact.StartsWith("Recovered ", StringComparison.Ordinal) =>
                Obj("carved file body, written into this output folder", Get("relative_path"), Get("size_bytes"),
                    Get("offset") is { } off ? $"offset {off} on the carved surface" : null, Get("hash_match")),
            _ when fact.ModuleId.StartsWith("analyzers.", StringComparison.Ordinal) && HashMatchSubs.Contains(fact.SubArtifact) && Get("path") is { } hit =>
                Obj("target file whose hash matched a known-bad hashset", hit, null,
                    $"from {Get("sourceModuleId")} / {Get("sourceSubArtifact")}", Get("listOrSet") ?? "known-bad"),
            _ => null,
        };

        // Content extraction stamps the SHA-256 of the file it opened; a binary body's own sha256 covers the same file.
        var docSha = row is null ? Hex(Get("source_doc_sha256"), 64) ?? (fact.SubArtifact == "Document Content" ? sha : null) : null;
        if (docSha is not null)
        {
            row = Get("container_path") is { } container
                ? new Row("attachment extracted from a container document", ScratchPrefix.Replace(Path.GetFileName(Get("path") ?? ""), ""),
                    null, null, docSha, $"inside {container}", null)
                : new Row("source document, read in full at its path", Get("path"), null, null, docSha, null, null);
        }
        if (row is null && Hex(Get("file_sha256"), 64) is { } fileSha)
            row = new Row(Get("file_hash_status") is { } st && st.StartsWith("Hashed earlier", StringComparison.Ordinal)
                    ? "file named by this record; digest taken earlier in this scan by another module (final-list hash pass)"
                    : "file named by this record, read in full at its path after collection (final-list hash pass)",
                Get("file_hashed_path"), Get("file_hashed_size_bytes"), Hex(Get("file_md5"), 32), fileSha, null, null);
        if (row is not null)
            return row;

        string? field = null;
        foreach (var (key, value) in f)
            if (!string.IsNullOrWhiteSpace(value) && (key.Contains("sha", StringComparison.OrdinalIgnoreCase) || key.Contains("md5", StringComparison.OrdinalIgnoreCase))
                && HashField.IsMatch(key)) { field = key; break; } // substring test first: this runs over every field of every fact
        if (field is null)
            return null;
        excluded = fact.SubArtifact is "YARA Scan Result" or "Carved File Naming" || HashMatchSubs.Contains(fact.SubArtifact)
            ? "restates a digest already listed under its source module"
            : field switch
            {
                "fingerprint_sha256" => "SSH key fingerprint (a hash of a public key, not of a file)",
                "ruleset_sha256" => "digest of the operator's YARA ruleset (a sidecar input)",
                _ => $"field '{field}' is not mapped to an object",
            };
        return null;
    }

    /// <summary>The MD5 and SHA-256 a record already carries for the file it names, or null (a SHA-1 alone does not count).</summary>
    internal static ObjectDigest? ExistingDigest(Fact fact) =>
        Map(fact, out _) is { } r && (r.Md5 is not null || r.Sha256 is not null) ? new ObjectDigest(r.FilePath, r.Md5, r.Sha256) : null;

    /// <summary>Streams every mapped row into hashes/&lt;module&gt;.csv (created on a module's first row, de-duplicated per module),
    /// then writes README.txt when at least one CSV exists. No hashes/ folder at all when nothing was hashed.</summary>
    internal static Outcome Write(string output, IEnumerable<Fact> facts, CancellationToken cancellationToken, IReadOnlyList<StoreHash>? stores = null)
    {
        var dir = Path.Combine(output, FolderName);
        var writers = new Dictionary<string, (StreamWriter Writer, HashSet<string> Seen)>(StringComparer.Ordinal);
        var rows = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var excluded = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var line = new StringBuilder();
        try
        {
            void Emit(string moduleId, string subArtifact, Row row)
            {
                var knownBadColumn = KnownBadColumnModules.Contains(moduleId);
                var sha1Column = Sha1ColumnModules.Contains(moduleId);
                if (!writers.TryGetValue(moduleId, out var w))
                {
                    Directory.CreateDirectory(dir);
                    var stream = new FileStream(Path.Combine(dir, FileNameFor(moduleId)), FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16);
                    w = (new StreamWriter(stream, new UTF8Encoding(false)), new HashSet<string>(StringComparer.Ordinal));
                    writers[moduleId] = w;
                    w.Writer.Write("Artifact Type,Object Hashed,File Path,File Size (bytes),MD5,SHA-256" + (sha1Column ? ",SHA-1" : "") + ",Record / Container" +
                        (knownBadColumn ? ",Known-Bad Match" : "") + "\r\n");
                }
                line.Clear();
                AppendCells(line, subArtifact, row.ObjectHashed, row.FilePath, row.SizeBytes, row.Md5, row.Sha256);
                if (sha1Column)
                    AppendCells(line.Append(','), row.Sha1);
                AppendCells(line.Append(','), row.RecordOrContainer);
                if (knownBadColumn)
                    AppendCells(line.Append(','), row.KnownBad);
                var text = line.ToString();
                if (!w.Seen.Add(text))
                    return; // the same object and digest from the same module: one row, never several
                w.Writer.Write(text);
                w.Writer.Write("\r\n");
                rows[moduleId] = rows.GetValueOrDefault(moduleId) + 1;
            }

            foreach (var fact in facts)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (Map(fact, out var reason) is not { } row)
                {
                    if (reason is not null)
                    {
                        var key = $"{fact.ModuleId} / {fact.SubArtifact}: {reason}";
                        excluded[key] = excluded.GetValueOrDefault(key) + 1;
                    }
                    continue;
                }
                Emit(fact.ModuleId, fact.SubArtifact, row);
            }
            // Artifact stores come after the artifacts: one row per module and store file.
            foreach (var h in stores ?? Array.Empty<StoreHash>())
                Emit(h.ModuleId, "Artifact Store", new Row("artifact store this module parsed, read in full at its path (final-list hash pass)", h.Path,
                    h.SizeBytes.ToString(CultureInfo.InvariantCulture), h.Md5, h.Sha256, null, null));
            foreach (var (w, _) in writers.Values)
                w.Dispose();
            if (writers.Count > 0)
                File.WriteAllText(Path.Combine(dir, ReadmeFileName), Readme, new UTF8Encoding(false));
            return new Outcome(rows, excluded);
        }
        catch
        {
            // A partial set would read as the whole one, so this run's own files are removed before the failure is disclosed.
            foreach (var (w, _) in writers.Values)
                try { w.Dispose(); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            foreach (var module in writers.Keys)
                try { File.Delete(Path.Combine(dir, FileNameFor(module))); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            try { if (Directory.Exists(dir) && !Directory.EnumerateFileSystemEntries(dir).Any()) Directory.Delete(dir); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            throw;
        }
    }

    /// <summary>The one footprint line for this stage: what was written, row counts per module, and what was left out and why.</summary>
    internal static string Describe(Outcome outcome)
    {
        var excludedTotal = outcome.Excluded.Values.Sum();
        var left = excludedTotal == 0
            ? "No artifact with a hash was left out."
            : $"{excludedTotal:N0} artifact{(excludedTotal == 1 ? "" : "s")} with a hash {(excludedTotal == 1 ? "was" : "were")} left out because the digest is not this scan's own hash of a file or " +
              "byte object, or repeats one already listed: " +
              string.Join("; ", outcome.Excluded.Select(e => $"{e.Key} = {e.Value:N0}")) + ".";
        if (outcome.RowsByModule.Count == 0)
            return $"{FolderName}/ not written: no artifact in the final list carries an MD5 or SHA-256 of a file or byte " +
                   $"object, so there was nothing to export and no empty folder was created. {left}";
        return $"{FolderName}/ written: {outcome.RowsByModule.Count:N0} CSV files plus {ReadmeFileName}: " +
               string.Join("; ", outcome.RowsByModule.Select(r => $"{FileNameFor(r.Key)} = {r.Value:N0} rows")) + ". " +
               "Built from the same final list as facts.json (after system activity was excluded, before the report size limit), from " +
               "digests the modules already computed during the scan. Nothing on the target was opened again to write them. One row " +
               "per object and digest, without repeats within a module; the same file can appear in more than one module's CSV. " +
               "Apart from the Amcache SHA-1 (recorded by Windows over the first 31,457,280 bytes of the file, in its own SHA-1 column and " +
               "labelled so in Object Hashed), each digest is this scan's own read of the object, with the access-time " +
               "handling stated elsewhere in this log. It is not an image or volume hash. A cell starting with '=', '+', '-', '@', tab or CR is prefixed with an " +
               $"apostrophe so a spreadsheet does not run it as a formula. Every CSV is listed in {ScanRunner.HashManifestFileName}. {left}";
    }

    private const string Readme =
        "ForenSight hashes/ folder\r\n" +
        "One CSV per module that hashed at least one object during this scan, named <module-id>.csv.\r\n" +
        "Columns: Artifact Type, Object Hashed, File Path, File Size (bytes), MD5, SHA-256, Record / Container. windows.artifacts.csv adds SHA-1 (after SHA-256). The carving and hash-match analyser CSVs add Known-Bad Match.\r\n" +
        "\"Object Hashed\" says what the digest covers: a target file read at its path, a source document, an email attachment, a deleted file body recovered from the volume, or a file this run wrote into this output folder (a carved body, a RAM image, an exported page/hibernation copy). For those, File Path is where this scan wrote it.\r\n" +
        "When Hash Collected Files was on, a file named by a record (or an artifact store a module parsed, listed once as Artifact Store) was read in full after collection; its digest is also in the File SHA-256 and related fields of facts.json.\r\n" +
        "Apart from the Amcache SHA-1 (next line), every digest is ForenSight's own read of the object during the scan, with the same access-time posture disclosed in footprint.json. They are not a hash of a disk or volume image, and a live file that changes after it was read will hash differently later.\r\n" +
        "Every digest is ForenSight's own except the Amcache SHA-1, which Windows recorded over the first 31,457,280 bytes of the file; its Object Hashed says so. SSH key fingerprints and digests of the operator's own inputs are not listed; footprint.json counts what was left out.\r\n" +
        "Each object is one row per module. The same file can appear in more than one module's CSV.\r\n" +
        "A cell that starts with = + - @ tab or CR is prefixed with ' so a spreadsheet shows it instead of running it as a formula.\r\n" +
        "Every file in this folder is listed in ../SHA256SUMS.txt.\r\n";

    /// <summary>The module id as a file name; ids are registry constants, but nothing that reaches a path is trusted to be one.</summary>
    internal static string FileNameFor(string moduleId)
    {
        var invalid = Path.GetInvalidFileNameChars();
        var safe = new string(moduleId.Select(c => invalid.Contains(c) || c is '/' or '\\' ? '_' : c).ToArray()).Trim('.');
        return (safe.Length == 0 ? "_" : safe) + ".csv";
    }

    // Lowercase hex of exactly the expected length, or null: a malformed value is never exported as a digest.
    private static string? Hex(string? value, int length) =>
        value is { } v && v.Length == length && v.All(Uri.IsHexDigit) ? v.ToLowerInvariant() : null;

    private static void AppendCells(StringBuilder line, params string?[] cells)
    {
        for (var i = 0; i < cells.Length; i++)
        {
            if (i > 0) line.Append(',');
            line.Append(Cell(cells[i]));
        }
    }

    internal static string Cell(string? value) => CsvCell.Quote(value);
}
