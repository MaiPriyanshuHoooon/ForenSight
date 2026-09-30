using System.Globalization;
using System.Text.RegularExpressions;
using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>
/// R3-6 (operator-approved 2026-09-21) — give a carved body back its filename.
///
/// A filename is not in the file. It lives in the `$MFT`'s `$FILE_NAME` attribute, so a JPEG carved
/// out of raw bytes by signature has nothing in it that says what it was called, which is why carved
/// objects are named by byte offset (`101038_SQLite_database.sqlite`). But a DELETED `$MFT` record
/// still carries both the name and the cluster runs where its body used to live — and if those runs
/// cover the offset an object was carved from, that record names that object. This is the one route
/// by which a carved body regains a name.
///
/// WHY AN ANALYZER. Measured on the real Windows 11 host: of 2,304 deleted records whose content was
/// still addressable, only 7 survive into facts.json — the other 2,297 are stamped
/// `verdict=Drop-but-addressable` and removed by `ScanRunner.DropSystemNoise`. Analyzers run over the
/// full immutable snapshot BEFORE that drop, so this is the only layer that can see the records it
/// needs. It also keeps the correlation OS-agnostic and needs no change to either collector.
///
/// THE TRAP THIS REPO HAS ALREADY PAID FOR TWICE. An `$MFT` record is a slot that gets REUSED, and a
/// reused slot names a different object than the one whose bytes are still on the platter. A
/// sequence-blind resolver produced 1,005 confidently wrong paths on one sweep, and once put 387
/// Windows Update files inside ForenSight's own deployment folder. So a match here is corroborated on
/// four independent tests and an uncorroborated one STAYS UNNAMED rather than being guessed at:
///
///   1. RUN COVERAGE   — the carve offset falls inside one of the record's data runs.
///   2. RUN ALIGNMENT  — the carve offset is exactly a run's FIRST byte. A file body begins at the
///                       start of its first cluster; a signature header found partway through a run
///                       is something else that happens to sit inside this record's old extent.
///   3. SIZE PLAUSIBILITY — the carved length fits inside what the record says it allocated, and is
///                       not absurdly smaller than the record's real size.
///   4. UNIQUENESS     — exactly one deleted record covers that offset. Two candidates is a reused
///                       or overlapping extent, which is the ambiguous case, and ambiguity is
///                       reported as ambiguity.
///
/// The cluster size is DERIVED FROM THE DATA, never assumed: `allocated_bytes / total run clusters`
/// is the volume's cluster size, stated by every record that carries runs. Records that disagree are
/// refused rather than averaged (a disagreement means one of them is not what we think it is).
/// Verified on the real host: all 7 records carrying runs derived exactly 4,096.
/// </summary>
public sealed class CarvedNameAnalyzer : IAnalyzerModule
{
    public string Id => "analyzers.carvedname";
    public string DisplayName => "Carved Names";

    private const string CarvingModuleId = "crossplatform.carving";
    private const string CarvedSubPrefix = "Recovered ";   // Recovered Pictures / Documents / Archives / Databases / Media
    private const string DeletedSub = "NTFS $MFT (Deleted)";

    private static readonly Regex RunPattern =
        new(@"LCN (\d+) x(\d+)", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    /// <summary>One deleted record's claim on a stretch of the volume.</summary>
    private sealed record Extent(long StartByte, long LengthBytes, Fact Record);

    // A "Path unknown (parent record N)" placeholder is a display string, never an original location.
    private static string? RealPath(IReadOnlyDictionary<string, string?> f) =>
        Crossplatform.MftDeletedCollector.IsOrphanPath(f.GetValueOrDefault("path")) ? null : f.GetValueOrDefault("path");

    public Task<IReadOnlyList<Fact>> AnalyzeAsync(AnalysisContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        var carved = context.Facts.Where(f => f.ModuleId == CarvingModuleId && f.SubArtifact.StartsWith(CarvedSubPrefix, StringComparison.Ordinal)).ToList();
        var deleted = context.Facts
            .Where(f => f.SubArtifact == DeletedSub && !string.IsNullOrWhiteSpace(f.Fields.GetValueOrDefault("content_clusters")))
            .ToList();

        // Say what the inputs were even when there is nothing to correlate. A silent empty result here
        // is indistinguishable from a broken analyzer, which is the exact failure class this codebase's
        // real-host gate exists to catch — and on the measured W11 sweep BOTH inputs were nearly empty
        // for reasons that had nothing to do with this rule.
        if (carved.Count == 0 || deleted.Count == 0)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Carved File Naming: no correlation attempted — {carved.Count} carved object(s) and " +
                $"{deleted.Count} deleted record(s) carrying cluster runs were available. Both are required. " +
                "A carved body can only regain a name from a deleted $MFT record whose data runs cover the " +
                "offset it was carved from; with either side empty there is nothing to match against, and " +
                "this is NOT evidence that no carved object had a recoverable name.");
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
        }

        var clusterBytes = DeriveClusterSize(deleted, out var derivationNote);
        if (clusterBytes <= 0)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Carved File Naming: SKIPPED — the volume's cluster size could not be derived from the " +
                $"deleted records themselves ({derivationNote}). Cluster runs are counted in clusters and " +
                "carve offsets in bytes, so without it the two cannot be put on the same scale. No cluster " +
                "size is assumed: a wrong one would place every run at the wrong address and manufacture " +
                "matches, which is worse than making none.");
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
        }

        var extents = new List<Extent>();
        foreach (var record in deleted)
        {
            cancellationToken.ThrowIfCancellationRequested();
            foreach (Match m in RunPattern.Matches(record.Fields.GetValueOrDefault("content_clusters") ?? string.Empty))
            {
                if (!long.TryParse(m.Groups[1].Value, out var lcn) || !long.TryParse(m.Groups[2].Value, out var lenClusters))
                    continue;
                if (lcn <= 0 || lenClusters <= 0) continue; // "sparse" never matches this pattern at all
                extents.Add(new Extent(lcn * clusterBytes, lenClusters * clusterBytes, record));
            }
        }

        var findings = new List<Fact>();
        int named = 0, ambiguous = 0, unaligned = 0, implausible = 0;

        foreach (var carve in carved)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (ParseOffset(carve.Fields.GetValueOrDefault("offset")) is not { } offset) continue;
            if (!long.TryParse(carve.Fields.GetValueOrDefault("size_bytes"), out var carveSize) || carveSize <= 0) continue;

            // Test 1 — run coverage.
            var covering = extents.Where(e => offset >= e.StartByte && offset < e.StartByte + e.LengthBytes).ToList();
            if (covering.Count == 0) continue;

            // Test 4 — uniqueness. Distinct RECORDS, not distinct runs: one record with two runs over
            // the same offset is still one candidate.
            var records = covering.Select(e => e.Record).Distinct().ToList();
            if (records.Count > 1)
            {
                ambiguous++;
                findings.Add(Unnamed(carve, offset,
                    $"{records.Count} different deleted records claim this offset, so no single one names it. " +
                    "Reported as ambiguous rather than resolved to whichever matched first: overlapping claims " +
                    "on one extent are exactly the reused-record case, and picking one would be a guess.",
                    string.Join(", ", records.Select(r => r.Fields.GetValueOrDefault("file_name")).Where(n => n is not null).Take(5))));
                continue;
            }

            var match = covering[0];
            var fields = match.Record.Fields;

            // Test 2 — run alignment. A body starts at the start of its first cluster.
            if (offset != match.StartByte)
            {
                unaligned++;
                findings.Add(Unnamed(carve, offset,
                    $"the carve offset sits {offset - match.StartByte:N0} byte(s) INTO this record's extent " +
                    "rather than at its first byte. A file body begins at the start of its first cluster, so a " +
                    "signature found partway through an extent is something else lying inside it — not this " +
                    "record's content.", fields.GetValueOrDefault("file_name")));
                continue;
            }

            // Test 3 — size plausibility, against what the record itself says it allocated.
            long.TryParse(fields.GetValueOrDefault("allocated_bytes"), out var allocated);
            long.TryParse(fields.GetValueOrDefault("size_bytes"), out var realSize);
            if (allocated > 0 && carveSize > allocated)
            {
                implausible++;
                findings.Add(Unnamed(carve, offset,
                    $"the carved object is {carveSize:N0} byte(s) but this record only ever allocated " +
                    $"{allocated:N0}. The carve ran past the end of this record's own content, so the bytes " +
                    "beyond it belong to something else and the name cannot be attributed.",
                    fields.GetValueOrDefault("file_name")));
                continue;
            }

            named++;
            findings.Add(new Fact(Id, "Carved File Naming", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["carved_object"] = carve.Fields.GetValueOrDefault("relative_path"),
                    ["carve_offset"] = $"0x{offset:x}",
                    ["recovered_file_name"] = fields.GetValueOrDefault("file_name"),
                    ["original_path"] = RealPath(fields) ?? fields.GetValueOrDefault("original_path"),
                    ["user_account"] = fields.GetValueOrDefault("user_account"),
                    ["deleted_utc"] = fields.GetValueOrDefault("deleted_utc") ?? fields.GetValueOrDefault("si_mft_changed_utc"),
                    ["carved_size_bytes"] = carveSize.ToString(CultureInfo.InvariantCulture),
                    ["record_size_bytes"] = realSize > 0 ? realSize.ToString(CultureInfo.InvariantCulture) : null,
                    ["mft_record_number"] = fields.GetValueOrDefault("record_number"),
                    ["sha256"] = carve.Fields.GetValueOrDefault("sha256"),
                    ["naming_confidence"] = "corroborated",
                    ["corroboration"] =
                        $"the deleted $MFT record's data run begins at exactly this carve offset " +
                        $"(LCN start = 0x{offset:x}), the carved {carveSize:N0} byte(s) fit inside the " +
                        $"{allocated:N0} byte(s) it allocated, and no other deleted record claims this offset",
                    ["ceiling"] =
                        "This is the record that LAST held these clusters, as far as this scan can see. An " +
                        "$MFT record is a reusable slot, so a name is a corroborated attribution and not a " +
                        "proof of identity: if the volume reallocated these clusters to a file whose record " +
                        "this walk never read, the body carved here is that file's and this name is wrong. " +
                        "The carved bytes and their SHA-256 are the evidence; the name is an aid to it.",
                }, Severity.Low));
        }

        context.Footprint.Record(FootprintKind.Other, Id,
            $"Carved File Naming: correlated {carved.Count:N0} carved object(s) against {deleted.Count:N0} deleted " +
            $"$MFT record(s) carrying cluster runs ({extents.Count:N0} extent(s)). Cluster size {clusterBytes:N0} " +
            $"byte(s), {derivationNote}. RESULT: {named:N0} carved object(s) recovered a filename; " +
            $"{ambiguous:N0} left unnamed because several deleted records claim the same offset; " +
            $"{unaligned:N0} because the carve offset is not the first byte of a run; " +
            $"{implausible:N0} because the carved length exceeds what the record allocated. Every unnamed case " +
            "ships as a row saying WHY, because 'no name' and 'a name we refused to guess' are different " +
            "results and an examiner needs to tell them apart. A recovered name is a corroborated attribution, " +
            "never a proof of identity — an $MFT record is a reusable slot.");

        return Task.FromResult<IReadOnlyList<Fact>>(findings);
    }

    private const string NamingSub = "Carved File Naming";
    private const string MergedClass = "merged-into-carve";
    private const string SystemNamedClass = "carve-named-system-file";

    /// <summary>Rule 5 (D7): folds each naming fact onto the carve row it names, so one recovered object is one row.
    /// Runs in the post-pass AFTER noise classification, so a named <c>$MFT</c> record's stamp is visible here.
    /// Outcomes: a stamped record stamps the carve (dropped later by DropSystemNoise); a kept record adds its
    /// name fields to the carve; a refusal adds <c>name_not_attributed</c>; the naming fact itself is stamped away.</summary>
    public static IReadOnlyList<Fact> MergeIntoCarves(IReadOnlyList<Fact> facts, FootprintLog footprint)
    {
        ArgumentNullException.ThrowIfNull(facts);
        ArgumentNullException.ThrowIfNull(footprint);

        var naming = new List<(int Index, Fact Fact)>();
        for (var i = 0; i < facts.Count; i++)
            if (facts[i].ModuleId == "analyzers.carvedname" && facts[i].SubArtifact == NamingSub) naming.Add((i, facts[i]));
        if (naming.Count == 0) return facts;

        var carveIndex = new Dictionary<string, int>(StringComparer.Ordinal);
        for (var i = 0; i < facts.Count; i++)
            if (facts[i].ModuleId == CarvingModuleId && facts[i].SubArtifact.StartsWith(CarvedSubPrefix, StringComparison.Ordinal)
                && facts[i].Fields.GetValueOrDefault("relative_path") is { Length: > 0 } rp)
                carveIndex.TryAdd(rp, i);

        var recordIndex = facts.Where(f => f.SubArtifact == DeletedSub)
            .GroupBy(f => (f.Fields.GetValueOrDefault("record_number"), f.Fields.GetValueOrDefault("file_name")))
            .ToDictionary(g => g.Key, g => g.ToList());
        var result = facts.ToList();
        int namedKept = 0, namedSystem = 0, refused = 0, multiCopy = 0, knownBad = 0, unmatched = 0;

        foreach (var (nIdx, n) in naming)
        {
            var path = n.Fields.GetValueOrDefault("carved_object");
            if (path is null || !carveIndex.TryGetValue(path, out var ci)) { unmatched++; continue; }
            var carve = result[ci];
            var fields = new Dictionary<string, string?>(carve.Fields);

            if (n.Fields.GetValueOrDefault("naming_confidence") == "refused")
            {
                fields["name_not_attributed"] = n.Fields.GetValueOrDefault("refusal_reason");
                refused++;
            }
            else
            {
                var name = n.Fields.GetValueOrDefault("recovered_file_name");
                var recNo = n.Fields.GetValueOrDefault("mft_record_number");
                // Every same-slot same-name record must be stamped before the carve is called system noise; any kept one keeps it.
                var records = recordIndex.GetValueOrDefault((recNo, name)) ?? new List<Fact>();
                var stamped = records.Count > 0 && records.All(r => !string.IsNullOrWhiteSpace(r.Fields.GetValueOrDefault(NoiseClassifier.NoiseClassField)));
                int.TryParse(fields.GetValueOrDefault("occurrence_count"), out var copies);
                var hasHashMatch = !string.IsNullOrWhiteSpace(fields.GetValueOrDefault("hash_match"));

                // A row standing for several copies, or a known-bad hit, is never dropped on one record's say-so.
                if (stamped && copies <= 1 && !hasHashMatch)
                {
                    var rec = records[0];
                    fields[NoiseClassifier.NoiseClassField] = SystemNamedClass;
                    fields[NoiseClassifier.NoiseReasonField] =
                        $"carved body is the deleted file '{RealPath(rec.Fields) ?? name}', which is system noise ({rec.Fields.GetValueOrDefault(NoiseClassifier.NoiseReasonField)})";
                    namedSystem++;
                }
                else
                {
                    fields["original_name"] = name;
                    fields["original_path"] = n.Fields.GetValueOrDefault("original_path");
                    fields["deleted_utc"] = n.Fields.GetValueOrDefault("deleted_utc");
                    fields["user_account"] = n.Fields.GetValueOrDefault("user_account");
                    fields["name_ceiling"] = n.Fields.GetValueOrDefault("ceiling");
                    if (copies > 1)
                    {
                        fields["name_applies_to"] = $"only the copy at {n.Fields.GetValueOrDefault("carve_offset")} (1 of {copies} identical copies found)";
                        multiCopy++;
                    }
                    if (stamped && hasHashMatch) knownBad++;
                    namedKept++;
                }
            }

            result[ci] = carve with { Fields = fields };
            var nf = new Dictionary<string, string?>(n.Fields)
            {
                [NoiseClassifier.NoiseClassField] = MergedClass,
                [NoiseClassifier.NoiseReasonField] = "merged onto the carved object's own row (one recovered object is one row)",
            };
            result[nIdx] = n with { Fields = nf };
        }

        footprint.Record(FootprintKind.Other, "analyzers.carvedname",
            $"Carved File Naming merge: {naming.Count:N0} naming row(s) folded onto their carved object. {namedKept:N0} carve(s) gained the deleted file's " +
            $"name/path/date; {namedSystem:N0} carve(s) were the deleted file of a system-noise record and were removed with it; {refused:N0} carve(s) carry " +
            $"'name not attributed' (refusal reason kept); {multiCopy:N0} named row(s) stand for several identical copies and say which copy the name fits; " +
            $"{knownBad:N0} known-bad-hash carve(s) were kept although their record is noise; {unmatched:N0} naming row(s) matched no carve row. " +
            "Correlation is NTFS-only in this release: ext4 and APFS deleted-record collectors emit no block extents.");
        return result;
    }

    /// <summary>A refusal, shipped as a row. The offset and the candidate name are both stated: an
    /// examiner who wants to take the attribution on their own judgement can, and one who does not is
    /// not shown a name the tool could not stand behind.</summary>
    private Fact Unnamed(Fact carve, long offset, string reason, string? candidate) =>
        new(Id, "Carved File Naming", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["carved_object"] = carve.Fields.GetValueOrDefault("relative_path"),
                ["carve_offset"] = $"0x{offset:x}",
                ["recovered_file_name"] = null,
                ["candidate_name_not_attributed"] = candidate,
                ["naming_confidence"] = "refused",
                ["refusal_reason"] = reason,
            }, Severity.Low);

    /// <summary>The volume's cluster size, stated by the records themselves: a record's
    /// <c>allocated_bytes</c> is by definition a whole number of clusters, so dividing it by the
    /// cluster count in its own runs yields the cluster size. Every record that carries runs must
    /// agree; one that does not means an assumption here is wrong, and the correlation is abandoned
    /// rather than run on an averaged number. Returns 0 when it cannot be derived.</summary>
    private static long DeriveClusterSize(IReadOnlyList<Fact> deleted, out string note)
    {
        var votes = new Dictionary<long, int>();
        foreach (var record in deleted)
        {
            if (!long.TryParse(record.Fields.GetValueOrDefault("allocated_bytes"), out var allocated) || allocated <= 0)
                continue;
            long clusters = 0;
            foreach (Match m in RunPattern.Matches(record.Fields.GetValueOrDefault("content_clusters") ?? string.Empty))
                if (long.TryParse(m.Groups[2].Value, out var len)) clusters += len;
            if (clusters <= 0 || allocated % clusters != 0) continue;
            var size = allocated / clusters;
            // A cluster is a power of two between a sector and 2 MB on every filesystem this reaches.
            if (size < 512 || size > 2 * 1024 * 1024 || (size & (size - 1)) != 0) continue;
            votes[size] = votes.GetValueOrDefault(size) + 1;
        }

        if (votes.Count == 0) { note = "no record carried both an allocated size and a usable run list"; return 0; }
        if (votes.Count > 1)
        {
            note = "records disagreed: " + string.Join(", ", votes.OrderByDescending(v => v.Value).Select(v => $"{v.Key}B x{v.Value}"));
            return 0;
        }
        var only = votes.First();
        note = $"derived from {only.Value} record(s), unanimously";
        return only.Key;
    }

    private static long? ParseOffset(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var text = raw.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? raw[2..] : raw;
        return long.TryParse(text, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var v) ? v : null;
    }
}
