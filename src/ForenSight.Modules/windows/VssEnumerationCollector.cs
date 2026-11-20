using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Volume Shadow Copy (VSS) CATALOG ENUMERATION — Gateway #15 amendment W6, Option B
/// (docs/gateways/filesystem-system-artifacts-vss-amendment.md §7). Resolves the VSS catalog file
/// (<c>System Volume Information\{3808876b-c176-4e48-b7ae-04046e6cc752}</c>) on the target's boot
/// volume via <see cref="WindowsRawVolumeReader.TryReadFile"/> — the SAME raw-$MFT-index route every
/// other Gateway #15 targeted-path collector uses (<c>AmcacheShimcacheCollector</c>/<c>RunKeysCollector</c>)
/// — hands the bytes to <see cref="VssCatalogParser"/>, and maps entries to <see cref="Fact"/>s.
///
/// NO CHILD PROCESS, ever (§0 of the amendment): no <c>vssadmin</c>, no <c>diskshadow</c>, no WMI/CIM.
/// The raw route bypasses the SYSTEM-only ACL on <c>System Volume Information</c> the same way it
/// already bypasses the ACL/lock on <c>$Extend\$UsnJrnl</c> — no new reader capability needed, the
/// catalog is a normal, small (confirmed 65,536-byte) NTFS file far under
/// <see cref="WindowsRawVolumeReader.MaxFileBytes"/>.
///
/// NO STANDARD-API FALLBACK — deliberately, unlike every other artifact in this suite. There is no
/// legitimate standard-file-API route to an ACL-restricted SYSTEM directory at all (the amendment's
/// real-host confirmation: <c>Copy-Item</c> fails "Access is denied" even elevated), so a raw-route
/// failure here degrades straight to an empty, disclosed result rather than attempting a read that
/// could only ever fail or (worse) silently succeed against something it shouldn't.
///
/// Content recovery (mounting a snapshot, reading historical file bytes out of it) is explicitly NOT
/// built here — deferred to a future round per the amendment's §Q3. This collector answers only
/// "does prior-version evidence exist, and how far back" — cheap, bounded, Lab-tier.
///
/// <c>NtfsCollectionScope</c> is deliberately never consulted here (amendment §Q2): that scope governs
/// three GENERIC per-record walks ($MFT timeline/deleted, $UsnJrnl), not a targeted single-path lookup
/// against one named artifact file, the same reasoning that already exempts
/// <c>AmcacheShimcacheCollector</c>/<c>RunKeysCollector</c>'s own targeted reads.
///
/// COLLECTOR-type: emits FACTS only — <c>Severity</c> stays null (§6.1).
/// </summary>
internal static class VssEnumerationCollector
{
    private const string Sub = "Volume Shadow Copies";

    // The well-known VSS catalog filename inside System Volume Information — confirmed on a real
    // Windows VM host (2026-09-07), see the amendment's "Confirmed real-host ground truth" section.
    private const string CatalogFileName = "{3808876b-c176-4e48-b7ae-04046e6cc752}";

    public static IReadOnlyList<Fact> Collect(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken cancellationToken)
    {
        if (context.HostOs != HostOs.Windows)
            return Array.Empty<Fact>();

        if (raw is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: not run because the disk could not be read directly. The raw-volume reader is unavailable this run (see its own disclosed " +
                "reason above, e.g. not elevated). The VSS catalogue sits in a SYSTEM-only ACL'd directory " +
                "with no legitimate standard-file-API route, so there is no fallback to attempt.");
            return Array.Empty<Fact>();
        }

        var drive = RawVolume.DriveLetter(context.TargetPath);
        if (drive is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: the target has no drive letter, so nothing was read. Could not derive a drive letter from target '{context.TargetPath}'.");
            return Array.Empty<Fact>();
        }

        var catalogPath = $@"{drive}:\System Volume Information\{CatalogFileName}";
        var bytes = raw.TryReadFile(moduleId, context, catalogPath);
        if (bytes is null)
        {
            // TryReadFile already disclosed the specific reason. No standard-API fallback exists for
            // this artifact BY DESIGN — see the class remarks — so this is the end of the road, not a
            // degrade-and-retry.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: the shadow-copy catalogue could not be read and was skipped. '{catalogPath}' could not be read off the raw volume this run. No " +
                "standard-API fallback exists for this artefact (the directory is ACL-restricted to " +
                "SYSTEM even when elevated).");
            return Array.Empty<Fact>();
        }

        var result = VssCatalogParser.Parse(bytes);
        var facts = new List<Fact>();

        if (result.Status == VssCatalogParser.VssCatalogStatus.Unrecognized)
        {
            // §"byte layout" requirement 2: a diagnostic dump of the catalog's first bytes as hex,
            // footprint-only, never a fact field — how a wrong offset guess gets corrected from a real
            // host instead of failing silently.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: the shadow-copy catalogue could not be read. '{catalogPath}' ({bytes.Length:N0} bytes) did not parse — {result.Reason}. Zero " +
                "artefacts emitted; never a fabricated entry. Diagnostic — first " +
                $"{result.DiagnosticHexDump!.Length / 2} byte(s) of the catalogue as hex, for offset " +
                $"correction against a real host: {result.DiagnosticHexDump}");

            // WIDENED diagnostic (2026-09-08 real-host round: block 0 came back all zero, so the GUID
            // self-check could not even run — this cannot by itself tell "unused block 0, content
            // later" apart from "the reader zero-filled a hole" or "wrong record/clusters"). Still
            // strictly failure-path-only, still footprint-only, still structure/metadata never file
            // content: per-block header bytes, a non-zero byte census, a whole-buffer GUID pattern
            // scan, and the $MFT record's own $DATA attribute shape (resident/non-resident, Sparse/
            // Compressed/Encrypted flags, data-run list with sparse runs marked, declared ActualSize).
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: extra diagnostic detail for the unreadable shadow-copy catalogue. Block headers: {VssCatalogParser.DescribeBlockHeaders(bytes)}. " +
                $"Non-zero census: {VssCatalogParser.DescribeNonZeroCensus(bytes)}. " +
                $"Whole-buffer GUID scan: {VssCatalogParser.DescribeIdentifierGuidOffsets(bytes)}. " +
                $"$DATA attribute (via WindowsRawVolumeReader.ExplainCompression, the same $MFT record " +
                $"TryReadFile already resolved — resident data would show as 'no non-resident unnamed " +
                $"$DATA', ruled out here since 65,536 bytes cannot fit resident): " +
                $"{raw.ExplainCompression(moduleId, context, catalogPath)}.");

            return facts; // empty, disclosed — never a throw
        }

        if (result.CorruptEntriesSkipped > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: {result.CorruptEntriesSkipped:N0} shadow-copy catalogue entries could not be read. Entry slot(s) failed to decode " +
                "plausibly and were skipped — every entry parsed before and after each one is kept.");

        var nowUtc = DateTimeOffset.UtcNow;
        var originatingVolume = $"{drive}:";

        if (result.Entries.Count == 0)
        {
            // §Q4: silence and "none exist" must be distinguishable — one explicit fact, always, when
            // the catalog parses cleanly but holds nothing.
            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["shadow_copy_set_id"] = null,
                    ["created_utc"] = null,
                    ["originating_volume"] = originatingVolume,
                    ["age_at_scan_time"] = null,
                    ["content_recovery_note"] =
                        $"No Volume Shadow Copies were found on {originatingVolume} as of this scan. This " +
                        "can mean either that Volume Shadow Copy Service / System Restore was never " +
                        "enabled on this volume, or that shadow copies existed and were deleted (e.g. " +
                        "'vssadmin delete shadows'). This artefact does not distinguish between the two — " +
                        "that judgment belongs to analysis, not collection.",
                }));

            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: no shadow copies were found on {originatingVolume}. '{catalogPath}' parsed without error and holds zero shadow-copy entries.");

            context.Progress.ReportItems(facts.Count);
            return facts;
        }

        foreach (var e in result.Entries)
        {
            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["shadow_copy_set_id"] = e.ShadowCopySetId.ToString("B"),
                    ["created_utc"] = e.CreatedUtc.ToString("O"),
                    ["originating_volume"] = originatingVolume,
                    ["age_at_scan_time"] = AgeDescription(e.CreatedUtc, nowUtc),
                    ["content_recovery_note"] =
                        "Records that the shadow copy exists, from catalogue metadata. " +
                        "File content inside the shadow copy is not recovered.",
                }));
        }

        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"{Sub}: {result.Entries.Count:N0} shadow copies were found on {originatingVolume}. '{catalogPath}' was read via the raw volume route (no atime touch, bypasses the SYSTEM " +
            $"ACL). " +
            "Reconcile against 'vssadmin list shadows' run on the live host.");

        context.Progress.ReportItems(facts.Count);
        return facts;
    }

    /// <summary>Plain-language age (§4A/§Q4's <c>"14 days old"</c> example), computed at read time so
    /// it never needs the report front-end to re-derive "now".</summary>
    internal static string AgeDescription(DateTimeOffset createdUtc, DateTimeOffset nowUtc)
    {
        var age = nowUtc - createdUtc;
        if (age < TimeSpan.Zero)
            return "created after scan time (clock skew?)";
        var days = (int)age.TotalDays;
        return days switch
        {
            0 => "less than 1 day old",
            1 => "1 day old",
            _ => $"{days:N0} days old",
        };
    }
}
