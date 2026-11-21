using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using MFT;
using MFT.Attributes;
using MFT.Other;

namespace ForenSight.Modules.Windows;

/// <summary>
/// $MFT super-timeline sub-collector for Gateway #15 phase-1c (docs/gateways/
/// filesystem-system-artifacts.md §1.1/§6.5): walks EVERY allocated FILE record (not just the
/// path-resolvable subset <see cref="WindowsRawVolumeReader"/>'s own path index keeps) and emits
/// one Fact per record carrying its <c>$STANDARD_INFORMATION</c> MACB times AND its
/// <c>$FILE_NAME</c> MACB times SIDE BY SIDE. The $FN-vs-$SI mismatch is a documented timestomp-
/// detection signal — deciding what a mismatch MEANS is the analyzer layer's job (§6.1); this
/// collector only emits both timestamp sets as neutral facts.
///
/// Reuses <see cref="WindowsRawVolumeReader.OpenMftStream"/> directly (the same bootstrap the raw
/// reader's own path index uses) rather than re-deriving $MFT's data runs a second time. Structured
/// parsing is delegated entirely to Eric Zimmerman's <c>MFT</c> 2026.5.1 (MIT) per §6.3 — no
/// hand-rolled FILE-record parser here (unlike <c>MftDeletedCollector</c>, which predates the raw
/// reader and had to hand-roll the bootstrap $MFT-record-0 parse itself).
///
/// ponytail: this walk does its OWN full <c>new Mft(...)</c> parse rather than sharing the one
/// <see cref="WindowsRawVolumeReader"/>'s private path index already builds (that index is filtered
/// — directories and path-unresolvable records dropped — which is wrong for a FULL timeline, so
/// reuse would need a new shared-parse accessor). If a scan also exercises a sub-collector that
/// calls <c>TryReadFile</c>/<c>OpenNamedStream</c>, $MFT gets parsed twice in one run. Upgrade path
/// if profiling ever shows this mattering: expose the raw reader's already-parsed <c>Mft</c>
/// instance (or its unfiltered <c>FileRecords</c> dictionary) for this collector to reuse directly.
///
/// FULL/Lab-tier: this is a genuinely heavy whole-table walk (orders of magnitude more records than
/// the bounded phase-1a/1b Live artifacts), so every record is converted to a Fact inside its own
/// try/catch — one hostile/malformed attribute must not discard every record already added.
/// </summary>
internal static class MftTimelineCollector
{
    private const string Sub = "File Activity Timeline";

    // Bounds report/JSON size on a genuinely full walk. A real volume can carry low millions of
    // FILE records; this is a Lab-tier cap, deliberately higher than phase-1a/1b's bounded Live
    // artifact caps (e.g. MftDeletedCollector's 200,000), not a triage-scope one.
    private const int FactCap = 1_000_000;

    public static IReadOnlyList<Fact> Collect(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Windows)
            return Array.Empty<Fact>();

        if (raw is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: not run because the disk could not be read directly. The raw-volume reader is unavailable this run (see its own disclosed " +
                "reason above, e.g. not elevated). $MFT is locked while Windows is running, so there is no " +
                "standard-API fallback for a full timeline walk (unlike the bounded bounded artifacts, " +
                "this needs the whole table at once, not one resolvable path at a time).");
            return Array.Empty<Fact>();
        }

        using var mftStream = raw.OpenMftStream();
        if (mftStream is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: the file table could not be read and was skipped. FILE record 0 ($MFT itself) would not parse (already disclosed by the raw " +
                "volume reader).");
            return Array.Empty<Fact>();
        }

        Mft mft;
        try
        {
            // recoverFromSlack: false — slack-space recovery is Gateway #11/#12 territory (deleted-
            // file recovery / carving), not this Lab-tier ALLOCATED-record timeline.
            mft = new Mft(mftStream, recoverFromSlack: false);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            // §4.3: a hostile/malformed $MFT must degrade this sub-collector, never crash the whole
            // module — the same broad catch WindowsRawVolumeReader.PathIndex already applies to this
            // identical library call (a crafted $MFT has been observed driving it into OOM).
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: the file table could not be read and was skipped. Parsing the $MFT failed ({ex.GetType().Name}: {ex.Message}) — the table is damaged " +
                "or malformed. Skipped; other tiers of this scan are unaffected.");
            return Array.Empty<Fact>();
        }

        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"{Sub}: the file table was read directly from the disk. Parsed the $MFT of this volume ({mft.FileRecords.Count:N0} allocated FILE records) via " +
            "raw sector reads — no file was opened through the Windows file API, so no artifact's atime was " +
            "touched. The parse is in-memory and ephemeral; nothing was written to the target or anywhere else.");

        // Entry -> record, so a record's parent chain can be walked to a full path. Before this the
        // timeline emitted file_name + parent_record_number and nothing else, which meant an examiner
        // could not LOCATE any file it reported, and every rule in noise-rules.json — all of which
        // match on path — was inert against 98.96% of the facts a real sweep produced. The resolver is
        // WindowsRawVolumeReader's own, already hardened against the cyclic-parent-chain shape this
        // collector previously cited as its reason not to resolve at all.
        var byEntry = new Dictionary<uint, FileRecord>(mft.FileRecords.Count);
        foreach (var r in mft.FileRecords.Values)
            byEntry[r.EntryNumber] = r;
        var directoryPaths = new Dictionary<uint, string?> { [WindowsRawVolumeReader.RootDirectory] = string.Empty };

        var facts = new List<Fact>();
        var skipped = 0;
        var unresolvedPaths = 0;
        // 62.4% of this timeline was Windows component-store churn on the measured 2026-09-01 sweep
        // (.cat/.manifest/.mum). Suppressed by vendor-artifact identity, disclosed below, opted out
        // with --keep-servicing-artifacts. See ServicingArtifactFilter.
        var tally = new ServicingArtifactFilter.Tally();
        var filterServicing = !context.KeepServicingArtifactsOptIn;
        // docs/ANALYSIS-WINDOWS-NOISE.md §2: three more MEASURED rules, on top of everything above —
        // W-SIDECAR (name-only, checked alongside the existing name rules), W-VSCODE and W-VENDORROOT
        // (both path-based, checked once a path is resolved). Same opt-out, counted even when zero.
        var sidecarDropped = 0;
        var vsCodeDropped = 0;
        var vendorRootDropped = 0;
        // Gateway #24 §7: the walk still parses every FILE record — a parent chain cannot be resolved
        // without the table — but only records resolving INSIDE the declared scope become facts.
        var volumeRoot = RawVolume.DriveLetter(context.TargetPath) is { } driveLetter ? driveLetter + ":\\" : null;
        var scope = NtfsCollectionScope.For(context, volumeRoot);
        // W-FFLOCAL: resolved ONCE per scan (not per record) — every real user's Firefox LOCAL
        // profile marker path, built from that same user's own Roaming profiles.ini.
        var firefoxLocalMarkers = filterServicing
            ? FirefoxLocalProfileScope.Resolve(moduleId, context, volumeRoot)
            : Array.Empty<string>();
        var ffLocalStamped = 0;
        // W-BROWSERINT: same "resolve once" posture, but against the ROAMING profile root.
        var browserIntMarkers = filterServicing
            ? FirefoxBrowserInternalsScope.Resolve(moduleId, context, volumeRoot)
            : Array.Empty<string>();
        var browserIntStamped = 0;
        // W-INSTALLROOT: resolved ONCE per scan — every guarded InstallLocation Windows' own
        // Uninstall registry keys record, across HKLM and every readable user's HKCU.
        var installRootMarkers = filterServicing
            ? InstallRootScope.Resolve(moduleId, context, raw, ct)
            : Array.Empty<string>();
        var installRootStamped = 0;
        foreach (var record in mft.FileRecords.Values)
        {
            ct.ThrowIfCancellationRequested();
            if (facts.Count >= FactCap)
                break;

            var fileName = FileNameOf(record);
            if (tally.ShouldSuppress(fileName, filterServicing))
                continue;
            if (filterServicing && MetadataNoiseRules.IsSidecarFile(fileName))
            {
                sidecarDropped++;
                continue;
            }

            // Per-record isolation — doubly important here (§4.3): a full walk touches orders of
            // magnitude more records than the bounded phase-1a/1b artifacts, so one hostile
            // $FILE_NAME/$STANDARD_INFORMATION attribute must not discard every record already added.
            try
            {
                var fact = ToFact(moduleId, record,
                    parent => WindowsRawVolumeReader.ResolveDirectory(parent, byEntry, directoryPaths));
                if (fact is not null)
                {
                    if (!scope.Contains(fact.Fields["path"]))
                        continue;
                    // Second half of the name/extension rules, asked only now: an asset extension is
                    // application payload or a user's own file depending on the resolved path.
                    if (tally.ShouldSuppressAsset(fileName, fact.Fields["path"], filterServicing))
                        continue;
                    if (filterServicing && MetadataNoiseRules.IsVsCodeExtensionPath(fact.Fields["path"]))
                    {
                        vsCodeDropped++;
                        continue;
                    }
                    if (filterServicing && MetadataNoiseRules.IsUnderVendorPayloadRoot(fact.Fields["path"]))
                    {
                        vendorRootDropped++;
                        continue;
                    }
                    // W-FFLOCAL: AppData is suspect-writable, so this is classify-then-drop, not a
                    // hard exclude — a Medium+ scored hit inside it (a PII/keyword match already its
                    // own fact) survives CLAUDE.md §2a's net regardless of this stamp.
                    fact = FirefoxLocalProfileScope.TryStamp(fact, firefoxLocalMarkers, ref ffLocalStamped);
                    fact = FirefoxBrowserInternalsScope.TryStamp(fact, browserIntMarkers, ref browserIntStamped);
                    fact = InstallRootScope.TryStamp(fact, installRootMarkers, ref installRootStamped);
                    if (fact.Fields["path"] is null)
                        unresolvedPaths++;
                    facts.Add(fact);
                }
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception)
            {
                skipped++;
            }
        }

        // W-BULKCREATE (CLAUDE.md §2c, non-user roots only — operator's explicit call: under a user
        // content root each file's own MACB timestamps ARE the evidence, so those runs are left as
        // one row per file). Runs after every classify-then-drop stamp above so an already-noise-
        // stamped row (bound for removal anyway) never anchors or pads out a bulk-create summary.
        (facts, var bulkCreateGroups, var bulkCreateAbsorbed) = CollapseBulkCreates(moduleId, facts);

        // ONE disclosure for the whole walk. This call sat INSIDE the record loop, so once the first
        // servicing artifact was suppressed every subsequent record appended another copy of the same
        // sentence: a real Windows sweep wrote a 123 MB footprint.json — a disclosure log larger than
        // most evidence files, carrying 184,174 near-identical entries. The deleted-record walk
        // already had it in the right place; this matches it.
        var servicingDisclosure = tally.Describe(Sub, facts.Count);
        if (servicingDisclosure is not null)
            context.Footprint.Record(FootprintKind.Other, moduleId, servicingDisclosure);

        // docs/ANALYSIS-WINDOWS-NOISE.md §2 — disclosed EVERY run, counts included even when zero
        // (CLAUDE.md §2a: a rule that removes nothing must still be visible as having run).
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: database side files were excluded as system activity ({sidecarDropped:N0}). Database side-file rule suppressed {sidecarDropped:N0} record(s) whose file name ends -wal/-shm/" +
            "-journal (SQLite's own write-staging-file naming — the write, not the document). " +
            $"VS Code extension rule suppressed {vsCodeDropped:N0} record(s) under a \\.vscode\\extensions\\ path (the " +
            "VS Code marketplace's own <publisher>.<id>-<semver> install directory convention; VS Code " +
            "installs extensions under the user profile, not AppData, so the installed-application-asset " +
            $"rule above never reaches it). Vendor folder rule suppressed {vendorRootDropped:N0} record(s) whose " +
            "path's first component is Program Files, Program Files (x86) or ProgramData — Windows' own " +
            "reserved vendor-payload roots. All three describe what the object is or where the OS itself " +
            "puts it, never a name denylist" +
            (filterServicing
                ? "."
                : " — skipped this run: --keep-servicing-artifacts is set, so all three counts above are 0 " +
                  "by opt-out, not since nothing matched.") +
            " Re-run with --keep-servicing-artifacts to report them.");

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: {ffLocalStamped:N0} Firefox local-profile entries were excluded as system activity. Firefox Local profile rule classified {ffLocalStamped:N0} record(s) under a Firefox local profile " +
            "directory (AppData\\Local\\Mozilla\\Firefox\\Profiles\\<dir>, resolved per real user from " +
            "that user's own Roaming profiles.ini — a user with no profiles.ini contributes nothing, so " +
            "nothing is dropped for them). Classify-then-drop, not a hard exclude: AppData is " +
            "user-writable, so a Medium+ scored hit inside it still survives. The Roaming twin — the " +
            "user's actual browser data — is never touched by this rule." +
            (filterServicing ? "" : " skipped this run: --keep-servicing-artifacts is set."));

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: {browserIntStamped:N0} browser-internal entries were excluded as system activity. Browser internal folder rule classified {browserIntStamped:N0} record(s) under a browser-internal plumbing " +
            "subdirectory (safebrowsing, datareporting, crashpad, shader cache and similar) of a resolved " +
            "Firefox ROAMING profile root. Classify-then-drop, not a hard exclude. A loose file directly at " +
            "the profile root (tabnotes.sqlite, logins.db, credentialstate.sqlite, places.sqlite …) is never " +
            "touched by this rule." +
            (filterServicing ? "" : " skipped this run: --keep-servicing-artifacts is set."));

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: {installRootStamped:N0} program-install folder entries were excluded as system activity. Install folder rule classified {installRootStamped:N0} record(s) under an InstallLocation " +
            "Windows' own Uninstall registry keys record (HKLM + WOW6432Node + every readable user's HKCU). " +
            "Classify-then-drop, not a hard exclude. Guarded: a location that is a volume root, a bare " +
            "profile root, AppData/Roaming/Local/LocalLow themselves, or equals/is an ancestor of a user-" +
            "content root (Desktop/Documents/Downloads/Pictures/Videos/Music/OneDrive) is rejected before it " +
            "can ever become a marker — an installer cannot claim one of those." +
            (filterServicing ? "" : " skipped this run: --keep-servicing-artifacts is set."));

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: {bulkCreateAbsorbed:N0} bulk file-creation rows were combined into {bulkCreateGroups:N0} summary rows. Bulk file creation rule collapsed {bulkCreateAbsorbed:N0} row(s) — {BulkCreateMinFiles}+ files " +
            $"created in one non-user-root folder with consecutive si_created_utc gaps of " +
            $"{BulkCreateWindowSeconds}s or less — into {bulkCreateGroups:N0} summary row(s): an extraction, " +
            "install or build, not that many separate acts. Never applied under a user-content root " +
            "(Desktop/Documents/Downloads/Pictures/Videos/Music/OneDrive) — there, each file's own MACB " +
            "timestamps are the evidence (a photo's original timestamps, a build tree's own order), so every " +
            "row in those trees stays one-per-file regardless of how many land in one window. Nothing is " +
            "discarded: each summary row carries the folder, the count, the time span, the record_number " +
            "range and every file name.");

        // §7.2: the roots walked are listed verbatim, always — a summarised scope is indistinguishable
        // from a hidden denylist.
        context.Footprint.Record(FootprintKind.Other, moduleId, scope.Describe(Sub, facts.Count));

        if (facts.Count >= FactCap)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: the timeline was cut off at {FactCap:N0} entries. It hit the {FactCap:N0}-record cap, so the timeline was truncated. This volume carries " +
                $"{mft.FileRecords.Count:N0} allocated FILE records in total.");
        if (unresolvedPaths > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: {unresolvedPaths:N0} of {facts.Count:N0} entries have no full file path. They carry no resolved path — their " +
                "parent chain does not reach the volume root (an unallocated or unreachable parent " +
                "directory, or a chain longer/more cyclic than the walk's bound). Those entries still " +
                "report file_name and parent_record_number; they are not omitted, only unlocated.");
        if (skipped > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: {skipped:N0} file table records could not be used. The FILE record(s) could not be converted to a timeline entry (a malformed/" +
                "hostile $FILE_NAME or $STANDARD_INFORMATION attribute) and were skipped — every other " +
                "record's entry is unaffected.");

        context.Progress.ReportItems(facts.Count);
        return facts;
    }

    /// <summary>One allocated FILE record → one Fact carrying BOTH timestamp sets side by side.
    /// Null if the record has no resolvable $FILE_NAME (nothing timeline-worthy to emit).
    /// Deliberately does NOT resolve a full path (that walks the parent chain per-record — the
    /// exact cyclic-parent-chain hostile-$MFT shape <see cref="WindowsRawVolumeReader"/>'s own path
    /// index already flags as a risk) — the raw parent record/sequence number is emitted instead,
    /// joinable against this same walk's other facts by an analyzer/report step if needed.</summary>
    /// <summary>internal (not private) so the pairing logic — the actual point of this collector —
    /// is unit-testable against a synthetic FILE record without a live Windows host.</summary>
    /// <summary>The record's $FILE_NAME, or null when it has none — the same attribute
    /// <see cref="ToFact"/> keys on, so the suppression check and the emitted fact never disagree
    /// about which name a record has.</summary>
    private static string? FileNameOf(FileRecord record)
    {
        try { return record.GetFileNameAttributeFromFileRecord()?.FileInfo?.FileName; }
        catch { return null; } // a hostile $FILE_NAME must not kill the walk (§4.3, same posture as ToFact's caller)
    }

    /// <param name="resolveParentPath">Parent entry number → that directory's full path, or null when
    /// the chain does not reach the volume root. Null resolver (tests, and any caller that has no entry
    /// map) simply leaves <c>path</c> null — the fact is still emitted, just unlocated.</param>
    internal static Fact? ToFact(string moduleId, FileRecord record, Func<uint, string?>? resolveParentPath = null)
    {
        var fn = record.GetFileNameAttributeFromFileRecord();
        if (fn?.FileInfo is null)
            return null;

        var info = fn.FileInfo;
        var si = record.Attributes.OfType<StandardInfo>().FirstOrDefault();

        string? path = null;
        if (resolveParentPath is not null && info.ParentMftRecord is { } parentRef
            && resolveParentPath(parentRef.MftEntryNumber) is { } parentPath && !string.IsNullOrEmpty(info.FileName))
            path = parentPath.Length == 0 ? info.FileName : parentPath + "\\" + info.FileName;

        return new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                // Kept as the join key against $UsnJrnl's mft_entry_number, which carries no path of its
                // own when its parent chain does not resolve. The parent's sequence stays gone; this
                // record's own sequence is back as mft_sequence_number (P2 B2c, audit Vuln 1a).
                ["record_number"] = record.EntryNumber.ToString(),
                // Slot-reuse counter: with record_number it tells a reused MFT slot from the original file (consumed by the analyzer later).
                ["mft_sequence_number"] = record.SequenceNumber.ToString(),
                ["file_name"] = info.FileName,
                // The whole point of the parent-chain walk: an examiner can locate the file, and every
                // path-keyed noise/keyword/PII rule can finally match against these facts. It also makes
                // parent_record_number redundant — the resolved path names the parent in plain text.
                ["path"] = path,
                ["is_directory"] = record.IsDirectory() ? "true" : "false",
                // $DATA, not $FILE_NAME. $FN's LogicalSize/PhysicalSize are written at create and rename
                // and NEVER updated as a file grows, so reporting them said "0 bytes" for 75% of the real
                // non-directory files on the measured Windows 11 host — an investigator reading a size of
                // zero for a document that is not empty is being actively misled, which is worse than
                // having no size column at all. GetFileSize() reads the $DATA attribute, the same source
                // MFTECmd uses and the same one MftDeletedCollector already hand-parses for size_bytes.
                ["file_size_bytes"] = SizeOrNull(record),
                // $STANDARD_INFORMATION MACB — what File Explorer/most tools display, and the field a
                // naive SetFileTime-based timestomp overwrites.
                ["si_created_utc"] = IsoOrNull(si?.CreatedOn),
                ["si_modified_utc"] = IsoOrNull(si?.ContentModifiedOn),
                ["si_mft_changed_utc"] = IsoOrNull(si?.RecordModifiedOn),
                ["si_accessed_utc"] = IsoOrNull(si?.LastAccessedOn),
                // $FILE_NAME MACB — set at create/rename time. A disagreement with $SI above is a
                // documented timestomp-detection signal; deciding what it MEANS is analyzer territory,
                // not this collector's (§6.1) — both sets are emitted as plain facts, nothing more.
                ["fn_created_utc"] = IsoOrNull(info.CreatedOn),
                ["fn_modified_utc"] = IsoOrNull(info.ContentModifiedOn),
                ["fn_mft_changed_utc"] = IsoOrNull(info.RecordModifiedOn),
                ["fn_accessed_utc"] = IsoOrNull(info.LastAccessedOn),
            });
    }

    /// <summary>Files created in one non-user-root folder inside the window before it reads as an
    /// extraction/install/build sweep rather than a person saving files one at a time. Same shape and
    /// threshold as <see cref="UsnJrnlCollector.BurstMinFiles"/>/<c>BurstWindowSeconds</c>.</summary>
    internal const int BulkCreateMinFiles = 20;
    internal const int BulkCreateWindowSeconds = 5;

    /// <summary>W-BULKCREATE (CLAUDE.md §2c): ≥<see cref="BulkCreateMinFiles"/> FILES (never
    /// directories) created in one parent folder with consecutive <c>si_created_utc</c> gaps of
    /// <see cref="BulkCreateWindowSeconds"/>s or less collapse to one summary row. Reuses
    /// <see cref="GapRunGrouper"/> — the same gap-run rule <see cref="UsnJrnlCollector.CollapseBursts"/>
    /// uses — rather than a second aggregation helper.
    ///
    /// Deliberately excludes: directories, unresolved paths, missing/unparseable si_created_utc, any
    /// fact already stamped noise by W-FFLOCAL/W-BROWSERINT/W-INSTALLROOT above (bound for removal
    /// anyway — aggregating it would anchor or pad out a summary row with a fact that will not exist
    /// in the output), and — the operator's explicit call — anything under a user-content root
    /// (<see cref="UserContentRoots"/>), where each file's own MACB times are the evidence.</summary>
    internal static (List<Fact> Facts, int Groups, int Absorbed) CollapseBulkCreates(string moduleId, List<Fact> facts)
    {
        var byDir = new Dictionary<string, List<Fact>>();
        foreach (var fact in facts)
        {
            var path = fact.Fields.GetValueOrDefault("path");
            if (fact.Fields.GetValueOrDefault("is_directory") != "false" || path is null)
                continue;
            if (fact.Fields.ContainsKey(NoiseClassifier.NoiseClassField))
                continue;
            if (UserContentRoots.IsUnder(path))
                continue;
            if (CreatedSeconds(fact) is null)
                continue;
            var cut = path.LastIndexOf('\\');
            if (cut <= 0)
                continue; // volume-root file -- nothing to group by
            var dir = path[..cut];
            if (!byDir.TryGetValue(dir, out var members))
                byDir[dir] = members = new List<Fact>();
            members.Add(fact);
        }

        // Absorbed membership is tracked by REFERENCE (not record value-equality — two files created
        // in the same second with an otherwise-empty size/attribute set could genuinely compare equal
        // by value), so a plain reference-equality set is used rather than relying on Fact's
        // synthesized record Equals.
        var absorbed = new HashSet<Fact>(ReferenceEqualityComparer.Instance);
        var groups = new List<(string Dir, List<Fact> Members)>();
        foreach (var (dir, members) in byDir)
        {
            var runs = GapRunGrouper.SplitIntoRuns(members, f => CreatedSeconds(f)!.Value, BulkCreateWindowSeconds);
            foreach (var run in runs)
            {
                if (run.Count < BulkCreateMinFiles)
                    continue;
                groups.Add((dir, run));
                foreach (var f in run) absorbed.Add(f);
            }
        }
        if (groups.Count == 0)
            return (facts, 0, 0);

        // Kept rows stay in walk order; summary rows are appended in first-appearance order — row
        // order in facts.json is not the presentation order (the report sorts by its own primary
        // timestamp column), matching every other aggregation in this suite.
        var result = new List<Fact>(facts.Count);
        foreach (var fact in facts)
            if (!absorbed.Contains(fact))
                result.Add(fact);
        foreach (var (dir, members) in groups)
            result.Add(BulkCreateToFact(moduleId, dir, members));

        return (result, groups.Count, absorbed.Count);
    }

    private static long? CreatedSeconds(Fact fact)
    {
        var iso = fact.Fields.GetValueOrDefault("si_created_utc");
        if (iso is null)
            return null;
        return DateTimeOffset.TryParse(iso, null,
            System.Globalization.DateTimeStyles.RoundtripKind, out var dt)
            ? dt.ToUnixTimeSeconds()
            : null;
    }

    private static Fact BulkCreateToFact(string moduleId, string directory, IReadOnlyList<Fact> members)
    {
        var names = members.Select(f => f.Fields.GetValueOrDefault("file_name") ?? "").ToList();
        var recordNumbers = members
            .Select(f => long.TryParse(f.Fields.GetValueOrDefault("record_number"), out var n) ? n : (long?)null)
            .Where(n => n is not null).Select(n => n!.Value).ToList();
        var created = members.Select(CreatedSeconds).Where(s => s is not null).Select(s => s!.Value).ToList();

        return new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["file_name"] = $"{members.Count:N0} file(s) created in this folder",
                ["path"] = directory,
                ["is_directory"] = "false",
                ["bulk_create_count"] = members.Count.ToString(),
                ["first_created_utc"] = created.Count > 0 ? DateTimeOffset.FromUnixTimeSeconds(created.Min()).UtcDateTime.ToString("O") : null,
                ["last_created_utc"] = created.Count > 0 ? DateTimeOffset.FromUnixTimeSeconds(created.Max()).UtcDateTime.ToString("O") : null,
                ["record_number_range"] = recordNumbers.Count > 0 ? $"{recordNumbers.Min()}-{recordNumbers.Max()}" : null,
                // 100% of the evidentiary record survives the merge (CLAUDE.md §2c) — every file this
                // row stands for is named here (distinct by construction on NTFS).
                ["file_names"] = string.Join("; ", names),
                ["bulk_create_summary"] =
                    $"{members.Count:N0} files created in this one folder, each within {BulkCreateWindowSeconds} " +
                    "seconds of the next — the shape of an extraction, an install or a build, not a person " +
                    "saving files one at a time. Collapsed to one row; every file name, the time span and the " +
                    "record_number range to re-locate each record are all on this row.",
            });
    }

    private static string? IsoOrNull(DateTimeOffset? dt) => dt?.UtcDateTime.ToString("O");

    /// <summary>The record's $DATA size, or null when it has no $DATA attribute (a directory, or a
    /// record whose attributes are malformed). Null rather than "0": no size is an honest absence, a
    /// zero is a claim about the file.</summary>
    private static string? SizeOrNull(FileRecord record)
    {
        try
        {
            var size = record.GetFileSize();
            return record.IsDirectory() ? null : size.ToString();
        }
        catch { return null; } // a hostile $DATA must not kill the record (§4.3, same posture as FileNameOf)
    }
}
