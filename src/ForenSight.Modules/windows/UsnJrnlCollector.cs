using System.Buffers.Binary;
using System.Linq;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Windows;

/// <summary>
/// <c>$UsnJrnl</c> (NTFS change journal) sub-collector for Gateway #15 phase-1c (docs/gateways/
/// filesystem-system-artifacts.md §1.1/§6.5): reads <c>$Extend\$UsnJrnl</c>'s named <c>:$J</c>
/// alternate data stream and decodes every <c>USN_RECORD_V2</c>/<c>V3</c> entry — file create/
/// delete/rename/close-with-data-change events, including for files that no longer exist.
///
/// Hand-rolled per §6.5 (no external library needed — Microsoft's own fixed-layout
/// <c>USN_RECORD_V2</c>/<c>V3</c> structs, MSDN/ntifs.h documented, versioned and bounded). Applies
/// the same fail-closed, bounds-checked discipline as <c>ShimcacheParser</c>: an unrecognized
/// <c>MajorVersion</c> is rejected outright (never guessed at), a declared <c>RecordLength</c> is
/// never trusted past the buffer, and a single corrupt/hostile record is isolated — skipped without
/// discarding records already parsed before it (§4.3, doubly important on a full-journal walk).
///
/// Access pattern mirrors every other artifact in this suite: raw route first
/// (<see cref="WindowsRawVolumeReader.OpenNamedStream"/>), disclosed standard-file-API fallback
/// second. <c>$UsnJrnl:$J</c> is ALWAYS split across $ATTRIBUTE_LIST extension records and commonly
/// SPARSE as the journal wraps — the raw route now follows the list and zero-fills sparse holes
/// (see <see cref="WindowsRawVolumeReader.OpenNamedStream"/>), so the fallback here is a genuine
/// downgrade like every other artifact's: it may touch the file's atime and cannot bypass a lock.
/// </summary>
internal static class UsnJrnlCollector
{
    private const string Sub = "NTFS $UsnJrnl";

    // Fixed USN_RECORD header sizes (Microsoft-documented, ntifs.h). V2's two file-reference fields
    // are 8-byte DWORDLONGs; V3's are 16-byte FILE_ID_128s (ReFS support) — everything after them
    // shifts by 16 bytes accordingly. V1/V4 exist on paper but no shipping NTFS/ReFS driver emits
    // them — rejecting an unrecognized MajorVersion (FAIL CLOSED) rather than guessing a layout is
    // the exact discipline ShimcacheParser already applies to an unrecognized signature.
    private const int V2HeaderSize = 60; // through FileNameOffset, before the variable-length name
    private const int V3HeaderSize = 76;

    // Lab-tier caps: generous over any typical $UsnJrnl MaximumSize configuration (classic default
    // 32MB; many real deployments configure far larger), but still bounded — a live, still-growing
    // journal has no natural upper size this collector can trust.
    private const long MaxJournalBytes = 1024L * 1024 * 1024; // 1 GB
    private const int MaxRecords = 1_000_000;

    [Flags]
    internal enum UsnReason : uint
    {
        DataOverwrite = 0x00000001,
        DataExtend = 0x00000002,
        DataTruncation = 0x00000004,
        NamedDataOverwrite = 0x00000010,
        NamedDataExtend = 0x00000020,
        NamedDataTruncation = 0x00000040,
        FileCreate = 0x00000100,
        FileDelete = 0x00000200,
        EaChange = 0x00000400,
        SecurityChange = 0x00000800,
        RenameOldName = 0x00001000,
        RenameNewName = 0x00002000,
        IndexableChange = 0x00004000,
        BasicInfoChange = 0x00008000,
        HardLinkChange = 0x00010000,
        CompressionChange = 0x00020000,
        EncryptionChange = 0x00040000,
        ObjectIdChange = 0x00080000,
        ReparsePointChange = 0x00100000,
        StreamChange = 0x00200000,
        TransactedChange = 0x00400000,
        IntegrityChange = 0x00800000,
        DesiredStorageClassChange = 0x01000000,
        Close = 0x80000000,
    }

    /// <summary>One decoded USN_RECORD_V2/V3. Pure data holder, no I/O.</summary>
    internal sealed record UsnEntry(
        int MajorVersion, ulong FileReferenceNumber, ulong ParentFileReferenceNumber,
        long Usn, long TimestampFileTime, uint Reason, uint SourceInfo, uint FileAttributes, string FileName);

    public static IReadOnlyList<Fact> Collect(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Windows)
            return Array.Empty<Fact>();

        if (raw is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: skipped — the raw-volume reader is unavailable this run (see its own disclosed " +
                "reason above, e.g. not elevated). Without it there is no route to attempt the standard-API " +
                "fallback either (both need the same elevated, resolvable target volume).");
            return Array.Empty<Fact>();
        }

        var drive = RawVolume.DriveLetter(context.TargetPath);
        if (drive is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: could not derive a drive letter from target '{context.TargetPath}' — skipped.");
            return Array.Empty<Fact>();
        }
        var usnJrnlPath = $@"{drive}:\$Extend\$UsnJrnl";

        var handle = raw.OpenNamedStream(moduleId, context, usnJrnlPath, "$J");
        var viaRaw = handle is not null;
        Stream stream;
        long firstNonSparseOffset = -1; // unknown: only the raw route has run-list visibility
        if (handle is { } h)
        {
            stream = h.Stream;
            firstNonSparseOffset = h.FirstNonSparseOffset;
        }
        else
        {
            // Disclosed standard-API fallback (§6.2) — a genuine downgrade for this artifact (see the
            // class doc): it may touch this file's atime and cannot bypass an OS lock.
            try
            {
                stream = new FileStream(usnJrnlPath + ":$J", FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: both the raw route and the standard-API fallback failed to open " +
                    $"'{usnJrnlPath}:$J' (standard API: {ex.GetType().Name}: {ex.Message}) — the change " +
                    "journal may be disabled on this volume, or it is genuinely unreadable this run. Skipped.");
                return Array.Empty<Fact>();
            }
        }

        var facts = new List<Fact>();
        try
        {
            context.Footprint.Record(viaRaw ? FootprintKind.Elevation : FootprintKind.Other, moduleId,
                $"{Sub}: reading '{usnJrnlPath}:$J' via the " +
                (viaRaw
                    ? "RAW volume route (no atime touch, bypasses the OS file lock)"
                    : "standard file API (disclosed fallback — may touch this file's atime unless " +
                      "NtfsDisableLastAccessUpdate is set)") +
                $". Bounded to the LAST {MaxJournalBytes / (1024 * 1024):N0}MB of journal data / " +
                $"{MaxRecords:N0} records (whichever is hit first) — a Lab-tier full-parse cap, not a " +
                "triage-scope one. A USN record's byte offset in the stream IS its USN, so the journal " +
                "grows at the end and the deallocated front (as it wraps) is the oldest data; the tail " +
                "is read, not the head.");

            var (buffer, startOffset, totalLength) = ReadCapped(stream, MaxJournalBytes, firstNonSparseOffset, ct);
            if (startOffset > 0)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: '{usnJrnlPath}:$J' is {totalLength:N0} bytes; read the last {buffer.Length:N0} " +
                    $"bytes starting at offset {startOffset:N0}. Everything BEFORE that offset — the " +
                    "journal's OLDEST entries — was not read, so the timeline is truncated at its START, " +
                    "not its end." +
                    (viaRaw && firstNonSparseOffset > 0 && startOffset <= firstNonSparseOffset
                        ? $" The raw route located the journal's leading sparse hole and skipped straight " +
                          $"past it at byte {firstNonSparseOffset:N0} (known zeros, no record data lost by " +
                          "skipping them) rather than allocate a buffer for it."
                        : string.Empty));

            var entries = WalkBuffer(buffer, MaxRecords, out var skipped, out var unsupportedVersion);

            // 54.2% of this journal was Windows component-store churn on the measured 2026-09-01
            // sweep (.cat/.mum/.manifest). Suppressed by vendor-artifact identity, disclosed below,
            // opted out with --keep-servicing-artifacts. See ServicingArtifactFilter.
            var tally = new ServicingArtifactFilter.Tally(context.ScratchNamesCreated);
            var filterServicing = !context.KeepServicingArtifactsOptIn;
            // A USN record names its parent by MFT entry number and carries no path of its own, so the
            // Gateway #24 §7 scope — and every path-keyed noise/keyword rule — needs the parent chain
            // resolved. The entry index comes from the SAME $MFT parse the raw route already did for
            // this volume, so this costs no second full-table parse.
            var byEntry = raw.EntryIndex(moduleId, context);
            var freeDirectories = raw.FreeDirectoryIndex(moduleId, context);
            var directoryPaths = new Dictionary<long, string?>();
            var parentStats = new WindowsRawVolumeReader.ParentResolutionStats();
            var scope = NtfsCollectionScope.For(context, drive + ":\\");
            // W-FFLOCAL: resolved ONCE per scan — see FirefoxLocalProfileScope's own remarks.
            var firefoxLocalMarkers = filterServicing
                ? FirefoxLocalProfileScope.Resolve(moduleId, context, drive + ":\\")
                : Array.Empty<string>();
            var ffLocalStamped = 0;
            // W-BROWSERINT: same "resolve once" posture, against the ROAMING profile root.
            var browserIntMarkers = filterServicing
                ? FirefoxBrowserInternalsScope.Resolve(moduleId, context, drive + ":\\")
                : Array.Empty<string>();
            var browserIntStamped = 0;
            Fact StampFirefox(Fact f)
            {
                f = FirefoxLocalProfileScope.TryStamp(f, firefoxLocalMarkers, ref ffLocalStamped);
                return FirefoxBrowserInternalsScope.TryStamp(f, browserIntMarkers, ref browserIntStamped);
            }
            if (byEntry is null)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: the $MFT of this volume did not parse, so no journal record could be resolved to a " +
                    "path. Every record is therefore reported UNLOCATED and none was excluded by collection " +
                    "scope — the walk is wider than the declared scope, not narrower, so nothing is missing.");

            // docs/ANALYSIS-WINDOWS-NOISE.md §2: three more MEASURED rules on top of everything above.
            // W-SIDECAR is name-only, checked here alongside the existing name rules. W-PATHLESS-ATTR
            // and W-NCI are decided on the CONSOLIDATED operation (its resolved path and its union
            // reason mask / latest file attributes), so they run after Consolidate below. Same opt-out,
            // counted even when zero.
            var sidecarDropped = 0;
            var kept = new List<(UsnEntry Entry, string? Path)>(entries.Count);
            foreach (var e in entries)
            {
                if (tally.ShouldSuppress(e.FileName, filterServicing))
                    continue;
                if (filterServicing && MetadataNoiseRules.IsSidecarFile(e.FileName))
                {
                    sidecarDropped++;
                    continue;
                }
                var path = ResolvePath(e, byEntry, freeDirectories, directoryPaths, parentStats);
                if (!scope.Contains(path))
                    continue;
                // Second half of the name/extension rules — needs the resolved path (see the tally).
                if (tally.ShouldSuppressAsset(e.FileName, path, filterServicing))
                    continue;
                kept.Add((e, path));
            }

            var operations = Consolidate(kept);
            var decisions = new DecisionTally();
            var (filteredOperations, pathlessAttrDropped, nciDropped) =
                FilterOperations(operations, filterServicing, decisions);
            var (singles, bursts) = CollapseBursts(filteredOperations);
            // W-REWRITE, after CollapseBursts: the folder-churn burst above is MANY objects in one
            // place at once; this is the SAME object repeating the SAME operation, so it runs on
            // what folder-churn collapse left as singles.
            var (rewriteSingles, rewriteGroups) = CollapseRewrites(singles);
            foreach (var op in rewriteSingles)
                facts.Add(StampFirefox(ToFact(moduleId, op)));
            foreach (var group in rewriteGroups)
                facts.Add(StampFirefox(RewriteToFact(moduleId, group)));
            foreach (var burst in bursts)
                facts.Add(StampFirefox(BurstToFact(moduleId, burst)));

            if (bursts.Count > 0)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: {bursts.Sum(b => b.Members.Count):N0} file operation(s) on " +
                    $"{bursts.Sum(b => b.Members.Select(m => m.FileReferenceNumber).Distinct().Count()):N0} " +
                    $"distinct file(s) were folder-churn bursts and are reported as {bursts.Count:N0} summary " +
                    $"row(s) — {BurstMinFiles}+ operations inside a single folder, each within " +
                    $"{BurstWindowSeconds} seconds of the next, which is an installer or a background service " +
                    "sweeping, not a person working. Nothing is discarded: each summary row names every file it " +
                    "stands for in file_names (each with its own operation count), carries the union of the " +
                    "change types, the summed record_count and the USN range to re-read the raw records. " +
                    "DELETIONS AND RENAMES ARE NEVER COLLAPSED — a mass deletion is exactly the act (rm -rf, an " +
                    "emptied folder, anti-forensic wiping) this module exists to show, so those rows always " +
                    "stand alone however many land in one run. An operation whose parent directory could not be " +
                    "NAMED is still grouped, by its MFT parent reference — one specific folder, reported with " +
                    "parent_record_number and path_status instead of a path. The unlocated rows are never lumped " +
                    "together as one burst; each parent reference is its own group.");

            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: W-REWRITE collapsed {rewriteGroups.Sum(g => g.Occurrences.Count):N0} row(s) sharing " +
                $"the SAME path and the SAME change type into {rewriteGroups.Count:N0} summary row(s) — an " +
                "atomic-replace or telemetry loop rewriting one file 20+ times inside the journal window " +
                "(Firefox Glean's create/rename/delete cycle on data.safe.bin was the measured case), not a " +
                "person acting repeatedly. Removes nothing: each row carries occurrences, first/last change " +
                "time, the summed record_count and the full USN range to re-read every raw record.");

            if (kept.Count > operations.Count)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: {kept.Count:N0} journal record(s) describe {operations.Count:N0} file operation(s), " +
                    "and are reported as one row each rather than one row per record. NTFS writes a record every " +
                    "time the reason mask CHANGES during a single operation, so saving one file emits FileCreate, " +
                    "then DataExtend|FileCreate, then DataExtend|FileCreate|Close — three records, one act. The " +
                    "rows are grouped by file reference and closed by the journal's own USN_REASON_CLOSE marker, " +
                    "which is the boundary Windows itself sets. Nothing is discarded: change_types is the union of " +
                    "every reason in the group, first/last_change_utc bound it in time, record_count states how " +
                    "many records it merged, and first/last_usn give the exact journal offsets to re-read the raw " +
                    "records from. Intermediate masks are strict subsets of the union, so no reason is lost.");

            var servicingDisclosure = tally.Describe(Sub, facts.Count);
            if (servicingDisclosure is not null)
                context.Footprint.Record(FootprintKind.Other, moduleId, servicingDisclosure);

            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: W-FFLOCAL stamped {ffLocalStamped:N0} row(s) under a Firefox LOCAL profile " +
                "directory (AppData\\Local\\Mozilla\\Firefox\\Profiles\\<dir>, resolved per real user from " +
                "that user's own Roaming profiles.ini). Classify-then-drop, not a hard exclude — AppData " +
                "is suspect-writable, so a Medium+ scored hit inside it still survives. The Roaming twin " +
                "— the user's actual browser data — is never touched by this rule." +
                (filterServicing ? "" : " SKIPPED this run: --keep-servicing-artifacts is set."));

            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: W-BROWSERINT stamped {browserIntStamped:N0} row(s) under a browser-internal plumbing " +
                "subdirectory (safebrowsing, datareporting, crashpad, shader cache and similar) of a resolved " +
                "Firefox ROAMING profile root. Classify-then-drop, not a hard exclude. A loose file directly " +
                "at the profile root (tabnotes.sqlite, logins.db, credentialstate.sqlite, places.sqlite …) is " +
                "never touched by this rule." +
                (filterServicing ? "" : " SKIPPED this run: --keep-servicing-artifacts is set."));

            // docs/ANALYSIS-WINDOWS-NOISE.md §2 — disclosed EVERY run, counts included even when zero
            // (CLAUDE.md §2a). W-PATHLESS-ATTR's wording spells out the constraint in §3 of that doc:
            // a pathless row that records a create/delete/rename/overwrite/truncate/security/stream/
            // encryption op is NEVER dropped by this rule — the $UsnJrnl is the only place such an
            // event survives after its MFT record was reused, which is the artifact's highest-value
            // contribution on an anti-forensics case.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: W-SIDECAR suppressed {sidecarDropped:N0} record(s) whose file name ends -wal/-shm/" +
                "-journal (SQLite's own write-staging-file naming — the write, not the document). " +
                $"W-PATHLESS-ATTR suppressed {pathlessAttrDropped:N0} operation(s) that had NO resolved " +
                "path AND whose change_types recorded none of FileDelete/FileCreate/RenameOldName/" +
                "RenameNewName/DataOverwrite/DataExtend/DataTruncation/SecurityChange/StreamChange/" +
                "EncryptionChange — pure attribute, hard-link, EA or index churn on a record whose file is " +
                "already gone. A pathless operation that DOES record one of those ops is NEVER dropped by " +
                "THIS rule, on any run: it is this artifact's only surviving trace of a deletion/rename/" +
                "overwrite after the MFT record describing it was reused, which is the highest-value thing " +
                "this walk contributes on an anti-forensics case. The two rules added below hold to the " +
                "same line: neither removes an operation whose reason mask records a deletion or a rename, " +
                "wherever it sits and whatever it is called. " +
                $"W-NCI suppressed {nciDropped:N0} operation(s) carrying FILE_ATTRIBUTE_NOT_CONTENT_INDEXED " +
                "in their own $STANDARD_INFORMATION — an OBJECT property, inherited from the folder's " +
                "\"don't index\" setting, not a name denylist. " +
                $"W-VENDORROOT suppressed {decisions.VendorRootDropped:N0} operation(s) whose resolved " +
                "path's first component is Program Files, Program Files (x86) or ProgramData — Windows' own " +
                "reserved vendor-payload roots, a statement about where the OS itself puts vendor payload " +
                "and not a name denylist. The same rule has always governed the File Activity Timeline, " +
                "which reports nothing under those roots at all; extending it to this artifact makes the " +
                "two consistent. MEASURED on the real-host sweep it was built against: of the 1,228 rows it " +
                "reached, 1,186 were Edge, EdgeCore, EdgeWebView, EdgeUpdate and Copilot self-update churn, " +
                "0 resolved under any user-content folder, and 243 recorded a deletion or a rename and were " +
                "therefore SPARED — 985 dropped. " +
                $"W-APPXPKG suppressed {decisions.AppxPkgDropped:N0} operation(s) whose file name is one of " +
                "the six members Microsoft's Appx/MSIX package format reserves — AppxBlockMap.xml, " +
                "AppxManifest.xml, AppxSignature.p7x, AppxBundleManifest.xml, AppxMetadata, Package.appx. " +
                "ITS CEILING, STATED PLAINLY BECAUSE IT IS THE ONLY RULE ON THIS ARTIFACT THAT CARRIES ONE: " +
                "the file NAME is the sole basis, and a suspect controls file names, so a record " +
                "deliberately given one of those six names is removed on that alone. It exists because this " +
                "journal's records are overwhelmingly PATHLESS once the directory they named has itself " +
                "been deleted (87.0% on the sweep it was measured against), and a pathless record offers no " +
                "locational signal to reason from. It is confined to exactly that case: an operation whose " +
                "path DID resolve is never judged on its name here, so a file a person put in their own " +
                "Downloads folder is out of this rule's reach however it is named. The remaining " +
                "consequence is not hidden either: a pathless row cannot be rescued by the scored-finding " +
                "floor, which is keyed on path, so this removal has NO safety net. What " +
                "bounds it is the deletion/rename exemption above — MEASURED: of the 472 rows the name set " +
                "reached, 280 recorded a deletion or a rename and were SPARED, 192 dropped. So the act of " +
                "removing or renaming a file is preserved here even under a name this rule otherwise " +
                "matches; what is dropped is an update writing its own package members. Adopted 2026-09-21 " +
                "as an explicit operator decision, over a recorded objection to filtering this artifact on " +
                "name at all. " +
                $"W-USN-ACL suppressed {decisions.AclStampDropped:N0} operation(s) that are a security " +
                "descriptor being stamped and nothing else — SecurityChange with NO create, delete, rename, " +
                "data-write, stream or reparse bit alongside it, no resolved path, and no deletion or " +
                "rename of that same object anywhere else in the journal. All three clauses are required. " +
                "WHY EACH: with only SecurityChange set, nothing about the file is different afterwards but " +
                "its ACL; with no path, the directory that held it is gone, so it was staging rather than " +
                "something a person filed somewhere — a PATHED security change is NOT touched, because a " +
                "suspect taking ownership of a file to reach it is a real act and deserves to stay visible; " +
                "and the journal-wide delete/rename check stops this rule removing the early chapters of a " +
                "deletion story whose later rows are deliberately spared. MEASURED on the W11 sweep: 4,162 " +
                "pathless SecurityChange-only rows, of which 663 belong to an object deleted elsewhere and " +
                "were KEPT, leaving 3,499 — an installer applying permissions in bulk. The measurement that " +
                "SHAPED this rule is worth recording too: a wider version, dropping every addressable " +
                "pathless row, was rejected because 3,136 of the 3,137 non-SecurityChange rows it would " +
                "have taken belong to objects the journal records being deleted, and removing them would " +
                "keep 'this file was deleted' while discarding 'this file was created and written'" +
                (filterServicing
                    ? "."
                    : " — SKIPPED this run: --keep-servicing-artifacts is set, so all six counts above " +
                      "are 0 by opt-out, not because nothing matched.") +
                " Re-run with --keep-servicing-artifacts to report them.");

            // W-FINDING-8 part two — disclosed every run, counts included even when zero (CLAUDE.md §2a).
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: parent-directory resolution. A USN record names its parent by an NTFS file " +
                "reference — an entry number PLUS a 16-bit sequence number that NTFS bumps whenever it " +
                "reuses a freed record. Both halves are used here. " +
                $"{parentStats.ResolvedFromDeletedParent:N0} row(s) were given a path that ONLY a deleted " +
                "directory record could supply: the journal outlives the folders it names, so an " +
                "installer's staging directory that was created, written and then removed leaves records " +
                "whose parent no longer exists as a live directory. Those are read from the $MFT's freed " +
                $"records. {parentStats.RefusedSlotReused:N0} chain(s) were REFUSED because the record now " +
                "in that slot is a different object than the journal meant — each one is a path the " +
                "previous sequence-blind resolver would have produced CONFIDENTLY AND WRONGLY, placing a " +
                "file in a folder it was never in. Those rows are reported unlocated instead, which is the " +
                "honest answer: the parent is gone, not somewhere else. " +
                $"Of those refusals {parentStats.RefusedNextIncarnation:N0} were the very next incarnation " +
                "of the same slot (sequence + 1), which MIGHT be the same folder freshly unlinked or might " +
                "be an unrelated one — NTFS bumps the sequence on delete for some operations and on reuse " +
                "for others. They are counted here and never resolved on that basis, because a wrong guess " +
                "puts evidence in the wrong folder. A row left unlocated still carries its parent " +
                "reference, and folder-churn grouping uses it, so the folder identity survives without its " +
                "name.");

            // §7.2: the roots walked are listed verbatim, always.
            context.Footprint.Record(FootprintKind.Other, moduleId, scope.Describe(Sub, facts.Count));

            if (entries.Count > 0)
            {
                var minUsn = entries.Min(e => e.Usn);
                var maxUsn = entries.Max(e => e.Usn);
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: parsed {entries.Count:N0} records spanning USN {minUsn:N0} (0x{minUsn:x}) to " +
                    $"{maxUsn:N0} (0x{maxUsn:x}). Reconcile against 'fsutil usn queryjournal' First " +
                    "Usn/Next Usn on the live host to confirm the tail was read in full.");
            }

            if (unsupportedVersion > 0)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: {unsupportedVersion:N0} record(s) declared MajorVersion 1 or 4 and were not " +
                    "decoded — this parser reads V2/V3 only, by design (fail-closed rather than guess an " +
                    "unrecognized layout). This is NOT corruption: V4 means write-range tracking is " +
                    "enabled on this volume (its extra fields are simply not read); V1 is paper-only.");

            // W-FINDING-7 (2026-09-21). Reported in BYTES, because `skipped` counts 8-byte REALIGNMENT
            // STEPS, not records — and the old wording ("N corrupt/unrecognized record span(s)") read as
            // N lost records. On the W11 sweep that printed 147,759 against 223,136 parsed records, which
            // states a two-thirds data loss to anyone reading the exhibit. The true figure was 1.13 MiB
            // of 33.04 MiB, 3.4%: the same defect class as the noise-drop disclosure that promised a
            // Medium+ floor it did not apply. A number in an exhibit is read by someone deciding whether
            // to trust the artifact, so its UNIT has to be the one the sentence implies.
            if (skipped > 0)
            {
                long skippedBytes = (long)skipped * 8;
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: {skippedBytes:N0} byte(s) of the {buffer.Length:N0} read ({(double)skippedBytes / buffer.Length:P2}) " +
                    "did not parse as USN records and were stepped over. Counted as bytes deliberately: the walk " +
                    "realigns in 8-byte increments (the journal's own record alignment) across a bad region, so " +
                    $"this was {skipped:N0} realignment step(s), NOT {skipped:N0} lost records — do not read it as " +
                    "a record count. Expected causes are the wrap boundary and the partial record at the start of " +
                    "a cluster-aligned raw read, neither of which is corruption of live data. Every record " +
                    "successfully parsed before and after each region is kept.");
            }
        }
        finally
        {
            stream.Dispose();
        }

        context.Progress.ReportItems(facts.Count);
        return facts;
    }

    /// <summary>Read up to <paramref name="capBytes"/> from the TAIL of <paramref name="stream"/> —
    /// in a USN journal a record's byte offset IS its USN, so the journal grows at the end and the
    /// deallocated front (as it wraps) holds the oldest, not the newest, data. Reads starting at
    /// <c>max(firstDataOffset, Length - capBytes)</c>: when the raw route knows exactly where the
    /// leading sparse hole ends (<paramref name="firstDataOffset"/> &gt;= 0, from its merged run
    /// list), that skips a multi-GB allocation for known zeros; the standard-API fallback has no
    /// run-list visibility (<paramref name="firstDataOffset"/> &lt; 0) and falls back to the plain
    /// cap-sized tail. TRUNCATES (not throws) if the readable span is larger than the cap — a
    /// partial-but-disclosed journal timeline is more forensically useful than an all-or-nothing
    /// refusal (mirrors <c>CarvingModule.ReadTarget</c>'s same truncate-and-disclose tradeoff).</summary>
    internal static (byte[] Buffer, long StartOffset, long TotalLength) ReadCapped(
        Stream stream, long capBytes, long firstDataOffset, CancellationToken ct)
    {
        long total;
        try { total = stream.Length; }
        catch (Exception ex) when (ex is IOException or NotSupportedException) { total = capBytes; }

        long tailStart = Math.Max(0, total - capBytes);
        long start = firstDataOffset >= 0 ? Math.Max(firstDataOffset, tailStart) : tailStart;
        start = Math.Min(start, total); // a hole that covers the whole (empty) stream still seeks in-bounds

        long toReadLong = total > 0 ? total - start : capBytes;
        int toRead = (int)Math.Clamp(toReadLong, 0, capBytes);
        stream.Seek(start, SeekOrigin.Begin);
        var buffer = new byte[toRead];
        int read = 0;
        while (read < toRead)
        {
            ct.ThrowIfCancellationRequested();
            int n = stream.Read(buffer, read, toRead - read);
            if (n == 0)
                break;
            read += n;
        }
        if (read < toRead)
            Array.Resize(ref buffer, read);
        return (buffer, start, total);
    }

    // ---- pure parsing engine (no I/O — the tested core) -------------------------------------------

    /// <summary>Walk a $UsnJrnl:$J buffer end-to-end, emitting every USN_RECORD_V2/V3 found.
    /// Fail-closed per-record: an unrecognized MajorVersion or a RecordLength that would read past
    /// the buffer is skipped, not thrown, so one corrupt/hostile record can never discard records
    /// already parsed before it. Always terminates — every branch strictly advances the cursor.</summary>
    internal static IReadOnlyList<UsnEntry> WalkBuffer(byte[] buffer, int maxRecords, out int skipped) =>
        WalkBuffer(buffer, maxRecords, out skipped, out _);

    /// <summary>Same walk, additionally reporting V1/V4 records separately from genuine corruption —
    /// a V4 record is a well-formed header this parser deliberately does not decode (see ParseRecord),
    /// not a damaged one, and the two deserve different footprint wording.</summary>
    internal static IReadOnlyList<UsnEntry> WalkBuffer(byte[] buffer, int maxRecords, out int skipped, out int unsupportedVersion)
    {
        var results = new List<UsnEntry>();
        skipped = 0;
        unsupportedVersion = 0;
        if (maxRecords > 0)
            Walk(buffer, true, 0, e => { results.Add(e); return results.Count < maxRecords; }, ref skipped, ref unsupportedVersion);
        return results;
    }

    /// <summary>The ONE span walker over a $J buffer, shared by <see cref="WalkBuffer"/> and the deleted-files
    /// journal lookup. Calls <paramref name="onEntry"/> per record (return false to stop) and returns the bytes
    /// consumed (never more than the span length); <paramref name="streamBase"/> is the stream offset of span[0], so
    /// re-alignment lands on the STREAM's 8-byte grid; when <paramref name="atEnd"/> is false a record straddling the span edge is left unconsumed.</summary>
    internal static int Walk(ReadOnlySpan<byte> span, bool atEnd, long streamBase, Func<UsnEntry, bool> onEntry, ref int skipped, ref int unsupportedVersion)
    {
        var pos = 0;
        while (pos + 4 <= span.Length)
        {
            var declared = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(pos, 4));
            if (declared == 0)
            {
                // Sparse hole: jump to the next non-zero byte, then re-align down — a record whose length has a zero low byte (0x100) starts one byte earlier.
                var next = span[pos..].IndexOfAnyExcept((byte)0);
                if (next < 0) return span.Length;
                var aligned = ((streamBase + pos + next) & ~7L) - streamBase;
                pos = aligned > pos ? (int)aligned : pos + 8;
                continue;
            }
            if (!atEnd && declared <= 64 * 1024 && pos + declared > span.Length) break; // straddles the edge
            var entry = ParseRecord(span, pos, out var recordLength, out var isUnsupportedVersion);
            if (entry is not null)
            {
                pos += recordLength;
                if (!onEntry(entry)) return pos;
            }
            else if (isUnsupportedVersion)
            {
                unsupportedVersion++;
                pos += recordLength;
            }
            else
            {
                skipped++; // corrupt bytes: step the journal's 8-byte alignment and keep scanning
                pos += 8;
            }
        }
        return Math.Min(pos, span.Length); // a corrupt-record step can overshoot the span
    }

    /// <summary>Parse ONE USN_RECORD (Microsoft-documented fixed layout) starting at
    /// <paramref name="buffer"/>[<paramref name="offset"/>]. Returns null (fail closed) if the
    /// record is not recognized or its declared bounds would read past the buffer — never throws.
    /// </summary>
    internal static UsnEntry? ParseRecord(ReadOnlySpan<byte> buffer, int offset, out int recordLength) =>
        ParseRecord(buffer, offset, out recordLength, out _);

    /// <summary>Same parse, additionally flagging a well-formed-but-undecoded V1/V4 header via
    /// <paramref name="unsupportedVersion"/> so the caller can skip it by its own declared length
    /// instead of treating it as corrupt data.</summary>
    internal static UsnEntry? ParseRecord(ReadOnlySpan<byte> buffer, int offset, out int recordLength, out bool unsupportedVersion)
    {
        recordLength = 0;
        unsupportedVersion = false;
        if (offset < 0 || offset + 4 > buffer.Length)
            return null;

        uint declaredLength = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(offset, 4));
        // Zero is the canonical "no record here" marker (end of written data / a sparse hole), not a
        // corrupt record — the caller's zero-run check handles that case before ever reaching here.
        if (declaredLength == 0)
            return null;

        // Bounds-check the DECLARED length against the buffer BEFORE trusting it for anything else
        // (§4.3: every byte here is attacker-controlled seized-device data). A real USN record never
        // approaches 64KB (FileName is capped at MAX_PATH-scale), so an absurd declared length is
        // rejected the same way a too-small or past-the-buffer one is.
        if (declaredLength < V2HeaderSize || declaredLength > 64 * 1024 || (declaredLength & 7) != 0 || offset + declaredLength > buffer.Length) // USN records are 8-byte aligned
            return null;

        int majorVersion = BinaryPrimitives.ReadUInt16LittleEndian(buffer.Slice(offset + 4, 2));
        int headerSize = majorVersion switch
        {
            2 => V2HeaderSize,
            3 => V3HeaderSize,
            _ => -1,
        };
        if (headerSize < 0)
        {
            // FAIL CLOSED — V4 needs write-range tracking fields this parser doesn't decode; V1 is
            // paper-only (no shipping driver emits it). Distinct from actual corruption: the length
            // prefix already passed the buffer-bounds check above, so it's safe to skip by.
            if (majorVersion is 1 or 4)
            {
                unsupportedVersion = true;
                recordLength = (int)declaredLength;
            }
            return null;
        }
        if (declaredLength < headerSize)
            return null;

        int refSize = majorVersion == 2 ? 8 : 16; // V2: DWORDLONG; V3: FILE_ID_128
        int fileRefOffset = 8;
        int parentRefOffset = fileRefOffset + refSize;
        int usnOffset = parentRefOffset + refSize;
        int timestampOffset = usnOffset + 8;
        int reasonOffset = timestampOffset + 8;
        int sourceInfoOffset = reasonOffset + 4;
        int securityIdOffset = sourceInfoOffset + 4;
        int fileAttrOffset = securityIdOffset + 4;
        int fileNameLenOffset = fileAttrOffset + 4;
        int fileNameOffOffset = fileNameLenOffset + 2;
        // fileNameOffOffset + 2 == headerSize <= declaredLength <= buffer.Length - offset (all
        // already checked above), so every fixed-field read up to here is transitively in-bounds.

        ulong fileRef = BinaryPrimitives.ReadUInt64LittleEndian(buffer.Slice(offset + fileRefOffset, 8));
        ulong parentRef = BinaryPrimitives.ReadUInt64LittleEndian(buffer.Slice(offset + parentRefOffset, 8));
        long usn = BinaryPrimitives.ReadInt64LittleEndian(buffer.Slice(offset + usnOffset, 8));
        long timestamp = BinaryPrimitives.ReadInt64LittleEndian(buffer.Slice(offset + timestampOffset, 8));
        uint reason = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(offset + reasonOffset, 4));
        uint sourceInfo = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(offset + sourceInfoOffset, 4));
        uint fileAttributes = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(offset + fileAttrOffset, 4));
        ushort fileNameLength = BinaryPrimitives.ReadUInt16LittleEndian(buffer.Slice(offset + fileNameLenOffset, 2));
        ushort fileNameFieldOffset = BinaryPrimitives.ReadUInt16LittleEndian(buffer.Slice(offset + fileNameOffOffset, 2));

        // FileNameOffset/Length are ATTACKER-CONTROLLED VALUES (not structural constants like
        // headerSize above) — both must resolve strictly inside this record's own declared bounds,
        // never trusted to reach into a neighboring record or past the buffer.
        string fileName = string.Empty;
        if (fileNameFieldOffset >= headerSize && (long)fileNameFieldOffset + fileNameLength <= declaredLength)
        {
            fileName = Encoding.Unicode.GetString(buffer.Slice(offset + fileNameFieldOffset, fileNameLength));
        }

        recordLength = (int)declaredLength;
        return new UsnEntry(majorVersion, fileRef, parentRef, usn, timestamp, reason, sourceInfo, fileAttributes, fileName);
    }

    // ---- Fact mapping ------------------------------------------------------------------------------

    /// <summary>A journal record's full path, or null when the parent entry is not a resolvable
    /// directory on this volume. Best-effort by nature: the journal outlives the records it names, so a
    /// parent entry can since have been deleted and its slot reused — which is why an unresolved path
    /// keeps the record rather than dropping it.</summary>
    /// <summary>W-FINDING-8 part two. The parent reference is a full NTFS file reference — 48-bit
    /// entry number in the low bits, 16-bit SEQUENCE in the high ones. This used to mask the sequence
    /// off and throw it away, which is what let a reused directory record name an old journal record
    /// into a folder it was never in. Both halves are now used: the sequence identifies WHICH
    /// incarnation of that slot the journal meant, and deleted directory records are searched too, so
    /// a folder that was created, written and then removed can still be named.</summary>
    private static string? ResolvePath(
        UsnEntry e, Dictionary<uint, MFT.FileRecord>? byEntry,
        Dictionary<uint, MFT.FileRecord>? freeDirectories,
        Dictionary<long, string?> memo,
        WindowsRawVolumeReader.ParentResolutionStats stats)
    {
        if (byEntry is null || string.IsNullOrEmpty(e.FileName))
            return null;
        var parent = e.ParentFileReferenceNumber & 0x0000_FFFF_FFFF_FFFF;
        if (parent > uint.MaxValue)
            return null;
        var sequence = (ushort)(e.ParentFileReferenceNumber >> 48);
        var dir = WindowsRawVolumeReader.ResolveDirectoryOfIncarnation(
            (uint)parent, sequence, byEntry, freeDirectories, memo, stats);
        return dir is null ? null : dir.Length == 0 ? e.FileName : dir + "\\" + e.FileName;
    }

    /// <summary>One file operation, merged from the run of journal records NTFS wrote for it.</summary>
    internal sealed record UsnOperation(
        long FirstUsn, long LastUsn, ulong FileReferenceNumber, string FileName, string? Path,
        long FirstTimestamp, long LastTimestamp, uint ReasonMask, uint FileAttributes, int RecordCount,
        // W-FINDING-8. Carried so folder-churn collapse can group rows whose PATH never resolved.
        // The journal outlives the directories it names (an Appx/Edge update creates a staging folder,
        // writes it, deletes it), so 87.6% of rows on the W11 sweep had no path and were therefore
        // invisible to every rule keyed on one. The parent REFERENCE is still an OS-assigned object
        // identifier for "the folder these files were in" -- §1b-clean, and unlike a file name it is
        // not something a suspect chooses.
        ulong ParentFileReferenceNumber = 0);

    /// <summary>Collapse a USN-ordered record list into one row per file operation (CLAUDE.md §2c).
    ///
    /// NTFS does not write one record per operation — it writes one every time the accumulating reason
    /// mask changes, then a final record carrying USN_REASON_CLOSE and the whole mask. Saving one file
    /// produces FileCreate, DataExtend|FileCreate, DataExtend|FileCreate|Close: three rows for one act.
    /// Measured on the real Windows 11 host, that inflated 44,454 operations into 97,410 rows (2.19x).
    ///
    /// Grouped by FILE REFERENCE, not by entry number alone: the reference carries the sequence number,
    /// so when NTFS reuses a deleted file's record slot the new file starts a new group rather than
    /// merging into the dead one's history. Closed by the journal's own Close marker — the boundary
    /// Windows sets, not one this parser invents. A group left open at the end of the buffer is still
    /// emitted; the journal tail is simply mid-operation.</summary>
    internal static IReadOnlyList<UsnOperation> Consolidate(IReadOnlyList<(UsnEntry Entry, string? Path)> records)
    {
        var operations = new List<UsnOperation>();
        var openIndex = new Dictionary<ulong, int>();

        foreach (var (e, path) in records)
        {
            if (openIndex.TryGetValue(e.FileReferenceNumber, out var i))
            {
                var op = operations[i];
                operations[i] = op with
                {
                    LastUsn = e.Usn,
                    // A rename writes RenameOldName under the old name and RenameNewName under the new
                    // one; the group keeps the LATEST name so the row reads as where the file ended up.
                    FileName = string.IsNullOrEmpty(e.FileName) ? op.FileName : e.FileName,
                    Path = path ?? op.Path,
                    LastTimestamp = e.TimestampFileTime,
                    ReasonMask = op.ReasonMask | e.Reason,
                    FileAttributes = e.FileAttributes,
                    RecordCount = op.RecordCount + 1,
                };
            }
            else
            {
                openIndex[e.FileReferenceNumber] = operations.Count;
                operations.Add(new UsnOperation(e.Usn, e.Usn, e.FileReferenceNumber, e.FileName, path,
                    e.TimestampFileTime, e.TimestampFileTime, e.Reason, e.FileAttributes, 1,
                    e.ParentFileReferenceNumber));
            }

            if ((e.Reason & (uint)UsnReason.Close) != 0)
                openIndex.Remove(e.FileReferenceNumber);
        }

        return operations;
    }

    /// <summary>The reason bits that record a create/delete/rename/overwrite/truncate/security/
    /// stream/encryption operation — the ones W-PATHLESS-ATTR must NEVER drop, because a pathless
    /// operation carrying one of these is this artifact's only surviving trace of the act once the
    /// MFT record describing it has been reused (docs/ANALYSIS-WINDOWS-NOISE.md §3).</summary>
    private const uint OperationSignalReasons = (uint)(
        UsnReason.FileDelete | UsnReason.FileCreate | UsnReason.RenameOldName | UsnReason.RenameNewName |
        UsnReason.DataOverwrite | UsnReason.DataExtend | UsnReason.DataTruncation |
        UsnReason.SecurityChange | UsnReason.StreamChange | UsnReason.EncryptionChange);

    /// <summary>The reason bits recording a deletion or a rename. W-VENDORROOT and W-APPXPKG below
    /// both spare an operation carrying one of these (operator decision 2026-09-21, reversing an
    /// earlier call the same day): an update that merely writes files is churn, but the record of
    /// something being REMOVED or RENAMED is the act this artifact uniquely preserves once the MFT
    /// record describing it has been reused, and it is kept wherever it sits.</summary>
    private const uint DeleteOrRenameReasons = (uint)(
        UsnReason.FileDelete | UsnReason.RenameOldName | UsnReason.RenameNewName);

    /// <summary>Marginal drop counts for the two rules added 2026-09-21, carried out by reference so
    /// <see cref="FilterOperations"/> keeps the signature its existing callers use.</summary>
    internal sealed class DecisionTally
    {
        public int VendorRootDropped;
        public int AppxPkgDropped;
        public int AclStampDropped;
    }

    /// <summary>W-USN-ACL (U1). The reason bits that mean the object's CONTENT or NAME changed. A
    /// row carrying none of them, whose only reason is a security-descriptor change, records an ACL
    /// being stamped — not an act performed on the file's data.</summary>
    private const uint ContentOrNameReasons = (uint)(
        UsnReason.FileCreate | UsnReason.FileDelete | UsnReason.RenameOldName | UsnReason.RenameNewName |
        UsnReason.DataOverwrite | UsnReason.DataExtend | UsnReason.DataTruncation |
        UsnReason.NamedDataOverwrite | UsnReason.NamedDataExtend | UsnReason.NamedDataTruncation |
        UsnReason.StreamChange | UsnReason.EncryptionChange | UsnReason.ReparsePointChange);

    /// <summary>Applies W-PATHLESS-ATTR, W-NCI, W-VENDORROOT and W-APPXPKG
    /// (docs/ANALYSIS-WINDOWS-NOISE.md §2, docs/ANALYSIS-WINDOWS-NOISE-R2.md) to consolidated
    /// operations, in that order, so each row is counted under the first rule that matches it — the
    /// same marginal-count discipline the measured analysis used. All four are a no-op when
    /// <paramref name="filterServicing"/> is false (the <c>--keep-servicing-artifacts</c> opt-out).
    ///
    /// The last two decide on the CONSOLIDATED operation and could not be applied per record: NTFS
    /// writes a record every time the reason mask changes during one act, so a single record of a
    /// deletion may carry only <c>Close</c>. Judging records individually would drop pieces of the
    /// very deletions the exemption exists to protect.</summary>
    internal static (IReadOnlyList<UsnOperation> Kept, int PathlessAttrDropped, int NciDropped) FilterOperations(
        IReadOnlyList<UsnOperation> operations, bool filterServicing, DecisionTally? decisions = null)
    {
        if (!filterServicing)
            return (operations, 0, 0);

        // W-USN-ACL (U1) needs to know, for a given object, whether the journal records it being
        // deleted or renamed ANYWHERE — not just on the row being judged. Measured on the real W11
        // host: 3,136 of the 3,137 addressable non-SecurityChange pathless rows belong to an object
        // that IS deleted elsewhere in the journal, so those rows are the earlier chapters of a
        // deletion the operator's spare-deletes decision protects. Dropping them would keep "file X
        // was deleted" and discard "file X was created and written at 02:14". One pre-pass, so the
        // rule can tell an ACL stamp on a doomed object from one on an object nothing ever removed.
        var everDeletedOrRenamed = new HashSet<ulong>();
        foreach (var op in operations)
            if ((op.ReasonMask & DeleteOrRenameReasons) != 0)
                everDeletedOrRenamed.Add(op.FileReferenceNumber);

        var kept = new List<UsnOperation>(operations.Count);
        var pathlessAttrDropped = 0;
        var nciDropped = 0;
        foreach (var op in operations)
        {
            // W-PATHLESS-ATTR: no resolved path AND the union reason mask carries none of the
            // create/delete/rename/overwrite/truncate/security/stream/encryption bits — pure
            // attribute, hard-link, EA or index churn on a record whose file is already gone.
            if (op.Path is null && (op.ReasonMask & OperationSignalReasons) == 0)
            {
                pathlessAttrDropped++;
                continue;
            }
            // W-NCI: FILE_ATTRIBUTE_NOT_CONTENT_INDEXED in the object's own $STANDARD_INFORMATION,
            // inherited from its folder's "don't index" setting — an OBJECT property.
            if (((FileAttributes)op.FileAttributes).HasFlag(FileAttributes.NotContentIndexed))
            {
                nciDropped++;
                continue;
            }
            // W-VENDORROOT and W-APPXPKG, both spared for a deletion or a rename — see DeleteOrRenameReasons.
            if ((op.ReasonMask & DeleteOrRenameReasons) == 0)
            {
                // W-VENDORROOT: the resolved path's first component is one of Windows' own reserved
                // vendor-payload roots. The File Activity Timeline has always applied this rule.
                if (MetadataNoiseRules.IsUnderVendorPayloadRoot(op.Path))
                {
                    if (decisions is not null)
                        decisions.VendorRootDropped++;
                    continue;
                }
                // W-APPXPKG: a name Microsoft's Appx/MSIX format reserves, and ONLY where no path
                // resolved — with a location in hand there is a better signal than the name.
                if (op.Path is null && MetadataNoiseRules.IsAppxPackageMember(op.FileName))
                {
                    if (decisions is not null)
                        decisions.AppxPkgDropped++;
                    continue;
                }
                // W-USN-ACL (U1, measured 2026-09-21): an installer stamping a security descriptor.
                // THREE clauses, and each one is load-bearing:
                //   * SecurityChange is the ONLY reason bit — no content was written, no name
                //     changed. Nothing about the file itself is different afterwards.
                //   * no path resolved — the directory that held it is gone, so this is staging, not
                //     a file sitting somewhere a person put it. A PATHED security change under
                //     \Users stays visible: a suspect taking ownership of a file to reach it is a
                //     real act, and pathlessness is what separates that from bulk machinery.
                //   * the object is never deleted or renamed anywhere in the journal — so this row
                //     is not one chapter of a deletion story whose other rows are being kept.
                // Measured on W11: 4,162 pathless SecurityChange-only rows, of which 663 belong to an
                // object deleted elsewhere and are KEPT. Net 3,499 — 29% of the whole artifact. No
                // human hand-edits permissions on three and a half thousand files.
                //
                // THIS NARROWS docs/ANALYSIS-WINDOWS-NOISE.md §3, which listed SecurityChange among
                // the reasons a pathless row must never be dropped for. The narrowing rests on an
                // ordering argument, not a judgement: USN records are appended in USN order and the
                // journal is trimmed from the OLDEST end, so if an ACL stamp on X survives, any LATER
                // delete of X survives too — nothing between them can be selectively removed. The
                // case §3 was protecting ("the only surviving trace of an act on a file since gone")
                // therefore always presents with its delete record still present, and clause 3 keeps
                // it. What is left over is bulk permission stamping.
                if (op.Path is null
                    && (op.ReasonMask & (uint)UsnReason.SecurityChange) != 0
                    && (op.ReasonMask & ContentOrNameReasons) == 0
                    && !everDeletedOrRenamed.Contains(op.FileReferenceNumber))
                {
                    if (decisions is not null)
                        decisions.AclStampDropped++;
                    continue;
                }
            }
            kept.Add(op);
        }
        return (kept, pathlessAttrDropped, nciDropped);
    }

    /// <summary>A folder that took <see cref="BurstMinFiles"/>+ changes inside one
    /// <see cref="BurstWindowSeconds"/>-second window — one automated act, reported as one row.</summary>
    internal sealed record UsnBurst(string Directory, IReadOnlyList<UsnOperation> Members);

    /// <summary>Marks a burst key built from the MFT parent REFERENCE because the parent's name could
    /// not be resolved. Starts with NUL so it can never collide with a real NTFS path.</summary>
    internal const string UnresolvedDirPrefix = "\u0000ref:";

    /// <summary>Files changed in one folder inside the window before it reads as an automated sweep
    /// rather than a person working. Measured on the real Windows 11 host: at 20 files / 5 s the
    /// journal's 31,568 rows carried 58 such bursts absorbing 4,151 rows, and every one of them was
    /// machine activity — Prefetch churn, a Defender platform update, the USO update store, and this
    /// tool's own bin directory.</summary>
    internal const int BurstMinFiles = 20;
    internal const int BurstWindowSeconds = 5;

    /// <summary>
    /// Collapse a directory-churn burst into one row (docs/PLAN-SYSTEM-NOISE-FILTERING.md §4, step 4).
    /// An installer or an update service touching 456 files in one folder in five seconds is ONE act;
    /// 456 rows bury it and make the machine look busier than the person was.
    ///
    /// THE PLAN'S HARD CAVEAT, and the reason this is not a general grouper: a mass DELETION burst is
    /// <c>rm -rf</c>, which is evidence, not churn. An operation whose reason mask carries FileDelete,
    /// RenameOldName or RenameNewName is never absorbed — those rows always stand alone, however many
    /// of them land in one window.
    ///
    /// REVISED 2026-09-21 (W-FINDING-8). This used to skip any operation with no resolved parent
    /// directory, reasoning that "a record whose path could not be rebuilt cannot be attributed to a
    /// folder, and lumping the unlocated ones together would invent a burst that never happened".
    /// The second half of that is right and still holds — the unlocated rows are NOT lumped together.
    /// The first half was wrong: such a record IS attributable, by its MFT PARENT REFERENCE, which
    /// names one specific folder even when that folder's own record no longer yields a name. Grouping
    /// on the reference invents nothing; it is the same folder identity, minus the label. This
    /// mattered because on the W11 sweep 87.6% of rows had no resolved path — the artifact's largest
    /// group was structurally unreachable by this collapse and by every path-keyed rule.
    ///
    /// Nothing is discarded. The summary carries every member's file name, the union of their reason
    /// masks, the summed record_count, the time span and the USN range to re-read the raw records.
    /// </summary>
    internal static (IReadOnlyList<UsnOperation> Kept, IReadOnlyList<UsnBurst> Bursts) CollapseBursts(
        IReadOnlyList<UsnOperation> operations)
    {
        const uint NeverCollapse = (uint)(UsnReason.FileDelete | UsnReason.RenameOldName | UsnReason.RenameNewName);

        // Grouped by folder only; the WINDOW is a gap-run within each folder (GapRunGrouper), not a
        // fixed "seconds / N" bucket — D-BURST-COUNT/W-FINDING-4: a fixed bucket split one continuous
        // servicing pass into seven rows purely because it straddled a bucket boundary.
        var byDir = new Dictionary<string, List<UsnOperation>>();
        foreach (var op in operations)
        {
            if ((op.ReasonMask & NeverCollapse) != 0) continue;
            // W-FINDING-8: fall back to the PARENT REFERENCE when the path never resolved, instead of
            // skipping the row. Previously `continue` here, which is why the artifact's largest group
            // -- 87.6% of rows on W11, Appx/Edge update staging whose folders were deleted before the
            // scan -- could not be collapsed at all. Grouping is by folder identity either way; a
            // resolved name is nicer to read, but the reference identifies the same folder.
            var dir = ParentDirectory(op.Path)
                      ?? (op.ParentFileReferenceNumber != 0
                            ? UnresolvedDirPrefix + op.ParentFileReferenceNumber.ToString("x")
                            : null);
            if (dir is null) continue;
            if (FileTimeSeconds(op.FirstTimestamp) is null) continue;
            if (!byDir.TryGetValue(dir, out var members)) byDir[dir] = members = new List<UsnOperation>();
            members.Add(op);
        }

        var burstOf = new Dictionary<long, (string Dir, int RunIndex)>();
        var runsByKey = new Dictionary<(string Dir, int RunIndex), List<UsnOperation>>();
        foreach (var (dir, members) in byDir)
        {
            var runs = GapRunGrouper.SplitIntoRuns(members, op => FileTimeSeconds(op.FirstTimestamp)!.Value, BurstWindowSeconds);
            for (var i = 0; i < runs.Count; i++)
            {
                if (runs[i].Count < BurstMinFiles) continue;
                var key = (dir, i);
                runsByKey[key] = runs[i];
                foreach (var m in runs[i]) burstOf[m.FirstUsn] = key;
            }
        }
        if (burstOf.Count == 0)
            return (operations, Array.Empty<UsnBurst>());

        // Kept rows stay in journal order; bursts come back in first-appearance order and the caller
        // appends them. Row order in facts.json is not the presentation order — the report sorts every
        // table by its own primary timestamp column.
        var kept = new List<UsnOperation>(operations.Count);
        var bursts = new List<UsnBurst>();
        var emitted = new HashSet<(string, int)>();
        foreach (var op in operations)
        {
            if (!burstOf.TryGetValue(op.FirstUsn, out var key))
            {
                kept.Add(op);
                continue;
            }
            if (emitted.Add(key))
                bursts.Add(new UsnBurst(key.Dir, runsByKey[key]));
        }
        return (kept, bursts);
    }

    /// <summary>One path that underwent the SAME change type <see cref="RewriteMinOccurrences"/>+
    /// times inside the journal window — an atomic-replace/telemetry loop, reported as one row.</summary>
    internal sealed record UsnRewriteGroup(string Path, uint ReasonMask, IReadOnlyList<UsnOperation> Occurrences);

    /// <summary>Same object, same operation, this many times before it reads as a daemon's loop
    /// rather than 20+ separate acts on the identical file. Measured on the real Windows 11 host:
    /// Firefox Glean's atomic-replace of <c>data.safe.bin</c> (create/rename/delete, each cycle a
    /// NEW file reference) absorbed 1,276 of 2,815 journal rows into 10 groups.</summary>
    internal const int RewriteMinOccurrences = 20;

    /// <summary>
    /// Collapse repeated (path, change_types) operations into one row (CLAUDE.md §2c). Unlike
    /// <see cref="CollapseBursts"/>, this has NO "never collapse deletions/renames" exception — a file
    /// deleted 530 times was also re-created 529 times AT THE SAME PATH, which is a daemon's
    /// atomic-replace loop, not <c>rm -rf</c> on 530 distinct files; the row still says "deleted 530
    /// times" rather than hiding the operation. Grouped by path (case-insensitive — NTFS paths are)
    /// and the exact union reason mask, deliberately NOT by folder or time window: this is the SAME
    /// object repeating, where <see cref="CollapseBursts"/> is MANY objects in one place at once.
    ///
    /// Removes nothing (it is an aggregation, not a filter — every occurrence's record_count and the
    /// full USN range survive on the merged row for re-reading the raw records).
    /// </summary>
    internal static (IReadOnlyList<UsnOperation> Kept, IReadOnlyList<UsnRewriteGroup> Groups) CollapseRewrites(
        IReadOnlyList<UsnOperation> operations)
    {
        var byKey = new Dictionary<(string Path, uint Reason), List<UsnOperation>>();
        var kept = new List<UsnOperation>();
        foreach (var op in operations)
        {
            if (op.Path is null)
            {
                kept.Add(op);
                continue;
            }
            var key = (op.Path.ToUpperInvariant(), op.ReasonMask);
            if (!byKey.TryGetValue(key, out var members))
                byKey[key] = members = new List<UsnOperation>();
            members.Add(op);
        }

        var groups = new List<UsnRewriteGroup>();
        foreach (var members in byKey.Values)
        {
            if (members.Count >= RewriteMinOccurrences)
                groups.Add(new UsnRewriteGroup(members[0].Path!, members[0].ReasonMask, members));
            else
                kept.AddRange(members);
        }
        return (kept, groups);
    }

    internal static Fact RewriteToFact(string moduleId, UsnRewriteGroup group)
    {
        var members = group.Occurrences;
        return new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["file_name"] = members[0].FileName,
                ["path"] = group.Path,
                ["first_change_utc"] = FileTimeIso(members.Min(m => m.FirstTimestamp)),
                ["last_change_utc"] = FileTimeIso(members.Max(m => m.LastTimestamp)),
                ["change_types"] = FlagsDecoder.Decode<UsnReason>(group.ReasonMask),
                ["occurrences"] = members.Count.ToString(),
                ["record_count"] = members.Sum(m => m.RecordCount).ToString(),
                ["first_usn"] = members.Min(m => m.FirstUsn).ToString(),
                ["last_usn"] = members.Max(m => m.LastUsn).ToString(),
                ["rewrite_summary"] =
                    $"{members.Count:N0} separate operations on this SAME path all carried the SAME change " +
                    $"type ({FlagsDecoder.Decode<UsnReason>(group.ReasonMask)}) inside this journal window — " +
                    "an atomic-replace or telemetry loop (e.g. Firefox Glean's create/rename/delete cycle on " +
                    "one file), not a person acting 20+ times. Collapsed to one row; every occurrence's " +
                    "record count and the full USN range to re-read the raw records are on this row. Nothing " +
                    "is discarded.",
            });
    }

    /// <summary>The parent folder of a resolved path, or null when the record has no usable one —
    /// an unlocated record, or one sitting at the volume root with nothing to group by.</summary>
    private static string? ParentDirectory(string? path)
    {
        if (string.IsNullOrEmpty(path)) return null;
        var cut = path.LastIndexOf('\\');
        return cut > 0 ? path[..cut] : null;
    }

    private static long? FileTimeSeconds(long fileTime)
    {
        if (fileTime <= 0) return null;
        try { return DateTime.FromFileTimeUtc(fileTime).Ticks / TimeSpan.TicksPerSecond; }
        catch (ArgumentOutOfRangeException) { return null; }
    }

    internal static Fact BurstToFact(string moduleId, UsnBurst burst)
    {
        var members = burst.Members;
        uint reasons = 0;
        foreach (var m in members) reasons |= m.ReasonMask;

        // D-BURST-COUNT (W-FINDING-4): `members.Count` is OPERATIONS, not files — one file rewritten
        // 6,098 times is 6,098 members but ONE file. Group by FILE REFERENCE (the same identity
        // Consolidate uses) so a file rewritten many times is counted once and named once, with its
        // own occurrence count, instead of inflating "files changed" by its rewrite count.
        var byFile = members
            .GroupBy(m => m.FileReferenceNumber)
            .Select(g => (Name: g.First().FileName, Count: g.Count()))
            .ToList();

        return new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                // The File Name column has to say what this row IS — it stands for many operations.
                ["file_name"] = $"{members.Count:N0} operation{(members.Count == 1 ? "" : "s")} on " +
                    $"{byFile.Count:N0} file{(byFile.Count == 1 ? "" : "s")}",
                // A burst grouped on an UNRESOLVED parent must not print the internal sentinel, and
                // must not print a blank that reads like "no folder". It says which folder identity
                // the rows share (the MFT parent reference) and that its NAME is gone -- §4C: the
                // column still answers "where", as precisely as the volume still allows.
                ["path"] = burst.Directory.StartsWith(UnresolvedDirPrefix, StringComparison.Ordinal)
                    ? null
                    : burst.Directory,
                ["parent_record_number"] = burst.Directory.StartsWith(UnresolvedDirPrefix, StringComparison.Ordinal)
                    ? burst.Directory[UnresolvedDirPrefix.Length..]
                    : null,
                ["path_status"] = burst.Directory.StartsWith(UnresolvedDirPrefix, StringComparison.Ordinal)
                    ? "UNRESOLVED — these operations share one parent directory (named by its MFT parent "
                      + "reference above), but that directory's own record no longer resolves to a name on "
                      + "this volume. Typical cause: the folder was created, written and deleted before the "
                      + "scan, which is what an application update does. The grouping is still evidence-safe "
                      + "— it is one real folder, not the unlocated rows lumped together."
                    : null,
                ["first_change_utc"] = FileTimeIso(members.Min(m => m.FirstTimestamp)),
                ["last_change_utc"] = FileTimeIso(members.Max(m => m.LastTimestamp)),
                ["change_types"] = FlagsDecoder.Decode<UsnReason>(reasons),
                ["record_count"] = members.Sum(m => m.RecordCount).ToString(),
                ["first_usn"] = members.Min(m => m.FirstUsn).ToString(),
                ["last_usn"] = members.Max(m => m.LastUsn).ToString(),
                ["operations"] = members.Count.ToString(),
                ["files_changed"] = byFile.Count.ToString(),
                // 100% of the evidentiary record survives the merge (CLAUDE.md §2c) — every file this
                // row stands for is named here, each with how many of the operations above were on it.
                ["file_names"] = string.Join("; ", byFile.Select(f => $"{f.Name} ×{f.Count:N0}")),
                ["burst_summary"] =
                    $"{members.Count:N0} file operation(s) on {byFile.Count:N0} distinct file(s) in this one folder, " +
                    $"each within {BurstWindowSeconds} seconds of the next — the shape of an installer, an update " +
                    "service or a background sweep, not a person working. Collapsed to one row; every file name " +
                    "(with its own operation count), the union of the change types, the summed record count and " +
                    "the USN range are all on this row. Deletions and renames are NEVER collapsed this way.",
            });
    }

    internal static Fact ToFact(string moduleId, UsnOperation op)
    {
        // O5: shared generic decoder (ForenSight.Modules.Common.FlagsDecoder) — previously an
        // inline LINQ flag-decode here that had drifted from FsEventsParser's own divergent
        // implementation of the same "decode set [Flags] enum bits" pattern (that one also
        // surfaces any bit NOT covered by a named value as "unknown_0x...", which this call site
        // now gets for free too).
        return new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["file_name"] = op.FileName,
                // Resolved through the parent chain so an examiner can LOCATE the change, and so every
                // path-keyed rule can match these facts at all.
                ["path"] = op.Path,
                // §4B First/Last Activity Summary. Equal on a single-record operation, which is most of
                // them; the report drops a column that is constant, never one that merely repeats often.
                ["first_change_utc"] = FileTimeIso(op.FirstTimestamp),
                ["last_change_utc"] = FileTimeIso(op.LastTimestamp),
                ["change_types"] = FlagsDecoder.Decode<UsnReason>(op.ReasonMask),
                // §4A: the raw hex is decoded, not dumped. System.IO.FileAttributes is the Win32
                // FILE_ATTRIBUTE_* set verbatim, so no hand-written flag table is needed here.
                ["file_attributes"] = FlagsDecoder.Decode<FileAttributes>(op.FileAttributes),
                // How many journal records this row merged — §2c requires the count to be visible, so a
                // busy file reads as busy rather than as a single quiet event.
                ["record_count"] = op.RecordCount.ToString(),
                // The exact journal offsets this row was built from: an examiner can re-read the raw
                // records. A USN *is* a byte offset in $J, which is why these are the provenance.
                ["first_usn"] = op.FirstUsn.ToString(),
                ["last_usn"] = op.LastUsn.ToString(),
                // Low 48 bits = MFT record number — the join key against MftTimelineCollector's
                // record_number facts from the SAME scan. The sequence halves of both this reference and
                // the parent's, and the parent entry number itself, are gone: slot-reuse counters and an
                // id the resolved path already names in plain text (Rule 4C, internal handle IDs).
                ["mft_entry_number"] = (op.FileReferenceNumber & 0x0000_FFFF_FFFF_FFFF).ToString(),
                // High 16 bits: slot-reuse counter; the analyzer pairs it with mft_entry_number to tell a reused slot from the original file.
                ["mft_sequence_number"] = (op.FileReferenceNumber >> 48).ToString(),
            });
    }

    private static string? FileTimeIso(long ft)
    {
        if (ft <= 0) return null;
        try { return DateTime.FromFileTimeUtc(ft).ToString("O"); }
        catch (ArgumentOutOfRangeException) { return null; }
    }
}
