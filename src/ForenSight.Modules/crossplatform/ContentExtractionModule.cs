using System.Collections.Concurrent;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Windows;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Document + OCR Content Extraction — Gateway Review #9 (docs/gateways/doc-ocr-content-extraction.md,
/// approved 2026-07-25, Option C, full build: managed Tier-1 parsers AND native Tier-2 OCR AND
/// image-only-PDF rasterization, nothing deferred). A Lab-Mode-ONLY collector-tier layer (§0.1 —
/// byte access is collector territory) that turns document/image bytes under
/// <see cref="CollectionContext.TargetPath"/> into <c>text_content</c>-bearing facts. It emits facts
/// only — no scoring, no severity (that stays with the EXISTING <c>analyzers.keywordhash</c>
/// analyzer, Gateway #4, which already iterates every string field of every fact; this module needs
/// ZERO analyzer changes to be reached by keyword/regex/PII matching).
///
/// Double-gated like the other heavy/opt-in modules in this registry (RAM capture, BitLocker
/// recovery-key read, screenshot): <see cref="CollectionContext.LabMode"/> must be on AND the
/// operator must pass <see cref="CollectionContext.ContentExtractionEnabled"/> (CLI
/// <c>--content-extraction</c>) — Lab Mode alone does not turn on heavy parsing/OCR.
///
/// ponytail / design note: the gateway's §0.2 architecture describes this as a "third sibling pass"
/// riding <see cref="Crossplatform.FileCategoryModule"/>'s already-enumerated candidates. That walk
/// resolves fixed catalog roots (home/app directories) and deliberately IGNORES
/// <see cref="CollectionContext.TargetPath"/> entirely (confirmed: FileCategoryEngine never reads
/// it) — so piggybacking on it would make this module unable to content-extract an arbitrary
/// evidence/case folder an operator points <c>--target</c> at, which is the module's actual Lab-Mode
/// use case (and the CLI real-run scenario this module ships with, §6 deliverable). This module
/// therefore does its OWN targeted, bounded-depth, extension-filtered walk of TargetPath instead —
/// still "targeted enumeration, never a full-disk crawl" (bounded depth + a curated extension
/// allowlist), just scoped to the operator-supplied target rather than the fixed catalog roots.
/// </summary>
public sealed class ContentExtractionModule : ICollectorModule
{
    // Whole-target walk plus OCR.
    public ModuleLoad LoadFor(CollectionContext context) => ModuleLoad.VolumeScan;

    public string Id => "crossplatform.contentextraction";
    public string DisplayName => "Document Text";

    public IReadOnlySet<HostOs> SupportedOs { get; } =
        new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

    /// <summary>Collects nothing outside Lab Mode — see the guard in CollectAsync.</summary>
    public bool LabOnly => true;

    // Same depth ceiling as FileCategoryEngine's own walk — a targeted evidence tree never
    // legitimately needs unbounded recursion.
    private const int MaxRecursionDepth = 8;
    // There is deliberately NO candidate cap. There was one — a flat 20,000 — and on a real macOS
    // `--target /` sweep it was reached having read 3,345 files out of ~/Library/Application Support,
    // 1,410 out of a vendor's shared image resources and 1,246 out of ~/Library/Logs, so the
    // operator's own Downloads and Desktop pictures were never enumerated at all. A cap that decides
    // WHICH evidence a scan sees, on nothing but directory order, is worse than a slow scan: the
    // report looks complete and the pictures are simply absent. Lab Mode is the mode that runs long.
    //
    // ponytail: every candidate path is held in one List<string> before extraction starts, so a
    // whole-volume sweep costs roughly (path length x file count) bytes — tens of MB on a real disk.
    // Stream the walk into the extraction pass if that ever stops being true.

    /// <summary>HIGH-1 hardening (security audit): a wall-clock deadline for ONE candidate's
    /// WHOLE extraction (its entire attachment-recursion tree included) — bounds a crafted
    /// OLE2/CFB directory-cycle hang (OpenMcdf 2.3.0, GHSA-5qwm-7pvp-w988 / GHSA-jxpf-xq2m-q525;
    /// see ContentExtraction.cs's class-level residual-risk note) so ONE hostile file can never
    /// stall the whole scan. This races the extraction Task against a timer — it cannot forcibly
    /// stop a running SYNCHRONOUS parse underneath, so the scan moves on but the abandoned work may
    /// keep one worker thread/core busy until process exit (documented residual, not hidden).</summary>
    private static readonly TimeSpan PerFileExtractionDeadline = TimeSpan.FromSeconds(120);

    // Applied to each single-directory (non-recursive) enumerate call in EnumerateCandidates' manual
    // walk — IgnoreInaccessible keeps the prior UnauthorizedAccessException-is-silently-skipped
    // posture; recursion depth is tracked by hand, not by this options object.
    private static readonly EnumerationOptions PerDirectoryEnumOptions =
        new() { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();

        // Lab-Mode-ONLY gate (§6 hard constraint) — Live Triage never runs this module at all.
        if (!context.LabMode)
        {
            // FIX (code-review #6): --content-extraction without --lab used to be a SILENT
            // zero-output no-op — an operator who forgot --lab had no clue why nothing happened.
            // Still a true no-op (zero facts, no document body ever opened); just disclosed now.
            if (context.ContentExtractionEnabled)
                context.Footprint.Record(FootprintKind.Other, Id,
                    "Document Text was skipped: --content-extraction was passed without --lab. This module " +
                    "requires Lab Mode and is a no-op for this run (Live Triage never opens a document " +
                    "body). Pass --lab together with --content-extraction to enable it.");
            return Array.Empty<Fact>();
        }

        // Explicit opt-in even within Lab Mode (mirrors CaptureRamOptIn/BitLockerRecoveryKeyOptIn):
        // parsing every document + running OCR is heavy and reads file bodies far beyond the
        // metadata-only Live Triage posture, so Lab Mode alone does not turn it on.
        if (!context.ContentExtractionEnabled)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                "Document Text was skipped: Lab Mode is active but --content-extraction was not passed. This " +
                "module is a no-op for this run (opt-in, not automatic even in Lab Mode; document parsing " +
                "and OCR read every file body under --target).");
            return Array.Empty<Fact>();
        }


        var scratchDir = context.NewScratchPath("forensight-content-scratch");
        Directory.CreateDirectory(scratchDir);

        // Footprint completeness (gateway §3 a+c): this is the module that reads the MOST target
        // file bodies, so disclose ONCE per run — (a) the read-only-shared-handle atime posture
        // (every document/image body is opened FileAccess.Read; standard file APIs do touch atime
        // on the read artifacts, the same posture already disclosed for File Category signature
        // reads and File Hash content reads — mtime/ctime are never mutated), and (b) that a
        // scratch dir in the run's scratch root (inside --output) holds attachment + PDF-raster
        // spill and is deleted on exit. A per-file line would flood the log across up to
        // every candidate file, so this is the blanket-posture disclosure (FileCategoryModule
        // precedent) rather than one line per open.
        var fallbacksBefore = ReadOnlyOpen.NoAtimeFallbackCount;
        context.Footprint.Record(FootprintKind.Other, Id,
            $"Document and image files were opened read-only to extract text. Opening supported document/image bodies under '{context.TargetPath}' with " +
            "read-only shared handles (FileAccess.Read); mtime/ctime never mutated. Per-OS atime effect " +
            "(measured, same posture as File Category/File Hash reads): on Linux these opens use O_NOATIME " +
            "so atime is not updated (a per-run fallback count for the rare ownership/CAP_FOWNER exception " +
            "is logged below); on Windows atime may update unless NtfsDisableLastAccessUpdate is set on the " +
            "host; on macOS (APFS/HFS+) there is no O_NOATIME equivalent and a read updates access time " +
            "whenever it is older than modification time — the target's on-disk atime may change as a " +
            $"result of this scan. Decoded attachment bytes and rasterized page images spill only to the " +
            $"ephemeral scratch dir '{scratchDir}', inside this run's scratch root in --output (the operator's output " +
            "media unless --output is on the target; never the host's temp folder), deleted (recursive) when this " +
            "module ends regardless of outcome and again with the whole scratch root at run end. Deleted, not wiped: " +
            "the bytes stay recoverable from the output media's free space until overwritten. " +
            (context.OcrEnabled
                ? "tesseract is spawned with TMP/temp/TMPDIR set to the scratch root; whether this tesseract/Leptonica build " +
                  "writes any temp file of its own, and whether it honours those variables, is not verified."
                : "OCR was turned off by the operator (--no-ocr): the OCR sidecar is never started this run and no image body is opened."));

        try
        {
            // A home directory means "sweep this user's material" — the curated document roots —
            // rather than "walk every byte under here", which on a real home is dominated by
            // ~/Library caches that hold no user documents. Any other target is walked in full, with
            // the user document roots inside it enumerated first. Every shape is disclosed.
            IReadOnlyList<string> sweepRoots;
            if (context.ContentScopeRoots.Count > 0)
            {
                // --content-scope: the operator narrowed the sweep. Only folders that exist are walked, and
                // the log says plainly that nothing else was read — silence about a folder is not a clearance.
                sweepRoots = context.ContentScopeRoots.Where(Directory.Exists).Distinct(StringComparer.Ordinal).ToList();
                var missing = context.ContentScopeRoots.Except(sweepRoots, StringComparer.Ordinal).ToList();
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Document Text was limited to {sweepRoots.Count} folder(s) chosen with --content-scope. Folders: " +
                    $"{(sweepRoots.Count == 0 ? "none that exist" : string.Join(", ", sweepRoots))}. Everything else under " +
                    $"--target '{context.TargetPath}' was not text-extracted; this scan says nothing about it, which is " +
                    "not the same as finding no matches." +
                    (missing.Count == 0 ? "" : $" Named but not found, so not read: {string.Join(", ", missing)}."));
            }
            else
            {
                sweepRoots = ResolveSweepRoots(context);
                if (sweepRoots.Count != 1 || !ReferenceEquals(sweepRoots[0], context.TargetPath))
                    DocumentRoots.Disclose(Id, context.TargetPath, sweepRoots, context);
            }

            // Order still matters with the cap gone: it is the order results stream in, and it is what
            // decides which root a file is FILED under in the report — DocumentRoots.LabelFor takes the
            // first match, so the picture roots leading means a photo in Pictures is reported as
            // Pictures rather than as whatever cloud-sync folder also happens to hold it. The de-dup is
            // what makes walking a root and then its parent safe: a file is never read twice.
            // D-C1: on-scene the examiner's sidecar (keyword/regex/PII lists) and the --output report
            // folder can legitimately sit INSIDE the target being swept (a USB mounted on the target,
            // or the report destination itself) — never walked, so the tool never indexes its own
            // inputs/output against itself.
            var excludedRoots = new List<string> { context.SidecarBaseDirectory, context.OutputDirectory };
            var ownPaths = OwnRunPaths.For(context); // --output by real path, which holds this run's scratch root

            var seen = new HashSet<string>(StringComparer.Ordinal);
            var candidates = new List<string>();
            foreach (var root in sweepRoots)
                foreach (var candidate in EnumerateCandidates(root, context.Footprint, Id, context.HostOs, excludedRoots: excludedRoots, ownPaths: ownPaths))
                    if (seen.Add(candidate))
                        candidates.Add(candidate);
            candidates = ReadableCandidates(candidates, context.Footprint, Id, context.Workers);

            // Per-file, on the file actually being read — a Lab sweep opens tens of thousands of
            // documents and OCRs the images among them, and "Content Extraction" on its own for two
            // hours says nothing about whether it is moving.
            var extracted = 0;
            var facts = new ConcurrentBag<Fact>();
            // THE FILTERS RUN BEFORE ANYTHING IS PUBLISHED, and that ordering is the whole point.
            // ScanRunner de-duplicates published facts by REFERENCE; a stamped or dropped fact is a
            // different instance, so filtering after publication left the unstamped original in the
            // store and only ever removed the copy. Measured on the W11 real-host sweep: W-VENDORROOT
            // stamped 5,454 Document Content records and 1,019 vendor-root rows shipped regardless,
            // 286 paths appearing TWICE — once stamped, once not. Both rules were inert in practice.
            // Resolved once here, applied per file below, disclosed once after the walk.
            var textless = new TextlessFilter();
            var windowsRules = DocumentContentWindowsRules.CreateIfWindows(context, Id, cancellationToken);
            // Content identity (docs/PLAN-CONTENT-IDENTITY.md): files sharing a size are SHA-256-hashed once, the first of each content
            // in sweep order is its leader, and a byte-identical repeat becomes a light row instead of a second extraction.
            var identity = ContentIdentity.For(context);
            var workers = context.CapWorkers(Math.Max(1, Environment.ProcessorCount - 1));
            context.Progress.SetActivity($"Fingerprinting {candidates.Count:N0} candidate(s) for byte-identical copies");
            var plan = await identity.PlanAsync(candidates, (p, size) => ContentExtraction.WillBeOpened(p, size, context.OcrEnabled), workers, cancellationToken,
                preferLeader: p => IsUserDocumentRoot(DocumentRoots.LabelFor(p, sweepRoots)));   // the user's own copy carries the text, so the headline hit is rated there
            var leadersWithCopies = plan.LeaderOf.Values.ToHashSet(StringComparer.Ordinal);
            var outcomes = new ConcurrentDictionary<string, LeaderOutcome>(StringComparer.Ordinal);
            var copyFallbacks = new ConcurrentDictionary<string, int>(StringComparer.Ordinal);
            var copyRows = 0;
            var copiesDropped = 0;
            var leaders = candidates.Where(c => !plan.LeaderOf.ContainsKey(c)).ToList();
            var copies = candidates.Where(plan.LeaderOf.ContainsKey).ToList();

            // One per-file unit, shared by the leader pass and by a copy whose leader did not extract cleanly.
            async ValueTask ExtractOneAsync(string path, CancellationToken ct)
                {
                    // Per-file containment (task requirement): a hostile/corrupt document must
                    // never lose the facts already gathered from every other candidate. Extract.cs
                    // itself already degrades most parse failures to an honest fact; this is the
                    // outer backstop for anything that still escapes it (e.g. an I/O race).
                    try
                    {
                        context.Progress.SetActivity(
                            $"{Path.GetFileName(path)} ({Interlocked.Increment(ref extracted):N0} of {candidates.Count:N0})");
                        var fileFacts = await ExtractWithDeadlineAsync(Id, path, PerFileExtractionDeadline, context.Footprint,
                            innerCt => ContentExtraction.ExtractAsync(Id, path, context, scratchDir, depth: 0, containerPath: null, innerCt), ct);
                        // Which document root this file came from, stamped once here rather than
                        // threaded through all seventeen BuildFact call sites — the module is the
                        // only layer that knows the sweep roots, and the label is pure provenance
                        // that no extractor needs.
                        // Rewritten BEFORE publishing, never after: ScanRunner de-duplicates published
                        // facts by reference, so publishing the original and later returning a rewritten
                        // copy would store both.
                        var rooted = fileFacts.Select(f => WithSourceRoot(f, sweepRoots)).ToList();
                        var stamped = rooted
                            .Where(textless.Keep)
                            .Select(f => windowsRules is null ? f : windowsRules.Classify(f))
                            .ToList();
                        if (leadersWithCopies.Contains(path))
                            outcomes[path] = LeaderOutcome.Of(path, rooted, stamped);
                        foreach (var fact in stamped)
                            facts.Add(fact);
                        if (stamped.Count > 0)
                        {
                            context.PublishFacts(stamped);
                            context.Progress.ReportItems(1);
                        }
                    }
                    // An internal timeout — a per-file deadline, an OCR budget, a sidecar spawn —
                    // surfaces here as OperationCanceledException while the SCAN's own token is
                    // untouched. Letting it escape faults Parallel.ForEachAsync, which cancels every
                    // sibling iteration and ends the whole module. Measured on a real elevated Lab
                    // sweep: one such file killed the Document Text collector outright, and because
                    // ScanRunner does not credit a failed collector, all 4,586 facts it had already
                    // published were dropped from the report while sitting in facts.json. Contained
                    // per file, exactly like every other extractor failure; only a genuine scan-wide
                    // cancel still propagates.
                    catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                    {
                        context.Footprint.Record(FootprintKind.Other, Id,
                            $"{System.IO.Path.GetFileName(path)} was skipped after a timeout. '{path}' skipped after an internal timeout or cancelled sidecar " +
                            "call. The scan was not cancelled; every other file is unaffected and this module " +
                            "continues.");
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        context.Footprint.Record(FootprintKind.Other, Id,
                            $"{System.IO.Path.GetFileName(path)} was skipped after a reading error. '{path}' skipped after an unhandled extractor failure — {ex.GetType().Name}: {ex.Message}.");
                    }
                }

            // One core left free, deliberately: this module runs in-process with the GUI and spawns a tesseract child per image, so saturating
            // every core stalled the UI thread (the load was in the children, not this process).
            var ordered = new ParallelOptions { MaxDegreeOfParallelism = workers, CancellationToken = cancellationToken };
            await Parallel.ForEachAsync(leaders, ordered, ExtractOneAsync);

            // Phase 2: the repeats. Each one's leader has finished, so a clean leader means a light row, no body read.
            await Parallel.ForEachAsync(copies, ordered, async (path, ct) =>
            {
                var leader = plan.LeaderOf[path];
                var format = ContentExtraction.FormatFor(path)!;
                var sha = await identity.Sha256Async(path, ct);
                outcomes.TryGetValue(leader, out var outcome);
                if (CopyFallbackReason(sha, plan.ShaOf.GetValueOrDefault(path), outcome) is { } fallback)
                {
                    copyFallbacks.AddOrUpdate(fallback, 1, (_, n) => n + 1);   // this copy reads its own body
                    await ExtractOneAsync(path, ct);
                    return;
                }
                context.Progress.SetActivity($"{Path.GetFileName(path)} ({Interlocked.Increment(ref extracted):N0} of {candidates.Count:N0})");
                try { identity.NoteCopySkipped(new FileInfo(path).Length); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
                if (outcome.UsedOcr) identity.NoteOcrAvoided();
                if (outcome.Kind == LeaderOutcomeKind.Dropped)
                {
                    // The leader's rows were all withheld (no readable text); the copy is withheld and tallied the same way.
                    Interlocked.Increment(ref copiesDropped);
                    if (outcome.Template is { } template)
                        textless.Keep(WithSourceRoot(template with { Fields = new Dictionary<string, string?>(template.Fields) { ["path"] = path, ["directory"] = Path.GetDirectoryName(path) } }, sweepRoots));
                    return;
                }
                var copy = WithSourceRoot(ContentExtraction.BuildCopyFact(Id, path, format, sha, leader, outcome.Kept), sweepRoots);
                if (!textless.Keep(copy)) return;
                var row = windowsRules is null ? copy : windowsRules.Classify(copy);
                facts.Add(row);
                Interlocked.Increment(ref copyRows);
                context.PublishFacts(new[] { row });
                context.Progress.ReportItems(1);
            });
            RecordIdentity(context, Id, identity, plan, copyRows, copiesDropped, copyFallbacks);

            // Both filters already ran, per file, before publication. All that is left is the
            // aggregate disclosure and the summary rows the textless filter stands up in place of
            // the per-file rows it withheld. Those rows are NEW and have never been published, so
            // returning them here stores exactly one copy of each.
            var kept = facts.ToList();
            var summaries = textless.Finish(context, Id);
            if (summaries.Count > 0)
            {
                kept.AddRange(summaries);
                context.PublishFacts(summaries);
            }
            // W-VENDORROOT/W-INSTALLROOT (docs/ANALYSIS-WINDOWS-NOISE-R2.md §2.3): this walk's own
            // "path" is an absolute OS path, not the volume-relative form the timeline/journal
            // collectors use, so both are re-applied here rather than assumed already covered.
            windowsRules?.Disclose(context, Id);
            var fallbacksThisRun = ReadOnlyOpen.NoAtimeFallbackCount - fallbacksBefore;
            if (OperatingSystem.IsLinux() && fallbacksThisRun > 0)
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"{fallbacksThisRun:N0} files may have had their access time updated. These file(s) this run fell back to a normal open " +
                    "(atime not protected) since the process lacked ownership/CAP_FOWNER on that file — " +
                    "O_NOATIME was refused (EPERM), and each such file may have had its access time updated " +
                    "under relatime.");
            return kept;
        }
        finally
        {
            // Emitted even when the operator skips mid-walk, so a partial run still reports what its spawns cost.
            OcrSidecarRunner.RecordTimingSummary(Id, context);
            if (!context.OcrEnabled)
            {
                var skipped = ContentExtraction.OcrOffFor(context);
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Text recognition (OCR) was turned off with --no-ocr. {Interlocked.Read(ref skipped.Images):N0} image(s) and " +
                    $"{Interlocked.Read(ref skipped.ScannedPdfs):N0} scanned PDF(s) were not read for text (--no-ocr; e-mail " +
                    "attachments included). Each scanned PDF is listed as its own row; the images were not opened at all. Text " +
                    "that exists only inside a picture or a scan was not searched, so its absence is not a finding.");
            }
            // Ephemeral scratch purge regardless of outcome (§3/§6 — rasterization spill + attachment
            // materialization must never survive past this module's own run).
            PurgeScratchDir(scratchDir, context.Footprint, Id);
        }
    }

    /// <summary>
    /// The roots to walk, in the order they should be walked.
    ///
    /// A target that IS a user's home means "sweep this user's material", so it resolves to the
    /// curated document roots and nothing else — the rest of a home is <c>~/Library</c>, which holds
    /// no user documents. Any other target is walked exactly as given, but a target that CONTAINS
    /// user homes (a volume root, the usual GUI case) gets those homes' document roots enumerated
    /// ahead of it, so the candidate budget is spent on user material first. The target itself is
    /// always still walked in full — this is an ordering, not a narrowing.
    /// </summary>
    internal static IReadOnlyList<string> ResolveSweepRoots(CollectionContext context)
    {
        if (DocumentRoots.IsHomeDirectory(context.TargetPath, context))
            return DocumentRoots.Resolve(context.TargetPath);

        var roots = new List<string>();
        foreach (var home in BrowserHomes.ResolveHomeDirectories("crossplatform.contentextraction", context))
        {
            if (!IsUnder(home, context.TargetPath))
                continue;
            // Each root is re-checked against the target, not just the home it came from:
            // DocumentRoots.Resolve asks the platform for Documents/Desktop/Pictures, which answers
            // for the CURRENT user whatever home it is handed. Without this, sweeping a mounted
            // evidence volume would prepend the examiner's own Desktop and read outside --target.
            foreach (var root in DocumentRoots.Resolve(home))
                if (IsUnder(root, context.TargetPath) && !roots.Contains(root, StringComparer.OrdinalIgnoreCase))
                    roots.Add(root);
        }
        roots.Add(context.TargetPath);
        return roots;
    }

    /// <summary>True when <paramref name="path"/> lies at or below <paramref name="root"/>.</summary>
    private static bool IsUnder(string path, string root)
    {
        try
        {
            var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
            var under = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
            return under.Length == 0
                || full.Equals(under, StringComparison.OrdinalIgnoreCase)
                || full.StartsWith(under + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
                || under == Path.GetPathRoot(under);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return false;
        }
    }

    /// <summary>The document root a fact's file was found under ("Downloads", "Desktop") — the
    /// report's PATH filter is built on this, because a real sweep produces several hundred distinct
    /// directories and a chip row of several hundred long absolute paths is not a control. The full
    /// path is untouched and stays the fact's own <c>path</c> field.</summary>
    private static Fact WithSourceRoot(Fact fact, IReadOnlyList<string> sweepRoots)
    {
        if (!fact.Fields.TryGetValue("path", out var path) || string.IsNullOrWhiteSpace(path))
            return fact;
        var fields = new Dictionary<string, string?>(fact.Fields, StringComparer.Ordinal)
        {
            ["source_root"] = DocumentRoots.LabelFor(path, sweepRoots),
        };
        return fact with { Fields = fields };
    }

    /// <summary>
    /// Drops the extraction facts that carry no text, because a row with an empty
    /// <c>text_content</c> tells an investigator nothing — the real 2,812-file scan that prompted
    /// this produced hundreds of them, mostly images that genuinely contain no readable text
    /// (wallpapers, icons, photos of scenery), and they buried the rows that mattered.
    ///
    /// It is NOT a blanket "empty means delete", because two empty shapes are not the same thing:
    ///   * "I read this file and there was no text in it" — noise, dropped.
    ///   * "I could not read this file" (encrypted/corrupt, over a size cap, timed out, OCR not
    ///     provisioned) — a COVERAGE GAP, kept. Those are the rows that tell an examiner where the
    ///     tool could not see, and a password-protected document is itself a concealment signal.
    ///     Silently deleting them would let a scan look complete when it was not.
    ///
    /// Whatever is dropped is still disclosed in aggregate in the footprint log, so the count is
    /// auditable and the evidentiary record stays honest — the same "classify/summarise, never
    /// silently discard" posture Gateway #19 takes with noise.
    /// </summary>
    internal static List<Fact> DropTextlessFacts(IEnumerable<Fact> facts, CollectionContext context, string moduleId)
    {
        var filter = new TextlessFilter();
        var kept = facts.Where(filter.Keep).ToList();
        kept.AddRange(filter.Finish(context, moduleId));
        return kept;
    }

    /// <summary>The textless decision, per fact, with its aggregate tallies held across the walk.
    /// Per-fact rather than per-batch because this has to run BEFORE a fact is published — see
    /// <see cref="DocumentContentWindowsRules.CreateIfWindows"/> for why publishing first was a
    /// defect. Thread-safe: the content walk calls <see cref="Keep"/> from a parallel loop.</summary>
    internal sealed class TextlessFilter
    {
        private readonly object _gate = new();
        private readonly Dictionary<string, int> _droppedByFormat = new(StringComparer.Ordinal);
        // Same drop, bucketed by the USER document root it came from — see EmitUserRootSummaries.
        private readonly Dictionary<(string Root, string Format), int> _droppedByUserRoot = new();
        private readonly Dictionary<string, int> _notProvisionedByRoot = new(StringComparer.Ordinal);
        private string? _notProvisionedError;

        public bool Keep(Fact fact)
        {
            if (ContentExtraction.IsCopyFact(fact))   // a repeat of a file whose rows were kept: it carries no text by design
                return true;
            var hasText = fact.Fields.TryGetValue("text_content", out var text) && !string.IsNullOrWhiteSpace(text);
            var hasFailure = fact.Fields.TryGetValue("extraction_error", out var error) && !string.IsNullOrWhiteSpace(error);

            if (hasFailure && IsOcrNotProvisioned(error!))
            {
                var root = fact.Fields.TryGetValue("source_root", out var r) && !string.IsNullOrWhiteSpace(r) ? r! : "(unresolved)";
                lock (_gate)
                {
                    _notProvisionedError ??= error;
                    _notProvisionedByRoot[root] = _notProvisionedByRoot.GetValueOrDefault(root) + 1;
                }
                return false;
            }

            // A binary/ciphertext body carries no text BY DESIGN — ContentSanitizer replaced it with
            // a SHA-256 and a hex preview rather than printing control bytes as a string. That is a
            // finding in its own right (the `passphrase.json` that started this was a key blob), so
            // it must survive the textless drop the same way a coverage gap does.
            var hasBinaryBody = fact.Fields.TryGetValue("content_class", out var cls) && !string.IsNullOrWhiteSpace(cls);
            if (hasText || hasBinaryBody || (hasFailure && IsCoverageGap(error!)))
                return true;

            var format = fact.Fields.TryGetValue("format", out var f) && !string.IsNullOrWhiteSpace(f) ? f! : "unknown";
            var dropRoot = fact.Fields.TryGetValue("source_root", out var sr) && !string.IsNullOrWhiteSpace(sr) ? sr! : "(unresolved)";
            lock (_gate)
            {
                _droppedByFormat[format] = _droppedByFormat.GetValueOrDefault(format) + 1;
                if (IsUserDocumentRoot(dropRoot))
                    _droppedByUserRoot[(dropRoot, format)] = _droppedByUserRoot.GetValueOrDefault((dropRoot, format)) + 1;
            }
            return false;
        }

        public List<Fact> Finish(CollectionContext context, string moduleId)
        {
            var kept = EmitSummaries(context, moduleId, _droppedByFormat, _notProvisionedByRoot, _notProvisionedError);
            kept.AddRange(EmitUserRootSummaries(context, moduleId, _droppedByUserRoot));
            return kept;
        }
    }

    internal enum LeaderOutcomeKind { Kept, Dropped, Transient }

    /// <summary>Why a copy must read its own body, or null when it may borrow its leader's result: all three digests (planned, current, leader's emitted) must agree.</summary>
    internal static string? CopyFallbackReason(string? currentSha, string? plannedSha, LeaderOutcome? outcome) =>
        currentSha is null ? "unreadable at copy time"
        : outcome is null || outcome.Kind == LeaderOutcomeKind.Transient ? "first copy did not extract without error"
        : currentSha != plannedSha ? "copy changed since the identity pass"
        : currentSha != outcome.Sha256 ? "first copy's emitted digest differs"
        : null;

    /// <summary>What the first copy of a content produced, so its repeats can mirror it: kept rows, rows all withheld as textless, or a result that may clear on retry.
    /// Carries the leader's own kept row (its concealment signals pass to the copy) and the digest it emitted (the copy must match it).</summary>
    internal sealed record LeaderOutcome(LeaderOutcomeKind Kind, bool UsedOcr, Fact? Template, Fact? Kept, string? Sha256)
    {
        public static LeaderOutcome Of(string path, IReadOnlyList<Fact> raw, IReadOnlyList<Fact> kept)
        {
            var transient = raw.Count == 0 || raw.Any(f => ContentExtraction.IsTransientError(f.Fields.GetValueOrDefault("extraction_error")));   // no rows at all: let each copy try itself
            var ocr = raw.Any(f => f.Fields.GetValueOrDefault("extraction_method") is { } m && m.Contains("ocr", StringComparison.OrdinalIgnoreCase));
            var own = raw.FirstOrDefault(f => f.Fields.GetValueOrDefault("path") == path);
            return new LeaderOutcome(transient ? LeaderOutcomeKind.Transient : kept.Count > 0 ? LeaderOutcomeKind.Kept : LeaderOutcomeKind.Dropped, ocr, raw.FirstOrDefault(),
                kept.FirstOrDefault(f => f.Fields.GetValueOrDefault("path") == path), own?.Fields.GetValueOrDefault("source_doc_sha256"));
        }
    }

    /// <summary>The one disclosure line for the identity pass: what was hashed, what was not re-read, and what a repeat still costs.</summary>
    private static void RecordIdentity(CollectionContext context, string moduleId, ContentIdentity identity, ContentIdentity.Plan plan, int copyRows, int copiesDropped, IReadOnlyDictionary<string, int> copyFallbacks)
    {
        var c = identity.Counters();
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{c.Hashed:N0} files were hashed so identical copies are read only once (content identity). They were SHA-256-hashed ({c.BytesHashed:N0} bytes, {c.HashSeconds:0.0}s summed across cores); " +
            $"{plan.Distinct:N0} distinct content(s) among the {plan.Hashed:N0} file(s) that shared a size with another candidate; " +
            $"{plan.LeaderOf.Count:N0} byte-identical copy file(s) were not re-extracted ({copyRows:N0} reported as a light row naming the first copy found in sweep order, a copy under a user document folder preferred, " +
            $"{copiesDropped:N0} withheld since that first copy held no readable text, {copyFallbacks.Values.Sum():N0} read in full instead{(copyFallbacks.Count == 0 ? "" : " (" + string.Join(", ", copyFallbacks.OrderBy(kv => kv.Key, StringComparer.Ordinal).Select(kv => $"{kv.Key}: {kv.Value:N0}")) + ")")}); " +
            $"{c.BytesNotReread:N0} bytes not re-read; {c.OcrAvoided:N0} OCR run(s) avoided; {c.UniqueSizeSkipped:N0} file(s) with a size no other candidate has were not pre-hashed (they cannot be a copy); " +
            $"{c.TimedOut:N0} file(s) not fingerprinted: read exceeded {identity.Deadline.TotalSeconds:0}s (each treated as unique and left to the extractor's own per-file deadline; a blocked read's thread cannot be killed and stays parked until the read returns or the process exits). " +
            "A copy is an exact SHA-256 match only, never a name or size guess. Each copy keeps its own path, folder, source folder and noise classification; its text is not repeated, " +
            "so a keyword, PII or YARA hit on the content is reported once with every copy path listed on it.");
    }

    /// <summary>Drops every candidate that must never be read: a macOS cloud-only (dataless) file, whose read makes iCloud download it
    /// (network egress and a change on the target), and anything not a regular file (a FIFO open blocks until a writer appears). Disclosed with counts.</summary>
    internal static List<string> ReadableCandidates(List<string> candidates, FootprintLog footprint, string moduleId, int workers)
    {
        var verdict = new byte[candidates.Count];   // 0 read, 1 dataless, 2 not a regular file
        Parallel.For(0, candidates.Count, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, workers) }, i =>
            verdict[i] = HostFileStat.IsRegularFile(candidates[i]) == false ? (byte)2 : HostFileStat.IsDataless(candidates[i]) ? (byte)1 : (byte)0);
        var kept = candidates.Where((_, i) => verdict[i] == 0).ToList();
        var dataless = verdict.Count(v => v == 1);
        var special = verdict.Count(v => v == 2);
        if (OperatingSystem.IsMacOS())
            footprint.Record(FootprintKind.Other, moduleId,
                $"{dataless:N0} cloud-only file(s) were not read. These (dataless) files are not stored on this disk — reading would trigger an iCloud download " +
                "(network egress and a change to the target's local cache). Each still appears in the file-metadata artefacts; its content is in the cloud account, not on this disk.");
        footprint.Record(FootprintKind.Other, moduleId,
            $"{special:N0} special file(s) were not read. They are not regular files (FIFO, socket or device) — opening one can block forever and it holds no document.");
        return kept;
    }

    /// <summary>A source_root that is one of the user's own document folders, rather than the
    /// catch-all bucket for everything else on the volume.</summary>
    private static bool IsUserDocumentRoot(string root) =>
        !string.Equals(root, "(other)", StringComparison.Ordinal)
        && !string.Equals(root, "(unresolved)", StringComparison.Ordinal);

    /// <summary>A file the user put in Pictures, Desktop or Downloads that was opened and yielded no
    /// readable text is dropped as textless — correctly, since Document Content reports CONTENT and a
    /// photo of a person has none. But dropping ~1,300 of the operator's own photos into a single
    /// footprint line made the exhibit look as though the image sweep had not run.
    ///
    /// MEASURED on the W11 real-host sweep: tesseract ran on 7,586 images — 988 in Pictures, 357 on
    /// Desktop, 82 in Downloads — and 91 OCR rows reached the report. The work was done and the
    /// result was invisible.
    ///
    /// So the count is reported as a ROW per (user root, format), not per file: §2c aggregation, a
    /// handful of rows instead of thousands, and the same shape the OCR-not-provisioned bucket above
    /// already uses. The files themselves remain fully reported by the file-metadata artifacts, which
    /// is where a file that has no content belongs.</summary>
    private static List<Fact> EmitUserRootSummaries(
        CollectionContext context, string moduleId, Dictionary<(string Root, string Format), int> byRoot)
    {
        var rows = new List<Fact>();
        if (byRoot.Count == 0)
            return rows;

        foreach (var ((root, format), count) in byRoot.OrderByDescending(kv => kv.Value))
            rows.Add(new Fact(moduleId, "Document Content", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["path"] = $"{count:N0} {format} file(s) in this folder were examined and contained no readable text",
                    ["source_root"] = root,
                    ["format"] = format,
                    ["extraction_method"] = "examined-no-text",
                    ["textless_file_count"] = count.ToString(),
                }));

        var total = byRoot.Values.Sum();
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{total:N0} files in the user's own document folders held no readable text. They were opened " +
            "successfully and contained no readable text — most often a photograph with no writing in it. " +
            $"Reported as {rows.Count:N0} summary row(s), one per folder and format, rather than one row per " +
            "file: the files are individually reported by the file-metadata artefacts, and a thousand " +
            "empty-bodied rows here would bury the documents that do carry text. The count is stated so the " +
            "absence of image rows is never mistaken for the image sweep not having run.");
        return rows;
    }

    private static List<Fact> EmitSummaries(
        CollectionContext context, string moduleId,
        Dictionary<string, int> droppedByFormat,
        Dictionary<string, int> notProvisionedByRoot,
        string? notProvisionedError)
    {
        var kept = new List<Fact>();
        foreach (var (root, count) in notProvisionedByRoot)
        {
            kept.Add(new Fact(moduleId, "Document Content", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["path"] = $"{count:N0} image/PDF file(s) in this source root — OCR not provisioned this run",
                    ["source_root"] = root,
                    ["extraction_error"] = notProvisionedError,
                    ["ocr_not_provisioned_count"] = count.ToString(),
                }));
        }

        if (notProvisionedByRoot.Count > 0)
        {
            var total = notProvisionedByRoot.Values.Sum();
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Text recognition (OCR) is not installed on the sidecar. {total:N0} image/PDF file(s) " +
                $"across {notProvisionedByRoot.Count:N0} source root(s) could not be transcribed. Reported as " +
                "one summary row per source root (naming the count), not one row per file. Per-file OCR " +
                "failures (a specific image that timed out, or an incompatible sidecar binary) are still " +
                "reported per file below — this bucket is only the sidecar-wide 'nothing to OCR with' case.");
        }

        if (droppedByFormat.Count > 0)
        {
            var breakdown = string.Join(", ", droppedByFormat.OrderByDescending(kv => kv.Value).Select(kv => $"{kv.Key}={kv.Value}"));
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{droppedByFormat.Values.Sum()} files held no text and have no artefact. They were opened and yielded no text, so no " +
                $"artefact was emitted for them ({breakdown}). These were read successfully and simply contain no " +
                "readable text (e.g. a photo with no writing in it) — files that could not be read are kept and " +
                "reported instead, so this figure never hides a coverage gap.");
        }

        return kept;
    }

    /// <summary>True when an <c>extraction_error</c> means "the content exists but this run could not
    /// read it" — a gap the examiner must see — rather than "there was nothing to extract".</summary>
    private static bool IsCoverageGap(string error) =>
        error.Contains("cap", StringComparison.OrdinalIgnoreCase)
        || error.Contains("not provisioned", StringComparison.OrdinalIgnoreCase)
        || error.Contains("deadline", StringComparison.OrdinalIgnoreCase)
        || error.Contains("budget", StringComparison.OrdinalIgnoreCase)
        || error.Contains("timeout", StringComparison.OrdinalIgnoreCase)
        || error.Contains("Exception", StringComparison.Ordinal)
        || error.Contains("incompatible", StringComparison.OrdinalIgnoreCase)
        || error.Contains("encrypted", StringComparison.OrdinalIgnoreCase)
        || error.Contains("password", StringComparison.OrdinalIgnoreCase)
        || error.Contains("OCR turned off", StringComparison.Ordinal);

    /// <summary>D-OCRFAIL: the ONE sidecar-wide coverage gap (never a per-file one) — the exact
    /// message <see cref="OcrSidecarRunner"/> returns when the tesseract binary/tessdata is absent,
    /// identical for every image/PDF this run touches.</summary>
    private static bool IsOcrNotProvisioned(string error) =>
        error.Contains("not provisioned on sidecar", StringComparison.OrdinalIgnoreCase);

    /// <summary>LOW-3 hardening (security audit): a failed purge used to be swallowed silently —
    /// decoded attachment bytes and rendered page images can be real evidentiary content, so a
    /// reader of the footprint log must be told the residual path survives, not left to assume the
    /// "purged on exit" disclosure at the top of <see cref="CollectAsync"/> always holds. Split out
    /// as its own unit (mirrors <see cref="ExtractWithDeadlineAsync"/>) so a test can force a real
    /// delete failure and assert the disclosure directly.</summary>
    internal static void PurgeScratchDir(string scratchDir, FootprintLog footprint, string moduleId)
    {
        try { Directory.Delete(scratchDir, recursive: true); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            footprint.Record(FootprintKind.Other, moduleId,
                $"The temporary working folder could not be deleted. Failed to purge the ephemeral scratch dir '{scratchDir}' — " +
                $"{ex.GetType().Name}: {ex.Message}. This path may still hold decoded attachment bytes " +
                "and/or rendered page images and should be checked/removed manually.");
        }
    }

    /// <summary>
    /// HIGH-1 hardening (security audit): races <paramref name="extract"/> against
    /// <paramref name="deadline"/>. Returns the real facts if extraction wins; otherwise abandons
    /// the (uncancellable, synchronous-underneath) extraction Task, discloses the timeout, and
    /// returns a single <see cref="ContentExtraction.TimeoutDegradedFact"/> so the caller's normal
    /// fact/progress bookkeeping treats a timeout exactly like any other single-fact result. Split
    /// out of <see cref="CollectAsync"/>'s per-file body as its own unit so a test can inject a
    /// slow <paramref name="extract"/> factory + a short <paramref name="deadline"/> without
    /// waiting on a REAL hang.
    /// </summary>
    internal static async Task<IReadOnlyList<Fact>> ExtractWithDeadlineAsync(
        string moduleId, string path, TimeSpan deadline, FootprintLog footprint,
        Func<CancellationToken, Task<IReadOnlyList<Fact>>> extract, CancellationToken ct)
    {
        var extractTask = extract(ct);
        var winner = await Task.WhenAny(extractTask, Task.Delay(deadline, ct));
        if (winner == extractTask)
            return await extractTask;

        // A genuine scan-wide cancellation ALSO makes the delay "win" (a cancelled Task is a
        // completed Task for Task.WhenAny) — distinguish that from an actual per-file timeout so a
        // real Ctrl-C/cancel still propagates as OperationCanceledException instead of being
        // reported as a content-extraction timeout.
        ct.ThrowIfCancellationRequested();

        // HIGH-1: this is a genuine timeout. We CANNOT forcibly kill the underlying synchronous
        // parse (OpenMcdf/NPOI/PdfPig observe no cancellation token) — abandon it and move the
        // scan on. Observe its eventual fault so it never surfaces as an unobserved-task-exception
        // process crash once it does finish (if ever).
        _ = extractTask.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously);

        footprint.Record(FootprintKind.Other, moduleId,
            $"{System.IO.Path.GetFileName(path)} took too long to read and was skipped. '{path}' exceeded the {deadline.TotalSeconds:0}s per-file wall-clock deadline — " +
            "possible malformed/hostile container (a crafted OLE2 directory cycle can hang the underlying parser " +
            "indefinitely; a known OpenMcdf 2.3.0 DoS shape, GHSA-5qwm-7pvp-w988/GHSA-jxpf-xq2m-q525). The scan " +
            "moved on to the next file; the abandoned parse may continue running on its own worker thread until " +
            "process exit (a documented residual risk).");
        return new[] { ContentExtraction.TimeoutDegradedFact(moduleId, path, deadline) };
    }

    /// <summary>
    /// Targeted, bounded-depth, extension-filtered enumeration of <paramref name="targetPath"/> —
    /// never a sequential full-disk crawl (CLAUDE.md). A single supported FILE path is accepted
    /// directly (useful for a one-document Lab-Mode run); a directory is walked with the same
    /// IgnoreInaccessible/no-reparse-point posture <c>FileCategoryEngine</c> already uses.
    ///
    /// BUG FIX (real-host Linux sweep, two runs 1.5h apart): this used to be one
    /// <c>Directory.EnumerateFiles(targetPath, "*", RecurseSubdirectories: true)</c> call wrapped in a
    /// single try/catch. That enumerator is LAZY, so the try wraps the ENTIRE recursive traversal —
    /// one IOException raised anywhere mid-walk (measured: `/proc/&lt;pid&gt;/net` throwing EINVAL for
    /// an exiting process, a routine procfs race) escaped the enumerator and abandoned every remaining
    /// file, silently keeping only what had been gathered before that point. On the real host this
    /// dropped 44 user documents (seeded case evidence included) between two otherwise-identical
    /// sweeps, with one footprint line reading like a minor skip. The walk below enumerates one
    /// directory at a time so a failure costs that subtree, never the rest of the walk.
    ///
    /// <paramref name="enumerateFiles"/>/<paramref name="enumerateDirectories"/> are a pure test seam
    /// (default to the real filesystem) — internal so a test can inject a stub that throws for one
    /// directory to prove the walk survives it, without depending on a real procfs race.
    /// </summary>
    /// <summary>D-C1: resolves a root to an absolute, separator-trimmed form for comparison. Returns
    /// null for an unresolvable path rather than throwing — an unresolvable exclusion root excludes
    /// nothing, it never crashes the walk.</summary>
    private static string? NormalizeRootForComparison(string path)
    {
        try { return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { return null; }
    }

    /// <summary>True when <paramref name="dir"/> IS <paramref name="root"/> or lies below it.</summary>
    private static bool IsUnderOrEqual(string dir, string root) =>
        dir.Equals(root, StringComparison.OrdinalIgnoreCase)
        || dir.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    internal static List<string> EnumerateCandidates(
        string targetPath, FootprintLog footprint, string moduleId, HostOs hostOs,
        Func<string, IEnumerable<string>>? enumerateFiles = null,
        Func<string, IEnumerable<string>>? enumerateDirectories = null,
        IReadOnlyList<string>? excludedRoots = null,
        OwnRunPaths? ownPaths = null,
        IEnumerable<(string MountPoint, string FsType)>? mounts = null)
    {
        // Never cross into a volume the operator did not select (seam: tests inject a synthetic mount table).
        var boundary = mounts is null ? MountBoundary.For(targetPath, hostOs) : new MountBoundary(targetPath, hostOs, mounts);
        var priorRuns = new List<string>();
        enumerateFiles ??= dir => Directory.EnumerateFiles(dir, "*", PerDirectoryEnumOptions);
        enumerateDirectories ??= dir => Directory.EnumerateDirectories(dir, "*", PerDirectoryEnumOptions);
        // D-C1: normalized so a trailing separator or relative segment doesn't defeat the comparison
        // in IsUnderOrEqual below.
        var normalizedExcludedRoots = (excludedRoots ?? Array.Empty<string>())
            .Select(NormalizeRootForComparison).Where(r => r is not null).Select(r => r!).ToList();

        var results = new List<string>();
        var skippedSystem = 0;
        var skippedVendor = 0;
        var skippedAppleDouble = 0;
        var prunedPseudoFs = new List<string>();
        var prunedSelfExclusion = new List<string>();
        var failedSubtrees = new List<(string Dir, string Reason)>();

        if (File.Exists(targetPath))
        {
            if (ContentExtraction.FormatFor(targetPath) is not null)
                results.Add(targetPath);
            return results;
        }

        if (!Directory.Exists(targetPath))
            return results;

        Walk(targetPath, depth: 0);

        boundary.Disclose(footprint, moduleId, "Content Extraction", targetPath);
        if (priorRuns.Count > 0)
            footprint.Record(FootprintKind.Other, moduleId,
                $"{priorRuns.Count:N0} earlier report folders were not read. The earlier ForenSight output folder(s) under '{targetPath}' were not " +
                $"traversed — {string.Join(", ", priorRuns.Take(20))}{(priorRuns.Count > 20 ? $", and {priorRuns.Count - 20} more" : "")}. " +
                "Each holds facts.json, footprint.json and SHA256SUMS.txt side by side: a report ForenSight wrote, so its " +
                "contents are our own output, never evidence of the person whose machine this is.");

        if (skippedVendor > 0)
            footprint.Record(FootprintKind.Other, moduleId,
                $"{skippedVendor:N0} program files were not read. File(s) under the operating system's own " +
                "application-payload tree were not read — on Windows anything under Program Files, " +
                "Program Files (x86) or ProgramData; on macOS /Applications, /System/Applications and the " +
                "shared Application Support and Homebrew payload trees; on Linux the flatpak/snap payload " +
                "and the packaged doc/man/locale/icon/theme trees. These hold what an installer laid down, " +
                "not what a person wrote. On Windows this costs nothing at all, and that is why it is allowed " +
                "rather than merely fast: a Document Content row under those roots is already classified by " +
                "Vendor folder rule and dropped non-rescuably, so the walk was reading, OCR-ing and hashing files " +
                "whose rows are deleted before the report is written. Measured on the real host that " +
                "justified this: 7,586 OCR spawns produced 91 surviving image rows, and 81.2% of those " +
                "spawns were outside the user's own folders. Not skipped: /usr/local and /opt " +
                "on Linux, where locally installed software is exactly where a planted binary blends in; " +
                "and every user profile on every OS. A tree the operator names directly with --target is " +
                "always walked, so pointing --target at one of these turns this off for that run.");

        footprint.Record(FootprintKind.Other, moduleId,
            $"{skippedAppleDouble:N0} macOS side files were skipped. Skipped macOS '._' AppleDouble side file(s) whose real file was read " +
            "(filesystem machinery macOS writes beside every file on exFAT/FAT/SMB; an orphan '._' with no sibling is kept).");

        if (skippedSystem > 0)
            footprint.Record(FootprintKind.Other, moduleId,
                SystemPathExclusions.DisclosureFor("Content Extraction", skippedSystem, targetPath, hostOs));

        if (prunedPseudoFs.Count > 0)
            footprint.Record(FootprintKind.Other, moduleId,
                $"System-generated folders were not read. Kernel pseudo-filesystem root(s) under '{targetPath}' were not traversed " +
                $"at all — {string.Join(", ", prunedPseudoFs)}. These are synthetic, process-generated on every " +
                "read, contain no user documents by construction, and enumerating a live PID's transient entries " +
                "can race the kernel (this is what caused the IOException below on a prior run). Point --target " +
                "directly at one of them to override.");

        // D-C1: on-scene the examiner's own sidecar/output tree can be mounted INSIDE the target
        // being swept (e.g. copied to /home/priyanshu/sidecar for the run), so the keyword/regex/PII
        // lists ended up indexed against themselves — 46 hits on a real sweep were the tool reading
        // its own operator-supplied inputs and its own repo copy, not evidence.
        if (prunedSelfExclusion.Count > 0)
            footprint.Record(FootprintKind.Other, moduleId,
                $"The tool's own folders were not read. {prunedSelfExclusion.Count} director" +
                (prunedSelfExclusion.Count == 1 ? "y" : "ies") +
                $" under '{targetPath}' were not traversed — {string.Join(", ", prunedSelfExclusion)} — since " +
                "each is the resolved sidecar base directory or the --output report folder for this very run (which also " +
                "holds this run's .forensight-scratch working copies). Either can legitimately sit inside --target on-scene " +
                "(the examiner's own USB or the report destination); reading them back would index ForenSight's own " +
                "keyword/regex/PII lists and its own report against itself, not evidence.");

        if (failedSubtrees.Count > 0)
        {
            var shown = string.Join("; ", failedSubtrees.Take(20).Select(t => $"'{t.Dir}' ({t.Reason})"));
            var more = failedSubtrees.Count > 20 ? $", and {failedSubtrees.Count - 20} more" : "";
            footprint.Record(FootprintKind.Other, moduleId,
                $"Some folders could not be fully listed. {failedSubtrees.Count} subtree(s) under '{targetPath}' could not be fully " +
                $"enumerated and were skipped from that point down — {shown}{more}. The rest of the walk under " +
                "'" + targetPath + "' continued normally; only files inside the named subtree(s) are missing " +
                "from this run's candidates.");
        }

        return results;

        // One directory at a time, deliberately non-recursive at the API level: a failure enumerating
        // `dir` itself, or one of its immediate children, is contained to `dir`'s own subtree — it can
        // no longer unwind past every directory already queued to be walked.
        void Walk(string dir, int depth)
        {
            if (depth > MaxRecursionDepth)
                return;

            if (SystemPathExclusions.IsPseudoFilesystemRoot(dir, targetPath, hostOs))
            {
                prunedPseudoFs.Add(dir);
                return;
            }

            // D-C1: never walk into the sidecar base directory or the --output folder, wherever
            // they happen to sit under --target.
            var normalizedDir = NormalizeRootForComparison(dir);
            if (normalizedDir is not null && (normalizedExcludedRoots.Any(root => IsUnderOrEqual(normalizedDir, root))
                                              || ownPaths?.IsOwn(normalizedDir) == true))
            {
                prunedSelfExclusion.Add(dir);
                return;
            }

            if (boundary.ShouldSkip(dir))
                return;
            if (depth > 0 && SystemPathExclusions.IsForenSightRunFolder(dir))   // a run folder named directly as --target is still read
            {
                priorRuns.Add(dir);
                return;
            }

            try
            {
                foreach (var entry in enumerateFiles(dir))
                {
                    if (ContentExtraction.FormatFor(entry) is null)
                        continue;
                    if (AppleDouble.IsTwinOfExistingFile(entry))
                    {
                        skippedAppleDouble++;
                        continue;
                    }
                    // CLAUDE.md §3.1 — stock OS trees are skipped before any read, so the cost is never
                    // paid rather than paid and then filtered. On the measured host this is what stopped
                    // 1,340 OCR runs against Ubuntu's icon theme.
                    if (SystemPathExclusions.IsStockSystemPath(entry, targetPath, hostOs)
                        // Config and state trees another collector already parses properly. A generic
                        // text sweep over them only ever produced rows with nothing in them.
                        || SystemPathExclusions.IsDelegatedConfigTree(entry, targetPath, hostOs))
                    {
                        skippedSystem++;
                        continue;
                    }
                    // The OS's application-payload tree. Counted separately from the stock-path skip
                    // above because it is a different claim with a different justification, and each
                    // has to be defensible on its own in the footprint.
                    if (SystemPathExclusions.IsVendorPayloadTree(entry, targetPath, hostOs))
                    {
                        skippedVendor++;
                        continue;
                    }
                    results.Add(entry);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                failedSubtrees.Add((dir, $"{ex.GetType().Name}: {ex.Message}"));
                return;
            }

            IEnumerable<string> subdirs;
            try
            {
                subdirs = enumerateDirectories(dir);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                failedSubtrees.Add((dir, $"{ex.GetType().Name}: {ex.Message}"));
                return;
            }

            foreach (var subdir in subdirs)
                Walk(subdir, depth + 1);
        }
    }
}
