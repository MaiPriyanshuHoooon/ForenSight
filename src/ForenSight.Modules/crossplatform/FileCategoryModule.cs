using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// File Category Scanner — Gateway Review #3 (docs/gateways/file-category.md), approved
/// 2026-07-17, Option C (embedded JSON catalog + Lab-Mode external override, single-pass
/// targeted parallel walk, magic-number confirm on name/path candidates only). One
/// registry-visible parent module whose facts are partitioned into per-category sub-artifacts
/// (SubArtifact = the catalog category, e.g. "Crypto Wallet Files") so the report's
/// data-driven three-level nav picks each category up automatically — mirrors
/// OsMetricsModule/BrowserArtifactsModule's parent-module shape, but fans out by CATALOG
/// CATEGORY rather than by per-OS sub-collector, since the walk engine itself is genuinely
/// cross-platform (only the catalog's root-resolution differs per OS).
///
/// v1 ships the 11 non-browser OUTRIDER categories (gateway §5 #5); Web Browsers are Gateway
/// #2's (crossplatform.browser), never duplicated here.
/// </summary>
public sealed class FileCategoryModule : ICollectorModule
{
    // Lab can mean --hash-all whole-volume walks; Live Triage stays a targeted, parallel-safe walk.
    public ModuleLoad LoadFor(CollectionContext context) => context.LabMode ? ModuleLoad.VolumeScan : ModuleLoad.None;

    public string Id => "crossplatform.filecategory";
    public string DisplayName => "File Types";

    public IReadOnlySet<HostOs> SupportedOs { get; } =
        new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): return empty cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();

        using var atimeFallbacks = ReadOnlyOpen.BeginFallbackScope(context.Footprint, Id);

        // Encryption/FDE §9.2 file-triage (docs/gateways/encryption-fde.md §4 Option C): only when
        // the operator opted in do we ask the walk to also collect its unclassified residue — the
        // sink stays null otherwise, so the walk is byte-identical to a plain File Category scan.
        var residueSink = context.EncryptionFileTriageEnabled
            ? new System.Collections.Concurrent.ConcurrentBag<string>()
            : null;

        // VM disk walk rows are held back from live publish: the VM stage folds them into one row per logical disk (§2c), and a published row cannot be withdrawn.
        var walkContext = context with { PublishFacts = b => context.PublishFacts(b.Where(f => f.SubArtifact != VirtualMachineCollector.DiskSubArtifact).ToList()) };
        var facts = await FileCategoryEngine.ScanAsync(Id, walkContext, cancellationToken, residueSink);

        var categoryMatches = facts.Where(f => f.Fields.ContainsKey("category")).ToList();

        // ---- opt-in collection-time hashing (docs/gateways/keyword-hash.md §0.1/§3 MAG24, §5 #6) ----
        // OFF by default: this stays a zero-read no-op unless the operator actually loaded a
        // known-bad sidecar hashset, so without one this module's behavior (and its no-file-body-
        // read / no-atime posture) is byte-for-byte unchanged. Hashing is layered here in the
        // MODULE, after the engine's metadata-only walk, rather than inside the walk itself — the
        // walk's facts already carry path + size_bytes, so the prefilter needs zero extra target
        // reads and the engine stays untouched.
        // Encryption/FDE §9.2 file-triage rides here, AFTER the metadata walk, the same way the
        // hash provider does — EFS bit on matched files + archive-encryption bit / entropy on the
        // residue. Additive: it appends neutral facts, never mutates the walk's own facts.
        var encryptionFacts = new List<Fact>();
        if (residueSink is not null)
        {
            var matchedFiles = categoryMatches
                .Select(f => f.Fields.GetValueOrDefault("path"))
                .Where(p => p is not null)
                .Select(p => p!)
                .ToList();
            encryptionFacts.AddRange(EncryptionFileTriage.Run(Id, matchedFiles, residueSink.ToArray(), context));
        }

        var knownBad = HashsetLoader.LoadKnownBadSizeIndex(context.SidecarBaseDirectory, Id, context.Footprint);
        var hashFacts = new List<Fact>();

        // Known-good sets deliberately never trigger hashing (gateway §5 #7: they are "a lookup on
        // already-computed hashes," never a reason to read a new file). The consequence is easy to
        // miss and impossible to see in a report: with an NSRL index but NO known-bad set, nothing
        // is hashed, so nothing can be suppressed, and the run looks identical to one where NSRL
        // simply matched nothing. Say which it was.
        if (!knownBad.AnySetLoaded && HashsetLoader.AnyKnownGoodSetPresent(context.SidecarBaseDirectory))
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                "No files were hashed: a known-good hashset is present but no known-bad set is loaded, so no file " +
                "was hashed this run — known-good sets never promote a file to a full-content read on their own " +
                "(they suppress already-computed hashes). Known-good suppression therefore had nothing to act " +
                "on: this run's zero suppressions mean 'nothing was hashed', not 'nothing matched'. Load a " +
                "known-bad set alongside it to enable collection-time hashing.");
        }

        if (knownBad.AnySetLoaded)
        {
            // Beyond the catalog's own matches, sweep the directories an investigator looks in
            // first — a dropper in Downloads matches no wallet/VPN/P2P rule, so before this the one
            // place that matters most in a malware case was invisible to the hash tier.
            //
            // But the sweep's COST depends entirely on whether the loaded set carries sizes:
            //  • sized set   → the prefilter rejects a non-candidate from directory metadata alone,
            //                  so widening the candidate list costs no file reads at all. Always on.
            //  • sizeless set → nothing can be prefiltered, so a wide sweep means opening EVERY file
            //                  under Downloads/Desktop/removable. Measured at 3,688 files / 6.12 GB
            //                  on a real host. That is a deliberate lab decision, never something an
            //                  on-scene pass should do unasked, so it needs --hash-all.
            var sweepIsFree = knownBad.Sizes.Count > 0;
            var sweepWide = sweepIsFree || context.HashAllOptIn;

            var highValue = sweepWide
                ? HighValueHashTargets.Resolve(Id, context,
                    FileCategoryEngine.ResolveRemovableRoots(context.HostOs, context.TargetPath))
                : Array.Empty<(string Path, long? SizeBytes)>();

            var walkCandidates = categoryMatches
                .Select(f => (
                    Path: f.Fields.GetValueOrDefault("path"),
                    Size: long.TryParse(f.Fields.GetValueOrDefault("size_bytes"), out var s) ? s : (long?)null))
                .Where(c => c.Path is not null)
                .Select(c => (Path: c.Path!, Size: c.Size))
                .ToList();

            // The same file can be both a category match and a Downloads resident; hashing it twice
            // would double the read and double the fact.
            var candidates = walkCandidates
                .Concat(highValue)
                .DistinctBy(c => c.Path, StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (knownBad.Sizes.Count > 0)
            {
                // Honest footprint disclosure (§4): hashing is an EXTRA full-content read per
                // promoted candidate, beyond the walk's metadata-only posture. Each individual
                // promoted read is logged by FileHashProvider; this entry discloses the tier ran.
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Matching files are hashed to check them against the known-bad list. Operator-loaded known-bad hashset(s) enabled collection-time hashing — " +
                    $"{knownBad.Sizes.Count} distinct file size(s) in the MAG24 prefilter. Only category-matched " +
                    "files whose size appears in a loaded set are opened for a full-content MD5/SHA256 read (each " +
                    "one logged individually below); this read uses the standard file API with a read-only shared " +
                    "handle, so it carries the same atime posture already disclosed for Stage-2 signature reads.");
                hashFacts.AddRange(FileHashProvider.ComputeHashFacts(Id, candidates, knownBad.Sizes, context, cancellationToken));
            }

            // Live Triage: a size-less set opens EVERY category match for a full read and, on a real laptop,
            // matched nothing. Known-malware matching on scene is the running-process check (Live System).
            if (knownBad.HasSizelessSet && !context.LabMode)
                context.Footprint.Record(FootprintKind.Other, Id,
                    "Files were not hashed against the size-less known-bad list in Live Triage. Size-less known-bad hashset(s) were not used to hash category-matched files — " +
                    "Live Triage. That pass opens every matched file for a full read; it runs in Lab Mode. Running " +
                    "processes and persistence targets are still hashed and matched (Live System). A size-prefiltered " +
                    "set above is unaffected, since it opens only files whose exact size is in the set.");
            else if (knownBad.HasSizelessSet)
            {
                // B1 fix: a plain hash-per-line known-bad list (the common abuse.ch/MalwareBazaar MD5
                // export shape) carries no sizes at all, so it can never drive the MAG24 prefilter —
                // without this fallback it would silently match nothing. Hash every category-matched
                // candidate instead (still bounded by FileHashProvider.MaxHashBytes), skipping any
                // path the sized pass above already hashed so this never reads a file twice.
                var alreadyHashed = hashFacts.Select(f => f.Fields["path"]).ToHashSet(StringComparer.Ordinal);

                // A size-less set cannot prefilter, so every candidate handed to it IS opened.
                // Scope it to the catalog's own matches unless the operator asked for the wide
                // sweep explicitly — otherwise loading one plain hash-per-line list silently turns
                // every Live Triage scan into a multi-gigabyte read of three whole directories.
                var sizelessScope = context.HashAllOptIn ? candidates : walkCandidates;
                var remaining = sizelessScope.Where(c => !alreadyHashed.Contains(c.Path));

                if (!context.HashAllOptIn && highValue.Count > 0)
                    context.Footprint.Record(FootprintKind.Other, Id,
                        $"Files in important folders were not hashed against the size-less list. The high-value directory sweep contributed {highValue.Count:N0} candidate(s) for " +
                        "the size-prefiltered pass, but they were not handed to the size-less pass. A " +
                        "size-less hashset cannot prefilter, so doing so would open every one of them — about " +
                        "6.12 GB on a real host. Those files were therefore not hashed against the size-less set(s) " +
                        "and a non-match for them is not a clearance. Re-run with --lab --hash-all to include them.");

                context.Footprint.Record(FootprintKind.Other, Id,
                    "Every matching file was fully read and hashed, since the known-bad list has no sizes. A size-less known-bad hashset was loaded (no per-entry sizes to " +
                    "prefilter on) — falling back to hashing every category-matched candidate file " +
                    "bounded by the same per-file size cap as the " +
                    "prefiltered path. Each promoted read is logged individually below.");
                hashFacts.AddRange(FileHashProvider.ComputeHashFacts(Id, remaining, sizeIndex: null, context, cancellationToken));
            }
        }

        // Post-walk intelligence stage: reads each matched application's own state store to turn
        // "installed" into "used, and here is what for". Layered like the two stages above —
        // additive only, and individually contained, so one malformed store cannot lose the walk.
        context.Footprint.Record(FootprintKind.Other, Id,
            "A small set of application settings files was opened read-only. The post-walk intelligence stage opens a small, fixed set of application config and " +
            "state files (torrc and Tor's state file, torrent resume stores, VeraCrypt/TrueCrypt history, " +
            "BleachBit/CCleaner config, OpenVPN/WireGuard profiles, Steam loginusers.vdf, cloud-client account " +
            "config, and hypervisor inventories). These are ordinary read-only opens, so on a filesystem that " +
            "records access times they advance atime on those specific files — the same posture already disclosed " +
            "for Stage-2 signature reads and hashing, now extended to this stage. mtime and ctime are never " +
            "modified, and no message body, container, or virtual disk content is opened.");

        var intelligenceFacts = await CategoryIntelligence.RunAsync(Id, facts, context, cancellationToken);
        var walletDeepParseFacts = await RunWalletDeepParseAsync(facts, context, cancellationToken);

        // Drop only the walk rows a consolidated disk names; if the VM stage failed, every walk row survives.
        var absorbed = intelligenceFacts.Where(f => f.SubArtifact == VirtualMachineCollector.DiskSubArtifact && f.Fields.ContainsKey("extents"))
            .SelectMany(VirtualMachineCollector.PiecePaths).ToHashSet(StringComparer.Ordinal);
        if (absorbed.Count > 0)
            facts = facts.Where(f => f.SubArtifact != VirtualMachineCollector.DiskSubArtifact || !absorbed.Contains(f.Fields.GetValueOrDefault("path") ?? "")).ToList();

        var result = facts.Concat(encryptionFacts).Concat(hashFacts).Concat(intelligenceFacts).Concat(walletDeepParseFacts).ToList();

        // Where any stage wrote into a sub-artifact the walk also populated, the walk's own rows are
        // labelled so the report can split that sub-artifact into one panel per record shape instead
        // of one table whose columns are blank on most of its rows. Applied to the COMPLETE fact set
        // (every stage above, including wallet facts computed after this point) so a set appended
        // later can never slip past unstamped.
        return CategoryIntelligence.EnsureConsistentRecordTypePerSubArtifact(result);
    }

    // A3 crypto-wallet deep parse (docs/CAPABILITY-GAPS.md A3, Gateway #3 §5, already approved) —
    // Lab-Mode-only, layered AFTER the walk exactly like EncryptionFileTriage/the hash tier above.
    private async Task<IReadOnlyList<Fact>> RunWalletDeepParseAsync(
        IReadOnlyList<Fact> walkFacts, CollectionContext context, CancellationToken ct)
    {
        if (!context.LabMode)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                "Cryptocurrency wallet files were not parsed in depth (Lab Mode only). Wallet deep parse (wallet-file internals + browser-extension wallet LevelDB, e.g. " +
                "MetaMask) is Lab Mode only (full structural parsing is beyond Live Triage's on-scene " +
                "budget) — skipped for this run. Re-run with --lab to parse wallet file internals and " +
                "scan Chromium wallet-extension storage.");
            return Array.Empty<Fact>();
        }

        var scratchDir = context.NewScratchPath("forensight-wallet-scratch");
        try
        {
            Directory.CreateDirectory(scratchDir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Cryptocurrency wallet files were not parsed in depth. Could not create scratch directory '{scratchDir}' — {ex.GetType().Name}: {ex.Message}. Stage skipped.");
            return Array.Empty<Fact>();
        }

        // M1 fix: disclosed unconditionally — a WAL-mode wallet.dat gets byte-copied here.
        context.Footprint.Record(FootprintKind.Other, Id,
            $"A temporary working folder was created for wallet copies. Scratch directory '{scratchDir}' created for locked-DB WAL copies — inside this run's scratch root in --output (the operator's output media unless --output is on the target), not the host's temp folder; deleted before this stage returns, and the whole scratch root is deleted again at run end.");

        try
        {
            var walletContents = await WalletFileParser.RunAsync(Id, walkFacts, scratchDir, context, ct);
            var browserWallets = BrowserWalletExtensions.Run(Id, context);
            return walletContents.Concat(browserWallets).ToList();
        }
        // Security-audit BLOCKING 3/4 containment: an uncaught bug anywhere in this hand-rolled,
        // adversarial-bytes stage must never wipe the walk/encryption/hash Facts it's concatenated with.
        catch (Exception ex)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                $"The wallet deep-parse stage stopped early. It was aborted by an unexpected {ex.GetType().Name}: {ex.Message}. Every other File Category artifact is unaffected.");
            return Array.Empty<Fact>();
        }
        finally
        {
            try { Directory.Delete(scratchDir, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
