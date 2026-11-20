using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// The File Category Scanner walk engine (docs/gateways/file-category.md §4 Option C, §5 —
/// LOCKED decisions). Resolves catalog rules to concrete directory roots (never a hardcoded
/// absolute path — <see cref="BrowserHomes"/> home discovery + a handful of fixed OS-level
/// system locations), collapses every rule sharing an exact (directory, recursion, entry-kind)
/// shape into ONE enumeration pass (gateway §5 #2 — KAPE's "one pass, not one pass per mask"),
/// and only opens a file body for the small Stage-1 candidate set whose rule declares a
/// magic-number signature (§5 #1). Facts only — no scoring (§6.1 collector/analyzer split).
/// </summary>
internal static class FileCategoryEngine
{
    // Bounded depth (gateway §5 #2) — a targeted app/profile tree or a removable volume never
    // legitimately needs unbounded recursion; this also caps worst-case walk time on an unknown
    // removable filesystem.
    private const int MaxRecursionDepth = 6;

    // ponytail: a flat per-group cap, not a true "sampled like RowCap" accounting (browser
    // module's ReadCacheMetadata tracks a running total past its cap) — file-category hits are
    // expected to be sparse (a handful of wallets/apps per category, not tens of thousands of
    // cache entries), so silently stopping at the cap with a footprint note is enough for v1.
    // Upgrade path: report a "N+ (capped)" style count like ReadCacheMetadata if a real target
    // ever produces enough hits in one group to need it.
    private const int MaxMatchesPerWalkTarget = 2000;

    private readonly record struct WalkTarget(
        string Directory,
        bool Recursive,
        RuleEntryKind EntryKind,
        IReadOnlyList<(FileCategoryRule Rule, Regex Pattern)> Rules,
        bool OnRemovableMedia,
        string? SourceVolume);

    // Encryption/FDE §9.2 (docs/gateways/encryption-fde.md §4 Option C): the residue = files this
    // walk enumerated but that matched NO category rule. When the encryption file-triage stage is
    // enabled the caller passes a sink here; WalkOne drops unclassified FILE paths into it so the
    // entropy/archive-bit heuristic can ride this single walk instead of a second traversal. A null
    // sink (the default, and always when the stage is disabled) makes residue capture a total no-op
    // — the walk's behaviour is byte-identical, so existing File Category behaviour never changes.
    private const int MaxResiduePerWalkTarget = 5000;

    private sealed class ZipScanBudget
    {
        private int _remaining;
        private int _exhaustedLogged;
        public ZipScanBudget(int max) => _remaining = max;
        public bool TryConsume() => Interlocked.Decrement(ref _remaining) >= 0;
        public bool ShouldLogExhausted() => Interlocked.CompareExchange(ref _exhaustedLogged, 1, 0) == 0;
    }

    public static async Task<IReadOnlyList<Fact>> ScanAsync(
        string moduleId, CollectionContext context, CancellationToken ct,
        System.Collections.Concurrent.ConcurrentBag<string>? residueSink = null)
    {
        var allRules = FileCategoryCatalog.Load(moduleId, context);
        var applicable = allRules.Where(r => MatchesHost(r.Os, context.HostOs)).ToList();
        if (applicable.Count == 0)
            return Array.Empty<Fact>();

        RecordDisclosure(moduleId, context);

        // Reused verbatim from Browser Artifacts (docs/gateways/browser-artifacts.md §4/§5 #7) —
        // same elevation-split home discovery, same footprint entry, not reinvented here.
        var homes = BrowserHomes.ResolveHomeDirectories(moduleId, context);

        var presenceChecks = new List<(FileCategoryRule Rule, string Directory, bool OnRemovableMedia, string? SourceVolume)>();
        var walkGroups = new Dictionary<(string Dir, bool Rec, RuleEntryKind Kind), List<(FileCategoryRule Rule, Regex Pattern)>>();

        foreach (var rule in applicable.Where(r => r.Root != RuleRoot.Removable))
        {
            foreach (var baseDir in ResolveBaseDirs(rule, context.HostOs, homes))
            {
                var dir = CombineRelative(baseDir, rule.RelativePath);
                if (dir is null)
                {
                    // L2: relativePath resolved outside baseDir — only reachable via a Lab-Mode
                    // external override (the embedded catalog never does this). Skip this one
                    // rule/root pairing, never the whole walk.
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"File Categories: a rule for '{rule.App}' was rejected because its path leaves its folder. Rule category {rule.Category}, relativePath " +
                        $"'{rule.RelativePath}' resolves outside its base directory '{baseDir}'.");
                    continue;
                }

                if (rule.FileMask is null)
                {
                    presenceChecks.Add((rule, dir, false, null));
                    continue;
                }

                var key = (dir, rule.Recursive, rule.EntryKind);
                if (!walkGroups.TryGetValue(key, out var list))
                    walkGroups[key] = list = new List<(FileCategoryRule, Regex)>();
                list.Add((rule, CompilePattern(rule.FileMask)));
            }
        }

        var targets = walkGroups
            .Select(kv => new WalkTarget(kv.Key.Dir, kv.Key.Rec, kv.Key.Kind, kv.Value, OnRemovableMedia: false, SourceVolume: null))
            .ToList();

        // ---- removable/external volume intake (gateway §5 #2, §7.1) ------------------------
        var removableRoots = ResolveRemovableRoots(context.HostOs, context.TargetPath, context.Footprint, moduleId);
        if (removableRoots.Count > 0)
        {
            var removableRules = applicable.Where(r => r.Root == RuleRoot.Removable || r.RemovableEligible).ToList();
            var removableMatchRules = removableRules.Where(r => r.FileMask is not null).ToList();
            var removablePresenceRules = removableRules.Where(r => r.FileMask is null).ToList();

            foreach (var root in removableRoots)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"File Categories: scanning the removable or external volume '{root}' to a depth of {MaxRecursionDepth}.");

                // Still one pass per (recursive, entry-kind) SHAPE on this volume, not one per rule.
                foreach (var shape in removableMatchRules.GroupBy(r => (r.Recursive, r.EntryKind)))
                {
                    var rulesWithPatterns = shape.Select(r => (r, CompilePattern(r.FileMask!))).ToList();
                    targets.Add(new WalkTarget(root, shape.Key.Recursive, shape.Key.EntryKind, rulesWithPatterns, OnRemovableMedia: true, SourceVolume: root));
                }

                foreach (var rule in removablePresenceRules)
                    presenceChecks.Add((rule, root, true, root));
            }
        }

        // Scope disclosure. The walk is catalog-driven (user homes + OS locations + mounted removable
        // volumes) and deliberately does NOT crawl --target — targeted enumeration is what makes it
        // fast. Without this line an operator who points --target at a directory the catalog does not
        // cover gets zero facts and no statement of what was actually searched, which reads as
        // "nothing here" rather than "this was never looked at".
        var scopedRoots = targets.Select(t => t.Directory)
            .Concat(presenceChecks.Select(p => p.Directory))
            .Distinct(StringComparer.Ordinal)
            .ToList();
        var presentRoots = scopedRoots.Where(Directory.Exists).OrderBy(d => d, StringComparer.Ordinal).ToList();
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"File Categories scope: {presentRoots.Count} of {scopedRoots.Count} folder{(scopedRoots.Count == 1 ? "" : "s")} from the catalogue exist on this host and were searched" +
            (presentRoots.Count == 0 ? "" : " — " + string.Join(", ", presentRoots.Select(r => EncryptionScan.Sanitize(r)))) +
            $". Removable/external intake contributed {removableRoots.Count} mounted volume{(removableRoots.Count == 1 ? "" : "s")}: only the volume holding --target is ever read, every other mounted drive is skipped (see the volume-boundary line). " +
            $"The --target path ('{EncryptionScan.Sanitize(context.TargetPath)}') is not itself walked by this " +
            "module: scope comes from the catalogue's OS/home locations plus mounted removable volumes, so a " +
            "file outside those roots is not searched and its absence from this report is not evidence it " +
            "does not exist.");

        var facts = new ConcurrentBag<Fact>();
        var zipBudget = new ZipScanBudget(ZipEntryScanner.MaxArchivesPerScan);

        // Stamped HERE, at creation, and never afterwards. The report splits a sub-artifact into one
        // panel per record shape on `record_type`, and the post-walk intelligence stage writes richer
        // shapes ("cloud account", "torrent activity") into sub-artifacts this walk also fills. The
        // walk's own rows are the plain "installed item" shape.
        //
        // It cannot be stamped later. These facts are published LIVE mid-walk and the store
        // serializes each one on arrival with no update path, while ScanRunner de-duplicates by
        // REFERENCE — so a stage that relabelled them with `f with { Fields = ... }` produced a NEW
        // object, and both landed: the frozen unstamped original beside its stamped clone. One real
        // match, two rows, and the sub-artifact never became uniformly stamped, so the split it was
        // all for never fired. Stamping before publish removes both faults at once.
        //
        // A sub-artifact the intelligence stage never touches now carries this value on every row,
        // which the report drops as a constant column (CLAUDE.md §4C) and states once beneath the
        // table — so it costs no width where it says nothing.
        static Fact AsInstalledItem(Fact fact) =>
            fact.Fields.ContainsKey("record_type")
                ? fact
                : fact with { Fields = new Dictionary<string, string?>(fact.Fields) { ["record_type"] = "installed item" } };

        // ---- dir-presence checks: cheap stat() calls, no enumeration cost, sequential -------
        foreach (var (rule, dir, onRemovable, sourceVolume) in presenceChecks)
        {
            var fact = TryPresenceFact(moduleId, rule, dir, onRemovable, sourceVolume);
            if (fact is null)
                continue;
            fact = AsInstalledItem(fact);
            facts.Add(fact);
            context.PublishFacts(new[] { fact });
            context.Progress.ReportItems(1);
        }

        // ---- filename/extension/directory-glob walks, single pass per target group ----------
        // Progress is reported per COMPLETED TARGET, and with --hash-all one target can be a whole
        // home tree — an hour of hashing during which the counters, the fact total and the activity
        // line did not move at all, which reads as a hung scan. Each target now names itself as it
        // starts and publishes its facts as it finishes, so the screen advances once per directory
        // group rather than once per module.
        var completedTargets = 0;
        var ownPaths = OwnRunPaths.For(context);
        await Parallel.ForEachAsync(targets, new ParallelOptions { CancellationToken = ct, MaxDegreeOfParallelism = context.CapWorkers(Environment.ProcessorCount) },
            (target, token) =>
            {
                context.Progress.SetActivity(
                    $"{EncryptionScan.Sanitize(target.Directory)} ({Interlocked.Increment(ref completedTargets)} of {targets.Count})");
                var matched = WalkOne(moduleId, target, context, token, ownPaths, residueSink, zipBudget)
                    .Select(AsInstalledItem).ToList();
                if (matched.Count > 0)
                {
                    foreach (var fact in matched)
                        facts.Add(fact);
                    context.PublishFacts(matched);
                    context.Progress.ReportItems(matched.Count);
                }
                return ValueTask.CompletedTask;
            });

        ownPaths.Disclose(context.Footprint, moduleId, "File Categories");
        return facts.ToList();
    }

    // ---- one enumeration pass over one resolved directory, matched against every rule that
    // shares its (directory, recursion, entry-kind) shape ------------------------------------
    private static List<Fact> WalkOne(string moduleId, WalkTarget target, CollectionContext context, CancellationToken ct,
        OwnRunPaths ownPaths, System.Collections.Concurrent.ConcurrentBag<string>? residueSink = null, ZipScanBudget? zipBudget = null)
    {
        var residueCount = 0;
        var residueDropped = 0;
        var results = new List<Fact>();
        // Never walk this run's own --output or scratch dirs: a sibling module may be growing a file there.
        if (!Directory.Exists(target.Directory) || ownPaths.IsOwn(Path.GetFullPath(target.Directory)))
            return results;

        var options = new EnumerationOptions
        {
            IgnoreInaccessible = true,
            RecurseSubdirectories = target.Recursive,
            // Skip reparse points/symlinks (gateway §5 #2) — avoids cycles and OneDrive/Box
            // placeholder recursion traps, and stops a walk escaping its intended tree.
            AttributesToSkip = FileAttributes.ReparsePoint,
            MaxRecursionDepth = MaxRecursionDepth,
        };

        IEnumerable<string> entries;
        try
        {
            entries = ownPaths.Enumerate(target.Directory, target.EntryKind == RuleEntryKind.Directory, options);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"File Categories: skipped the folder '{target.Directory}' ({ex.GetType().Name}: {ex.Message}).");
            return results;
        }

        var matchCount = 0;
        try
        {
            foreach (var entry in entries)
            {
                if (ct.IsCancellationRequested)
                    break;

                if (matchCount >= MaxMatchesPerWalkTarget)
                {
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"File Categories: stopped early in '{target.Directory}' after {MaxMatchesPerWalkTarget} matches. The remaining entries were not scanned.");
                    break;
                }

                var name = Path.GetFileName(entry);
                var matchedThisEntry = false;
                foreach (var (rule, pattern) in target.Rules)
                {
                    bool isMatch;
                    try
                    {
                        isMatch = pattern.IsMatch(name);
                    }
                    catch (RegexMatchTimeoutException)
                    {
                        // M2: a pathological pattern (only reachable via a Lab-Mode override —
                        // the embedded catalog's masks are all simple/bounded) hit its 1s match
                        // timeout against this entry. Treat as "doesn't match" and move on —
                        // never hang the walk thread, never abort the group.
                        context.Footprint.Record(FootprintKind.Other, moduleId,
                            $"File Categories: the pattern for '{rule.App}' timed out on '{name}', so it was treated as no match.");
                        continue;
                    }

                    if (!isMatch)
                        continue;

                    var fact = BuildFact(moduleId, rule, entry, target.EntryKind, target.OnRemovableMedia, target.SourceVolume);
                    if (fact is not null)
                    {
                        results.Add(fact);
                        matchCount++;
                        matchedThisEntry = true;
                    }
                    break; // one category fact per matched entry, even if two rules in this group both match it
                }

                if (target.EntryKind == RuleEntryKind.File && zipBudget is not null
                    && string.Equals(Path.GetExtension(name), ".zip", StringComparison.OrdinalIgnoreCase))
                {
                    if (zipBudget.TryConsume())
                    {
                        var zipFact = ZipEntryScanner.Scan(moduleId, entry, context.Footprint);
                        if (zipFact is not null)
                            results.Add(zipFact);
                    }
                    else if (zipBudget.ShouldLogExhausted())
                    {
                        context.Footprint.Record(FootprintKind.Other, moduleId,
                            $"Archive scan stopped after {ZipEntryScanner.MaxArchivesPerScan} archives. " +
                            "The remaining .zip files walked by File Category Scanner will not have their entry names listed.");
                    }
                }

                // Encryption/FDE §9.2 residue capture — an unclassified FILE this walk touched but
                // no category rule claimed. No-op unless the encryption file-triage stage passed a
                // sink (guarded, so disabled = byte-identical behaviour). Bounded per walk target.
                // ponytail: flat per-walk-target cap, not size-ranked sampling — the entropy stage's
                // own size gate keeps the promoted-read set small, so dropping surplus small-file
                // residue past the cap is fine for v1; upgrade to a size-prioritized residue queue
                // only if a real target ever overruns the cap with genuinely large unclassified files.
                if (!matchedThisEntry && residueSink is not null && target.EntryKind == RuleEntryKind.File)
                {
                    if (residueCount < MaxResiduePerWalkTarget)
                    {
                        residueSink.Add(entry);
                        residueCount++;
                    }
                    else
                    {
                        residueDropped++;
                    }
                }
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            // A subdirectory became inaccessible mid-walk despite IgnoreInaccessible=true (rare
            // race, e.g. permissions changing under us) — keep whatever this pass already found
            // rather than losing the whole group (§4 graceful degradation).
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"File Categories: the search of '{target.Directory}' ended early ({ex.GetType().Name}: {ex.Message}).");
        }

        // M2: the residue cap silently dropped surplus unclassified files — disclose the count once
        // per walk target (mirrors HashsetLoader's truncation disclosure) so the report can't imply
        // the entropy stage saw every unclassified file under this root.
        if (residueDropped > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"File Categories: {residueDropped:N0} more unclassified file{(residueDropped == 1 ? " was" : "s were")} not checked for encryption in '{target.Directory}'. " +
                $"The {MaxResiduePerWalkTarget}-file encryption residue cap was reached; they were not entropy-scanned this walk.");

        return results;
    }

    private static Fact? TryPresenceFact(string moduleId, FileCategoryRule rule, string directory, bool onRemovable, string? sourceVolume)
    {
        if (!Directory.Exists(directory))
            return null;
        return BuildFact(moduleId, rule, directory, RuleEntryKind.Directory, onRemovable, sourceVolume);
    }

    private static Fact? BuildFact(string moduleId, FileCategoryRule rule, string path, RuleEntryKind entryKind, bool onRemovable, string? sourceVolume)
    {
        DateTime created, modified, accessed;
        long? sizeBytes = null;
        try
        {
            if (entryKind == RuleEntryKind.Directory)
            {
                var info = new DirectoryInfo(path);
                created = info.CreationTimeUtc;
                modified = info.LastWriteTimeUtc;
                accessed = info.LastAccessTimeUtc;
            }
            else
            {
                var info = new FileInfo(path);
                created = info.CreationTimeUtc;
                modified = info.LastWriteTimeUtc;
                accessed = info.LastAccessTimeUtc;
                sizeBytes = info.Length;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null; // vanished/inaccessible between enumerate and stat — skip this one candidate
        }

        // Stage-2 (§5 #1): only for the candidates whose rule declares a signature — untrusted
        // target file, bounded header read, never the whole file (see FileSignatures).
        bool? signatureVerified = rule.SignatureId is null ? null : FileSignatures.Verify(rule.SignatureId, path);

        return new Fact(moduleId, rule.Category, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["category"] = rule.Category,
            ["app"] = rule.App,
            ["matched_name"] = Path.GetFileName(path),
            ["path"] = path,
            ["size_bytes"] = sizeBytes?.ToString(),
            ["created_utc"] = created.ToString("O"),
            ["modified_utc"] = modified.ToString("O"),
            ["accessed_utc"] = accessed.ToString("O"),
            ["matchType"] = rule.MatchType,
            ["signatureVerified"] = signatureVerified?.ToString(),
            ["onRemovableMedia"] = onRemovable.ToString(),
            ["sourceVolume"] = sourceVolume,
        });
    }

    // ---- root resolution — SpecialFolder / home enumeration only, never a literal C:\Users\... ----
    private static IEnumerable<string> ResolveBaseDirs(FileCategoryRule rule, HostOs hostOs, IReadOnlyList<string> homes)
    {
        switch (rule.Root)
        {
            case RuleRoot.Home:
                foreach (var home in homes)
                    yield return home;
                break;
            case RuleRoot.System:
                var baseDir = ResolveSystemBase(rule.SystemBase, hostOs);
                if (baseDir is not null)
                    yield return baseDir;
                break;
        }
    }

    // Fixed OS-level (not per-user) locations. "/Applications", "/opt" and
    // "/usr/share/applications" are stable OS conventions, not target-specific — the same class
    // of fixed system literal MacOsMetricsCollector already uses for e.g. "/usr/sbin/system_profiler"
    // and "/var/db/.AppleSetupDone"; the "no hardcoded absolute paths" targets per-USER paths
    // (C:\Users\...), not fixed OS install roots.
    private static string? ResolveSystemBase(string? key, HostOs os) => key switch
    {
        // GetFolderPath returns "" (never throws) on a non-Windows CLR, not just when the
        // folder is genuinely absent — e.g. a test that forces context.HostOs=Windows while
        // actually running on macOS/Linux would otherwise get "" here, and Path.Combine("",
        // "VeraCrypt") silently produces the RELATIVE path "VeraCrypt" (resolved against the
        // process's current working directory, not a real Program Files root). Treat an empty
        // result as "unresolvable" rather than a valid base — matches the RuleOs filter's own
        // intent that a Windows-rooted rule never actually walks on a non-Windows runtime.
        "programFiles" when os == HostOs.Windows => NullIfEmpty(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)),
        "programFilesX86" when os == HostOs.Windows => NullIfEmpty(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)),
        "applications" when os == HostOs.MacOS => "/Applications",
        "opt" when os is HostOs.MacOS or HostOs.Linux => "/opt",
        "usrShareApplications" when os == HostOs.Linux => "/usr/share/applications",
        _ => null,
    };

    private static string? NullIfEmpty(string value) => string.IsNullOrEmpty(value) ? null : value;

    // L2: relativePath is a trust boundary — the embedded catalog is ours, but a Lab-Mode
    // external override file is operator-supplied and merged in verbatim (FileCategoryCatalog).
    // A "../../../etc" style relativePath must never resolve outside baseDir. Returns null when
    // it would escape; the caller skips that rule and logs a footprint note rather than walking
    // wherever the traversal landed.
    private static string? CombineRelative(string baseDir, string? relativePath)
    {
        if (string.IsNullOrEmpty(relativePath))
            return baseDir;
        // Catalog paths always use '/' regardless of authoring OS — Path.Combine applies the
        // running host's real separator, so this resolves correctly cross-platform.
        var segments = relativePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var combined = Path.Combine(new[] { baseDir }.Concat(segments).ToArray());

        var fullBase = Path.GetFullPath(baseDir);
        var fullCombined = Path.GetFullPath(combined);
        var isBaseItself = string.Equals(fullCombined, fullBase, StringComparison.OrdinalIgnoreCase);
        var isDescendant = fullCombined.StartsWith(fullBase, StringComparison.OrdinalIgnoreCase)
            && fullCombined.Length > fullBase.Length
            && fullCombined[fullBase.Length] == Path.DirectorySeparatorChar;
        return isBaseItself || isDescendant ? combined : null;
    }

    // A pathological Lab-Mode override regex (e.g. "^(a+)+$") matched against a crafted
    // filename can catastrophically backtrack — bound every match with a timeout so it can
    // never hang a walk thread (M2); the embedded v1 catalog's own masks are all simple/bounded
    // and never hit this.
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromSeconds(1);

    // Cache by mask string — ~133 rules recombined across every resolved home/volume would
    // otherwise recompile the same handful of distinct masks over and over (A5).
    private static readonly ConcurrentDictionary<string, Regex> PatternCache = new();

    // KAPE-style FileMask: "regex:<pattern>" for a full custom regex (used for multi-extension
    // VM disk masks), otherwise a simple glob ('*'/'?') anchored to the whole entry name.
    // RegexOptions.Compiled dropped (A5): it's a documented no-op under NativeAOT and pure
    // JIT-warmup cost otherwise for patterns this small and this infrequently hit — the
    // filesystem walk, not regex evaluation, is the actual cost driver here.
    private static Regex CompilePattern(string mask) => PatternCache.GetOrAdd(mask, static m =>
    {
        if (m.StartsWith("regex:", StringComparison.OrdinalIgnoreCase))
            return new Regex(m["regex:".Length..], RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeout);

        var escaped = "^" + Regex.Escape(m).Replace(@"\*", ".*").Replace(@"\?", ".") + "$";
        return new Regex(escaped, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeout);
    });

    private static bool MatchesHost(RuleOs os, HostOs hostOs) => os switch
    {
        RuleOs.Windows => hostOs == HostOs.Windows,
        RuleOs.MacOS => hostOs == HostOs.MacOS,
        RuleOs.Linux => hostOs == HostOs.Linux,
        _ => true, // RuleOs.Any
    };

    // ---- removable/external volume discovery -------------------------------------------------
    /// <summary>
    /// Mounted external/removable/network volumes this scan may read: only the volume that IS the --target
    /// (operator decision 2026-11-13, "no module may scan a drive I didn't select"). Every other candidate is
    /// dropped through <see cref="MountBoundary"/> and named in one footprint line with counts.
    /// </summary>
    internal static List<string> ResolveRemovableRoots(HostOs hostOs, string targetPath, FootprintLog? footprint = null,
        string moduleId = "crossplatform.filecategory", IEnumerable<string>? candidates = null,
        IEnumerable<(string MountPoint, string FsType)>? mounts = null) =>
        MountBoundary.FilterVolumes(candidates ?? CandidateRemovableRoots(hostOs), targetPath, hostOs, footprint, moduleId, "File Categories", mounts);

    private static IEnumerable<string> CandidateRemovableRoots(HostOs hostOs)
    {
        // ponytail: DriveInfo.DriveType is well-known unreliable for "is this actually
        // removable/external media" on macOS/Linux — a USB/Thunderbolt external disk normally
        // reports Fixed there, not Removable (confirmed against this dev Mac's real DriveInfo
        // output, which returns nothing but Fixed/Ram/Network for every mount including a real
        // externally-mounted "/Volumes/*" test volume). Falling back to the conventional
        // external-mount-point prefix each OS uses for anything that isn't the boot volume
        // mirrors what UAC/AutoMacTC-style tools already assume for "other mounted volumes".
        // Upgrade path: native disk-arbitration (macOS DiskArbitration, Linux udev/lsblk --json)
        // if precise removable-vs-internal-secondary discrimination becomes a real need.
        foreach (var drive in DriveInfo.GetDrives())
        {
            if (!TryIsReady(drive))
                continue;

            // L1/A2: never treat a mounted network share (SMB/AFP/NFS — DriveInfo correctly
            // reports these as DriveType.Network on every OS this runs on) or the boot volume
            // itself as "removable" — walking + Stage-2-reading a remote share touches atime on
            // off-target/remote files with no forensic upside, and "/" can never legitimately be
            // the removable-intake target.
            if (drive.DriveType == DriveType.Network)
                continue;

            var root = drive.RootDirectory.FullName;
            if (root == "/")
                continue;

            var eligible = hostOs switch
            {
                HostOs.Windows => drive.DriveType == DriveType.Removable,
                HostOs.MacOS => root.StartsWith("/Volumes/", StringComparison.Ordinal),
                HostOs.Linux => root.StartsWith("/media/", StringComparison.Ordinal)
                                 || root.StartsWith("/run/media/", StringComparison.Ordinal)
                                 || root.StartsWith("/mnt/", StringComparison.Ordinal),
                _ => false,
            };

            if (eligible)
                yield return root;
        }
    }

    private static bool TryIsReady(DriveInfo drive)
    {
        try { return drive.IsReady; }
        catch (IOException) { return false; }
    }

    // M1: EnumerationOptions.IgnoreInaccessible=true (WalkOne) means the OS-level enumerator
    // silently drops any SUBdirectory it can't read mid-walk — it is never surfaced as an
    // exception, so WalkOne's own catch block never sees it, never counts it, never logs it
    // individually. Without this disclosure the report could imply a walk covered a tree
    // completely when an access-denied branch was actually skipped without a trace.
    // ponytail: per-directory logging (wrapping each subdirectory's own access check so a
    // denial is individually named in the footprint, not just disclosed as a blanket
    // possibility) is the fuller fix — EnumerationOptions doesn't expose a callback for this,
    // so it would need a hand-rolled recursive walk instead of Directory.EnumerateFiles/
    // EnumerateDirectories. Upgrade path if per-directory denial provenance becomes a real need.
    private static void RecordDisclosure(string moduleId, CollectionContext context)
    {
        var fallbacks = ReadOnlyOpen.NoAtimeFallbackCount;
        context.Footprint.Record(FootprintKind.Other, moduleId,
            "File Categories: first-stage matching reads file names only. Stage-1 name/path matching enumerates directory entries only " +
            "(filename, size, timestamps read from directory metadata) and never opens a file " +
            "body — atime is never touched by Stage-1, and this module always reads a candidate's " +
            "accessed_utc from directory metadata before Stage-2 opens it, so a reported accessed_utc " +
            "is the file's pre-scan value even where the read below changes it. Stage-2 magic-number " +
            "confirmation opens only the small set of Stage-1 candidates whose catalogue rule declares a " +
            "signature, reading a capped 32-byte header. No raw-volume/$MFT reader exists yet in this " +
            "codebase (the same unbuilt-machinery gap the Browser Artefacts module already discloses), " +
            "so this Stage-2 read (and the ZIP central-directory read below) goes through a standard " +
            "file-open, with the following measured per-OS effect on atime: on Windows it may update " +
            "atime unless NtfsDisableLastAccessUpdate is set on the host; on Linux it opens with " +
            "O_NOATIME so atime is not updated by this read, " +
            $"except {fallbacks:N0} file{(fallbacks == 1 ? "" : "s")} this run that fell back to a normal open since the " +
            "process lacked ownership/CAP_FOWNER on that file and may have had atime updated under " +
            "relatime; on macOS (APFS/HFS+) there is no O_NOATIME equivalent, and a read updates the " +
            "access time whenever it is older than the modification time — this module records each " +
            "file's access time before reading it, so the reported value is the pre-scan one, but the " +
            "target's on-disk atime may change as a result of this scan. Disclosed here rather than " +
            "hidden. Additionally: recursive walks use " +
            "EnumerationOptions.IgnoreInaccessible=true, so any subdirectory this process cannot " +
            "read is silently skipped by the .NET enumerator during the walk — it is not " +
            "individually named in this Scan Activity Log, so this report cannot claim exhaustive " +
            "coverage of every subdirectory under a walked root. Additionally: every '.zip' file " +
            "this walk touches (matched or not) has its ZIP central directory read to list entry " +
            "filenames only — no entry is ever extracted or decompressed. That read opens the " +
            "archive with the same read-only handle described above (O_NOATIME on Linux, a plain " +
            "open elsewhere), so mtime/ctime cannot move, and it is a real file-body read subject to " +
            "the same per-OS atime effect just disclosed. A single scan reads at " +
            $"most {ZipEntryScanner.MaxArchivesPerScan} archives this way (logged once, if hit); an " +
            "archive above the source-size ceiling is skipped silently and never opened; an archive " +
            "whose end-of-central-directory record is unreadable or declares more entries than the " +
            "hard ceiling is skipped without being opened and is logged individually; and a single " +
            "archive's own entry-count/filename-length caps are logged individually, per archive, when " +
            "they truncate its listed entries.");
    }
}
