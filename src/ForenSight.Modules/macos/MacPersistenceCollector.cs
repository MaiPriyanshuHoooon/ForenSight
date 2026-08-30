using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// macOS Persistence sub-collector for Gateway #15 phase-2a
/// (docs/gateways/filesystem-system-artifacts.md §1.2 row "Persistence"): launchd
/// LaunchAgents/LaunchDaemons (user + global + Apple's own <c>/System/Library</c> roots), login
/// items, <c>cron</c>, and the deprecated-but-still-live <c>emond</c> vector.
///
/// This is a DIFFERENT artifact class than the existing <c>MacOsLiveIocCollector</c> persistence
/// scan (Gateway #6, "what's live/running right now"): that one deliberately skips
/// <c>/System/Library</c> as Apple-baseline noise for an on-scene quick-look. This gateway's
/// explicit catalog (§1.2) asks for the full launchd surface including <c>/System/Library</c> —
/// an "on-disk persistence + execution HISTORY" completeness pass, not a live/running snapshot —
/// so it is intentionally NOT deduplicated against that collector (same non-double-counting
/// judgment already documented inline there: no shared catalog exists to reconcile against).
///
/// All plist reads go through <see cref="PlistReader"/> (binary + XML, one path). Every plist here
/// is attacker-controlled seized-device data (§4.3): a malformed/hostile file is isolated per-file
/// (skip + footprint, never aborts the directory walk).
/// </summary>
internal static class MacPersistenceCollector
{
    // NOT just "Persistence": the Live/IoC module emits its own persistence sub-artifact from the
    // same machine at the same time, with a deliberately different scope (see the class doc). Two
    // panels both labelled "Persistence", holding different row counts because one skips the Apple
    // baseline and the other does not, reads as a bug or a contradiction. Each says which pass it is.
    private const string Sub = "Persistence (On-Disk Catalog)";
    private const int MaxFilesPerDir = 20_000; // defensive cap; a real launchd tree runs to low thousands

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context)
    {
        if (context.HostOs != HostOs.MacOS)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        if (!string.IsNullOrEmpty(home))
            facts.AddRange(ScanLaunchdDir(moduleId, context, "LaunchAgent", "user", Path.Combine(home, "Library", "LaunchAgents")));
        facts.AddRange(ScanLaunchdDir(moduleId, context, "LaunchAgent", "global", "/Library/LaunchAgents"));
        facts.AddRange(ScanLaunchdDir(moduleId, context, "LaunchDaemon", "global", "/Library/LaunchDaemons"));
        facts.AddRange(ScanLaunchdDir(moduleId, context, "LaunchAgent", "system", "/System/Library/LaunchAgents"));
        facts.AddRange(ScanLaunchdDir(moduleId, context, "LaunchDaemon", "system", "/System/Library/LaunchDaemons"));

        facts.AddRange(CollectLoginItems(moduleId, context, home));
        facts.AddRange(ScanCronTabs(moduleId, context));
        facts.AddRange(ScanEmond(moduleId, context));

        return facts;
    }

    // ---- LaunchAgents / LaunchDaemons (plist, binary or XML) --------------------------------------

    private static IReadOnlyList<Fact> ScanLaunchdDir(string moduleId, CollectionContext context, string type, string scope, string dir)
    {
        IReadOnlyList<string> files;
        try
        {
            if (!Directory.Exists(dir))
                return Array.Empty<Fact>();
            // Targeted enumeration of ONE known artifact directory (top-level only — launchd plists
            // are never nested), not a sequential full-disk crawl.
            files = Directory.EnumerateFiles(dir, "*.plist", SearchOption.TopDirectoryOnly).Take(MaxFilesPerDir).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"{Sub}: listing '{dir}' failed ({ex.GetType().Name}) — skipped.");
            return Array.Empty<Fact>();
        }

        var facts = new List<Fact>();
        foreach (var file in files)
        {
            try
            {
                var plist = ReadPlistFile(file);
                if (plist is not Dictionary<string, object?> dict)
                    continue;

                var label = PlistString(dict, "Label");
                var (program, args) = ExtractProgram(dict);

                facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["type"] = type,
                        ["scope"] = scope,
                        ["name"] = label ?? Path.GetFileNameWithoutExtension(file),
                        ["program"] = program,
                        ["program_arguments"] = args,
                        ["run_at_load"] = PlistBool(dict, "RunAtLoad"),
                        ["keep_alive"] = dict.ContainsKey("KeepAlive") ? "present" : null,
                        ["disabled"] = PlistBool(dict, "Disabled"),
                        ["start_interval_or_calendar"] =
                            (dict.ContainsKey("StartInterval") || dict.ContainsKey("StartCalendarInterval")) ? "present" : null,
                        ["source_file"] = file,
                    }));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or System.Xml.XmlException or InvalidOperationException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: '{file}' failed to parse ({ex.GetType().Name}) — skipped, other entries unaffected.");
            }
        }
        return facts;
    }

    internal static (string? Program, string? Arguments) ExtractProgram(Dictionary<string, object?> dict)
    {
        var program = PlistString(dict, "Program");
        string? args = null;
        if (dict.TryGetValue("ProgramArguments", out var pa) && pa is List<object?> list)
        {
            var strs = list.OfType<string>().ToList();
            args = strs.Count == 0 ? null : string.Join(" ", strs);
            program ??= strs.FirstOrDefault();
        }
        return (program, args);
    }

    // ---- Login items ------------------------------------------------------------------------------

    /// <summary>
    /// Modern macOS (10.13+) stores login items in
    /// <c>~/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm</c>
    /// — an <c>NSKeyedArchiver</c>-wrapped binary plist, NOT a plain plist (the same ceiling
    /// <c>MacOsLiveIocCollector</c> already documents for the Live/IoC persistence pass). A full
    /// keyed-archiver unpacker (resolving <c>$class</c>/UID cross-references into real objects) is a
    /// genuinely bigger lift than this Live-tier pass justifies — but the container is STILL a valid
    /// bplist, and <see cref="BinaryPlist"/> already parses its <c>$objects</c> array structurally: it
    /// just can't resolve the UID class references. The plain STRING objects inside that array
    /// (bundle identifiers, paths) are still directly recoverable without any archiver-aware
    /// resolution — cheap, real signal, reduced fidelity (no association back to which entry each
    /// string belongs to), disclosed exactly like the LNK <c>LinkTargetIDList</c> scope-note.
    /// </summary>
    private static IReadOnlyList<Fact> CollectLoginItems(string moduleId, CollectionContext context, string? home)
    {
        if (string.IsNullOrEmpty(home))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        var btmPath = Path.Combine(home, "Library", "Application Support", "com.apple.backgroundtaskmanagementagent", "backgrounditems.btm");
        if (File.Exists(btmPath))
        {
            try
            {
                using var stream = new FileStream(btmPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                var bytes = BoundedFileReader.ReadAllBytesCapped(stream);
                var recovered = ExtractCandidateStrings(PlistReader.ParseAny(bytes));
                foreach (var s in recovered)
                {
                    facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                        new Dictionary<string, string?>
                        {
                            ["type"] = "LoginItem",
                            ["scope"] = "user",
                            ["recovered_value"] = s,
                            ["source_file"] = btmPath,
                            ["fidelity"] = "REDUCED — this value was recovered from the login-items store, but the " +
                                            "store's format does not allow it to be tied back to a specific login " +
                                            "item, because the identifier, path and display name of every item are " +
                                            "held together in one list. Treat this as \"this value exists somewhere " +
                                            "in the login-items store\", not as a record of one specific item. " +
                                            "Recorded rather than omitted from the report.",
                        }));
                }
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: login items read via a reduced-fidelity $objects string recovery ({recovered.Count} " +
                    "candidate string(s)) — full NSKeyedArchiver decode not attempted this round (ponytail: " +
                    "upgrade to a full keyed-archiver unpacker if per-item association becomes evidentially load-bearing).");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: login items store unreadable ({ex.GetType().Name}) — skipped.");
            }
        }
        else
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: login items store not present at the expected modern-macOS path ('{btmPath}') — " +
                "not present on this host, or a pre-10.13 legacy layout (not attempted; the legacy " +
                "LSSharedFileList login-items plist has no fixed, documented single-file location to check).");
        }
        return facts;
    }

    /// <summary>Walks a parsed plist object graph collecting every plain string value — used for the
    /// reduced-fidelity NSKeyedArchiver string recovery (login items, and SFL2 in
    /// <see cref="MacRecentItemsCollector"/>). Bounded by the object graph itself (already bounded by
    /// <see cref="BinaryPlist"/>'s own visit budget / <see cref="PlistReader"/>'s depth cap on the XML
    /// path) plus a flat result cap here so a pathological archive can't produce an unbounded fact list.</summary>
    internal static List<string> ExtractCandidateStrings(object? root, int cap = 200)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var result = new List<string>();
        void Walk(object? node)
        {
            if (result.Count >= cap)
                return;
            switch (node)
            {
                case string s when s.Length is > 1 and < 1024 && seen.Add(s):
                    result.Add(s);
                    break;
                case List<object?> list:
                    foreach (var item in list)
                    {
                        if (result.Count >= cap) break;
                        Walk(item);
                    }
                    break;
                case Dictionary<string, object?> dict:
                    foreach (var kv in dict.Values)
                    {
                        if (result.Count >= cap) break;
                        Walk(kv);
                    }
                    break;
            }
        }
        Walk(root);
        return result;
    }

    // ---- cron --------------------------------------------------------------------------------------

    private static IReadOnlyList<Fact> ScanCronTabs(string moduleId, CollectionContext context)
    {
        const string tabsDir = "/usr/lib/cron/tabs";
        IReadOnlyList<string> files;
        try
        {
            if (!Directory.Exists(tabsDir))
                return Array.Empty<Fact>();
            files = Directory.EnumerateFiles(tabsDir).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"{Sub}: '{tabsDir}' unreadable ({ex.GetType().Name}, likely unprivileged) — cron surface skipped.");
            return Array.Empty<Fact>();
        }

        var facts = new List<Fact>();
        foreach (var file in files)
        {
            List<string> lines;
            try { lines = File.ReadAllLines(file).ToList(); }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { continue; }

            foreach (var raw in lines)
            {
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#'))
                    continue;
                facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["type"] = "Cron",
                        ["scope"] = "user",
                        ["name"] = Path.GetFileName(file),
                        ["entry"] = line,
                        ["source_file"] = file,
                    }));
            }
        }
        return facts;
    }

    // ---- emond (deprecated, still a documented persistence vector) ---------------------------------

    private static IReadOnlyList<Fact> ScanEmond(string moduleId, CollectionContext context)
    {
        const string rulesDir = "/etc/emond.d/rules";
        IReadOnlyList<string> files;
        try
        {
            if (!Directory.Exists(rulesDir))
                return Array.Empty<Fact>();
            files = Directory.EnumerateFiles(rulesDir, "*.plist", SearchOption.TopDirectoryOnly).Take(MaxFilesPerDir).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"{Sub}: '{rulesDir}' unreadable ({ex.GetType().Name}) — emond surface skipped.");
            return Array.Empty<Fact>();
        }

        var facts = new List<Fact>();
        foreach (var file in files)
        {
            try
            {
                var parsed = ReadPlistFile(file);
                // emond rule files are a top-level ARRAY of rule dicts.
                var rules = parsed switch
                {
                    List<object?> arr => arr.OfType<Dictionary<string, object?>>().ToList(),
                    Dictionary<string, object?> single => new List<Dictionary<string, object?>> { single },
                    _ => new List<Dictionary<string, object?>>(),
                };
                foreach (var rule in rules)
                {
                    var actions = rule.TryGetValue("actions", out var a) && a is List<object?> actList
                        ? string.Join("; ", actList.OfType<Dictionary<string, object?>>().Select(d => PlistString(d, "type") ?? "?"))
                        : null;
                    facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                        new Dictionary<string, string?>
                        {
                            ["type"] = "Emond Rule",
                            ["scope"] = "system",
                            ["name"] = PlistString(rule, "name"),
                            ["event_type"] = PlistString(rule, "event"),
                            ["actions"] = string.IsNullOrEmpty(actions) ? null : actions,
                            ["disabled"] = PlistBool(rule, "disabled"),
                            ["source_file"] = file,
                            ["note"] = "emond is deprecated by Apple but the daemon/rule format is still " +
                                       "documented as a persistence vector — enumerated as-found, no severity implied.",
                        }));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or System.Xml.XmlException or InvalidOperationException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: emond rule '{file}' failed to parse ({ex.GetType().Name}) — skipped.");
            }
        }
        return facts;
    }

    // ---- shared plist helpers ------------------------------------------------------------------

    private static object? ReadPlistFile(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var bytes = BoundedFileReader.ReadAllBytesCapped(stream);
        return PlistReader.ParseAny(bytes);
    }

    private static string? PlistString(Dictionary<string, object?> dict, string key) =>
        dict.TryGetValue(key, out var v) ? v as string : null;

    private static string? PlistBool(Dictionary<string, object?> dict, string key) =>
        dict.TryGetValue(key, out var v) && v is bool b ? b.ToString() : null;
}
