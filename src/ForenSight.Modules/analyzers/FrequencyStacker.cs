using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>
/// Frequency stacking across this host's execution evidence
/// (docs/PLAN-SYSTEM-NOISE-FILTERING.md §4 "Frequency stacking / LFO", step 7 — last, and
/// deliberately the weakest-claiming of the seven).
///
/// A FLAG, NEVER A FILTER. The plan is explicit about why: classic least-frequency-of-occurrence
/// needs a fleet or a known-clean baseline to compare against, and ForenSight is single-target, so
/// rarity can only ever be measured WITHIN one machine's own dataset. Measured on the real Windows 11
/// host that limit is not theoretical — 291 of 487 distinct executables appeared exactly once, so a
/// "rare" flag would have fired on 60% of them and meant nothing.
///
/// So this stacks the useful direction instead: CORROBORATION. Windows records an execution in
/// several independent places, and the question an examiner can act on is how many of them name this
/// binary. <c>svchost.exe</c> appears in Prefetch, Amcache, Shimcache and the live process table;
/// something that ran once and appears in exactly one artifact is the row worth opening. Both ends of
/// that scale are on every row, so the examiner sorts by it rather than being told what to think.
///
/// Nothing is hidden, dropped, or scored. This adds three fields and no severity.
/// </summary>
public static class FrequencyStacker
{
    /// <summary>Field carrying which execution artifacts name this executable.</summary>
    public const string SourcesField = "execution_sources";
    public const string SourceCountField = "execution_source_count";
    public const string TimesSeenField = "times_seen_in_scan";

    /// <summary>The sub-artifacts that are evidence a binary RAN or is REGISTERED to run. Persistence
    /// is in deliberately: "seen in Prefetch, Amcache and a Run key" is a stronger statement about one
    /// binary than any of the three alone. Artifact families that describe files rather than execution
    /// ($MFT, the journals, documents, browser data) are out — stacking file names across them would
    /// count a name, not an execution.</summary>
    private static readonly HashSet<string> ExecutionArtifacts = new(StringComparer.Ordinal)
    {
        "Prefetch", "Amcache", "Shimcache", "BAM/DAM", "UserAssist", "MUICache",
        "Process Execution", "Process Snapshot", "Binary Integrity",
        "Persistence (Live Snapshot)", "Persistence (systemd units)", "Persistence (cron)",
        "Scheduled Tasks", "Service Installs", "Shell Command History",
    };

    /// <summary>Fields that name the executable, most authoritative first — a kernel-resolved image
    /// beats a recorded path beats a bare name.</summary>
    private static readonly string[] ExecutableFields =
    {
        "image", "executable_path", "binary_path", "target_path", "path", "file_path",
        "data_NewProcessName", "program", "executable", "file_name", "name",
    };

    public static IReadOnlyList<Fact> Apply(IReadOnlyList<Fact> facts, FootprintLog footprint)
    {
        var sources = new Dictionary<string, SortedSet<string>>(StringComparer.OrdinalIgnoreCase);
        var totals = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        foreach (var fact in facts)
        {
            if (ExecutableName(fact) is not { } name) continue;
            if (!sources.TryGetValue(name, out var set))
                sources[name] = set = new SortedSet<string>(StringComparer.Ordinal);
            set.Add(fact.SubArtifact);
            totals[name] = totals.GetValueOrDefault(name) + 1;
        }

        if (sources.Count == 0)
            return facts;

        var result = new List<Fact>(facts.Count);
        foreach (var fact in facts)
        {
            if (ExecutableName(fact) is not { } name)
            {
                result.Add(fact);
                continue;
            }
            var set = sources[name];
            result.Add(fact with
            {
                Fields = new Dictionary<string, string?>(fact.Fields, StringComparer.Ordinal)
                {
                    [SourcesField] = string.Join(", ", set),
                    [SourceCountField] = set.Count.ToString(),
                    [TimesSeenField] = totals[name].ToString(),
                },
            });
        }

        var single = sources.Count(kv => kv.Value.Count == 1);
        footprint.Record(FootprintKind.Other, "analyzers",
            $"Frequency stacking compared {sources.Count:N0} distinct program{(sources.Count == 1 ? "" : "s")} across this host's " +
            $"execution and persistence artifacts. {single:N0} {(single == 1 ? "is" : "are")} named by exactly one of them and " +
            $"{sources.Count - single:N0} by two or more. Every stacked row carries '{SourcesField}' (which " +
            $"artifacts name it), '{SourceCountField}' and '{TimesSeenField}'. THIS IS A FLAG, NOT A FILTER: " +
            "nothing was hidden, dropped or scored by it, and no row is claimed to be suspicious. It cannot be " +
            "more than that — least-frequency analysis normally compares a host against a fleet or a known-clean " +
            "baseline, and this tool sees one machine, so 'rare' here means only 'rare on this machine', which " +
            "proves neither evidence nor noise.");

        return result;
    }

    /// <summary>The executable's bare file name, or null when this fact is not execution evidence or
    /// names no binary. Lower-cased for the join only — the fields on the row are untouched.</summary>
    private static string? ExecutableName(Fact fact)
    {
        if (!ExecutionArtifacts.Contains(fact.SubArtifact))
            return null;

        foreach (var field in ExecutableFields)
        {
            if (!fact.Fields.TryGetValue(field, out var value) || string.IsNullOrWhiteSpace(value))
                continue;
            var name = value.Replace('\\', '/').TrimEnd('/');
            var cut = name.LastIndexOf('/');
            if (cut >= 0) name = name[(cut + 1)..];
            // A command line, not a path: take the leading token so "sudo -i" stacks as "sudo".
            var space = name.IndexOf(' ');
            if (space > 0) name = name[..space];
            name = name.Trim().Trim('"');
            if (name.Length > 0) return name;
        }
        return null;
    }
}
