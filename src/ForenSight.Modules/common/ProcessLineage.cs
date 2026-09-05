using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Process-tree normalisation for the Live/IoC process snapshot
/// (docs/PLAN-SYSTEM-NOISE-FILTERING.md §4 "Process tree &amp; lineage normalisation", step 6).
///
/// A snapshot row carries a pid and a ppid — two numbers that mean nothing until an examiner walks
/// the table by hand to find the parent, then that parent's parent. The question they are actually
/// asking is "what launched this?", and the answer is a chain: <c>services.exe &gt; svchost.exe &gt;
/// powershell.exe</c>. This resolves that chain once, from the same snapshot, and writes it onto the
/// row as a decoded FACT — §4B derived intelligence, not a score. Whether a lineage is SUSPICIOUS
/// (Office spawning a shell, a browser spawning a script host) stays with the analyzer layer.
///
/// Runs at the one place all three OS collectors converge (<c>LiveIocModule</c>), so Windows, macOS
/// and Linux get it from a single implementation.
///
/// CEILING, stated on the rows themselves rather than assumed away: a live snapshot only sees
/// processes that are STILL RUNNING. A parent that already exited leaves its child with a pid the
/// snapshot cannot resolve — on Linux the child is reparented to pid 1, on Windows the ppid can even
/// have been REUSED by an unrelated process. So the chain is reported as far as it resolves and stops;
/// it is never guessed at.
/// </summary>
internal static class ProcessLineage
{
    private const string ProcessSubArtifact = "Process Snapshot";

    /// <summary>Ancestry walk bound. Deep enough for any real tree, and it is the cycle backstop —
    /// pid 0 is its own parent on Windows, and a reused ppid can point at a descendant.</summary>
    private const int MaxDepth = 16;

    public static IReadOnlyList<Fact> Apply(IReadOnlyList<Fact> facts)
    {
        var byPid = new Dictionary<string, Fact>(StringComparer.Ordinal);
        foreach (var f in facts)
            if (f.SubArtifact == ProcessSubArtifact
                && f.Fields.GetValueOrDefault("pid") is { Length: > 0 } pid)
                byPid.TryAdd(pid, f);

        if (byPid.Count == 0)
            return facts;

        var result = new List<Fact>(facts.Count);
        foreach (var fact in facts)
        {
            if (fact.SubArtifact != ProcessSubArtifact)
            {
                result.Add(fact);
                continue;
            }

            var fields = new Dictionary<string, string?>(fact.Fields, StringComparer.Ordinal);
            var parentPid = fields.GetValueOrDefault("ppid");
            var self = fields.GetValueOrDefault("pid");

            if (parentPid is { Length: > 0 } && !string.Equals(parentPid, self, StringComparison.Ordinal)
                && byPid.TryGetValue(parentPid, out var parent))
                fields["parent_process"] = $"{Name(parent)} (pid {parentPid})";

            fields["process_lineage"] = Lineage(fact, byPid);
            result.Add(fact with { Fields = fields });
        }
        return result;
    }

    /// <summary>The ancestry root-first, ending in this process. A chain that hits an unknown pid says
    /// so ("[pid 4312, no longer running] &gt; ...") — an examiner must be able to tell a resolved root
    /// from a broken one.</summary>
    private static string Lineage(Fact process, Dictionary<string, Fact> byPid)
    {
        var chain = new List<string> { Name(process) };
        var seen = new HashSet<string>(StringComparer.Ordinal) { process.Fields.GetValueOrDefault("pid") ?? string.Empty };
        var current = process;

        for (var depth = 0; depth < MaxDepth; depth++)
        {
            var ppid = current.Fields.GetValueOrDefault("ppid");
            if (string.IsNullOrEmpty(ppid) || !seen.Add(ppid))
                break;
            if (!byPid.TryGetValue(ppid, out var parent))
            {
                // pid 0 is not a process — it is how Windows and Linux both spell "no parent" at the
                // top of the tree, so a chain that reaches it has simply ended.
                if (ppid != "0")
                    // Not a failure to disclose away: a parent that has exited is exactly how a dropper
                    // that ran and quit leaves its child behind.
                    chain.Insert(0, $"[pid {ppid}, not in this snapshot]");
                break;
            }
            chain.Insert(0, Name(parent));
            current = parent;
        }

        return string.Join(" > ", chain);
    }

    /// <summary>The executable's file name plus its pid — the full path is already its own column, and
    /// a chain of full paths is unreadable at a glance.</summary>
    private static string Name(Fact process)
    {
        var image = process.Fields.GetValueOrDefault("image");
        var pid = process.Fields.GetValueOrDefault("pid");
        // Split on BOTH separators by hand: Path.GetFileName follows the HOST's separator, and this
        // analyzer reads Windows paths while running on macOS/Linux in the test suite and in Lab work.
        var name = image ?? string.Empty;
        name = name.TrimEnd('/', '\\');
        var cut = name.LastIndexOfAny(new[] { '/', '\\' });
        if (cut >= 0) name = name[(cut + 1)..];
        if (string.IsNullOrEmpty(name)) name = string.IsNullOrEmpty(image) ? "(unknown)" : image;
        return string.IsNullOrEmpty(pid) ? name : $"{name} ({pid})";
    }
}
