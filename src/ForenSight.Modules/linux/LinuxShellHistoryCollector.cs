using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Linux;

/// <summary>
/// Linux Shell History sub-collector for Gateway #15 phase-3a
/// (docs/decisions/filesystem-system-artifacts.md §1.3 row "Shell history"): <c>.bash_history</c>,
/// <c>.zsh_history</c>, <c>.python_history</c>.
///
/// The file FORMATS are byte-identical to macOS (zsh's optional EXTENDED_HISTORY
/// <c>: &lt;epoch&gt;:&lt;duration&gt;;&lt;command&gt;</c> shape, bash's optional HISTTIMEFORMAT
/// <c>#&lt;epoch&gt;</c> comment-line shape, plain-text fallback) — only the search PATH differs
/// (home directory, not a macOS-specific location). Per the task brief's reuse check: the pure
/// line-parsing logic already lives in <see cref="ForenSight.Modules.MacOS.MacShellHistoryCollector"/>
/// as <c>internal static</c> methods in the SAME assembly (<c>ForenSight.Modules</c>), so this
/// collector calls them directly rather than re-deriving the zsh-extended/bash-timestamp-comment
/// regex logic a second time — only the (tiny) file-read-with-cap plumbing is duplicated here,
/// since Mac's own read helper is <c>private</c> and reading is not the part worth sharing.
/// </summary>
internal static class LinuxShellHistoryCollector
{
    private const string Sub = "Shell Command History";

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context)
    {
        if (context.HostOs != HostOs.Linux)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        // Every user home, not just the invoking one: ForenSight is elevated-only, so the current
        // home is /root under sudo and the real users' histories would never be read.
        foreach (var home in BrowserHomes.ResolveHomeDirectories(moduleId, context))
        {
        var zshLines = TryReadLines(moduleId, context, Path.Combine(home, ".zsh_history"));
        if (zshLines is not null)
            facts.AddRange(MacOS.MacShellHistoryCollector.ParseZshHistoryLines(moduleId, zshLines, Path.Combine(home, ".zsh_history")));

        var bashLines = TryReadLines(moduleId, context, Path.Combine(home, ".bash_history"));
        if (bashLines is not null)
            facts.AddRange(MacOS.MacShellHistoryCollector.ParseGenericHistoryLines(moduleId, bashLines, Path.Combine(home, ".bash_history"), "bash"));

        var pyLines = TryReadLines(moduleId, context, Path.Combine(home, ".python_history"));
        if (pyLines is not null)
            facts.AddRange(MacOS.MacShellHistoryCollector.ParseGenericHistoryLines(moduleId, pyLines, Path.Combine(home, ".python_history"), "python"));
        }

        return facts;
    }

    // O3: shared with MacShellHistoryCollector via ShellHistoryFileReader — previously a
    // near-verbatim copy of the same read logic, differing only in whether the line-count cap
    // applied here (read-time) or in the parse step (macOS, parse-time). The cap now lives ONLY in
    // the shared parse methods below (both already do `.Take(MaxLinesPerFile)`), which this
    // collector already reuses directly — no behavior change, just one fewer place the cap could
    // drift out of sync.
    // zsh metafies its history file identically on Linux — the unmetafy pass is keyed off the
    // file name, not the OS, so both collectors get it from this one call site.
    private static List<string>? TryReadLines(string moduleId, CollectionContext context, string path) =>
        ShellHistoryFileReader.TryReadLines(context, moduleId, Sub, path,
            unmetafy: path.EndsWith(".zsh_history", StringComparison.Ordinal));
}
