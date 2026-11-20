using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// The declared collection scope for the three NTFS record walks — $MFT timeline, $MFT deleted-record
/// walk, and $UsnJrnl (Gateway #24 §7, operator decision 2026-09-02: "the tool no longer searches the
/// whole volume").
///
/// WHY THIS IS NOT THE PATH DENYLIST GATEWAY #19 §6.3 CONSTRAINT 1 FORBIDS. Gateway #24 §7.2 answers
/// this directly: a DISMISSAL rule inspects a collected artifact and drops it for where it sits, which
/// does not survive cross-examination; a COLLECTION SCOPE is declared before anything is read and is a
/// stated methodology — what KAPE targets and AXIOM's Quick search already are. The condition §7.2
/// attaches is binding, and is why <see cref="Describe"/> prints every root verbatim: "the scope must be
/// enumerated in the report, as the actual list of roots walked, not merely described as 'high-value
/// locations'. A scope that is summarised rather than listed is indistinguishable from a hidden
/// denylist."
///
/// WHAT IS SCOPED OUT, on an operating-system volume: <c>\Windows</c>, apart from the subtrees in
/// <see cref="WindowsSubtrees"/>. That is the vendor payload — the component store, the driver store,
/// servicing and update caches, the assembly cache — and it records what Microsoft shipped, not what a
/// person did. Everything else on the volume is in scope: user profiles, program installs, the recycle
/// bin, files dropped straight at the volume root, and any other top-level directory whatever it is
/// called, INCLUDING one that has itself been deleted and survives only as an $MFT record. The scope is
/// deliberately a statement about the one vendor tree rather than a fixed list of blessed folder names:
/// a case's evidence sits in <c>C:\Work</c> as readily as in <c>C:\Users</c>, and a name-based allowlist
/// would drop it.
///
/// ALSO SCOPED OUT: <c>\Program Files\WindowsApps</c>, the MSIX/APPX package store. Measured on the
/// real Windows 11 host, it was 29,420 of the File Activity Timeline's 46,770 records — 63% of the
/// artifact — spread across 165 vendor packages, 7,896 of them the internal webpack chunks of one
/// Teams bundle (<c>desktop-assets\hashed-assets\11993-59098e7a590ab825.js.gz</c> and thousands like
/// it). Those chunks are also where the PII engine found its filename-fragment false positives. The
/// evidence in that tree is WHICH PACKAGES ARE INSTALLED — at most 165 facts, and already reported by
/// <c>crossplatform.osmetrics :: Installed Applications</c>, the module whose job that is. Listing
/// every shipped asset file inside a package adds nothing an investigator uses, which is the same
/// judgement the Linux pass reached about distro-shipped library packages: report the application,
/// not the files it shipped with.
///
/// A volume with no <c>\Windows\System32</c> is DATA, and is walked in full: there is no OS layout to
/// narrow against, and narrowing one would drop the evidence such a volume exists to hold.
///
/// Records whose path could not be resolved are KEPT, never dropped: an unlocated record cannot be
/// proven out of scope, and dropping it would turn a resolver failure into missing evidence.
/// <c>--all-filesystem-records</c> turns the scope off entirely (§6.3 constraint 3).
/// </summary>
public sealed class NtfsCollectionScope
{
    /// <summary>The one top-level tree an OS volume is narrowed inside.</summary>
    private const string OsPayloadTree = "Windows";

    /// <summary>Vendor payload trees excluded outright on an OS volume — no subtree allowlist, because
    /// unlike <c>\Windows</c> nothing inside them records an actor's actions. Volume-relative and
    /// backslash-separated, matched with the same segment-boundary check the subtree allowlist uses.</summary>
    private static readonly string[] VendorPayloadTrees =
    {
        "Program Files\\WindowsApps",  // MSIX/APPX package store — Microsoft Store app payload
        // NTFS's OWN metadata tree. $Extend\$Deleted is the deferred-delete holding area the filesystem
        // moves a file into when it is unlinked while a handle is still open — 2,972 records on the
        // 2026-09-05 host, every one of them an installer or update deleting its own payload. No user,
        // and no process a user drives, can place anything there: it is the filesystem talking to
        // itself, which is the §2a hard-exclude test. $Recycle.Bin is NOT here and never will be — it
        // is user-reachable and is exactly what the deleted tiers exist to read.
        "$Extend",

        // Measured on the 2026-09-05 host as the trees still leaking into the File Activity Timeline
        // after the name rules ran. Each fails the §2a question "could a suspect have put something
        // here?" — they are state the OS keeps about itself, and each is a question some OTHER module
        // already answers properly.
        "ProgramData\\Microsoft\\Windows\\AppRepository",     // MSIX package-state DB — Installed Applications owns this
        "ProgramData\\Microsoft\\Diagnosis",                   // DiagTrack telemetry cache 
        "ProgramData\\Microsoft\\NetFramework",                // .NET breadcrumb/telemetry store
        "ProgramData\\USOShared",                               // Update Session Orchestrator .etl logs
        // AV ENGINE binaries only. \Scans and the quarantine store are NOT excluded — a Defender
        // detection is evidence, and is often the first thing an investigator looks for.
        "ProgramData\\Microsoft\\Windows Defender\\Platform",
        // ETW trace payload. NOT \wbem\Repository, which is a real WMI persistence vector.
        "Windows\\System32\\LogFiles\\WMI",
        "Program Files\\Common Files\\microsoft shared\\ink", // handwriting-recognition payload

        // Step 8 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §6, measured on the 2026-09-05 host. The two
        // service accounts' own AppData (690 File Activity Timeline rows) is where LocalService and
        // NetworkService keep their state; \ServiceProfiles itself stays in scope below for their
        // NTUSER hives, which ARE a persistence surface. \USOPrivate\UpdateStore (50 journal rows) is
        // the Update Session Orchestrator's private store, sibling of the \USOShared already here.
        // Each fails the §2a question "could a suspect have put something here?".
        "Windows\\ServiceProfiles\\LocalService\\AppData",
        "Windows\\ServiceProfiles\\NetworkService\\AppData",
        "ProgramData\\USOPrivate",

        // Step 18 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §7.7 — two more top-level trees measured
        // leaking into Timeline (8 + 4 rows) after everything above. Both are ACL-restricted to
        // SYSTEM, hold no user-reachable surface, and are the SAME class of "filesystem talking to
        // itself" $Extend already covers above — closing a gap in an existing rule, not adding a new
        // philosophical category.
        "$WinREAgent",                 // Windows Recovery Environment staging area
        "System Volume Information",   // VSS/System Restore's own bookkeeping. Already hard-dropped
                                        // for NTFS $MFT (Deleted) via UserDeletionScope.SystemTrees;
                                        // this brings Timeline/$UsnJrnl into line with that.
    };

    /// <summary>The <c>\Windows</c> subtrees that DO record an actor's actions, so are collected.
    /// Volume-relative and backslash-separated, because a parent chain resolves to the volume root and
    /// these walks' paths carry no drive letter (<c>Users\a\b.txt</c>).</summary>
    public static readonly IReadOnlyList<string> WindowsSubtrees = new[]
    {
        "Windows\\Prefetch",                    // execution evidence
        "Windows\\Tasks",
        "Windows\\System32\\Tasks",             // scheduled-task persistence
        "Windows\\Temp",                        // staging
        "Windows\\INF",                         // setupapi.dev.log — USB device first-insert
        "Windows\\appcompat",                   // Amcache
        "Windows\\Panther",                     // install / upgrade history
        "Windows\\debug",
        "Windows\\security",                    // local security policy history
        "Windows\\ServiceProfiles",             // LocalService/NetworkService NTUSER hives
        "Windows\\System32\\config",            // registry hives
        "Windows\\SysWOW64\\config",
        // \System32\winevt (event logs) and \System32\sru (SRUM) are deliberately NOT here. Both are
        // read properly by the modules that own them — windows.eventlogs parses the records, SRUM its
        // own database — and all these three metadata walks add is "the OS rewrote its own log file
        // again": 183 timeline rows and 73 journal rows on the 2026-09-05 host. Step 8 of
        // docs/PLAN-SYSTEM-NOISE-FILTERING.md §6.
        "Windows\\System32\\drivers",           // driver drops, and drivers\etc\hosts tampering
        "Windows\\System32\\LogFiles",
        "Windows\\System32\\spool",             // print spool — printed documents
        "Windows\\System32\\wbem\\Repository",  // WMI event-consumer persistence
        "Windows\\System32\\GroupPolicy",
    };

    private readonly string[] _topLevelDirectories;

    private NtfsCollectionScope(bool wholeVolume, string reason, IReadOnlyList<string> topLevelDirectories)
    {
        WholeVolume = wholeVolume;
        Reason = reason;
        _topLevelDirectories = topLevelDirectories.ToArray();
    }

    /// <summary>True when the scope is the entire volume — a data volume, an unknown one, or the
    /// CLI opt-out.</summary>
    public bool WholeVolume { get; }

    /// <summary>Why this shape was chosen, in the words the footprint prints.</summary>
    public string Reason { get; }

    public int OutOfScope { get; private set; }
    public int Unlocated { get; private set; }

    /// <summary>Decide the scope for this run's target volume from the volume itself.
    /// <paramref name="volumeRoot"/> null (no resolvable drive letter) yields the WIDER scope — the
    /// whole volume — because narrowing on the strength of a check that could not run would drop
    /// evidence. The two probes here are directory-existence and directory-listing calls: they open no
    /// file and touch no artifact's atime.</summary>
    public static NtfsCollectionScope For(CollectionContext context, string? volumeRoot)
    {
        if (context.AllFilesystemRecordsOptIn)
            return Whole("--all-filesystem-records was passed, so the default collection scope is off");

        if (string.IsNullOrEmpty(volumeRoot))
            return Whole("the target had no resolvable drive letter, so the volume could not be checked for an " +
                         "operating-system layout and was walked in full rather than narrowed on a failed check");

        if (!Directory.Exists(Path.Combine(volumeRoot, OsPayloadTree, "System32")))
            return Whole($@"the target volume carries no \{OsPayloadTree}\System32 directory, so it is a DATA " +
                         "volume: it has no operating-system layout to narrow against");

        string[] topLevel;
        try
        {
            topLevel = Directory.GetDirectories(volumeRoot)
                .Select(Path.GetFileName)
                .Where(n => !string.IsNullOrEmpty(n) &&
                            !string.Equals(n, OsPayloadTree, StringComparison.OrdinalIgnoreCase))
                .OrderBy(n => n, StringComparer.OrdinalIgnoreCase)
                .ToArray()!;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Whole($"the target volume's top-level directories could not be listed ({ex.GetType().Name}) — " +
                         "walked in full rather than narrowed against a list that could not be read");
        }

        return new NtfsCollectionScope(wholeVolume: false,
            $@"the target volume carries \{OsPayloadTree}\System32, so it was walked as an OPERATING-SYSTEM volume",
            topLevel);
    }

    private static NtfsCollectionScope Whole(string reason) =>
        new(wholeVolume: true, reason, Array.Empty<string>());

    /// <summary>Whether a walked record belongs in the fact set. A null/empty path is UNLOCATED — kept,
    /// and counted apart, because it cannot be proven out of scope.</summary>
    public bool Contains(string? path)
    {
        if (WholeVolume)
            return true;

        if (string.IsNullOrEmpty(path))
        {
            Unlocated++;
            return true;
        }

        foreach (var tree in VendorPayloadTrees)
        {
            if (StartsWithSegment(path, tree))
            {
                OutOfScope++;
                return false;
            }
        }

        var firstSeparator = path.IndexOf('\\');
        var topSegment = firstSeparator < 0 ? path : path[..firstSeparator];
        if (!string.Equals(topSegment, OsPayloadTree, StringComparison.OrdinalIgnoreCase))
            return true;

        // Inside \Windows: only the enumerated subtrees. The \Windows directory record itself has no
        // separator and matches no subtree, so it falls out here along with the payload beneath it.
        foreach (var subtree in WindowsSubtrees)
        {
            if (StartsWithSegment(path, subtree))
                return true;
        }

        OutOfScope++;
        return false;
    }

    /// <summary>Whether <paramref name="path"/> is <paramref name="tree"/> itself or sits beneath it.
    /// Boundary check: 'Windows\System32\config' must not match 'Windows\System32\configuration\x'.
    /// Equal length is the tree's own directory record, the anchor of everything beneath it.</summary>
    private static bool StartsWithSegment(string path, string tree) =>
        path.StartsWith(tree, StringComparison.OrdinalIgnoreCase)
        && (path.Length == tree.Length || path[tree.Length] == '\\');

    /// <summary>The §7.2 disclosure: the roots walked, listed rather than summarised, plus what the
    /// scope excluded. Always emitted — an undisclosed scope is exactly what §7.2 forbids.</summary>
    public string Describe(string subArtifact, int kept)
    {
        if (WholeVolume)
            return $"{subArtifact}: collection scope — {Reason}. This walk enumerated the entire volume; " +
                   $"nothing was excluded by scope. {kept:N0} record{(kept == 1 ? "" : "s")} collected.";

        var roots = new List<string> { "\\ (files sitting directly at the volume root)" };
        roots.AddRange(_topLevelDirectories.Select(d => "\\" + d));
        roots.AddRange(WindowsSubtrees.Select(s => "\\" + s));

        return $"{subArtifact}: collection scope — {Reason}. This walk enumerated the following roots, and " +
               $"nothing else: {string.Join(", ", roots)}. The top-level directories in that list are the ones " +
               $@"present on the volume when the walk ran; any other top-level directory is in scope too, " +
               $@"including one that has itself been deleted and survives only as an $MFT record — the trees " +
               $@"narrowed are \{OsPayloadTree}, and only to the subtrees listed above, plus the vendor payload " +
               $"and filesystem-metadata tree(s) {string.Join(", ", VendorPayloadTrees.Select(t => "\\" + t))}, " +
               $"which are excluded outright (which packages are installed is reported by Installed " +
               $"Applications instead; \\$Extend is NTFS's own metadata tree, including the \\$Extend\\$Deleted " +
               $"deferred-delete holding area a file is moved into when it is unlinked with a handle still " +
               $"open — the filesystem talking to itself, where no user can place anything. \\$Recycle.Bin is " +
               $"not excluded: it is user-reachable and is exactly what the deleted tiers exist to read). " +
               $"{kept:N0} record{(kept == 1 ? "" : "s")} " +
               $"collected. {OutOfScope:N0} record{(OutOfScope == 1 ? "" : "s")} resolved to a path inside one of those narrowed " +
               $@"trees — the \{OsPayloadTree} vendor payload (component store, driver store, servicing and " +
               "update caches), the Store package payload, or NTFS's own $Extend metadata tree — and were not collected: they are not in facts.json and not in the report. That is a declared " +
               "collection scope, not a suppression rule: it was fixed before the volume was read, it is " +
               "reproducible, and it is listed above in full so an examiner can state exactly what was and was " +
               "not looked at. Re-run with --all-filesystem-records to enumerate the whole volume." +
               (Unlocated > 0
                   ? $" A further {Unlocated:N0} record{(Unlocated == 1 ? "" : "s")} carry no resolved path; they were kept, since an " +
                     "unlocated record cannot be shown to be outside the scope and dropping it would turn a " +
                     "path-resolution failure into missing evidence."
                   : string.Empty);
    }
}
