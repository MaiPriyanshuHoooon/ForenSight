using ForenSight.Core;
using OpenMcdf;

namespace ForenSight.Modules.Windows;

/// <summary>
/// LNK + JumpList sub-collector for Gateway #15 phase-1b (docs/gateways/filesystem-system-artifacts.md
/// §6.5, table row "1b"): <c>%APPDATA%\Microsoft\Windows\Recent\*.lnk</c> plus the two JumpList
/// container families under <c>Recent\AutomaticDestinations</c> (OLE2/CFB containers) and
/// <c>Recent\CustomDestinations</c> (concatenated shell-link records, no container format). Forensic
/// value: the embedded volume/network path info survives after the referenced removable media itself
/// is gone.
///
/// Binary shell-link parsing is <see cref="LnkParser"/> (hand-rolled, bounded — no EZ Lnk/JumpList
/// library is in the offline mirror; see that class's doc for the scope this deliberately covers/
/// skips). The AutomaticDestinations CONTAINER, however, is a vetted-library job: it's an OLE2/CFB
/// file, and <c>OpenMcdf</c> is already a referenced dependency (see ContentExtraction.cs's legacy
/// .doc/.ppt path) — reused here read-only rather than hand-rolling a second CFB reader.
///
/// Every file goes through the shared raw-first/disclosed-fallback route
/// (<see cref="WindowsHiveAccess.TryReadFileBytes"/>), same as every other phase-1a/1b sub-collector.
/// </summary>
internal static class LnkJumpListCollector
{
    private const string LnkSub = "LNK Files";
    private const string AutoDestSub = "JumpList (AutomaticDestinations)";
    private const string CustomDestSub = "JumpList (CustomDestinations)";

    // Defensive; a real Recent/ tree (LNKs + both JumpList folders combined) runs to low thousands
    // even on a heavily used, years-old profile.
    private const int MaxFiles = 20_000;

    // B4 hardening: CustomDestinations has no container format, just concatenated shell-link
    // records found by a naive byte-signature scan — a hostile file packed with millions of
    // repeated 20-byte fake signatures must not turn into millions of large-buffer copies (see
    // MaxLnkRecordBytes below) NOR an unbounded number of LnkParser.Parse calls. Real
    // CustomDestinations files hold a handful to low hundreds of entries.
    private const int MaxCustomDestEntriesPerFile = 5_000;

    // A CustomDestinations blob has no container format, so the only way to bound the slice handed
    // to LnkParser.Parse is either "up to the next found signature" or this ceiling, whichever is
    // smaller — never "the rest of the file" (that was the actual quadratic-copy bug: a huge tail
    // slice materialized via .ToArray() for EVERY match found). Real embedded shell-link records run
    // to a few KB; this is a generous ceiling, not a realistic size.
    private const int MaxLnkRecordBytes = 1 * 1024 * 1024;

    // HeaderSize (4C 00 00 00) immediately followed by the ShellLink CLSID
    // {00021401-0000-0000-C000-000000000046} — used to locate embedded shell-link records inside a
    // CustomDestinations blob, which (unlike AutomaticDestinations) has no container format of its
    // own, just concatenated records plus small bookkeeping bytes this parser does not decode.
    private static readonly byte[] LnkSignature =
    {
        0x4C, 0x00, 0x00, 0x00,
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
    };

    public static IReadOnlyList<Fact> Collect(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Windows)
            return Array.Empty<Fact>();

        var recentDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Microsoft", "Windows", "Recent");

        // S1 hardening: this whole Recent/ tree (LNKs + both JumpList subfolders) is enumerated from
        // the HOST's own special folder, not context.TargetPath — see WindowsHiveAccess
        // .DiscloseHostRootedEnumeration's doc for why (no raw target-volume directory-listing
        // capability exists yet). No-op on a live boot-volume scan. One disclosure covers all three
        // sub-collectors below since they all enumerate under the same host-rooted recentDir.
        WindowsHiveAccess.DiscloseHostRootedEnumeration(moduleId, context, "LNK + JumpLists", recentDir);
        DiscloseHostRootedTargetCheck(moduleId, context);

        var facts = new List<Fact>();
        var budget = new ProbeBudget();
        facts.AddRange(CollectLnkFiles(moduleId, context, raw, recentDir, budget, ct));
        facts.AddRange(CollectAutomaticDestinations(
            moduleId, context, raw, Path.Combine(recentDir, "AutomaticDestinations"), budget, ct));
        facts.AddRange(CollectCustomDestinations(
            moduleId, context, raw, Path.Combine(recentDir, "CustomDestinations"), budget, ct));
        return facts;
    }

    private static readonly TimeSpan TargetProbeDeadline = TimeSpan.FromSeconds(3);

    private const int MaxTargetProbes = 2_000;

    private static readonly TimeSpan TargetProbeTotalBudget = TimeSpan.FromMinutes(2);

    internal sealed class ProbeBudget
    {
        private readonly System.Diagnostics.Stopwatch _clock = System.Diagnostics.Stopwatch.StartNew();
        private int _used;

        public bool TryConsume()
        {
            if (_used >= MaxTargetProbes || _clock.Elapsed > TargetProbeTotalBudget)
                return false;
            _used++;
            return true;
        }
    }

    internal static bool IsProbeableLocalPath(string path)
    {
        if (path.StartsWith(@"\\", StringComparison.Ordinal))
            return false;
        if (path.Length < 3 || path[1] != ':' || path[2] is not ('\\' or '/'))
            return false;
        if (!OperatingSystem.IsWindows())
            return true;
        try
        {
            return new DriveInfo(path[..1]).DriveType is not (DriveType.Network or DriveType.NoRootDirectory);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    internal enum TargetLiveness { Present, Missing, Undeterminable }

    internal static TargetLiveness ProbeTargetLiveness(string? targetPath, TimeSpan deadline) =>
        ProbeTargetLiveness(targetPath, deadline, CheckExistence);

    // The check is injectable so a test can block it; a real stat can beat even a zero deadline.
    internal static TargetLiveness ProbeTargetLiveness(string? targetPath, TimeSpan deadline, Func<string, TargetLiveness> check)
    {
        if (string.IsNullOrWhiteSpace(targetPath))
            return TargetLiveness.Undeterminable;

        var task = Task.Run(() => check(targetPath));
        if (task.Wait(deadline))
            return task.Result;

        _ = task.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously);
        return TargetLiveness.Undeterminable;
    }

    private static TargetLiveness CheckExistence(string targetPath)
    {
        try
        {
            _ = File.GetAttributes(targetPath);
            return TargetLiveness.Present;
        }
        catch (FileNotFoundException) { return TargetLiveness.Missing; }
        catch (DirectoryNotFoundException) { return TargetLiveness.Missing; }
        catch (OperationCanceledException) { throw; }
        catch (Exception) { return TargetLiveness.Undeterminable; }
    }

    private static void DiscloseHostRootedTargetCheck(string moduleId, CollectionContext context)
    {
        if (WindowsHiveAccess.IsTargetHostBootVolume(
                context.TargetPath, Environment.GetFolderPath(Environment.SpecialFolder.Windows)))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{LnkSub}: shortcut targets were checked against this computer's own disk. The target is this machine's own boot volume, so each parsed LNK's " +
                "'target_status' was probed against this live filesystem with File.GetAttributes — a " +
                "real metadata read of a path chosen by seized-media content, which may update that " +
                "path's last-access time depending on OS/mount policy. A LNK target path is " +
                "attacker-controllable, so probing is restricted to local fixed/removable " +
                "drive-letter paths: UNC ('\\\\server\\share'), mapped network drives, and non-rooted " +
                "paths are never probed, since opening them would make this machine transmit to a " +
                "destination named by the evidence (an SMB/WebDAV connect, and on Windows an NTLM " +
                $"credential exchange). Probing also stops after {MaxTargetProbes} probes or " +
                $"{TargetProbeTotalBudget.TotalMinutes:0} minutes in this run, whichever comes first. " +
                "Every LNK that was not probed for any of these reasons carries " +
                "target_status='undeterminable' with the reason in 'target_status_note' — it is never " +
                "reported as 'missing'.");
            return;
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{LnkSub}: no shortcut target was checked for existence. 'target_status' was not probed for any LNK in this run. The only existence " +
            "check available is host-rooted (it tests this examiner process's own live filesystem view " +
            "via File.GetAttributes) and the requested target " +
            $"('{context.TargetPath}') is not this machine's own boot volume — there is no raw " +
            "target-volume existence-probe capability for an arbitrary path. Every LNK therefore " +
            "carries target_status='undeterminable' rather than an 'exists'/'missing' verdict that " +
            "would describe the examiner's machine instead of the evidence.");
    }

    private static IReadOnlyList<string> ListFiles(
        string moduleId, CollectionContext context, string dir, string searchPattern, string sub)
    {
        if (!Directory.Exists(dir))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{sub}: a folder was not found on this computer. '{dir}' does not exist on this host; skipped.");
            return Array.Empty<string>();
        }

        try
        {
            return Directory.EnumerateFiles(dir, searchPattern).Take(MaxFiles).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: a folder could not be listed. Listing '{dir}' failed ({ex.GetType().Name}); skipped.");
            return Array.Empty<string>();
        }
    }

    private static IReadOnlyList<Fact> CollectLnkFiles(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, string recentDir, ProbeBudget budget, CancellationToken ct)
    {
        var facts = new List<Fact>();
        foreach (var file in ListFiles(moduleId, context, recentDir, "*.lnk", LnkSub))
        {
            ct.ThrowIfCancellationRequested();

            var bytes = WindowsHiveAccess.TryReadFileBytes(moduleId, context, raw, file);
            if (bytes is null)
                continue; // already disclosed

            var parsed = LnkParser.Parse(bytes);
            if (parsed is null)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{LnkSub}: {Path.GetFileName(file)} is not a valid shortcut file and was skipped. It did not parse as a valid LNK file (bad header/CLSID).");
                continue;
            }

            facts.Add(BuildFact(moduleId, context, budget, LnkSub, file, appId: null, entryId: null, parsed));
        }
        return facts;
    }

    private static IReadOnlyList<Fact> CollectAutomaticDestinations(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, string dir, ProbeBudget budget, CancellationToken ct)
    {
        var facts = new List<Fact>();
        foreach (var file in ListFiles(moduleId, context, dir, "*.automaticDestinations-ms", AutoDestSub))
        {
            ct.ThrowIfCancellationRequested();

            var bytes = WindowsHiveAccess.TryReadFileBytes(moduleId, context, raw, file);
            if (bytes is null)
                continue;

            var appId = Path.GetFileNameWithoutExtension(file);
            facts.AddRange(RunCfbParseWithWatchdog(moduleId, context, file, CfbParseDeadline,
                () => ParseAutomaticDestinationsBody(moduleId, context, budget, file, appId, bytes)));
        }
        return facts;
    }

    /// <summary>
    /// S3 hardening (security-audit gate, docs/gateways/filesystem-system-artifacts.md §7): both
    /// NU1902 advisories on OpenMcdf 2.3.0 (GHSA-jxpf-xq2m-q525, GHSA-5qwm-7pvp-w988) are the same bug
    /// class — a cyclic LeftSiblingID/RightSiblingID in the CFB directory red-black tree causes an
    /// INFINITE LOOP during traversal, and critically, NO EXCEPTION IS THROWN, so the try/catch this
    /// method already had around <c>CompoundFile</c>/<c>VisitEntries</c> gave ZERO protection against
    /// a hang. <c>*.automaticDestinations-ms</c> lives under a user-writable, no-admin-needed path
    /// (<c>%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations</c>), so a planted hostile file is
    /// a realistic pre-triage attack (malware, or a prior user), not a theoretical one — one such file
    /// would otherwise hang the ENTIRE scan indefinitely, not just this tier.
    ///
    /// The real fix (OpenMcdf 3.1.3+/3.1.4) is NOT a clean drop-in: probed directly against this
    /// codebase's offline mirror (<c>openmcdf.3.1.4.nupkg</c>) and confirmed OpenMcdf 3.x REMOVED
    /// <c>CompoundFile</c>/<c>CFSUpdateMode</c>/<c>CFSConfiguration</c> entirely for a different
    /// <c>RootStorage</c>-based API — the exact same breaking-surface finding already independently
    /// recorded in this project's <c>.csproj</c> comment for <c>ContentExtraction.cs</c>'s legacy
    /// .doc/.ppt path (that bump was attempted and reverted there for the identical reason). Porting
    /// only this ONE caller would leave two OpenMcdf major versions referenced in one project for no
    /// gain, so this takes the security gate's own documented fallback instead: the whole per-file CFB
    /// open + VisitEntries walk runs on a background <see cref="Task"/> with a hard wall-clock
    /// deadline. If it does not finish in time, the Task is abandoned (its eventual fault, if any, is
    /// observed so it can never surface as an unobserved-task-exception process crash later) and this
    /// ONE file is skipped, disclosed, and the scan moves on — the same residual-risk posture
    /// <c>ContentExtractionModule.ExtractWithDeadlineAsync</c> already takes for this identical
    /// underlying OpenMcdf DoS shape.
    /// </summary>
    private static readonly TimeSpan CfbParseDeadline = TimeSpan.FromSeconds(5);

    /// <summary>Races <paramref name="parse"/> (the synchronous, uncancellable CFB open+walk) against
    /// <paramref name="deadline"/>. Split out of <see cref="CollectAutomaticDestinations"/> as its own
    /// unit — mirroring <c>ContentExtractionModule.ExtractWithDeadlineAsync</c>'s identical shape — so
    /// a test can inject a deliberately slow <paramref name="parse"/> factory with a short deadline
    /// and assert the watchdog fires promptly, without waiting on (or having to craft) a REAL hostile
    /// CFB file that hangs OpenMcdf.</summary>
    internal static IReadOnlyList<Fact> RunCfbParseWithWatchdog(
        string moduleId, CollectionContext context, string file, TimeSpan deadline, Func<List<Fact>> parse)
    {
        var task = Task.Run(parse);
        if (task.Wait(deadline))
            return task.Result;

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{AutoDestSub}: {Path.GetFileName(file)} took too long to read and was skipped. The CFB parse exceeded the {deadline.TotalSeconds:0}s " +
            "wall-clock time budget — probably a crafted/hostile OLE2 directory red-black-tree cycle " +
            "(OpenMcdf 2.3.0's documented unmitigable infinite-loop DoS shape, GHSA-jxpf-xq2m-q525/" +
            "GHSA-5qwm-7pvp-w988 — the loop never throws, so try/catch cannot help). Abandoned and " +
            "skipped; other JumpList containers unaffected. The abandoned parse may continue running " +
            "on its own worker thread until process exit (documented residual risk, same posture " +
            "ContentExtractionModule's identical CFB watchdog already takes).");

        // Observe the eventual fault/completion so it never surfaces as an unobserved-task-exception
        // process crash once/if it does finish — same idiom as ContentExtractionModule's watchdog.
        _ = task.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously);
        return Array.Empty<Fact>();
    }

    /// <summary>The actual CFB open + stream walk, unchanged from before the S3 fix except that it now
    /// runs inside <see cref="RunCfbParseWithWatchdog"/>'s background Task rather than directly on the
    /// collector's own thread, and returns its facts into a list scoped to this ONE attempt (never
    /// shared with an abandoned/still-running prior attempt).</summary>
    internal static List<Fact> ParseAutomaticDestinationsBody(
        string moduleId, CollectionContext context, ProbeBudget budget, string file, string appId, byte[] bytes)
    {
        var facts = new List<Fact>();

        // The backing MemoryStream must outlive every stream read below: OpenMcdf reads lazily, so
        // scoping it to the open-try (as `using var ms` inside that block did) disposed it before
        // VisitEntries ran and turned EVERY GetData into an ObjectDisposedException — on the VM that
        // silently cost all four AutomaticDestinations JumpLists while looking like a data problem.
        using var ms = new MemoryStream(bytes, writable: false);

        CompoundFile cf;
        try
        {
            cf = new CompoundFile(ms, CFSUpdateMode.ReadOnly, CFSConfiguration.Default);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{AutoDestSub}: {Path.GetFileName(file)} could not be opened and was skipped. It failed to open as an OLE2/CFB container " +
                $"({ex.GetType().Name}) — skipped.");
            return facts;
        }

        try
        {
            cf.RootStorage.VisitEntries(item =>
            {
                // "DestList" is the MRU-order bookkeeping stream — a separate, undocumented,
                // versioned format deliberately NOT parsed in this bounded scope. Every OTHER
                // stream in an AutomaticDestinations root storage holds one embedded shell-link
                // record in the exact ShellLinkHeader layout of a standalone .lnk file, so the
                // same parser applies unchanged.
                if (!item.IsStream || item.Name.Equals("DestList", StringComparison.OrdinalIgnoreCase))
                    return;

                byte[] streamBytes;
                try
                {
                    streamBytes = ((CFStream)item).GetData();
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"{AutoDestSub}: one entry of {Path.GetFileName(file)} could not be read and was skipped. Stream '{item.Name}' failed to read " +
                        $"({ex.GetType().Name}) — skipped.");
                    return;
                }

                var parsed = LnkParser.Parse(streamBytes);
                if (parsed is null)
                    return; // not every stream need be a shell-link record; skip silently, not an error

                facts.Add(BuildFact(moduleId, context, budget, AutoDestSub, file, appId, entryId: item.Name, parsed));
            }, recursive: false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Isolate this ONE container from the rest (§4.3) — a hostile/corrupt CFB directory
            // must not stop the whole JumpList tier.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{AutoDestSub}: {Path.GetFileName(file)} was only partly read. It failed mid-enumeration ({ex.GetType().Name}) — " +
                "partial results kept, other containers unaffected.");
        }
        return facts;
    }

    private static IReadOnlyList<Fact> CollectCustomDestinations(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, string dir, ProbeBudget budget, CancellationToken ct)
    {
        var facts = new List<Fact>();
        foreach (var file in ListFiles(moduleId, context, dir, "*.customDestinations-ms", CustomDestSub))
        {
            ct.ThrowIfCancellationRequested();

            var bytes = WindowsHiveAccess.TryReadFileBytes(moduleId, context, raw, file);
            if (bytes is null)
                continue;

            var appId = Path.GetFileNameWithoutExtension(file);
            var entryIndex = 0;
            var slices = FindSignatureSlices(bytes, out var matchCapHit);
            if (matchCapHit)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{CustomDestSub}: {Path.GetFileName(file)} was only partly read. It hit the {MaxCustomDestEntriesPerFile:N0}-" +
                    "signature-match cap for this file — remaining matches were not processed (disclosed, " +
                    "not silently truncated).");

            foreach (var (offset, length) in slices)
            {
                ct.ThrowIfCancellationRequested();

                var parsed = LnkParser.Parse(bytes.AsSpan(offset, length).ToArray());
                if (parsed is null)
                    continue;

                facts.Add(BuildFact(moduleId, context, budget, CustomDestSub, file, appId, entryId: (entryIndex++).ToString(), parsed));
            }
        }
        return facts;
    }

    /// <summary>
    /// B4 hardening: finds the LNK signature naively (O(n) byte scan — unavoidable, CustomDestinations
    /// has no container format), but bounds BOTH sides of the previous quadratic-copy DoS:
    ///  - the number of matches processed per file is capped at <see cref="MaxCustomDestEntriesPerFile"/>
    ///    (<paramref name="capHit"/> reports whether the cap was hit, so the caller can disclose it);
    ///  - each match's slice length is "up to the NEXT found signature, or
    ///    <see cref="MaxLnkRecordBytes"/>, whichever is smaller" — never "the rest of the file", which
    ///    was the actual bug (a single ~64MB file packed with repeated fake signatures previously
    ///    triggered a <c>.ToArray()</c> copy of the entire remaining buffer for EVERY match).
    /// Because consecutive slices partition the buffer (each ends where the next begins, or at EOF),
    /// the TOTAL bytes sliced across every returned entry can never exceed the file's own size —
    /// there is no way to inflate total copied bytes beyond what <see cref="BoundedFileReader"/>
    /// already capped at the file-read step, regardless of how many matches are found.
    /// </summary>
    internal static IReadOnlyList<(int Offset, int Length)> FindSignatureSlices(byte[] bytes, out bool capHit)
    {
        var offsets = new List<int>();
        capHit = false;
        for (var i = 0; i + LnkSignature.Length <= bytes.Length; i++)
        {
            if (!MatchesSignatureAt(bytes, i))
                continue;

            offsets.Add(i);
            if (offsets.Count >= MaxCustomDestEntriesPerFile)
            {
                capHit = true;
                break;
            }
        }

        var slices = new List<(int, int)>(offsets.Count);
        for (var k = 0; k < offsets.Count; k++)
        {
            var start = offsets[k];
            var end = k + 1 < offsets.Count ? offsets[k + 1] : bytes.Length;
            var length = Math.Min(end - start, MaxLnkRecordBytes);
            slices.Add((start, length));
        }
        return slices;
    }

    private static bool MatchesSignatureAt(byte[] bytes, int offset)
    {
        for (var j = 0; j < LnkSignature.Length; j++)
        {
            if (bytes[offset + j] != LnkSignature[j])
                return false;
        }
        return true;
    }

    private static string? NotProbedReason(CollectionContext context, string? targetPath, ProbeBudget budget)
    {
        // No LinkInfo target to probe — say so instead of leaving target_status blank.
        if (targetPath is null)
            return "not probed. No target path was recoverable from this LNK: its LinkInfo structure " +
                   "is absent or unreadable. Real shortcuts routinely carry the target only in the " +
                   "LinkTargetIDList's shell items or in an ExtraData block (e.g. the " +
                   "EnvironmentVariableDataBlock a UNC/unresolvable target is stored in), neither of " +
                   "which this bounded parser decodes — see LnkParser's scope note. Absence of a " +
                   "target path here is a parser-scope limit, not evidence that the shortcut had no " +
                   "target, so no exists/missing verdict is asserted.";

        if (!WindowsHiveAccess.IsTargetHostBootVolume(
                context.TargetPath, Environment.GetFolderPath(Environment.SpecialFolder.Windows)))
            return "not probed. The only existence check available here is host-rooted (it tests this " +
                   "examiner process's own live filesystem), and the requested target is not this " +
                   "machine's own boot volume — so a probe result would describe the examiner's " +
                   "machine, not the evidence. Reported as undeterminable rather than fabricating an " +
                   "'exists'/'missing' verdict about a volume that was never asked.";

        if (!IsProbeableLocalPath(targetPath))
            return "not probed. This target path is a UNC/network share, a mapped network drive, or " +
                   "not a rooted local drive-letter path. A LNK's target path is seized-media content " +
                   "and therefore attacker-controllable: probing it would have made this machine open " +
                   "a connection to a destination named by the evidence (an SMB/WebDAV connect, and on " +
                   "Windows an NTLM credential exchange with whatever answers). No packet was emitted " +
                   "and no verdict is asserted — reported as undeterminable, never as 'missing'.";

        if (!budget.TryConsume())
            return $"not probed. The per-scan existence-probe budget ({MaxTargetProbes} probes or " +
                   $"{TargetProbeTotalBudget.TotalMinutes:0} minutes, whichever comes first) was " +
                   "already spent by earlier LNKs in this run — the cap exists so a planted folder of " +
                   "LNKs pointing at unreachable paths cannot stall the scan. Reported as " +
                   "undeterminable, never as 'missing'.";

        return null;
    }

    internal static Fact BuildFact(
        string moduleId, CollectionContext context, ProbeBudget budget, string sub, string sourceFile, string? appId, string? entryId, LnkParser.Parsed parsed)
    {
        var notProbedReason = NotProbedReason(context, parsed.TargetPath, budget);

        var liveness = notProbedReason is not null
            ? (TargetLiveness?)null
            : ProbeTargetLiveness(parsed.TargetPath, TargetProbeDeadline);

        return new(moduleId, sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["source_file"] = sourceFile,
            ["app_id"] = appId,
            ["entry_id"] = entryId,
            ["target_path"] = parsed.TargetPath,
            ["target_status"] = liveness switch
            {
                TargetLiveness.Present => "exists",
                TargetLiveness.Missing => "missing",
                TargetLiveness.Undeterminable => "undeterminable",
                _ => "undeterminable",
            },
            ["target_status_note"] = liveness switch
            {
                TargetLiveness.Undeterminable =>
                    "Existence could not be determined (permission error, unreachable network path, " +
                    $"removed volume, or the {TargetProbeDeadline.TotalSeconds:0}s probe timed out) — " +
                    "not reported as deleted; under-reporting is preferred to fabricating a deletion.",
                null => notProbedReason,
                _ => null,
            },
            ["drive_type"] = parsed.DriveType,
            ["volume_serial_number"] = parsed.VolumeSerialNumber?.ToString("X8"),
            ["volume_label"] = parsed.VolumeLabel,
            ["network_share"] = parsed.NetworkShareName,
            ["file_size_bytes"] = parsed.FileSize.ToString(),
            ["created_utc"] = parsed.CreationTimeUtc?.ToString("o"),
            ["accessed_utc"] = parsed.AccessTimeUtc?.ToString("o"),
            ["modified_utc"] = parsed.WriteTimeUtc?.ToString("o"),
            ["target_id_list_present"] = parsed.HasTargetIdList.ToString(),
            ["target_id_list_size_bytes"] = parsed.HasTargetIdList ? parsed.TargetIdListSize.ToString() : null,
            ["target_id_list_scope_note"] = parsed.HasTargetIdList
                ? "Present but not decoded (shell-item zoo out of bounded scope, see LnkParser doc) — size only."
                : null,
        });
    }
}
