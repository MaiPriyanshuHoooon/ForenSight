using ForenSight.Core;
using ForenSight.Modules.Common;
using Registry;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Shared "raw-first, disclosed-standard-API-fallback" file/hive read for the Gateway #15 phase-1a
/// sub-collectors (docs/gateways/filesystem-system-artifacts.md §6.2, the locked contract
/// <see cref="WindowsRawVolumeReader"/> already implements). Every one of Prefetch/Amcache/
/// Shimcache/USBSTOR/Run-keys needs the exact same shape — try the raw route, and if it returns
/// null (never a skip signal on its own) take the standard file API, disclosing failure either
/// way — so it is written once here instead of five times.
/// </summary>
internal static class WindowsHiveAccess
{
    /// <summary>
    /// Read the whole body of <paramref name="path"/>, raw-volume route first, standard File API as
    /// the disclosed fallback (§6.2). Returns null only after both routes have been tried and both
    /// failed (or the raw route was never available) — every failure is footprint-logged, either by
    /// <see cref="WindowsRawVolumeReader.TryReadFile"/> itself or by the catch below.
    /// </summary>
    public static byte[]? TryReadFileBytes(string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, string path)
    {
        var viaRaw = raw?.TryReadFile(moduleId, context, path);
        if (viaRaw is not null)
            return viaRaw;

        try
        {
            using var stream = File.OpenRead(path);
            var bytes = BoundedFileReader.ReadAllBytesCapped(stream, WindowsRawVolumeReader.MaxFileBytes);

            // M1 evidentiary-integrity gap: `path` is always built from
            // Environment.GetFolderPath(SpecialFolder.Windows/ApplicationData) — the HOST's OWN
            // special-folder paths, not context.TargetPath. When the raw route above didn't engage
            // (unelevated process, or --target points at a non-boot volume), this standard-API
            // fallback silently reads and would otherwise report the EXAMINER'S OWN filesystem as if
            // it were the target's — e.g. scanning a mounted evidence volume 'D:' while unelevated
            // actually reads the running process's own 'C:\Windows\...'. Silent misattribution is
            // the worse failure mode than a verbose disclosure, so: whenever this fallback path is
            // NOT rooted under context.TargetPath, disclose that plainly so a report can never imply
            // target-volume provenance for what is actually host-machine data.
            //
            // S2 fix: the original check compared Path.GetPathRoot(path) against
            // Path.GetPathRoot(context.TargetPath) with raw string equality. That has a real FALSE
            // POSITIVE on the single most common CLI invocation: Path.GetPathRoot("C:") returns the
            // volume-relative form "C:" (no trailing separator) while Path.GetPathRoot(@"C:\Windows\
            // ...") returns @"C:\" — those compare UNEQUAL despite being the same drive, so
            // `--target C:` (CLAUDE.md's own canonical live-triage example) fired this disclosure on
            // EVERY fallback read of genuinely-the-target's-own data. Fixed by comparing just the
            // drive LETTER (via DriveLetterOf below) rather than Path.GetPathRoot's inconsistently-
            // separated string form.
            if (IsCrossVolumeFallback(path, context.TargetPath))
            {
                var pathDrive = DriveLetterOf(path);
                var targetDrive = DriveLetterOf(context.TargetPath);
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{System.IO.Path.GetFileName(path)} was read from this computer's own disk, not the target volume. '{path}': standard-API fallback read came from the host machine's own filesystem " +
                    $"(drive '{pathDrive}:'), not the requested target volume ('{targetDrive}:') — the raw-" +
                    "volume route did not engage (unelevated process, or the target isn't a locally " +
                    "resolvable drive letter), so this artifact's data provenance is the examiner's " +
                    "machine, not the target. Do not attribute this artifact to the target volume.");
            }

            return bytes;
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            // Covers: file locked by the OS (SYSTEM/SOFTWARE/other-user NTUSER.DAT are exclusively
            // held while Windows is running — exactly why the raw route exists), missing file, ACL
            // denial, or a declared size over the shared cap.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{System.IO.Path.GetFileName(path)} could not be read. '{path}': standard-API fallback read failed ({ex.GetType().Name}: {ex.Message}) — " +
                "artifact unavailable this run.");
            return null;
        }
    }

    /// <summary>
    /// Read + parse a registry hive via the raw-first/disclosed-fallback route above, returning null
    /// (already disclosed) on any read or parse failure. This is the ONLY place that constructs a
    /// <see cref="RegistryHive"/> in this suite — callers use exclusively its read-only surface
    /// (<see cref="RegistryHive.GetKey(string)"/>, <c>RegistryKey.SubKeys</c>/<c>Values</c>).
    /// <see cref="RegistryHive.ExportDataToCommonFormat"/>, <c>ProcessTransactionLogs</c>, and
    /// <see cref="RegistrySkeleton"/> are write-capable APIs this forensic suite must NEVER call —
    /// keeping the one construction site here makes that boundary auditable in one file.
    /// </summary>
    public static RegistryHive? TryOpenHive(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, string hivePath, string artifactLabel)
    {
        // Sibling tiers of one module share a parse: SYSTEM alone was read and parsed four times per scan.
        if (raw is not null && raw.ParsedHives.TryGetValue(hivePath, out var cached))
            return cached;

        var bytes = TryReadFileBytes(moduleId, context, raw, hivePath);
        if (bytes is null)
            return null; // already disclosed by TryReadFileBytes / the raw reader itself

        try
        {
            var hive = new RegistryHive(bytes, hivePath);
            if (!hive.ParseHive())
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{artifactLabel}: a registry file was not valid and was skipped. '{hivePath}' did not parse as a valid registry hive.");
                return null;
            }
            raw?.ParsedHives.TryAdd(hivePath, hive);
            return hive;
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            // Deliberately broad (§4.3 parser hardening): every hive here is attacker-controlled
            // seized-device data. A malformed hive must degrade this ONE sub-collector, never take
            // down the module (RunTier in WindowsArtifactsModule is the outer isolation net; this is
            // the inner one, at the exact construction site).
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{artifactLabel}: a registry file could not be read and was skipped. '{hivePath}' failed to parse ({ex.GetType().Name}: {ex.Message}).");
            return null;
        }
    }

    /// <summary>
    /// Resolve the active <c>ControlSetNNN</c> name from <c>SYSTEM\Select\Current</c> — the runtime
    /// alias "CurrentControlSet" does not exist as a real key in an offline hive, so every reader of
    /// SYSTEM (Shimcache, USBSTOR) has to do this same lookup. Falls back to "ControlSet001"
    /// (disclosed) if Select is missing/unreadable rather than failing the whole tier.
    /// </summary>
    public static string ResolveCurrentControlSet(RegistryHive systemHive, string moduleId, CollectionContext context)
    {
        var select = systemHive.GetKey("Select");
        var current = select?.Values
            .FirstOrDefault(v => v.ValueName.Equals("Current", StringComparison.OrdinalIgnoreCase))
            ?.ValueData;
        if (int.TryParse(current, out var n) && n > 0)
            return $"ControlSet{n:000}";

        context.Footprint.Record(FootprintKind.Other, moduleId,
            "The active Windows settings set was not identified, so ControlSet001 was assumed. 'Select\\Current' was missing or unreadable in the SYSTEM hive — falling back to 'ControlSet001' " +
            "(a guess, disclosed; most single-boot-history systems keep their active set there).");
        return "ControlSet001";
    }

    /// <summary>
    /// Extract the drive-letter root of a Windows-style path (e.g. 'C' from <c>C:\Windows\...</c> or
    /// the bare volume-relative form <c>C:</c>), deliberately NOT via <see cref="Path.GetPathRoot"/> /
    /// <see cref="Path.GetFullPath"/> — this suite's own tests (and, on a non-Windows dev host, this
    /// method itself) run under a non-Windows <see cref="System.IO.Path"/> implementation, whose
    /// separator/rooting rules do not apply Windows drive semantics at all. Mirrors
    /// <see cref="WindowsRawVolumeReader"/>'s own private drive-letter check (its <c>NormalizePath</c>)
    /// so the same "is this an X: path" question is answered identically everywhere in this suite.
    /// Returns null for a UNC path, a relative path, or anything without a recognizable "X:" root —
    /// callers then skip the comparison entirely (fail toward "can't tell", never a false claim
    /// either way).
    /// </summary>
    internal static char? DriveLetterOf(string? path)
    {
        if (string.IsNullOrEmpty(path))
            return null;
        var p = path.TrimStart();
        return p.Length >= 2 && char.IsLetter(p[0]) && p[1] == ':' ? char.ToUpperInvariant(p[0]) : null;
    }

    /// <summary>
    /// True only when both <paramref name="path"/> and <paramref name="targetPath"/> resolve to a
    /// recognizable drive letter AND those letters differ — i.e. a genuine cross-volume fallback
    /// read. Exposed as its own testable unit (S2) so the false-positive regression (<c>--target C:</c>
    /// vs. <c>--target C:\</c>, both same-drive) and a true different-drive case can be asserted
    /// directly without going through a real file read.
    /// </summary>
    internal static bool IsCrossVolumeFallback(string? path, string? targetPath)
    {
        var pathDrive = DriveLetterOf(path);
        var targetDrive = DriveLetterOf(targetPath);
        return pathDrive is not null && targetDrive is not null && pathDrive != targetDrive;

        // ponytail: a same-drive-but-different-directory target (e.g. `--target C:\mnt\evidence`
        // while this read is under the host's own C:\Windows) is NOT caught by this drive-letter-only
        // comparison — that would need a full path-containment test against the target's own
        // subdirectory, which only matters once these collectors can enumerate a non-boot-volume
        // target's directories at all (see DiscloseHostRootedEnumeration below, S1). Volume-level
        // comparison is the fix this round's finding asked for; upgrade path is a containment check
        // if a mounted-subdirectory target on the SAME drive as the host becomes a real scenario.
    }

    /// <summary>
    /// S1 hardening (security-audit gate, docs/gateways/filesystem-system-artifacts.md §7): Prefetch/
    /// LNK+JumpLists/Scheduled-Tasks/Run-keys all build their DIRECTORY LISTING from THIS PROCESS's
    /// own special folders (<see cref="Environment.GetFolderPath"/>), never from
    /// <see cref="CollectionContext.TargetPath"/> — unlike the eventual file READ
    /// (<see cref="TryReadFileBytes"/> above), which does have a raw-volume-first route.
    /// <see cref="WindowsRawVolumeReader"/> exposes raw reads of an ALREADY-KNOWN path
    /// (<c>TryReadFile</c>/<c>OpenMftStream</c>/<c>OpenNamedStream</c>) but no raw DIRECTORY-listing
    /// capability, so there is no way for these four collectors to enumerate the TARGET volume's
    /// directories when the target isn't this same machine's own boot volume.
    ///
    /// Concretely: scanning a mounted evidence volume elevated lists the EXAMINER's own
    /// <c>C:\Windows\Prefetch</c>, then the raw reader (correctly, per §6.2) resolves and reads bytes
    /// off the TARGET volume for each name found there — silently misattributing the target's data to
    /// a listing that never touched the target, and never discovering any target-only file with no
    /// host-side namesake. This is Option (a) from the finding: disclose the gap plainly rather than
    /// leave it silent. (Option (b) — teaching the raw reader to walk the target's own $MFT
    /// directory-index attributes so these collectors could genuinely enumerate the TARGET — is a
    /// materially larger lift than this pass's budget; ponytail: upgrade path if silent
    /// misattribution on non-boot-volume targets turns out to matter enough to justify it.)
    /// </summary>
    public static void DiscloseHostRootedEnumeration(
        string moduleId, CollectionContext context, string sub, string enumeratedRoot)
    {
        if (IsTargetHostBootVolume(context.TargetPath, Environment.GetFolderPath(Environment.SpecialFolder.Windows)))
            return; // live triage on this same machine — the host's own tree legitimately IS the target's

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{sub}: folders were listed on this computer, not on the target volume. Directory enumeration of '{enumeratedRoot}' is host-rooted (built from this " +
            $"process's own special folders), not from the requested target ('{context.TargetPath}'). " +
            "This collector has no raw target-volume directory-listing capability (only already-known-" +
            "path file reads can go raw) — so when the target is not this machine's own boot volume, " +
            "the file names discovered here belong to the examiner's machine: target-only artifacts " +
            "with no host-side namesake are never discovered, and any bytes subsequently read via the " +
            "raw-volume route for a name found here may misattribute the target volume's data to what " +
            "is actually a host-rooted listing. Do not treat this artifact type's presence, absence, or " +
            "count as evidence about the target volume.");
    }

    /// <summary>Backs <see cref="DiscloseHostRootedEnumeration"/>: is the requested target actually
    /// this examiner machine's own boot volume, so that host-rooted reads legitimately ARE the
    /// target's? On a real Windows host this asks the OS which volume holds each path
    /// (<see cref="WindowsVolumeIdentity"/>), because a drive-letter comparison cannot see a volume
    /// mounted as a DIRECTORY — <c>C:\evidence-mnt</c> is a different disk that spells "C". Off
    /// Windows, or when the volume cannot be resolved, it falls back to
    /// <see cref="DriveLettersMatch"/> so the logic stays unit-testable against synthetic paths.</summary>
    internal static bool IsTargetHostBootVolume(string? targetPath, string? hostWindowsDir)
    {
        if (OperatingSystem.IsWindows()
            && WindowsVolumeIdentity.TryGetVolumeGuidPath(targetPath) is { } targetVolume)
        {
            // Resolved for real: the volume GUIDs decide, and a host side we cannot resolve means
            // "not provably the same volume" — which degrades to a disclosure rather than to a
            // fabricated exists/missing verdict about the examiner's own machine.
            return string.Equals(
                targetVolume, WindowsVolumeIdentity.TryGetVolumeGuidPath(hostWindowsDir), StringComparison.OrdinalIgnoreCase);
        }

        return DriveLettersMatch(targetPath, hostWindowsDir);
    }

    /// <summary>Pure string comparison (no I/O), used off-Windows and when a volume will not resolve.
    /// Kept separate so it stays directly unit-testable against synthetic path strings — and so its
    /// blind spot (a volume mounted as a directory) is named in one place.</summary>
    internal static bool DriveLettersMatch(string? targetPath, string? hostWindowsDir)
    {
        var targetDrive = DriveLetterOf(targetPath);
        var hostDrive = DriveLetterOf(hostWindowsDir);
        return targetDrive is not null && hostDrive is not null && targetDrive == hostDrive;
    }
}
