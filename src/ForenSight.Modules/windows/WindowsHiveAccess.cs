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
            var pathRoot = Path.GetPathRoot(path);
            var targetRoot = Path.GetPathRoot(context.TargetPath);
            if (!string.IsNullOrEmpty(pathRoot) && !string.IsNullOrEmpty(targetRoot) &&
                !string.Equals(pathRoot, targetRoot, StringComparison.OrdinalIgnoreCase))
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"'{path}': standard-API fallback read came from the HOST machine's OWN filesystem " +
                    $"(drive '{pathRoot}'), NOT the requested target volume ('{targetRoot}') — the raw-" +
                    "volume route did not engage (unelevated process, or the target isn't a locally " +
                    "resolvable drive letter), so this artifact's data provenance is the EXAMINER'S " +
                    "machine, not the target. Do not attribute this fact to the target volume.");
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
                $"'{path}': standard-API fallback read failed ({ex.GetType().Name}: {ex.Message}) — " +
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
        var bytes = TryReadFileBytes(moduleId, context, raw, hivePath);
        if (bytes is null)
            return null; // already disclosed by TryReadFileBytes / the raw reader itself

        try
        {
            var hive = new RegistryHive(bytes, hivePath);
            if (!hive.ParseHive())
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{artifactLabel}: '{hivePath}' did not parse as a valid registry hive — skipped.");
                return null;
            }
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
                $"{artifactLabel}: '{hivePath}' failed to parse ({ex.GetType().Name}: {ex.Message}) — skipped.");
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
            "SYSTEM hive: 'Select\\Current' missing/unreadable — falling back to 'ControlSet001' " +
            "(a guess, disclosed; most single-boot-history systems keep their active set there).");
        return "ControlSet001";
    }
}
