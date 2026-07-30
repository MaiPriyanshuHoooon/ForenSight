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

        var facts = new List<Fact>();
        facts.AddRange(CollectLnkFiles(moduleId, context, raw, recentDir, ct));
        facts.AddRange(CollectAutomaticDestinations(
            moduleId, context, raw, Path.Combine(recentDir, "AutomaticDestinations"), ct));
        facts.AddRange(CollectCustomDestinations(
            moduleId, context, raw, Path.Combine(recentDir, "CustomDestinations"), ct));
        return facts;
    }

    private static IReadOnlyList<string> ListFiles(
        string moduleId, CollectionContext context, string dir, string searchPattern, string sub)
    {
        if (!Directory.Exists(dir))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{sub}: '{dir}' does not exist on this host — skipped.");
            return Array.Empty<string>();
        }

        try
        {
            return Directory.EnumerateFiles(dir, searchPattern).Take(MaxFiles).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: listing '{dir}' failed ({ex.GetType().Name}) — skipped.");
            return Array.Empty<string>();
        }
    }

    private static IReadOnlyList<Fact> CollectLnkFiles(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, string recentDir, CancellationToken ct)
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
                    $"{LnkSub}: '{Path.GetFileName(file)}' did not parse as a valid LNK file (bad header/CLSID) — skipped.");
                continue;
            }

            facts.Add(BuildFact(moduleId, LnkSub, file, appId: null, entryId: null, parsed));
        }
        return facts;
    }

    private static IReadOnlyList<Fact> CollectAutomaticDestinations(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, string dir, CancellationToken ct)
    {
        var facts = new List<Fact>();
        foreach (var file in ListFiles(moduleId, context, dir, "*.automaticDestinations-ms", AutoDestSub))
        {
            ct.ThrowIfCancellationRequested();

            var bytes = WindowsHiveAccess.TryReadFileBytes(moduleId, context, raw, file);
            if (bytes is null)
                continue;

            CompoundFile cf;
            try
            {
                using var ms = new MemoryStream(bytes, writable: false);
                cf = new CompoundFile(ms, CFSUpdateMode.ReadOnly, CFSConfiguration.Default);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{AutoDestSub}: '{Path.GetFileName(file)}' failed to open as an OLE2/CFB container " +
                    $"({ex.GetType().Name}) — skipped.");
                continue;
            }

            var appId = Path.GetFileNameWithoutExtension(file);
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
                            $"{AutoDestSub}: '{Path.GetFileName(file)}' stream '{item.Name}' failed to read " +
                            $"({ex.GetType().Name}) — skipped.");
                        return;
                    }

                    var parsed = LnkParser.Parse(streamBytes);
                    if (parsed is null)
                        return; // not every stream need be a shell-link record; skip silently, not an error

                    facts.Add(BuildFact(moduleId, AutoDestSub, file, appId, entryId: item.Name, parsed));
                }, recursive: false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Isolate this ONE container from the rest (§4.3) — a hostile/corrupt CFB directory
                // must not stop the whole JumpList tier.
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{AutoDestSub}: '{Path.GetFileName(file)}' failed mid-enumeration ({ex.GetType().Name}) — " +
                    "partial results kept, other containers unaffected.");
            }
        }
        return facts;
    }

    private static IReadOnlyList<Fact> CollectCustomDestinations(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, string dir, CancellationToken ct)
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
            foreach (var offset in FindSignatureOffsets(bytes))
            {
                ct.ThrowIfCancellationRequested();

                var parsed = LnkParser.Parse(bytes.AsSpan(offset).ToArray());
                if (parsed is null)
                    continue;

                facts.Add(BuildFact(moduleId, CustomDestSub, file, appId, entryId: (entryIndex++).ToString(), parsed));
            }
        }
        return facts;
    }

    private static IEnumerable<int> FindSignatureOffsets(byte[] bytes)
    {
        for (var i = 0; i + LnkSignature.Length <= bytes.Length; i++)
        {
            var match = true;
            for (var j = 0; j < LnkSignature.Length; j++)
            {
                if (bytes[i + j] != LnkSignature[j])
                {
                    match = false;
                    break;
                }
            }
            if (match)
                yield return i;
        }
    }

    private static Fact BuildFact(
        string moduleId, string sub, string sourceFile, string? appId, string? entryId, LnkParser.Parsed parsed) =>
        new(moduleId, sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["source_file"] = sourceFile,
            ["app_id"] = appId,
            ["entry_id"] = entryId,
            ["target_path"] = parsed.TargetPath,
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
