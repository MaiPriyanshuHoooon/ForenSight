using ForenSight.Core;
using Registry.Abstractions;

namespace ForenSight.Modules.Windows;

// BAM/DAM sub-collector — W3 (docs/PRIORITY-BUILD.md, amend Gateway #15): SYSTEM hive
// Services\bam(|dam)\[State\]UserSettings\{SID}, modern+legacy shapes both probed and disclosed; ControlSet resolved like UsbRegistryCollector.
internal static class BamCollector
{
    private const string Sub = "BAM/DAM";
    private const int MaxSidKeys = 1_000;
    private const int MaxValuesPerSid = 10_000;

    public static IReadOnlyList<Fact> Collect(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Windows)
            return Array.Empty<Fact>();

        var systemPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "config", "SYSTEM");
        var hive = WindowsHiveAccess.TryOpenHive(moduleId, context, raw, systemPath, Sub);
        if (hive is null)
            return Array.Empty<Fact>();

        var controlSet = WindowsHiveAccess.ResolveCurrentControlSet(hive, moduleId, context);
        var facts = new List<Fact>();
        var anyServiceFound = false;

        foreach (var service in new[] { "bam", "dam" })
        {
            var modernPath = $@"{controlSet}\Services\{service}\State\UserSettings";
            var legacyPath = $@"{controlSet}\Services\{service}\UserSettings";
            var modernKey = hive.GetKey(modernPath);
            var legacyKey = hive.GetKey(legacyPath);

            // Both shapes get their own disclosure regardless of which one actually resolves — a
            // silent "found via modern, never mention legacy" would hide that this host's legacy
            // key genuinely doesn't exist, which matters if a future/older image is scanned instead.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                modernKey is not null
                    ? $"{Sub}: the '{service}' list was found in its modern registry location. '{modernPath}' was used for this scan."
                    : $"{Sub}: the '{service}' list was not found in its modern registry location. '{modernPath}' is missing.");
            context.Footprint.Record(FootprintKind.Other, moduleId,
                legacyKey is not null
                    ? $"{Sub}: the '{service}' list was also found in its legacy registry location. '{legacyPath}' " +
                      (modernKey is not null ? "was not read (the modern location was already used for this scan)." : "was used for this scan.")
                    : $"{Sub}: the '{service}' list was not found in its legacy registry location. '{legacyPath}' is missing.");

            var root = modernKey ?? legacyKey;
            if (root is null)
                continue; // neither shape exists for this service on this host — disclosed above

            anyServiceFound = true;
            var sidCount = 0;
            foreach (var sidKey in root.SubKeys)
            {
                ct.ThrowIfCancellationRequested();
                if (++sidCount > MaxSidKeys)
                    break;

                foreach (var value in sidKey.Values.Take(MaxValuesPerSid))
                {
                    ct.ThrowIfCancellationRequested();
                    if (value.ValueName.Equals("Version", StringComparison.OrdinalIgnoreCase) ||
                        value.ValueName.Equals("SequenceNumber", StringComparison.OrdinalIgnoreCase))
                        continue; // housekeeping, not an execution record

                    facts.Add(BuildFact(moduleId, service, sidKey, value));
                }
            }
        }

        if (!anyServiceFound)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: no Background Activity entries were found although the SYSTEM registry file opened. Neither bam nor dam resolved " +
                $"under '{controlSet}\\Services' in any key shape — broken read path, not a legitimately-empty result.");

        return facts;
    }

    private static Fact BuildFact(string moduleId, string service, RegistryKey sidKey, KeyValue value)
    {
        var raw = value.ValueDataRaw;
        DateTimeOffset? lastExecution = null;
        string? note = null;

        if (raw is { Length: >= 8 })
        {
            var fileTime = BitConverter.ToInt64(raw, 0);
            if (fileTime > 0)
            {
                try { lastExecution = new DateTimeOffset(DateTime.FromFileTimeUtc(fileTime), TimeSpan.Zero); }
                catch (ArgumentOutOfRangeException) { note = "FILETIME value out of range — corrupt/unreadable, not fatal."; }
            }
        }
        else
        {
            note = $"value data was only {raw?.Length ?? 0} byte(s) — shorter than the 8-byte FILETIME this format " +
                   "requires; no timestamp decoded.";
        }

        // Real-host correction: a value NAME here is not always an NT device path
        // ("\Device\HarddiskVolume3\Windows\System32\cmd.exe") — roughly half on a real Win11 host
        // are bare UWP package family names ("Microsoft.WindowsTerminal_8wekyb3d8bbwe") with no path
        // at all. Report the name verbatim either way and say which shape it is, rather than
        // mangling a package name into something that looks like a path.
        var nameForm = value.ValueName.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)
            ? "nt_device_path"
            : "package_family_name";

        return new Fact(moduleId, Sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["service"] = service,
            ["user_sid"] = sidKey.KeyName,
            ["image_path"] = value.ValueName, // verbatim NT device path OR package family name — never mapped to a drive letter
            ["name_form"] = nameForm,
            ["last_execution_utc"] = lastExecution?.UtcDateTime.ToString("o"),
            ["key_last_write_utc"] = sidKey.LastWriteTime?.UtcDateTime.ToString("o"),
            ["note"] = note,
        });
    }
}
