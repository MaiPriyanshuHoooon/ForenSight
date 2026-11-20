using System.Buffers.Binary;
using ForenSight.Core;
using Registry.Abstractions;

namespace ForenSight.Modules.Windows;

// UserAssist sub-collector — W3 (docs/PRIORITY-BUILD.md, amend Gateway #15): NTUSER.DAT
// Explorer\UserAssist\{GUID}\Count (ROT13 value names, 72-byte Win7+ binary payload, fail-closed on any other length).
internal static class UserAssistCollector
{
    private const string Sub = "UserAssist";
    private const int MaxUserProfiles = 200; // defensive; targeted enumeration, not a full-disk crawl
    private const int Win7PlusEntryLength = 72;

    // The two GUIDs the gateway brief names explicitly. Any other UserAssist GUID subkey is passed
    // through with its raw key name verbatim rather than dropped or mislabeled.
    private static readonly Dictionary<string, string> KnownGuidMeanings = new(StringComparer.OrdinalIgnoreCase)
    {
        ["{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}"] = "Executable file execution",
        ["{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}"] = "Shortcut/link execution",
    };

    public static IReadOnlyList<Fact> Collect(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Windows)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        var usersRoot = Directory.GetParent(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile))?.FullName;
        if (usersRoot is null || !Directory.Exists(usersRoot))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: the Users folder was not found, so no user's NTUSER.DAT was read. Per-user scan skipped.");
            return facts;
        }

        WindowsHiveAccess.DiscloseHostRootedEnumeration(moduleId, context, Sub, usersRoot);

        IReadOnlyList<string> userDirs;
        try
        {
            userDirs = Directory.EnumerateDirectories(usersRoot).Take(MaxUserProfiles).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: the Users folder could not be listed, so no user's NTUSER.DAT was read. Listing '{usersRoot}' failed ({ex.GetType().Name}).");
            return facts;
        }

        var resolvedAnyHive = false;

        foreach (var userDir in userDirs)
        {
            ct.ThrowIfCancellationRequested();
            var ntUserPath = Path.Combine(userDir, "NTUSER.DAT");
            var userName = Path.GetFileName(userDir);

            var hive = WindowsHiveAccess.TryOpenHive(moduleId, context, raw, ntUserPath, Sub);
            if (hive is null)
                continue; // missing/unreadable NTUSER.DAT for this profile is normal, not an error

            resolvedAnyHive = true;
            var uaRoot = hive.GetKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist");
            if (uaRoot is null)
                continue; // this user has no UserAssist branch at all — not an error, just absent

            foreach (var guidKey in uaRoot.SubKeys)
            {
                ct.ThrowIfCancellationRequested();
                var countKey = guidKey.SubKeys.FirstOrDefault(
                    sk => sk.KeyName.Equals("Count", StringComparison.OrdinalIgnoreCase));
                if (countKey is null || countKey.Values.Count == 0)
                    continue; // an empty/absent GUID subtree is common (most GUIDs are unused) — no noise

                var guidMeaning = KnownGuidMeanings.TryGetValue(guidKey.KeyName, out var meaning) ? meaning : null;

                foreach (var value in countKey.Values)
                {
                    ct.ThrowIfCancellationRequested();
                    facts.Add(BuildFact(moduleId, userName, guidKey.KeyName, guidMeaning, value, countKey));
                }
            }
        }

        if (!resolvedAnyHive && userDirs.Count > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: no user registry file could be read for {userDirs.Count} user profile(s). Not one NTUSER.DAT resolved " +
                "— this shows a broken read path, not a legitimately-empty result.");

        return facts;
    }

    private static Fact BuildFact(
        string moduleId, string userName, string guidRaw, string? guidMeaning, KeyValue value, RegistryKey countKey)
    {
        var decodedName = Rot13(value.ValueName);
        var raw = value.ValueDataRaw;

        uint? runCount = null, focusCount = null, focusTimeMs = null;
        DateTimeOffset? lastExecuted = null;
        string? formatNote = null;

        if (raw is { Length: Win7PlusEntryLength })
        {
            runCount = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(4, 4));
            focusCount = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(8, 4));
            focusTimeMs = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(12, 4));
            var fileTime = BinaryPrimitives.ReadInt64LittleEndian(raw.AsSpan(60, 8));
            if (fileTime > 0)
            {
                try { lastExecuted = new DateTimeOffset(DateTime.FromFileTimeUtc(fileTime), TimeSpan.Zero); }
                catch (ArgumentOutOfRangeException) { formatNote = "last-executed FILETIME was out of range — corrupt/unreadable, not fatal."; }
            }
        }
        else
        {
            formatNote = $"payload length was {raw?.Length ?? 0} byte(s), not the recognised 72-byte Win7+ shape " +
                          "(the 16-byte XP layout is a different field arrangement this collector does not attempt) " +
                          "— failed closed: no counts decoded, name only.";
        }

        return new Fact(moduleId, Sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["user"] = userName,
            ["guid"] = guidRaw,
            ["guid_meaning"] = guidMeaning,
            ["name_rot13_decoded"] = decodedName,
            ["name_raw"] = value.ValueName,
            ["run_count"] = runCount?.ToString(),
            ["focus_count"] = focusCount?.ToString(),
            ["focus_time_ms"] = focusTimeMs?.ToString(),
            ["last_executed_utc"] = lastExecuted?.UtcDateTime.ToString("o"),
            ["key_last_write_utc"] = countKey.LastWriteTime?.UtcDateTime.ToString("o"),
            ["format_note"] = formatNote,
        });
    }

    // ROT13 — letters only; digits, punctuation and backslashes pass through untouched.
    internal static string Rot13(string s)
    {
        var chars = s.ToCharArray();
        for (var i = 0; i < chars.Length; i++)
        {
            var c = chars[i];
            if (c is >= 'a' and <= 'z')
                chars[i] = (char)((c - 'a' + 13) % 26 + 'a');
            else if (c is >= 'A' and <= 'Z')
                chars[i] = (char)((c - 'A' + 13) % 26 + 'A');
        }
        return new string(chars);
    }
}
