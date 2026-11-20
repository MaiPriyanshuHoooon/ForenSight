using ForenSight.Core;
using Registry.Abstractions;

namespace ForenSight.Modules.Windows;

// ShellBags sub-collector — W3 (docs/PRIORITY-BUILD.md, amend Gateway #15): NTUSER.DAT
// "Software\Microsoft\Windows\Shell\BagMRU" and UsrClass.dat
// "Local Settings\Software\Microsoft\Windows\Shell\BagMRU", both per-user. Each numbered subkey
// (0,1,2,...) of a BagMRU key nests one level deeper into the folder tree; the VALUE of the same
// number ON THE PARENT key holds that child's raw shell-item bytes (ShellItemParser.cs). Walking
// this recursively and concatenating decoded names reconstructs the full folder path a user opened
// — including on removable media no longer attached, which is this collector's forensic point.
// A native registry dump of the verification host found all 33 bag entries in UsrClass.dat with
// NTUSER's BagMRU empty; both hives are attempted every run since that split is not guaranteed.
// THIS COLLECTOR has not itself been run on a real host yet — see docs/WINDOWS-VM-PROGRESS.md.
internal static class ShellBagsCollector
{
    private const string Sub = "ShellBags";
    private const int MaxUserProfiles = 200;
    private const int MaxDepth = 64; // generous over any real BagMRU tree; a crafted hive is refused past this, not followed
    private const int MaxTotalItemsPerHive = 50_000; // defensive cap per hive, not a realistic tree size

    private const string NtUserBagMruPath = @"Software\Microsoft\Windows\Shell\BagMRU";
    private const string UsrClassBagMruPath = @"Local Settings\Software\Microsoft\Windows\Shell\BagMRU";

    private sealed class Budget
    {
        private int _items;
        public bool DepthCapHit;
        public bool ItemCapHit;

        public bool TryConsumeItem()
        {
            if (_items >= MaxTotalItemsPerHive)
            {
                ItemCapHit = true;
                return false;
            }
            _items++;
            return true;
        }
    }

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
                $"{Sub}: the Users folder was not found, so no user's registry files were read. Per-user hive scan skipped.");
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
                $"{Sub}: the Users folder could not be listed, so no user's registry files were read. Listing '{usersRoot}' failed ({ex.GetType().Name}).");
            return facts;
        }

        var resolvedAnyHive = false;
        var budget = new Budget();

        foreach (var userDir in userDirs)
        {
            ct.ThrowIfCancellationRequested();
            var userName = Path.GetFileName(userDir);

            var ntUserPath = Path.Combine(userDir, "NTUSER.DAT");
            var ntUserHive = WindowsHiveAccess.TryOpenHive(moduleId, context, raw, ntUserPath, Sub);
            if (ntUserHive is not null)
            {
                resolvedAnyHive = true;
                var bagMru = ntUserHive.GetKey(NtUserBagMruPath);
                if (bagMru is not null)
                    WalkBagMru(moduleId, context, userName, "NTUSER", bagMru, depth: 0, resolvedPrefix: "", budget, facts, ct);
            }

            var usrClassPath = Path.Combine(userDir, "AppData", "Local", "Microsoft", "Windows", "UsrClass.dat");
            var usrClassHive = WindowsHiveAccess.TryOpenHive(moduleId, context, raw, usrClassPath, Sub);
            if (usrClassHive is not null)
            {
                resolvedAnyHive = true;
                var bagMru = usrClassHive.GetKey(UsrClassBagMruPath);
                if (bagMru is not null)
                    WalkBagMru(moduleId, context, userName, "UsrClass", bagMru, depth: 0, resolvedPrefix: "", budget, facts, ct);
            }
        }

        if (budget.DepthCapHit)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: some folder history was not followed past {MaxDepth} levels. At least one BagMRU branch exceeded the {MaxDepth}-level recursion cap — refused past that " +
                "depth rather than followed (defends against a crafted hive), remaining branches unaffected.");
        if (budget.ItemCapHit)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: some folder history entries were not read. The {MaxTotalItemsPerHive:N0}-item-per-hive cap was reached, so remaining bag entries in that hive were not processed.");

        if (!resolvedAnyHive && userDirs.Count > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: no user registry file could be read for {userDirs.Count} user profile(s). Not one NTUSER.DAT or UsrClass.dat " +
                "resolved — this shows a broken read path, not a legitimately-empty result.");

        return facts;
    }

    private static void WalkBagMru(
        string moduleId, CollectionContext context, string user, string hiveLabel, RegistryKey key,
        int depth, string resolvedPrefix, Budget budget, List<Fact> facts, CancellationToken ct)
    {
        if (depth > MaxDepth)
        {
            budget.DepthCapHit = true;
            return;
        }

        var mruListExRaw = key.Values
            .FirstOrDefault(v => v.ValueName.Equals("MRUListEx", StringComparison.OrdinalIgnoreCase))
            ?.ValueDataRaw;
        var mruListEx = mruListExRaw is null ? null : Convert.ToHexString(mruListExRaw);

        foreach (var value in key.Values)
        {
            if (!int.TryParse(value.ValueName, out _))
                continue; // MRUListEx/NodeSlot/other bookkeeping — not a numbered shell-item slot

            ct.ThrowIfCancellationRequested();
            if (!budget.TryConsumeItem())
                return;

            ShellItemParser.Parsed parsed;
            try
            {
                parsed = ShellItemParser.Parse(value.ValueDataRaw);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Isolate ONE corrupt shell item — siblings and everything already walked are kept.
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: one folder history entry of '{user}' could not be read and was skipped. {hiveLabel} key '{key.KeyPath}\\{value.ValueName}' failed to parse as a shell item " +
                    $"({ex.GetType().Name}) — skipped, siblings unaffected.");
                continue;
            }

            var childSubKey = key.SubKeys.FirstOrDefault(sk => sk.KeyName == value.ValueName);
            var segment = parsed.LongName ?? parsed.Name ?? $"<unhandled 0x{parsed.ItemTypeRaw:X2}>";
            // A drive item's name is already "C:\", so joining it naively yielded "This PC\C:\\Users".
            var resolvedPath = string.IsNullOrEmpty(resolvedPrefix) ? segment
                : resolvedPrefix.EndsWith('\\') ? resolvedPrefix + segment
                : $@"{resolvedPrefix}\{segment}";

            var nodeSlot = childSubKey?.Values
                .FirstOrDefault(v => v.ValueName.Equals("NodeSlot", StringComparison.OrdinalIgnoreCase))
                ?.ValueData;
            var lastWrite = (childSubKey?.LastWriteTime ?? key.LastWriteTime)?.UtcDateTime.ToString("o");

            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["user"] = user,
                ["hive"] = hiveLabel,
                ["bag_path"] = $@"{key.KeyPath}\{value.ValueName}",
                ["node_slot"] = nodeSlot,
                ["resolved_path"] = resolvedPath,
                ["item_type_raw"] = "0x" + parsed.ItemTypeRaw.ToString("X2"),
                ["name"] = parsed.Name,
                ["long_name"] = parsed.LongName,
                ["created_utc"] = parsed.CreatedUtc?.UtcDateTime.ToString("o"),
                ["accessed_utc"] = parsed.AccessedUtc?.UtcDateTime.ToString("o"),
                ["mft_entry_number"] = parsed.MftEntryNumber?.ToString(),
                ["mft_sequence_number"] = parsed.MftSequenceNumber?.ToString(),
                ["key_last_write_utc"] = lastWrite,
                ["mru_list_ex_raw"] = mruListEx,
                ["format_note"] = parsed.Note,
            }));

            if (childSubKey is not null)
                WalkBagMru(moduleId, context, user, hiveLabel, childSubKey, depth + 1, resolvedPath, budget, facts, ct);
        }
    }
}
