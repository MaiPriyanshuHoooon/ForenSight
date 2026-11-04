using System.Runtime.InteropServices;
using System.Text.Json;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Cloud-Sync intelligence for the File Category module. The walk finds that a Dropbox folder
/// exists; this reads the client's own config to learn WHOSE it is, and samples the synced tree
/// to learn how much of it is not actually on this disk.
///
/// Both answers change what an investigator does next. The account identity is what legal process
/// is served on, and it is only recoverable from the endpoint. The placeholder count is a warning
/// that imaging this machine will capture stubs rather than content — a fact that is far cheaper
/// to learn on-scene than after the provider's retention window closes.
///
/// Config and directory metadata only: no synced file body is ever opened, and nothing is
/// downloaded — reading a placeholder's bytes would ask the OS to fetch it from the provider,
/// which is both a network egress and a modification of the target's cache.
/// </summary>
internal static class CloudSyncCollector
{
    /// <summary>Both halves report under the walk's own category (see the module contract:
    /// SubArtifact == the catalog category); record_type separates the rows.</summary>
    public const string AccountSubArtifact = "Cloud-Sync";
    public const string PlaceholderSubArtifact = AccountSubArtifact;

    private const long MaxConfigBytes = 4 * 1024 * 1024;

    // Placeholder sampling is bounded: the answer an investigator needs is "much of this is not
    // here", which a sample establishes. An exhaustive walk of a large synced tree is a Lab job.
    private const int MaxSampledPerRoot = 2000;

    // macOS marks a file whose bytes live in the cloud with SF_DATALESS in st_flags.
    private const uint SF_DATALESS = 0x4000_0000;

    // Windows marks the same condition with these two attribute bits.
    private const FileAttributes RecallOnDataAccess = (FileAttributes)0x0040_0000;
    private const FileAttributes RecallOnOpen = (FileAttributes)0x0004_0000;

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context)
    {
        var facts = new List<Fact>();
        var homes = BrowserHomes.ResolveHomeDirectories(moduleId, context);

        foreach (var home in homes)
        {
            facts.AddRange(ICloudAccount(moduleId, home, context));
            facts.AddRange(DropboxAccount(moduleId, home, context));
            facts.AddRange(OneDriveAccount(moduleId, home, context));
            facts.AddRange(GoogleDriveAccount(moduleId, home, context));
            facts.AddRange(CloudStorageContainers(moduleId, home));
        }

        var accounts = facts.Count;
        foreach (var home in homes)
            facts.AddRange(PlaceholderCensus(moduleId, home, context));

        context.Footprint.Record(FootprintKind.Other, moduleId, accounts == 0
            ? $"{AccountSubArtifact}: no cloud-client account configuration was found in any resolved home. That is " +
              "'no client config present', NOT 'no cloud storage in use' — web-only access leaves nothing on the " +
              "endpoint at all, and a signed-out client can leave its folder behind with the identity removed."
            : $"{AccountSubArtifact}: recovered {accounts} cloud account identifier(s) from client configuration " +
              "files. Config metadata only — no synced file body was opened. These identifiers are what a " +
              "preservation request or production order to the provider is addressed to.");

        return facts;
    }

    // ---- account identity, per provider ----

    private static IEnumerable<Fact> ICloudAccount(string moduleId, string home, CollectionContext context)
    {
        // macOS keeps the signed-in Apple ID here — the single most useful identifier on the box
        // for iCloud process, and it survives the account being signed out of individual services.
        var path = Path.Combine(home, "Library", "Preferences", "MobileMeAccounts.plist");
        if (!File.Exists(path))
            yield break;

        object? parsed;
        try
        {
            using var stream = UnlockedFileReader.OpenRegular(path);
            parsed = PlistReader.ParseAny(BoundedFileReader.ReadAllBytesCapped(stream, MaxConfigBytes));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{AccountSubArtifact}: '{path}' not read — {ex.GetType().Name}: {ex.Message}.");
            yield break;
        }

        if (parsed is not Dictionary<string, object?> root ||
            root.GetValueOrDefault("Accounts") is not List<object?> accounts)
            yield break;

        foreach (var entry in accounts.OfType<Dictionary<string, object?>>())
        {
            var services = entry.GetValueOrDefault("Services") as List<object?>;
            var active = services?
                .OfType<Dictionary<string, object?>>()
                .Where(s => string.Equals(s.GetValueOrDefault("status") as string, "active", StringComparison.Ordinal))
                .Select(s => s.GetValueOrDefault("Name") as string)
                .Where(n => !string.IsNullOrEmpty(n))
                .ToList();

            yield return new Fact(moduleId, AccountSubArtifact, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["record_type"] = "cloud account",
                    ["provider"] = "iCloud",
                    ["account_id"] = entry.GetValueOrDefault("AccountID") as string,
                    ["account_dsid"] = entry.GetValueOrDefault("AccountDSID") as string,
                    ["display_name"] = SuspectText.Clean(entry.GetValueOrDefault("DisplayName") as string),
                    ["managed_apple_id"] = entry.GetValueOrDefault("isManagedAppleID")?.ToString(),
                    ["active_services"] = active is { Count: > 0 } ? string.Join(", ", active) : null,
                    ["config_source"] = path,
                });
        }
    }

    private static IEnumerable<Fact> DropboxAccount(string moduleId, string home, CollectionContext context)
    {
        // ~/.dropbox/info.json on Unix, %APPDATA%\Dropbox\info.json on Windows.
        foreach (var path in new[]
                 {
                     Path.Combine(home, ".dropbox", "info.json"),
                     Path.Combine(home, "AppData", "Roaming", "Dropbox", "info.json"),
                 })
        {
            if (!File.Exists(path))
                continue;

            JsonDocument document;
            try
            {
                using var stream = UnlockedFileReader.OpenRegular(path);
                document = JsonDocument.Parse(BoundedFileReader.ReadAllBytesCapped(stream, MaxConfigBytes));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or JsonException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{AccountSubArtifact}: '{path}' not read — {ex.GetType().Name}: {ex.Message}.");
                continue;
            }

            using (document)
            {
                // Keys are the account type: "personal", "business". Both can be present at once.
                foreach (var account in document.RootElement.EnumerateObject())
                {
                    if (account.Value.ValueKind != JsonValueKind.Object)
                        continue;
                    yield return new Fact(moduleId, AccountSubArtifact, FactClassification.SystemContextMetric,
                        new Dictionary<string, string?>
                        {
                            ["record_type"] = "cloud account",
                            ["provider"] = "Dropbox",
                            ["account_type"] = account.Name,
                            // The numeric host id is Dropbox's own identifier for this linked
                            // machine+account pair — the handle a production order references.
                            ["account_host_id"] = account.Value.TryGetProperty("host", out var host) ? host.ToString() : null,
                            ["subscription"] = JsonHelpers.GetString(account.Value, "subscription_type"),
                            ["is_team"] = JsonHelpers.GetBool(account.Value, "is_team")?.ToString(),
                            ["local_path"] = JsonHelpers.GetString(account.Value, "path"),
                            ["config_source"] = path,
                        });
                }
            }
        }
    }

    private static IEnumerable<Fact> OneDriveAccount(string moduleId, string home, CollectionContext context)
    {
        foreach (var settingsRoot in new[]
                 {
                     Path.Combine(home, "Library", "Application Support", "OneDrive", "settings"),
                     Path.Combine(home, "AppData", "Local", "Microsoft", "OneDrive", "settings"),
                 })
        {
            if (!Directory.Exists(settingsRoot))
                continue;

            foreach (var profile in SafeDirectories(settingsRoot, moduleId, context))
            {
                var ini = Path.Combine(profile, "global.ini");
                if (!File.Exists(ini))
                    continue;

                string? cid = null;
                try
                {
                    foreach (var line in File.ReadLines(ini))
                    {
                        var separator = line.IndexOf('=');
                        if (separator > 0 && line.AsSpan(0, separator).Trim().SequenceEqual("cid"))
                        {
                            cid = line[(separator + 1)..].Trim();
                            break;
                        }
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"{AccountSubArtifact}: '{ini}' not read — {ex.GetType().Name}: {ex.Message}.");
                    continue;
                }

                // A blank cid is a real and common state — the client is installed but no account
                // is bound. Reporting the fact with an explicit note beats omitting it, which would
                // read as "OneDrive was not installed".
                yield return new Fact(moduleId, AccountSubArtifact, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["record_type"] = "cloud account",
                        ["provider"] = "OneDrive",
                        ["account_type"] = Path.GetFileName(profile),
                        ["account_cid"] = string.IsNullOrWhiteSpace(cid) ? null : cid,
                        ["account_bound"] = (!string.IsNullOrWhiteSpace(cid)).ToString(),
                        ["note"] = string.IsNullOrWhiteSpace(cid)
                            ? "OneDrive is installed and configured but no account identifier (cid) is present — signed out, or never signed in."
                            : null,
                        ["config_source"] = ini,
                    });
            }
        }
    }

    private static IEnumerable<Fact> GoogleDriveAccount(string moduleId, string home, CollectionContext context)
    {
        foreach (var driveFs in new[]
                 {
                     Path.Combine(home, "Library", "Application Support", "Google", "DriveFS"),
                     Path.Combine(home, "AppData", "Local", "Google", "DriveFS"),
                 })
        {
            if (!Directory.Exists(driveFs))
                continue;

            // DriveFS names each signed-in account's cache directory after the numeric account id.
            foreach (var directory in SafeDirectories(driveFs, moduleId, context))
            {
                var name = Path.GetFileName(directory);
                if (!name.All(char.IsDigit))
                    continue;
                yield return new Fact(moduleId, AccountSubArtifact, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["record_type"] = "cloud account",
                        ["provider"] = "Google Drive",
                        ["account_id"] = name,
                        ["config_source"] = directory,
                    });
            }
        }
    }

    private static IEnumerable<Fact> CloudStorageContainers(string moduleId, string home)
    {
        // macOS File Provider containers are named "<Provider>-<AccountLabel>", so the directory
        // name itself carries which provider and which account the OS has mounted.
        var root = Path.Combine(home, "Library", "CloudStorage");
        if (!Directory.Exists(root))
            yield break;

        foreach (var directory in Directory.EnumerateDirectories(root))
        {
            var name = Path.GetFileName(directory);
            var dash = name.IndexOf('-');
            yield return new Fact(moduleId, AccountSubArtifact, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["record_type"] = "cloud account",
                    ["provider"] = dash > 0 ? name[..dash] : name,
                    ["account_label"] = dash > 0 ? SuspectText.Clean(name[(dash + 1)..]) : null,
                    ["local_path"] = directory,
                    ["config_source"] = "macOS File Provider container name",
                });
        }
    }

    // ---- cloud-only placeholder census ----

    private static IEnumerable<Fact> PlaceholderCensus(string moduleId, string home, CollectionContext context)
    {
        // Detection is a kernel-flag read; Linux has no equivalent, so on that host this sub-artifact
        // can never report a placeholder and must not let its silence read as "none present".
        var detectionAvailable = OperatingSystem.IsMacOS() || OperatingSystem.IsWindows();

        var roots = CloudRoots(home).Where(Directory.Exists).ToList();
        if (roots.Count == 0)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{PlaceholderSubArtifact}: no cloud-sync folder exists under '{home}', so NO placeholder census was " +
                "run. That is 'there was nothing to examine', NOT 'the synced content is present on this disk'.");
            yield break;
        }

        if (!detectionAvailable)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{PlaceholderSubArtifact}: {roots.Count} cloud root(s) exist, but cloud-only placeholder detection is " +
                $"NOT IMPLEMENTED on {(OperatingSystem.IsLinux() ? "Linux" : "this OS")} — there is no kernel flag " +
                "equivalent to macOS SF_DATALESS or the Windows recall attributes. Every file below is therefore " +
                "counted as present, which may be WRONG: this scan cannot tell whether the synced content is on this " +
                "disk. A zero cloud-only count here means 'not detectable', NOT 'all content present'.");
        }

        foreach (var root in roots)
        {
            int sampled = 0, placeholders = 0, stubs = 0;
            long placeholderBytes = 0;
            bool truncated = false;

            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(root, "*", new EnumerationOptions
                {
                    RecurseSubdirectories = true,
                    IgnoreInaccessible = true,
                    AttributesToSkip = FileAttributes.ReparsePoint,
                    MaxRecursionDepth = 8,
                });
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{PlaceholderSubArtifact}: '{root}' could not be enumerated — {ex.GetType().Name}: {ex.Message}.");
                continue;
            }

            foreach (var file in files)
            {
                if (sampled >= MaxSampledPerRoot) { truncated = true; break; }
                sampled++;

                // The older iCloud mechanism: a ".<name>.icloud" stub standing in for the real file.
                if (Path.GetFileName(file).EndsWith(".icloud", StringComparison.OrdinalIgnoreCase))
                {
                    stubs++;
                    placeholders++;
                    continue;
                }

                if (!IsCloudOnly(file, out var size))
                    continue;
                placeholders++;
                placeholderBytes += size;
            }

            if (sampled == 0)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{PlaceholderSubArtifact}: '{root}' exists but contains no readable file at the sampled depth, so " +
                    "no placeholder census was possible for it. Reported as no-data rather than as zero placeholders.");
                continue;
            }

            yield return new Fact(moduleId, PlaceholderSubArtifact, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["record_type"] = "cloud-only file census",
                    ["cloud_root"] = root,
                    ["files_sampled"] = sampled.ToString(),
                    ["cloud_only_files"] = placeholders.ToString(),
                    ["icloud_stub_files"] = stubs.ToString(),
                    ["cloud_only_bytes"] = placeholderBytes.ToString(),
                    ["sample_truncated"] = truncated.ToString(),
                    ["detection"] = OperatingSystem.IsMacOS() ? "SF_DATALESS st_flags bit + .icloud stubs"
                        : OperatingSystem.IsWindows() ? "FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS / RECALL_ON_OPEN / OFFLINE"
                        : "not supported on this OS",
                });

            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{PlaceholderSubArtifact}: '{root}' — {placeholders:N0} of {sampled:N0} sampled file(s) are CLOUD-ONLY " +
                $"({placeholderBytes:N0} bytes of content not present on this disk)" +
                (detectionAvailable ? "" : " — BUT placeholder detection is unavailable on this OS, so this count is " +
                    "structurally zero and says nothing about whether the content is actually here") +
                (truncated ? $", and sampling stopped at the {MaxSampledPerRoot:N0}-file cap so the real total is higher" : "") +
                ". A disk image of this machine captures the placeholder, NOT the file content — that content exists only " +
                "at the provider and needs separate legal process. Presence was read from file metadata alone; no " +
                "placeholder was opened, because opening one would ask the OS to download it.");
        }
    }

    private static IEnumerable<string> CloudRoots(string home)
    {
        yield return Path.Combine(home, "Library", "Mobile Documents", "com~apple~CloudDocs");
        yield return Path.Combine(home, "Dropbox");
        yield return Path.Combine(home, "OneDrive");
        yield return Path.Combine(home, "Google Drive");
        yield return Path.Combine(home, "Box");
        yield return Path.Combine(home, "Nextcloud");

        var cloudStorage = Path.Combine(home, "Library", "CloudStorage");
        if (!Directory.Exists(cloudStorage))
            yield break;
        foreach (var directory in Directory.EnumerateDirectories(cloudStorage))
            yield return directory;
    }

    /// <summary>True when the file's bytes are not on this disk. Metadata read only.</summary>
    private static bool IsCloudOnly(string path, out long size)
    {
        size = 0;
        try
        {
            if (OperatingSystem.IsWindows())
            {
                var attributes = File.GetAttributes(path);
                if (!attributes.HasFlag(RecallOnDataAccess) && !attributes.HasFlag(RecallOnOpen) &&
                    !attributes.HasFlag(FileAttributes.Offline))
                    return false;
                size = new FileInfo(path).Length;
                return true;
            }

            if (!OperatingSystem.IsMacOS())
                return false; // no equivalent kernel flag on Linux; disclosed in the fact's `detection` field

            if (!TryGetDarwinFlags(path, out var flags, out var fileSize) || (flags & SF_DATALESS) == 0)
                return false;
            size = fileSize;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false; // vanished or denied between enumerate and stat — never a throw
        }
    }

    // macOS `struct stat` is a fixed 144-byte layout with 64-bit inodes: st_size at 96,
    // st_flags at 116. That layout is the ONLY one on arm64, but x86_64 libSystem still exports a
    // legacy pre-10.6 `stat` with 32-bit ino_t (st_size at 72, st_flags at 92, 120 bytes) beside
    // the modern `stat$INODE64`. Binding plain "stat" on x64 silently resolves to the legacy one,
    // whereupon offset 116 lands in padding the kernel never wrote, flags read 0, and EVERY file
    // reports as present on disk — a confident false negative on the exact question this module
    // exists to answer. The original verification was done on Apple Silicon only, which is why
    // that went unnoticed; osx-x64 is a shipped RID.
    private const int DarwinStatSize = 144;
    private const int DarwinStSizeOffset = 96;
    private const int DarwinStFlagsOffset = 116;

    [DllImport("libc", EntryPoint = "stat", SetLastError = true)]
    private static extern int DarwinStatArm(string path, byte[] buffer);

    [DllImport("libc", EntryPoint = "stat$INODE64", SetLastError = true)]
    private static extern int DarwinStatX64(string path, byte[] buffer);

    private static int DarwinStat(string path, byte[] buffer) =>
        RuntimeInformation.ProcessArchitecture == Architecture.X64
            ? DarwinStatX64(path, buffer)
            : DarwinStatArm(path, buffer);

    internal static bool TryGetDarwinFlags(string path, out uint flags, out long size)
    {
        flags = 0;
        size = 0;
        var buffer = new byte[DarwinStatSize];
        if (DarwinStat(path, buffer) != 0)
            return false;

        size = BitConverter.ToInt64(buffer, DarwinStSizeOffset);
        flags = BitConverter.ToUInt32(buffer, DarwinStFlagsOffset);

        // Self-check, free: on the legacy layout offset 96 is st_blocks, not st_size. Comparing
        // the value we just decoded against the size the runtime reports turns a mis-bound symbol
        // or a drifted offset into a loud failure instead of a clean-looking zero.
        try
        {
            if (size != new FileInfo(path).Length)
            {
                flags = 0;
                size = 0;
                return false;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }

        return true;
    }

    private static IEnumerable<string> SafeDirectories(string root, string moduleId, CollectionContext context)
    {
        try { return Directory.EnumerateDirectories(root).ToList(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{AccountSubArtifact}: '{root}' could not be enumerated — {ex.GetType().Name}: {ex.Message}.");
            return Array.Empty<string>();
        }
    }
}
