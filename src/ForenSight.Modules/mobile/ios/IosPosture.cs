using ForenSight.Modules.Common;

namespace ForenSight.Modules.Mobile.Ios;

/// <summary>
/// Device posture read from the decrypted backup only: jailbreak apps by bundle id and the configuration-profile store
/// (installed profiles, MDM payloads, supervision). Decoded facts, never a score.
/// </summary>
internal static class IosPosture
{
    internal const string ProfileDomain = "SysSharedContainerDomain-systemgroup.com.apple.configurationprofiles";
    private const string ProfileDir = "Library/ConfigurationProfiles/";

    // Curated, not exhaustive: a jailbreak with no known app, or a renamed one, is not found.
    private static readonly Dictionary<string, string> JailbreakApps = new(StringComparer.OrdinalIgnoreCase)
    {
        ["com.saurik.Cydia"] = "Cydia",
        ["org.coolstar.SileoStore"] = "Sileo",
        ["org.coolstar.SileoNightly"] = "Sileo Nightly",
        ["xyz.willy.Zebra"] = "Zebra",
        ["me.apptapp.installer"] = "Installer 5",
        ["com.tigisoftware.Filza"] = "Filza",
        ["science.xnu.undecimus"] = "unc0ver",
        ["com.opa334.Dopamine"] = "Dopamine",
        ["com.opa334.TrollStore"] = "TrollStore",
    };

    // App folders a jailbreak leaves under /Applications or an app container.
    private static readonly string[] JailbreakAppDirs = { "Cydia.app", "Sileo.app", "Zebra.app", "Filza.app", "Installer.app", "unc0ver.app", "Dopamine.app", "TrollStore.app", "palera1n.app", "checkra1n.app" };

    // Programs stock iOS does not ship; a rootful jailbreak writes them into /bin, /usr/bin, /usr/sbin, /usr/libexec.
    internal static readonly string[] JailbreakBinaries =
    {
        "bash", "zsh", "sshd", "ssh", "scp", "sftp", "dropbear", "frida-server", "substrated", "substitute-server", "ellekit", "cynject", "cycript", "dpkg", "apt", "apt-get", "sudo", "su",
    };

    // The rootless jailbreak prefix (palera1n rootless, Dopamine).
    internal static readonly string[] JailbreakPrefixes = { "/var/jb", "/private/var/jb" };

    /// <summary>Why a program path is a jailbreak component, or null. A binary name only counts outside an App Store container.</summary>
    internal static string? JailbreakPathReason(string? path)
    {
        if (string.IsNullOrEmpty(path))
            return null;
        foreach (var prefix in JailbreakPrefixes)
            if (path == prefix || path.StartsWith(prefix + "/", StringComparison.Ordinal))
                return "rootless jailbreak prefix " + prefix;
        var segs = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segs.FirstOrDefault(sg => JailbreakAppDirs.Contains(sg, StringComparer.OrdinalIgnoreCase)) is { } dir)
            return "jailbreak app folder " + dir;
        var name = segs.Length > 0 ? segs[^1] : "";
        if (!path.StartsWith("/private/var/containers/Bundle/", StringComparison.Ordinal) && !path.StartsWith("/var/containers/Bundle/", StringComparison.Ordinal)
            && JailbreakBinaries.Contains(name, StringComparer.OrdinalIgnoreCase))
            return $"'{name}' is not shipped with iOS";
        return null;
    }

    public sealed record Profile(string Identifier, string? Name, string? Organisation, string? InstalledUtc, bool Mdm, string? Uuid = null);

    /// <summary>Known jailbreak apps among the bundle ids, e.g. "Cydia (com.saurik.Cydia)"; null when none.</summary>
    public static string? Jailbreak(IEnumerable<string> bundleIds)
    {
        var hits = bundleIds.Where(JailbreakApps.ContainsKey).Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(id => $"{JailbreakApps[id]} ({id})").OrderBy(s => s, StringComparer.Ordinal).ToList();
        return hits.Count == 0 ? null : string.Join("; ", hits);
    }

    /// <summary>Profiles in one plist: a stub is a profile dictionary itself; ProfileTruth nests them. Anything else yields none.</summary>
    public static void CollectProfiles(object? plist, List<Profile> into, int depth = 0)
    {
        if (depth > 3)
            return;
        if (plist is Dictionary<string, object?> d)
        {
            if (d.GetValueOrDefault("PayloadIdentifier") is string id && id.Length > 0)
            {
                var content = d.GetValueOrDefault("PayloadContent") as List<object?>;
                var mdm = content?.OfType<Dictionary<string, object?>>().Any(p => p.GetValueOrDefault("PayloadType") as string == "com.apple.mdm") == true;
                var installed = (d.GetValueOrDefault("InstallDate") ?? d.GetValueOrDefault("MCInstallDate")) is DateTimeOffset t ? PhoneFacts.Utc(t) : null;
                into.Add(new Profile(id, d.GetValueOrDefault("PayloadDisplayName") as string, d.GetValueOrDefault("PayloadOrganization") as string, installed, mdm, d.GetValueOrDefault("PayloadUUID") as string));
                return;
            }
            foreach (var v in d.Values)
                CollectProfiles(v, into, depth + 1);
        }
        else if (plist is List<object?> l)
            foreach (var v in l)
                CollectProfiles(v, into, depth + 1);
    }

    /// <summary>"none installed" or a one-line summary per profile; <paramref name="orderedIds"/> covers a manifest that lists profiles whose files are not in the backup.</summary>
    public static string DescribeProfiles(IReadOnlyCollection<Profile> profiles, IReadOnlyCollection<string> orderedIds)
    {
        var parts = profiles.GroupBy(p => p.Identifier).Select(g => g.First()).OrderBy(p => p.Identifier, StringComparer.Ordinal).Select(p =>
            $"{p.Name ?? p.Identifier} [{p.Identifier}]" + (p.Organisation is { Length: > 0 } o ? $" by {o}" : "") +
            (p.Mdm ? " (MDM enrolment)" : "") + (p.InstalledUtc is null ? "" : $" installed {p.InstalledUtc}")).ToList();
        parts.AddRange(orderedIds.Where(i => profiles.All(p => p.Identifier != i)).Select(i => $"{i} (listed in the profile manifest, details not in the backup)"));
        return parts.Count == 0 ? "none installed" : string.Join("\n", parts);
    }

    /// <summary>IsSupervised from CloudConfigurationDetails.plist: "true"/"false", null when the key is absent.</summary>
    public static string? Supervised(object? cloudConfig) =>
        (cloudConfig as Dictionary<string, object?>)?.GetValueOrDefault("IsSupervised") is bool b ? PhoneFacts.Bool(b) : null;

    /// <summary>Posture fields for the Device row. The profile store lives in a system-group container that a normal backup includes;
    /// when it is missing, the answer is "not in this backup", never "none".</summary>
    public static Dictionary<string, string?> Read(IosBackup backup, IEnumerable<string> extraBundleIds)
    {
        var fields = new Dictionary<string, string?>
        {
            ["jailbreak_indicators"] = Jailbreak(backup.BackedUpApplications.Concat(extraBundleIds)) ?? "No known jailbreak apps matched in the installed-app list",
        };
        var files = backup.List(ProfileDomain, ProfileDir);
        if (files.Count == 0)
        {
            fields["mdm_profiles"] = "not in this backup (the configuration-profile store was not backed up)";
            return fields;
        }
        var profiles = new List<Profile>();
        var ordered = new List<string>();
        var unreadable = 0;
        var oversized = 0;
        foreach (var rel in files)
        {
            var name = rel[ProfileDir.Length..];
            var wanted = name is "ProfileTruth.plist" or "PayloadManifest.plist" or "CloudConfigurationDetails.plist"
                         || (!name.Contains('/') && (name.EndsWith(".stub", StringComparison.OrdinalIgnoreCase) || name.StartsWith("profile-", StringComparison.OrdinalIgnoreCase)));
            if (!wanted)
                continue;
            if (backup.Extract(ProfileDomain, rel, "device posture (configuration profiles)") is not { } path)
            {
                unreadable++;
                continue;
            }
            object? plist;
            try
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                plist = PlistReader.ParseAny(BoundedFileReader.ReadAllBytesCapped(stream, IosBackup.PlistCap));
            }
            catch (InvalidDataException ex) when (ex.Message.Contains("size cap", StringComparison.Ordinal)) { oversized++; continue; } // never read into memory
            catch (Exception) { unreadable++; continue; } // a damaged plist costs only itself
            if (name == "CloudConfigurationDetails.plist")
                fields["supervised"] = Supervised(plist);
            else if (name == "PayloadManifest.plist" && plist is Dictionary<string, object?> m)
                foreach (var key in new[] { "OrderedProfiles", "HiddenProfiles" })
                    ordered.AddRange((m.GetValueOrDefault(key) as List<object?>)?.OfType<string>() ?? Enumerable.Empty<string>());
            else
                CollectProfiles(plist, profiles);
        }
        var described = DescribeProfiles(profiles, ordered);
        if (unreadable > 0)
            described = (described == "none installed" ? "" : described + "\n") + $"{unreadable} profile file{(unreadable == 1 ? "" : "s")} unreadable (could not be extracted or parsed)";
        if (oversized > 0)
            described = (described == "none installed" ? "" : described + "\n") + $"{oversized} profile file{(oversized == 1 ? "" : "s")} larger than the {IosBackup.PlistCap / (1024 * 1024)} MiB size cap, not read";
        fields["mdm_profiles"] = described;
        // Identifiers and UUIDs, so an indicator naming a profile by either can match.
        fields["mdm_profile_ids"] = PhoneFacts.Join(profiles.SelectMany(p => new[] { p.Identifier, p.Uuid }).Concat(ordered).Distinct(StringComparer.OrdinalIgnoreCase));
        return fields;
    }
}
