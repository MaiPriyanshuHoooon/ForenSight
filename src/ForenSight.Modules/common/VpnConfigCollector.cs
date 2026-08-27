using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// VPN Apps intelligence. Knowing a VPN client is installed does not tell an investigator which
/// provider to serve process on, nor which exit address to correlate against an ISP or server-side
/// log. The client's own configuration files do: OpenVPN's `remote` lines and WireGuard's
/// `Endpoint` name the server the machine was configured to reach.
///
/// SECRETS ARE DELIBERATELY NOT COLLECTED. WireGuard `[Interface] PrivateKey`, `PresharedKey`, and
/// any inline OpenVPN `&lt;key&gt;` block are recognised precisely so they can be skipped and counted
/// rather than read — this module records where a VPN pointed, never the material needed to
/// impersonate it.
/// </summary>
internal static class VpnConfigCollector
{
    public const string SubArtifact = "VPN Apps";

    private const long MaxConfigBytes = 2 * 1024 * 1024;
    private const int MaxConfigsPerRoot = 500;

    // Key names whose VALUE is secret material. Recognised so they are never emitted.
    private static readonly string[] SecretKeys = { "PrivateKey", "PresharedKey", "auth-user-pass" };

    // OpenVPN inline blocks whose BODY is key material. <tls-crypt>/<tls-auth>/<tls-crypt-v2> carry
    // secrets exactly as <key> does; counting only <key> made the "N secret fields skipped"
    // disclosure under-report, and an undercount in a line that claims precision is worse than no
    // number at all.
    private static readonly string[] SecretBlockTags =
        { "<key>", "<tls-crypt>", "<tls-auth>", "<tls-crypt-v2>", "<secret>" };

    private static readonly (string Relative, HostOs Os)[] ConfigRoots =
    {
        ("Library/Application Support/Tunnelblick/Configurations", HostOs.MacOS),
        ("Library/Containers/com.wireguard.macos/Data/Documents",  HostOs.MacOS),
        ("Library/Application Support/WireGuard",                  HostOs.MacOS),
        ("Library/Application Support/OpenVPN",                    HostOs.MacOS),
        (".config/wireguard",                                      HostOs.Linux),
        (".config/openvpn",                                        HostOs.Linux),
        (".openvpn",                                               HostOs.Linux),
        ("AppData/Roaming/WireGuard/Configurations",               HostOs.Windows),
        ("AppData/Roaming/OpenVPN/config",                         HostOs.Windows),
        ("OpenVPN/config",                                         HostOs.Windows),
    };

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context)
    {
        var facts = new List<Fact>();
        var homes = BrowserHomes.ResolveHomeDirectories(moduleId, context);
        var searched = new List<string>();
        var secretsSkipped = 0;

        foreach (var home in homes)
        foreach (var (relative, os) in ConfigRoots.Where(r => r.Os == context.HostOs))
        {
            var root = Path.Combine(home, relative.Replace('/', Path.DirectorySeparatorChar));
            if (!Directory.Exists(root))
                continue;
            searched.Add(root);

            IEnumerable<string> configs;
            try
            {
                configs = Directory.EnumerateFiles(root, "*", new EnumerationOptions
                {
                    RecurseSubdirectories = true,
                    IgnoreInaccessible = true,
                    AttributesToSkip = FileAttributes.ReparsePoint,
                    MaxRecursionDepth = 5,
                }).Where(f =>
                {
                    var extension = Path.GetExtension(f);
                    return extension.Equals(".ovpn", StringComparison.OrdinalIgnoreCase)
                        || extension.Equals(".conf", StringComparison.OrdinalIgnoreCase);
                }).Take(MaxConfigsPerRoot);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{SubArtifact}: '{root}' could not be enumerated — {ex.GetType().Name}: {ex.Message}.");
                continue;
            }

            foreach (var config in configs)
            {
                var fact = Parse(moduleId, config, context, ref secretsSkipped);
                if (fact is not null)
                    facts.Add(fact);
            }
        }

        context.Footprint.Record(FootprintKind.Other, moduleId, searched.Count == 0
            ? $"{SubArtifact}: no OpenVPN/WireGuard configuration directory exists at any known location for this " +
              "host, so no VPN endpoint could be read. That is 'no config directory present', NOT 'no VPN was used' — " +
              "a commercial client that stores its servers in an application database rather than a config file, or a " +
              "browser-based proxy, leaves nothing at these paths."
            : $"{SubArtifact}: parsed VPN configuration from {searched.Count} director(ies) — {string.Join(", ", searched)}. " +
              $"Endpoint and provider metadata only: {secretsSkipped} secret field(s) (PrivateKey/PresharedKey/inline " +
              "credentials) were RECOGNISED AND DELIBERATELY NOT READ — this module records where a VPN pointed, never " +
              "the key material that would let anyone impersonate it.");

        return facts;
    }

    private static Fact? Parse(string moduleId, string path, CollectionContext context, ref int secretsSkipped)
    {
        List<string> lines;
        try
        {
            using var stream = UnlockedFileReader.OpenRead(path);
            var bytes = BoundedFileReader.ReadAllBytesCapped(stream, MaxConfigBytes);
            lines = System.Text.Encoding.UTF8.GetString(bytes)
                .Split('\n').Select(l => l.Trim())
                .Where(l => l.Length > 0 && !l.StartsWith('#') && !l.StartsWith(';'))
                .ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubArtifact}: '{path}' not read — {ex.GetType().Name}: {ex.Message}.");
            return null;
        }

        var secretsHere =
            lines.Count(l => SecretKeys.Any(k => l.StartsWith(k, StringComparison.OrdinalIgnoreCase))) +
            lines.Count(l => SecretBlockTags.Contains(l, StringComparer.OrdinalIgnoreCase));
        secretsSkipped += secretsHere;

        // OpenVPN: one or more "remote <host> [port] [proto]" lines.
        var remotes = lines
            .Where(l => l.StartsWith("remote ", StringComparison.OrdinalIgnoreCase))
            .Select(l => l["remote ".Length..].Trim())
            .ToList();

        // WireGuard: "Endpoint = host:port" under [Peer].
        var endpoints = lines
            .Where(l => l.StartsWith("Endpoint", StringComparison.OrdinalIgnoreCase) && l.Contains('='))
            .Select(l => l.Split('=', 2)[1].Trim())
            .ToList();

        if (remotes.Count == 0 && endpoints.Count == 0)
            return null; // a .conf that is not a VPN profile

        var isWireGuard = endpoints.Count > 0;
        var allEndpoints = remotes.Concat(endpoints).ToList();

        return new Fact(moduleId, SubArtifact, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["record_type"] = "vpn profile",
                ["vpn_type"] = isWireGuard ? "WireGuard" : "OpenVPN",
                ["profile_name"] = Path.GetFileNameWithoutExtension(path),
                // The provider to address legal process to, inferred from the endpoint's own domain.
                ["provider_hint"] = ProviderHint(allEndpoints),
                ["endpoints"] = string.Join(" | ", allEndpoints.Take(20)),
                ["endpoint_count"] = allEndpoints.Count.ToString(),
                ["protocol"] = Value(lines, "proto") ?? (isWireGuard ? "udp (WireGuard)" : null),
                ["peer_public_key"] = Value(lines, "PublicKey"),
                ["allowed_ips"] = Value(lines, "AllowedIPs"),
                ["dns"] = Value(lines, "DNS"),
                ["config_last_written_utc"] = SafeLastWriteUtc(path),
                ["secret_fields_skipped"] = secretsHere.ToString(),
                ["config_source"] = path,
            });
    }

    /// <summary>The registrable-looking domain of the first endpoint — enough to name the provider
    /// without asserting one this parser cannot actually confirm.</summary>
    private static string? ProviderHint(List<string> endpoints)
    {
        var host = endpoints.FirstOrDefault()?.Split(' ', ':').FirstOrDefault();
        if (string.IsNullOrEmpty(host) || System.Net.IPAddress.TryParse(host, out _))
            return null; // a bare IP names no provider; resolving it would be a network egress
        var labels = host.Split('.');
        return labels.Length >= 2 ? string.Join('.', labels[^2..]) : host;
    }

    private static string? Value(List<string> lines, string key)
    {
        if (SecretKeys.Contains(key, StringComparer.OrdinalIgnoreCase))
            return null; // belt and braces: a secret key can never be read through this helper

        var line = lines.FirstOrDefault(l =>
            l.StartsWith(key + " ", StringComparison.OrdinalIgnoreCase) ||
            l.StartsWith(key + "=", StringComparison.OrdinalIgnoreCase) ||
            l.StartsWith(key + " =", StringComparison.OrdinalIgnoreCase));
        if (line is null)
            return null;
        var separator = line.IndexOf('=');
        return separator > 0 ? line[(separator + 1)..].Trim() : line[(key.Length + 1)..].Trim();
    }

    private static string? SafeLastWriteUtc(string path)
    {
        try { return File.GetLastWriteTimeUtc(path).ToString("O"); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }
}
