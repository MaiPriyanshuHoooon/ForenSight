using System.Security.Cryptography;
using ForenSight.Modules.Common;
using ForenSight.Core;

namespace ForenSight.Modules.Linux;

/// <summary>
/// Linux SSH sub-collector for Gateway #15 phase-3a (docs/gateways/filesystem-system-artifacts.md
/// §1.3 row "SSH"): <c>~/.ssh/authorized_keys</c>, <c>~/.ssh/known_hosts</c>, <c>~/.ssh/id_*</c>.
///
/// Deliberately restrained per the task brief: private key files under <c>id_*</c> (without a
/// <c>.pub</c> suffix) are noted for PRESENCE ONLY — this collector never opens/reads their
/// contents, encrypted or not (the evidentiary value here is "a key exists for lateral movement",
/// not key material extraction, which is genuinely sensitive and out of scope). The key TYPE for a
/// private key comes from its PUBLIC sibling (<c>id_X.pub</c>) when present, never from the private
/// file itself. <c>authorized_keys</c>/<c>known_hosts</c> entries are public keys by definition (not
/// secret) — their type + a SHA256 fingerprint (the same digest <c>ssh-keygen -lf</c> reports) are
/// recorded for known-key correlation, never the raw base64 blob verbatim in a fact field beyond
/// what a fingerprint already discloses.
///
/// sshd's OWN session log lives in the same <c>auth.log</c>/<c>secure</c> files
/// <see cref="LinuxAuthCollector"/> already parses (or ONLY in <c>journalctl</c> on a systemd-only
/// distro with no separate text log — a live-process journald read is explicitly phase-3b's
/// territory, not attempted here) — this collector does not re-parse or duplicate those facts.
/// </summary>
internal static class LinuxSshCollector
{
    private const string Sub = "SSH Keys/Trust";
    private const int MaxLines = 5_000; // defensive; a real authorized_keys/known_hosts runs to low hundreds

    private static readonly string[] KeyTypePrefixes =
    {
        "ssh-rsa", "ssh-dss", "ssh-ed25519",
        "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
    };

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context)
    {
        if (context.HostOs != HostOs.Linux)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        // Every user home, not just the invoking one — see LinuxShellHistoryCollector for why.
        foreach (var home in BrowserHomes.ResolveHomeDirectories(moduleId, context))
        {
            var sshDir = Path.Combine(home, ".ssh");
            if (!Directory.Exists(sshDir))
                continue;

            facts.AddRange(ScanAuthorizedKeys(moduleId, context, Path.Combine(sshDir, "authorized_keys")));
            facts.AddRange(ScanKnownHosts(moduleId, context, Path.Combine(sshDir, "known_hosts")));
            facts.AddRange(ScanIdentityFiles(moduleId, context, sshDir));
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: sshd session events (Accepted/Failed/session opened-closed) are captured under " +
            "the shared auth.log/secure text log (see LinuxAuthCollector's 'Auth/Sudo Log' facts), not " +
            "duplicated here. If this host has no separate sshd text log (systemd-only, journald-only " +
            "distro), those events are not recovered this round — a live journald read is scope.");

        return facts;
    }

    private static IReadOnlyList<Fact> ScanAuthorizedKeys(string moduleId, CollectionContext context, string path)
    {
        var lines = TryReadLines(moduleId, context, path);
        if (lines is null) return Array.Empty<Fact>();

        var facts = new List<Fact>();
        var modified = FileModified(path);   // one stat per file, not per key
        foreach (var raw in lines.Take(MaxLines))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;

            var (type, blob, comment) = SplitKeyLine(line);
            if (type is null) continue; // an "options ssh-rsa ..." style line with no recognized type token — skip

            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["artifact"] = "authorized_keys",
                    ["key_type"] = type,
                    ["fingerprint_sha256"] = Fingerprint(blob),
                    ["comment"] = string.IsNullOrEmpty(comment) ? null : comment,
                    ["source_file"] = path,
                    ["file_modified_utc"] = modified,
                }));
        }
        return facts;
    }

    /// <summary>The last-change time of the key file (metadata only, no read of its content), the nearest thing to when a key was added.</summary>
    private static string? FileModified(string path)
    {
        try { var t = File.GetLastWriteTimeUtc(path); return t.Year > 1970 ? t.ToString("O") : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private static IReadOnlyList<Fact> ScanKnownHosts(string moduleId, CollectionContext context, string path)
    {
        var lines = TryReadLines(moduleId, context, path);
        if (lines is null) return Array.Empty<Fact>();

        var facts = new List<Fact>();
        foreach (var raw in lines.Take(MaxLines))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;

            var parts = line.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;

            var hostField = parts[0];
            bool hashed = hostField.StartsWith("|1|", StringComparison.Ordinal);
            // known_hosts shape: "host[,host2] keytype base64key [comment]" — but a marker/options
            // line can shift fields; find the recognized key-type token wherever it lands.
            var (type, blob, _) = SplitKeyLine(line);
            if (type is null) continue;

            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["artifact"] = "known_hosts",
                    ["host"] = hashed ? null : hostField,
                    ["host_hashed"] = hashed.ToString(),
                    ["key_type"] = type,
                    ["fingerprint_sha256"] = Fingerprint(blob),
                    ["source_file"] = path,
                }));
        }
        return facts;
    }

    private static IReadOnlyList<Fact> ScanIdentityFiles(string moduleId, CollectionContext context, string sshDir)
    {
        IReadOnlyList<string> files;
        try
        {
            files = Directory.EnumerateFiles(sshDir, "id_*", SearchOption.TopDirectoryOnly).Take(200).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: listing '{sshDir}' failed ({ex.GetType().Name}) — skipped.");
            return Array.Empty<Fact>();
        }

        var facts = new List<Fact>();
        foreach (var pubFile in files.Where(f => f.EndsWith(".pub", StringComparison.Ordinal)))
        {
            var lines = TryReadLines(moduleId, context, pubFile);
            var firstLine = lines?.FirstOrDefault(l => l.Trim().Length > 0)?.Trim();
            var (type, _, comment) = firstLine is null ? (null, null, null) : SplitKeyLine(firstLine);
            var privateSibling = pubFile[..^4]; // strip ".pub"

            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["artifact"] = "identity_key_pair",
                    ["name"] = Path.GetFileName(privateSibling),
                    ["key_type"] = type,
                    ["comment"] = string.IsNullOrEmpty(comment) ? null : comment,
                    ["private_key_present"] = File.Exists(privateSibling).ToString(),
                    ["source_file"] = pubFile,
                    ["note"] = "Private key contents are never read — presence and type (from the public " +
                               "sibling file) only, per collector policy (SSH scope note).",
                }));
        }

        // A private key with NO public sibling still matters (presence-only, type unknown).
        var pubStems = new HashSet<string>(files.Where(f => f.EndsWith(".pub", StringComparison.Ordinal)).Select(f => f[..^4]), StringComparer.Ordinal);
        foreach (var priv in files.Where(f => !f.EndsWith(".pub", StringComparison.Ordinal) && !pubStems.Contains(f)))
        {
            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["artifact"] = "identity_key_pair",
                    ["name"] = Path.GetFileName(priv),
                    ["key_type"] = null,
                    ["private_key_present"] = "True",
                    ["source_file"] = priv,
                    ["note"] = "No public (.pub) sibling found — key type unknown; private key contents not read.",
                }));
        }
        return facts;
    }

    /// <summary>Finds the recognized key-type token anywhere on the line (handles a leading
    /// options/host-field prefix) and returns (type, base64blob, trailing comment). Returns
    /// (null, null, null) when no recognized type token is present.</summary>
    internal static (string? Type, string? Blob, string? Comment) SplitKeyLine(string line)
    {
        var tokens = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < tokens.Length; i++)
        {
            if (Array.IndexOf(KeyTypePrefixes, tokens[i]) < 0)
                continue;
            var blob = i + 1 < tokens.Length ? tokens[i + 1] : null;
            var comment = i + 2 < tokens.Length ? string.Join(' ', tokens[(i + 2)..]) : null;
            return (tokens[i], blob, comment);
        }
        return (null, null, null);
    }

    internal static string? Fingerprint(string? base64Blob)
    {
        if (string.IsNullOrEmpty(base64Blob))
            return null;
        try
        {
            var raw = Convert.FromBase64String(base64Blob);
            var hash = SHA256.HashData(raw);
            return "SHA256:" + Convert.ToBase64String(hash).TrimEnd('=');
        }
        catch (FormatException)
        {
            return null; // malformed/hostile base64 — no fingerprint, never a throw
        }
    }

    private static List<string>? TryReadLines(string moduleId, CollectionContext context, string path)
    {
        if (!File.Exists(path))
            return null;
        try
        {
            return File.ReadLines(path).Take(MaxLines).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: '{path}' unreadable ({ex.GetType().Name}) — skipped.");
            return null;
        }
    }
}
