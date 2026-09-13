using System.Xml.Linq;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Linux;

/// <summary>
/// Linux Recent/Mount sub-collector for Gateway #15 phase-3a
/// (docs/gateways/filesystem-system-artifacts.md §1.3 row "Recent / mount"):
/// <c>~/.local/share/recently-used.xbel</c> (XBEL/XML — stdlib <c>System.Xml.Linq</c>, same tool
/// <see cref="ForenSight.Modules.Windows.ScheduledTasksCollector"/> already uses for Task Scheduler
/// XML), <c>/etc/fstab</c> (plain text), and <c>/etc/passwd</c>+<c>/etc/group</c> (colon-delimited
/// account/group enumeration — a static on-disk artifact, distinct from Gateway #6's
/// live-process-based enumeration).
///
/// <b>Deferred, disclosed rather than silently skipped:</b> GVFS metadata
/// (<c>~/.local/share/gvfs-metadata/*</c>) is a fairly obscure, largely undocumented binary format
/// (no public spec comparable to what backs the wtmp/ext4/RPM-header parsers elsewhere in this
/// suite) — the same "bigger lift than this Live-tier pass justifies, document and skip" posture the
/// task brief explicitly allows and phase-2a already took for <c>.DS_Store</c>. <c>ponytail:</c>
/// revisit if a real target's GVFS bookmarks/tags become evidentially load-bearing.
/// </summary>
internal static class LinuxRecentMountCollector
{
    private const string SubRecent = "Recent Files (XBEL)";
    private const string SubFstab = "Mount Config (fstab)";
    private const string SubAccounts = "Accounts (passwd/group)";
    private const int MaxEntries = 50_000;

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context)
    {
        if (context.HostOs != HostOs.Linux)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();

        // recently-used.xbel is PER-USER: under sudo the current home is /root, which has no desktop
        // session and therefore no recent-files list at all, so every real user's opened-document
        // history was being missed. Same shared home enumerator every other home-rooted collector uses.
        var homes = BrowserHomes.ResolveHomeDirectories(moduleId, context);
        foreach (var home in homes)
        {
            facts.AddRange(CollectRecentlyUsed(moduleId, context, Path.Combine(home, ".local", "share", "recently-used.xbel")));
            NoteGvfsDeferred(moduleId, context, home);
        }

        facts.AddRange(CollectFstab(moduleId, context));
        facts.AddRange(CollectPasswdAndGroup(moduleId, context));
        return facts;
    }

    // ---- recently-used.xbel (XBEL/XML) ------------------------------------------------------------

    private static IReadOnlyList<Fact> CollectRecentlyUsed(string moduleId, CollectionContext context, string path)
    {
        if (!File.Exists(path))
            return Array.Empty<Fact>();

        XDocument doc;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            doc = XDocument.Load(stream, LoadOptions.None);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Xml.XmlException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubRecent}: '{path}' unreadable/malformed ({ex.GetType().Name}) — skipped.");
            return Array.Empty<Fact>();
        }

        XNamespace mime = "http://www.freedesktop.org/standards/shared-mime-info";
        var facts = new List<Fact>();
        foreach (var bookmark in (doc.Root?.Elements("bookmark") ?? Enumerable.Empty<XElement>()).Take(MaxEntries))
        {
            try
            {
                var mimeType = bookmark.Element("info")?.Element("metadata")?.Element(mime + "mime-type")?.Attribute("type")?.Value;
                facts.Add(new Fact(moduleId, SubRecent, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["href"] = bookmark.Attribute("href")?.Value,
                        ["added_utc"] = bookmark.Attribute("added")?.Value,
                        ["modified_utc"] = bookmark.Attribute("modified")?.Value,
                        ["visited_utc"] = bookmark.Attribute("visited")?.Value,
                        ["mime_type"] = mimeType,
                        ["source_file"] = path,
                    }));
            }
            catch (Exception ex) when (ex is System.Xml.XmlException or InvalidOperationException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{SubRecent}: one bookmark entry in '{path}' failed to parse ({ex.GetType().Name}) — skipped, others unaffected.");
            }
        }
        return facts;
    }

    // ---- /etc/fstab ------------------------------------------------------------------------------

    private static IReadOnlyList<Fact> CollectFstab(string moduleId, CollectionContext context)
    {
        const string path = "/etc/fstab";
        var lines = TryReadAllLines(moduleId, context, path, SubFstab);
        return lines is null ? Array.Empty<Fact>() : ParseFstabLines(moduleId, lines, path);
    }

    /// <summary>Pure line-parsing logic (no I/O) — unit-testable against synthetic fstab text
    /// (comments/blank lines skipped, a malformed short line skipped, options/dump/pass optional).</summary>
    internal static IReadOnlyList<Fact> ParseFstabLines(string moduleId, IEnumerable<string> lines, string path)
    {
        var facts = new List<Fact>();
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;

            var fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length < 3) continue; // malformed line — skip, don't guess

            facts.Add(new Fact(moduleId, SubFstab, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["device_or_uuid"] = fields[0],
                    ["mount_point"] = fields[1],
                    ["fs_type"] = fields[2],
                    ["options"] = fields.Length > 3 ? fields[3] : null,
                    ["dump"] = fields.Length > 4 ? fields[4] : null,
                    ["fsck_pass"] = fields.Length > 5 ? fields[5] : null,
                    ["source_file"] = path,
                }));
        }
        return facts;
    }

    // ---- /etc/passwd + /etc/group ------------------------------------------------------------------

    private static IReadOnlyList<Fact> CollectPasswdAndGroup(string moduleId, CollectionContext context)
    {
        var facts = new List<Fact>();

        // L-ACCT-HUMAN: /etc/login.defs' UID_MIN/UID_MAX/GID_MIN/GID_MAX is the OS's own human/
        // system boundary (an OBJECT property, CLAUDE.md §1a-legal) -- unreadable/incomplete means
        // the boundary cannot be trusted, so nothing is filtered rather than guessing at one.
        var loginDefsLines = TryReadAllLines(moduleId, context, "/etc/login.defs", SubAccounts);
        var range = loginDefsLines is not null ? ParseLoginDefs(loginDefsLines) : null;

        var shellsLines = TryReadAllLines(moduleId, context, "/etc/shells", SubAccounts);
        var shells = new HashSet<string>(StringComparer.Ordinal);
        if (shellsLines is not null)
            foreach (var raw in shellsLines)
            {
                var shell = raw.Trim();
                if (shell.Length > 0 && !shell.StartsWith('#'))
                    shells.Add(shell);
            }

        var passwdLines = TryReadAllLines(moduleId, context, "/etc/passwd", SubAccounts);
        if (passwdLines is not null)
        {
            var users = ParsePasswdLines(moduleId, passwdLines);
            if (range is null)
                facts.AddRange(users);
            else
            {
                var kept = users.Where(f => IsHumanUser(f.Fields, range.Value, shells)).ToList();
                if (kept.Count < users.Count)
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"{SubAccounts}: {users.Count - kept.Count:N0} of {users.Count:N0} /etc/passwd account(s) " +
                        "were NOT reported -- system/service accounts: neither uid 0, nor within " +
                        $"/etc/login.defs' UID_MIN..UID_MAX ({range.Value.UidMin}..{range.Value.UidMax}), nor a " +
                        "home directory under /home, nor a shell listed in /etc/shells (the OS's own list of " +
                        "valid login shells -- keeps a backdoor account created with a non-standard uid but a " +
                        "real login shell).");
                facts.AddRange(kept);
            }
        }

        var groupLines = TryReadAllLines(moduleId, context, "/etc/group", SubAccounts);
        if (groupLines is not null)
        {
            var groups = ParseGroupLines(moduleId, groupLines);
            if (range is null)
                facts.AddRange(groups);
            else
            {
                var kept = groups.Where(f => IsHumanGroup(f.Fields, range.Value)).ToList();
                if (kept.Count < groups.Count)
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"{SubAccounts}: {groups.Count - kept.Count:N0} of {groups.Count:N0} /etc/group entrie(s) " +
                        "were NOT reported -- system/service groups: no members AND outside /etc/login.defs' " +
                        $"GID_MIN..GID_MAX ({range.Value.GidMin}..{range.Value.GidMax}).");
                facts.AddRange(kept);
            }
        }

        return facts;
    }

    internal readonly record struct LoginDefsRange(long UidMin, long UidMax, long GidMin, long GidMax);

    /// <summary>Pure line-parsing logic (no I/O) — the four UID_MIN/UID_MAX/GID_MIN/GID_MAX keys
    /// login.defs(5) defines. Null when any of the four is missing or unparseable, rather than
    /// filtering on a partial/guessed boundary.</summary>
    internal static LoginDefsRange? ParseLoginDefs(IEnumerable<string> lines)
    {
        long? uidMin = null, uidMax = null, gidMin = null, gidMax = null;
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2 || !long.TryParse(parts[1], out var value)) continue;
            switch (parts[0])
            {
                case "UID_MIN": uidMin = value; break;
                case "UID_MAX": uidMax = value; break;
                case "GID_MIN": gidMin = value; break;
                case "GID_MAX": gidMax = value; break;
            }
        }
        return uidMin is null || uidMax is null || gidMin is null || gidMax is null
            ? null
            : new LoginDefsRange(uidMin.Value, uidMax.Value, gidMin.Value, gidMax.Value);
    }

    /// <summary>L-ACCT-HUMAN: keep uid 0, a uid inside login.defs' human range, a home directory under
    /// /home, or a shell listed in /etc/shells (the orchestrator's amendment — the survival test for a
    /// `useradd -r -s /bin/bash backdoor`-style account: non-standard uid, but a REAL login shell).
    /// Pure and unit-tested.</summary>
    internal static bool IsHumanUser(IReadOnlyDictionary<string, string?> fields, LoginDefsRange range, IReadOnlySet<string> shells)
    {
        if (fields.GetValueOrDefault("uid") == "0")
            return true;
        if (long.TryParse(fields.GetValueOrDefault("uid"), out var uid) && uid >= range.UidMin && uid <= range.UidMax)
            return true;
        var home = fields.GetValueOrDefault("home_dir");
        if (!string.IsNullOrEmpty(home) && (home == "/home" || home.StartsWith("/home/", StringComparison.Ordinal)))
            return true;
        var shell = fields.GetValueOrDefault("shell");
        return !string.IsNullOrEmpty(shell) && shells.Contains(shell);
    }

    /// <summary>L-ACCT-HUMAN: keep a group with members, or a gid inside login.defs' human range.
    /// Pure and unit-tested.</summary>
    internal static bool IsHumanGroup(IReadOnlyDictionary<string, string?> fields, LoginDefsRange range)
    {
        if (!string.IsNullOrEmpty(fields.GetValueOrDefault("members")))
            return true;
        return long.TryParse(fields.GetValueOrDefault("gid"), out var gid) && gid >= range.GidMin && gid <= range.GidMax;
    }

    /// <summary>Pure line-parsing logic (no I/O) — unit-testable against synthetic /etc/passwd text
    /// (colon-delimited, comments/blank/malformed-short lines skipped).</summary>
    internal static IReadOnlyList<Fact> ParsePasswdLines(string moduleId, IEnumerable<string> lines)
    {
        var facts = new List<Fact>();
        foreach (var raw in lines)
        {
            if (raw.Length == 0 || raw.StartsWith('#')) continue;
            var f = raw.Split(':');
            if (f.Length < 7) continue;
            facts.Add(new Fact(moduleId, SubAccounts, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["record"] = "user",
                    ["username"] = f[0],
                    ["uid"] = f[2],
                    ["gid"] = f[3],
                    ["gecos"] = f[4],
                    ["home_dir"] = f[5],
                    ["shell"] = f[6],
                    ["source_file"] = "/etc/passwd",
                }));
        }
        return facts;
    }

    /// <summary>Pure line-parsing logic (no I/O) — unit-testable against synthetic /etc/group text.</summary>
    internal static IReadOnlyList<Fact> ParseGroupLines(string moduleId, IEnumerable<string> lines)
    {
        var facts = new List<Fact>();
        foreach (var raw in lines)
        {
            if (raw.Length == 0 || raw.StartsWith('#')) continue;
            var f = raw.Split(':');
            if (f.Length < 4) continue;
            facts.Add(new Fact(moduleId, SubAccounts, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["record"] = "group",
                    ["group_name"] = f[0],
                    ["gid"] = f[2],
                    ["members"] = string.IsNullOrEmpty(f[3]) ? null : f[3],
                    ["source_file"] = "/etc/group",
                }));
        }
        return facts;
    }

    private static void NoteGvfsDeferred(string moduleId, CollectionContext context, string? home)
    {
        if (string.IsNullOrEmpty(home)) return;
        var gvfsDir = Path.Combine(home, ".local", "share", "gvfs-metadata");
        if (Directory.Exists(gvfsDir))
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Recent/Mount: '{gvfsDir}' is present but NOT parsed this round — GVFS metadata is a " +
                "largely undocumented, obscure binary format with no comparable public spec to the other " +
                "hand-rolled parsers in this suite; deferred, same posture took for.DS_Store " +
                "(ponytail: revisit if evidentially load-bearing).");
    }

    private static List<string>? TryReadAllLines(string moduleId, CollectionContext context, string path, string sub)
    {
        if (!File.Exists(path))
            return null;
        try
        {
            return File.ReadAllLines(path).Take(MaxEntries).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"{sub}: '{path}' unreadable ({ex.GetType().Name}) — skipped.");
            return null;
        }
    }
}
