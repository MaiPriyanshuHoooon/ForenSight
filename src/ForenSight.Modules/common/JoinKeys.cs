using System.Text;

namespace ForenSight.Modules.Common;

/// <summary>
/// Normalisers for the identifiers two records must BOTH name before the correlation engine will
/// link them (docs/gateways/correlation-engine.md §3.2). Every method is pure, returns null for a
/// value that cannot identify anything, and never touches the filesystem.
/// </summary>
internal static class JoinKeys
{
    /// <summary>A path folded for equality: no \\?\ prefix, no \Device\HarddiskVolumeN, no \VOLUME{..},
    /// no drive letter, forward slashes, lower case. Dropping the drive is safe on the system volume
    /// only, so a removable-volume join must ALSO match <see cref="VolSerial"/>.</summary>
    public static string? PathKey(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var p = path.Trim().Trim('"');
        foreach (var prefix in new[] { @"\\?\", @"\??\", @"//?/" })
            if (p.StartsWith(prefix, StringComparison.Ordinal)) { p = p[prefix.Length..]; break; }
        p = p.Replace('\\', '/');
        if (p.StartsWith("/device/harddiskvolume", StringComparison.OrdinalIgnoreCase)) p = StripLeadingSegment(p);
        else if (p.StartsWith("/volume{", StringComparison.OrdinalIgnoreCase)) p = StripLeadingSegment(p);
        else if (p.StartsWith("volume{", StringComparison.OrdinalIgnoreCase)) p = StripLeadingSegment("/" + p);
        else if (p.Length >= 2 && char.IsLetter(p[0]) && p[1] == ':') p = p[2..];
        p = p.TrimEnd('/');
        return p.Length < 2 ? null : p.ToLowerInvariant();
    }

    /// <summary>A volume-relative path (Users\raj\a.txt: no drive, no leading slash) folded like <see cref="PathKey"/>; only for file-system sources, never a bare command name.</summary>
    public static string? VolPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var p = path.Trim().Trim('"');
        var rooted = p.Length > 0 && (p[0] is '/' or '\\' || (p.Length >= 2 && char.IsLetter(p[0]) && p[1] == ':'));
        if (rooted) return PathKey(p);
        p = ("/" + p.Replace('\\', '/')).TrimEnd('/');   // relative: fold only, never strip a Device or Volume prefix a user can create as a real folder
        return p.Length < 2 ? null : p.ToLowerInvariant();
    }

    /// <summary>The executable path at the start of a command line (quoted, or up to the first .ext).</summary>
    public static string? CommandPathKey(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        var c = command.TrimStart();
        if (c.StartsWith('"')) { var end = c.IndexOf('"', 1); return PathKey(end > 1 ? c[1..end] : c[1..]); }
        foreach (var ext in new[] { ".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr", ".dll" })
        {
            var at = c.IndexOf(ext, StringComparison.OrdinalIgnoreCase);
            if (at > 0) return PathKey(c[..(at + ext.Length)]);
        }
        var sp = c.IndexOf(' ');
        return PathKey(sp > 0 ? c[..sp] : c);
    }

    /// <summary>Volume serial as 8 upper-case hex digits: LNK writes X8, USB history writes XXXX-XXXX. A "; "-joined list keeps every valid serial, sorted and ";"-joined, so <see cref="VolParts"/> can match on any one.</summary>
    public static string? VolSerial(string? serial)
    {
        if (string.IsNullOrWhiteSpace(serial)) return null;
        var parts = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var raw in serial.Split(';'))
        {
            var sb = new StringBuilder(8);
            var ok = true;
            foreach (var ch in raw)
            {
                if (ch == '-' || char.IsWhiteSpace(ch)) continue;
                if (!Uri.IsHexDigit(ch)) { ok = false; break; }
                sb.Append(char.ToUpperInvariant(ch));
            }
            if (ok && sb.Length is > 0 and <= 16) parts.Add(sb.ToString().PadLeft(8, '0'));
        }
        return parts.Count == 0 ? null : string.Join(';', parts);
    }

    public const int MaxVolParts = 16;

    /// <summary>The single serials inside a <see cref="VolSerial"/> key, at most <see cref="MaxVolParts"/> (the smallest).</summary>
    public static string[] VolParts(string key) { var p = key.Split(';'); return p.Length > MaxVolParts ? p[..MaxVolParts] : p; }

    /// <summary>A real account SID, upper-cased; null for empty, "-" and the null SID S-1-0-0.</summary>
    public static string? Sid(string? sid)
    {
        if (string.IsNullOrWhiteSpace(sid)) return null;
        var s = sid.Trim().ToUpperInvariant();
        return s.StartsWith("S-1-", StringComparison.Ordinal) && s != "S-1-0-0" ? s : null;
    }

    /// <summary>True for S-1-5-21-..-RID with RID 500 (the built-in Administrator, a person at the keyboard) or 1000 or more: a person-created local or domain account.</summary>
    public static bool IsHumanSid(string? sid)
    {
        if (Sid(sid) is not { } s || !s.StartsWith("S-1-5-21-", StringComparison.Ordinal)) return false;
        var dash = s.LastIndexOf('-');
        return int.TryParse(s.AsSpan(dash + 1), out var rid) && (rid == 500 || rid >= 1000);
    }

    /// <summary>Bare lower-case file name of a path or command (for name-only sources such as Prefetch).</summary>
    public static string? FileName(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var v = value.Trim().Trim('"').Replace('\\', '/');
        var cut = v.LastIndexOf('/');
        if (cut >= 0) v = v[(cut + 1)..];
        return v.Length == 0 ? null : v.ToLowerInvariant();
    }

    /// <summary>Account name without its DOMAIN\ prefix, lower-case; null for "-" and empty.</summary>
    public static string? AccountName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Trim() == "-") return null;
        var n = name.Trim();
        var cut = n.LastIndexOf('\\');
        if (cut >= 0) n = n[(cut + 1)..];
        return n.Length == 0 ? null : n.ToLowerInvariant();
    }

    /// <summary>The profile name in a path under Users/ or home/ (C:\Users\raj\..., /home/raj/...).</summary>
    public static string? ProfileOf(string? path)
    {
        var k = PathKey(path);
        if (k is null) return null;
        foreach (var root in new[] { "/users/", "/home/" })
        {
            if (!k.StartsWith(root, StringComparison.Ordinal)) continue;
            var rest = k[root.Length..];
            var cut = rest.IndexOf('/');
            return cut > 0 ? rest[..cut] : rest;
        }
        return null;
    }

    private static string StripLeadingSegment(string p)
    {
        // "/device/harddiskvolume3/windows/x" -> "/windows/x" (drop two segments for \Device\HarddiskVolumeN).
        var parts = p.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var skip = parts.Length > 1 && parts[0].Equals("device", StringComparison.OrdinalIgnoreCase) ? 2 : 1;
        return "/" + string.Join('/', parts.Skip(skip));
    }
}
