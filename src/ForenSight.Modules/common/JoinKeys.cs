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
    public static string? PathKey(string? path) => path is null ? null : PathKey(path.AsSpan());

    public static string? PathKey(ReadOnlySpan<char> path)
    {
        if (path.IsWhiteSpace()) return null;
        if (PlainBody(path, out var at, out var len))   // the common spelling (drive or rooted, no dot segments): one pass, one allocation
        {
            if (len < 2) return null;
            char[]? heap = len > 512 ? new char[len] : null;
            Span<char> buf = heap ?? stackalloc char[512];
            path.Slice(at, len).ToLowerInvariant(buf);
            buf[..len].Replace('\\', '/');
            return new string(buf[..len]);
        }
        var p = path.ToString().Trim().Trim('"');
        foreach (var prefix in Prefixes)
            if (p.StartsWith(prefix, StringComparison.Ordinal)) { p = p[prefix.Length..]; break; }
        p = p.Replace('\\', '/');
        if (p.StartsWith("/device/harddiskvolume", StringComparison.OrdinalIgnoreCase)) p = StripLeadingSegment(p);
        else if (p.StartsWith("/volume{", StringComparison.OrdinalIgnoreCase)) p = StripLeadingSegment(p);
        else if (p.StartsWith("volume{", StringComparison.OrdinalIgnoreCase)) p = StripLeadingSegment("/" + p);
        else if (p.Length >= 2 && char.IsLetter(p[0]) && p[1] == ':') p = p[2..];
        p = p.TrimEnd('/');
        if (p.Contains("/.", StringComparison.Ordinal)) p = ResolveDots(p);
        return p.Length < 2 ? null : p.ToLowerInvariant();
    }

    private static readonly string[] Prefixes = { @"\\?\", @"\??\", @"//?/" };

    /// <summary>The span of a plain path (no \\?\ prefix games, no Device or Volume root, no dot segments) with its drive letter and trailing separators cut; false sends the caller down the full route.</summary>
    private static bool PlainBody(ReadOnlySpan<char> path, out int at, out int len)
    {
        at = len = 0;
        int start = 0, end = path.Length;
        while (start < end && char.IsWhiteSpace(path[start])) start++;
        while (end > start && char.IsWhiteSpace(path[end - 1])) end--;
        while (start < end && path[start] == '"') start++;
        while (end > start && path[end - 1] == '"') end--;
        var p = path.Slice(start, end - start);
        foreach (var prefix in Prefixes)
            if (p.StartsWith(prefix, StringComparison.Ordinal)) { start += prefix.Length; p = p[prefix.Length..]; break; }
        if (p.Length >= 2 && char.IsLetter(p[0]) && p[1] == ':') { start += 2; p = p[2..]; }
        else if (p.Length > 0 && (p[0] is 'v' or 'V' || (p[0] is '/' or '\\' && p.Length > 1 && p[1] is 'd' or 'D' or 'v' or 'V'))) return false;
        if (p.IndexOf("/.", StringComparison.Ordinal) >= 0 || p.IndexOf("\\.", StringComparison.Ordinal) >= 0) return false;
        var n = p.Length;
        while (n > 0 && path[start + n - 1] is '/' or '\\') n--;
        at = start;
        len = n;
        return true;
    }

    /// <summary>The drive letter a Windows path starts with, lower-case; null when it has none.</summary>
    public static char? DriveLetter(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var p = path.AsSpan().Trim().Trim('"');
        foreach (var prefix in Prefixes)
            if (p.StartsWith(prefix, StringComparison.Ordinal)) { p = p[prefix.Length..]; break; }
        return p.Length >= 2 && char.IsLetter(p[0]) && p[1] == ':' ? char.ToLowerInvariant(p[0]) : null;
    }

    /// <summary>Collapses "." and ".." segments of a forward-slash path so a traversal spelling joins the same file; ".." at the root stays at the root.</summary>
    private static string ResolveDots(string p)
    {
        var keep = new List<string>();
        foreach (var seg in p.Split('/'))
        {
            if (seg.Length == 0 || seg == ".") continue;
            if (seg == "..") { if (keep.Count > 0) keep.RemoveAt(keep.Count - 1); continue; }
            keep.Add(seg);
        }
        return "/" + string.Join('/', keep);
    }

    /// <summary>A volume-relative path (Users\raj\a.txt: no drive, no leading slash) folded like <see cref="PathKey"/>; only for file-system sources, never a bare command name.</summary>
    public static string? VolPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var p = path.Trim().Trim('"');
        var rooted = p.Length > 0 && (p[0] is '/' or '\\' || (p.Length >= 2 && char.IsLetter(p[0]) && p[1] == ':'));
        if (rooted) return PathKey(p);
        if (p.IndexOf("\\.", StringComparison.Ordinal) < 0 && !p.Contains("/.", StringComparison.Ordinal) && !p.StartsWith('.'))   // plain relative spelling: "/" + the path, lower-case, one allocation
        {
            var n = p.Length;
            while (n > 0 && p[n - 1] is '/' or '\\') n--;
            if (n == 0) return null;
            return string.Create(n + 1, (p, n), static (dst, st) => { dst[0] = '/'; st.p.AsSpan(0, st.n).ToLowerInvariant(dst[1..]); dst.Replace('\\', '/'); });
        }
        p = ("/" + p.Replace('\\', '/')).TrimEnd('/');
        if (p.Contains("/.", StringComparison.Ordinal)) p = ResolveDots(p);   // relative: fold only, never strip a Device or Volume prefix a user can create as a real folder
        return p.Length < 2 ? null : p.ToLowerInvariant();
    }

    /// <summary>The executable path at the start of a command line (quoted, or up to the first .ext).</summary>
    public static string? CommandPathKey(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        var c = command.AsSpan().TrimStart();
        if (c.StartsWith("\"")) { var q = c[1..].IndexOf('"'); var end = q >= 0 ? q + 1 : -1; return PathKey(end > 1 ? c[1..end] : c[1..]); }
        foreach (var ext in CommandExts)
        {
            var at = c.IndexOf(ext, StringComparison.OrdinalIgnoreCase);
            if (at > 0) return PathKey(c[..(at + ext.Length)]);
        }
        var sp = c.IndexOf(' ');
        return PathKey(sp > 0 ? c[..sp] : c);
    }

    private static readonly string[] CommandExts = { ".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr", ".dll" };

    private const int TargetScanChars = 4096, TargetMaxDepth = 4;
    private static readonly char[] TargetBadChars = { '$', '%', '`', '*', '?', '<', '>', '|' };
    private static readonly char[] Seps = { '\\', '/' };
    private static readonly string[] TargetMarkers = { "outfile", "outputpath", "downloadfile", "urlcache", "transfer", "curl" };

    private static bool HasTargetMarker(ReadOnlySpan<char> s)
    {
        foreach (var m in TargetMarkers) if (s.IndexOf(m, StringComparison.OrdinalIgnoreCase) >= 0) return true;
        return false;
    }

    /// <summary>The first literal, rooted destination file of a recognised download command (PowerShell -OutFile/-OutputPath/DownloadFile, certutil -urlcache, bitsadmin /transfer, curl -o/--output, also inside a quoted inner command) as a <see cref="PathKey"/>; null for anything else, a variable or environment path, or a relative name. Scans at most the head and tail of a long text.</summary>
    public static string? CommandTarget(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        var c = command.AsSpan();
        if (c.Length <= 2 * TargetScanChars) return HasTargetMarker(c) ? TargetOf(command, 0) : null;
        var head = c[..TargetScanChars];
        var tail = c[^TargetScanChars..];
        return HasTargetMarker(head) || HasTargetMarker(tail) ? TargetOf(string.Concat(head, " ; ", tail), 0) : null;
    }

    private static string? TargetOf(string text, int depth)
    {
        var t = TargetTokens(text);   // a null entry is a statement boundary (; | & or a line end)
        bool curl = false, cert = false, bits = false;
        for (var i = 0; i < t.Count; i++)
        {
            var w = t[i];
            if (w is null) { curl = cert = bits = false; continue; }
            curl |= IsTool(w, "curl"); cert |= IsTool(w, "certutil"); bits |= IsTool(w, "bitsadmin");
            string? cand = null;
            if (w.Equals("-outfile", StringComparison.OrdinalIgnoreCase) || w.Equals("-outputpath", StringComparison.OrdinalIgnoreCase) || (curl && (w == "-o" || w == "--output")))
                cand = i + 1 < t.Count ? t[i + 1] : null;
            else if (w.StartsWith("-outfile:", StringComparison.OrdinalIgnoreCase) || w.StartsWith("-outputpath:", StringComparison.OrdinalIgnoreCase))
            {
                var rest = w[(w.IndexOf(':') + 1)..];
                cand = rest.Length > 0 ? rest : i + 1 < t.Count ? t[i + 1] : null;
            }
            else if (w.EndsWith("downloadfile", StringComparison.OrdinalIgnoreCase))
                cand = i + 2 < t.Count && t[i + 1] is { } u && u.Contains("://") ? t[i + 2] : null;
            else if ((cert && (w.Equals("-urlcache", StringComparison.OrdinalIgnoreCase) || w.Equals("/urlcache", StringComparison.OrdinalIgnoreCase)))
                     || (bits && w.Equals("/transfer", StringComparison.OrdinalIgnoreCase)))
                cand = AfterUrl(t, i);
            if (cand is not null && ValidTarget(cand) is { } key) return key;
        }
        if (depth < TargetMaxDepth)
            foreach (var w in t)
                if (w is not null && w.Length < text.Length && w.AsSpan().IndexOfAny(" \t") >= 0 && HasTargetMarker(w) && TargetOf(w, depth + 1) is { } inner) return inner;
        return null;
    }

    /// <summary>A rooted, literal path of sane length; the same rooted test as <see cref="VolPath"/>.</summary>
    private static string? ValidTarget(string d)
    {
        if (d.Length is 0 or > 1024 || d.IndexOfAny(TargetBadChars) >= 0 || d.IndexOfAny(Seps) < 0) return null;
        var rooted = d[0] is '/' or '\\' || (d.Length >= 2 && char.IsLetter(d[0]) && d[1] == ':');
        return rooted ? PathKey(d) : null;
    }

    private static bool IsTool(string w, string tool)
    {
        var s = w.AsSpan();
        var cut = s.LastIndexOfAny(Seps);
        if (cut >= 0) s = s[(cut + 1)..];
        return s.Equals(tool, StringComparison.OrdinalIgnoreCase) || (s.Length == tool.Length + 4 && s.StartsWith(tool, StringComparison.OrdinalIgnoreCase) && s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The token after the first URL that follows index <paramref name="from"/> in the same statement.</summary>
    private static string? AfterUrl(List<string?> t, int from)
    {
        for (var i = from + 1; i < t.Count && t[i] is not null; i++)
            if (t[i]!.Contains("://")) return i + 1 < t.Count && t[i + 1] is { } d && d[0] != '-' ? d : null;
        return null;
    }

    /// <summary>Splits on whitespace, commas and parentheses; ; | &amp; and line ends become null boundaries; a quote at a token start keeps its text whole.</summary>
    private static List<string?> TargetTokens(string s)
    {
        var r = new List<string?>();
        var i = 0;
        while (i < s.Length)
        {
            var c = s[i];
            if (c is ';' or '|' or '&' or '\n' or '\r') { if (r.Count > 0 && r[^1] is not null) r.Add(null); i++; continue; }
            if (char.IsWhiteSpace(c) || c is ',' or '(' or ')') { i++; continue; }
            int start, end;
            if (c is '"' or '\'')
            {
                start = ++i;
                end = s.IndexOf(c, i);
                if (end < 0) end = s.Length;
                i = end + 1;
            }
            else
            {
                start = i;
                while (i < s.Length && !char.IsWhiteSpace(s[i]) && s[i] is not (',' or '(' or ')' or ';' or '|' or '&')) i++;
                end = i;
            }
            if (end > start) r.Add(s[start..end]);
        }
        return r;
    }

    /// <summary>Volume serial as 8 upper-case hex digits: LNK writes X8, USB history writes XXXX-XXXX. A "; "-joined list keeps every valid serial, sorted and ";"-joined, so <see cref="VolParts"/> can match on any one.</summary>
    public static string? VolSerial(string? serial)
    {
        if (string.IsNullOrWhiteSpace(serial)) return null;
        if (serial.IndexOf(';') < 0) return OneSerial(serial);   // the common single serial: no set, no split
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

    private static string? OneSerial(string raw)
    {
        Span<char> buf = stackalloc char[16];
        var n = 0;
        foreach (var ch in raw)
        {
            if (ch == '-' || char.IsWhiteSpace(ch)) continue;
            if (!Uri.IsHexDigit(ch) || n == 16) return null;
            buf[n++] = char.ToUpperInvariant(ch);
        }
        if (n == 0) return null;
        if (n >= 8) return new string(buf[..n]);
        Span<char> pad = stackalloc char[8];
        pad.Fill('0');
        buf[..n].CopyTo(pad[(8 - n)..]);
        return new string(pad);
    }

    public const int MaxVolParts = 16;

    /// <summary>The single serials inside a <see cref="VolSerial"/> key, at most <see cref="MaxVolParts"/> (the smallest).</summary>
    public static string[] VolParts(string key) { var p = key.Split(';'); return p.Length > MaxVolParts ? p[..MaxVolParts] : p; }

    /// <summary>A real account SID, upper-cased; null for empty, "-" and the null SID S-1-0-0.</summary>
    public static string? Sid(string? sid) => Sid(sid, "");

    /// <summary>As <see cref="Sid(string?)"/> with <paramref name="prefix"/> in front, built in one allocation.</summary>
    public static string? Sid(string? sid, string prefix)
    {
        if (string.IsNullOrWhiteSpace(sid)) return null;
        var t = sid.AsSpan().Trim();
        if (!t.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase) || t.Equals("S-1-0-0", StringComparison.OrdinalIgnoreCase)) return null;
        char[]? heap = prefix.Length + t.Length > 256 ? new char[prefix.Length + t.Length] : null;
        Span<char> buf = heap ?? stackalloc char[256];
        prefix.CopyTo(buf);
        t.ToUpperInvariant(buf[prefix.Length..]);
        return new string(buf[..(prefix.Length + t.Length)]);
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
        var leaf = LeafOf(value);
        if (leaf.Length == 0) return null;
        Span<char> buf = leaf.Length <= 256 ? stackalloc char[leaf.Length] : new char[leaf.Length];
        leaf.ToLowerInvariant(buf);
        return new string(buf);
    }

    /// <summary>The trimmed text after the last / or \ of a path or command (untouched case).</summary>
    internal static ReadOnlySpan<char> LeafOf(string value)
    {
        var v = value.AsSpan().Trim().Trim('"');
        var cut = v.LastIndexOfAny('/', '\\');
        return cut >= 0 ? v[(cut + 1)..] : v;
    }

    /// <summary>Smallest file that can be matched by name and size; below this too many unrelated files collide.</summary>
    public const long MinCopySize = 1024;

    private static readonly string[] ProgramExtensions = { ".exe", ".dll", ".sys", ".msi", ".msp", ".drv", ".ocx", ".cpl", ".scr", ".lnk", ".tmp", ".ini", ".inf", ".cat", ".mui" };

    /// <summary>lower(file name)|size for a user file of at least <see cref="MinCopySize"/> bytes; null for a directory, a small file, or a program or system file.</summary>
    public static string? NameSize(string? path, string? size)
    {
        if (string.IsNullOrWhiteSpace(path) || !long.TryParse(size, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n) || n < MinCopySize) return null;
        var leaf = LeafOf(path);
        if (leaf.Length == 0) return null;
        char[]? heap = leaf.Length > 256 ? new char[leaf.Length] : null;
        Span<char> buf = heap ?? stackalloc char[256];
        leaf.ToLowerInvariant(buf);
        ReadOnlySpan<char> name = buf[..leaf.Length];
        foreach (var ext in ProgramExtensions) if (name.EndsWith(ext, StringComparison.Ordinal)) return null;
        Span<char> digits = stackalloc char[20];
        (n & 0xFFFFFFFF).TryFormat(digits, out var w, default, System.Globalization.CultureInfo.InvariantCulture);
        return string.Concat(name, "|", digits[..w]);   // an LNK header keeps the size in 32 bits, so both sides are cut to match
    }

    private static readonly string[] BitnessSuffixes = { "x64", "x86", "64", "32" };

    /// <summary>Lower-case program name without its folder or .exe, for joining an execution row to a tool's own record by name.</summary>
    public static string? ToolName(string? value)
    {
        var n = FileName(value);
        if (n is not null && n.EndsWith(".exe", StringComparison.Ordinal)) n = n[..^4];
        if (n is not null)
            foreach (var suffix in BitnessSuffixes)   // ccleaner64 and sdelete64 name the same tool as ccleaner and sdelete
                if (n.EndsWith(suffix, StringComparison.Ordinal))
                {
                    var rest = n[..^suffix.Length];
                    if (rest.Length > 0 && rest[^1] is '-' or '_' or ' ') rest = rest[..^1];
                    if (rest.Length >= 3) { n = rest; break; }
                }
        return string.IsNullOrEmpty(n) ? null : n;
    }

    /// <summary>Account name without its DOMAIN\ prefix, lower-case; null for "-" and empty.</summary>
    public static string? AccountName(string? name) => AccountName(name, "");

    /// <summary>As <see cref="AccountName(string?)"/> with <paramref name="prefix"/> in front, built in one allocation.</summary>
    public static string? AccountName(string? name, string prefix)
    {
        if (string.IsNullOrWhiteSpace(name)) return null;
        var n = name.AsSpan().Trim();
        if (n is "-") return null;
        var cut = n.LastIndexOf('\\');
        if (cut >= 0) n = n[(cut + 1)..];
        if (n.Length == 0) return null;
        Span<char> buf = prefix.Length + n.Length <= 256 ? stackalloc char[prefix.Length + n.Length] : new char[prefix.Length + n.Length];
        prefix.CopyTo(buf);
        n.ToLowerInvariant(buf[prefix.Length..]);
        return new string(buf);
    }

    /// <summary>The profile name in a path under Users/ or home/ (C:\Users\raj\..., /home/raj/...).</summary>
    public static string? ProfileOf(string? path) => ProfileOf(path, "");

    /// <summary>As <see cref="ProfileOf(string?)"/> with <paramref name="prefix"/> in front, built in one allocation.</summary>
    public static string? ProfileOf(string? path, string prefix)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        if (PlainBody(path, out var at, out var len))
        {
            var k = path.AsSpan(at, len);
            if (k.Length < 2) return null;
            foreach (var root in ProfileRoots)
            {
                if (k.Length < root.Length || !SepEqualsIgnoreCase(k[..root.Length], root)) continue;
                var rest = k[root.Length..];
                var cut = rest.IndexOfAny('/', '\\');
                if (cut > 0) rest = rest[..cut];
                return string.Create(prefix.Length + rest.Length, (prefix, path, at: at + root.Length, rest.Length), static (dst, st) =>
                {
                    st.prefix.AsSpan().CopyTo(dst);
                    var tail = dst[st.prefix.Length..];
                    st.path.AsSpan(st.at, st.Length).ToLowerInvariant(tail);
                    tail.Replace('\\', '/');
                });
            }
            return null;
        }
        var key = PathKey(path);
        if (key is null) return null;
        foreach (var root in ProfileRoots)
        {
            if (!key.StartsWith(root, StringComparison.Ordinal)) continue;
            var rest = key[root.Length..];
            var cut = rest.IndexOf('/');
            return prefix + (cut > 0 ? rest[..cut] : rest);
        }
        return null;
    }

    private static readonly string[] ProfileRoots = { "/users/", "/home/" };

    /// <summary>The profile of a volume-relative path (Users\raj\a.txt), with <paramref name="prefix"/> in front; the same answer as ProfileOf(VolPath(path)) without building the folded path.</summary>
    public static string? VolProfile(string? path, string prefix)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var p = path.AsSpan().Trim().Trim('"');
        var rooted = p.Length > 0 && (p[0] is '/' or '\\' || (p.Length >= 2 && char.IsLetter(p[0]) && p[1] == ':'));
        if (rooted) return ProfileOf(PathKey(path), prefix);   // the folded key is folded once more, as ProfileOf(VolPath(path)) does
        if (p.IndexOf("\\.", StringComparison.Ordinal) >= 0 || p.IndexOf("/.", StringComparison.Ordinal) >= 0 || p.StartsWith("."))
            return ProfileOf(VolPath(path), prefix);
        var n = p.Length;
        while (n > 0 && p[n - 1] is '/' or '\\') n--;
        if (n == 0) return null;
        var q = p[..n];   // the folded key is "/" + q, so a root "/users/" is q starting with "users" and a separator
        if (q[0] is 'v' or 'V' or 'd' or 'D' || char.IsWhiteSpace(q[^1]) || q[^1] == '"') return ProfileOf(VolPath(path), prefix);   // folding the key again would strip a Device or Volume root, or trim its ends
        foreach (var root in ProfileRoots)
        {
            var tail = root.AsSpan(1);
            if (q.Length < tail.Length || !SepEqualsIgnoreCase(q[..tail.Length], root[1..])) continue;
            var rest = q[tail.Length..];
            var cut = rest.IndexOfAny('/', '\\');
            if (cut > 0) rest = rest[..cut];
            char[]? heap = prefix.Length + rest.Length > 256 ? new char[prefix.Length + rest.Length] : null;
            Span<char> buf = heap ?? stackalloc char[256];
            prefix.CopyTo(buf);
            rest.ToLowerInvariant(buf[prefix.Length..]);
            buf.Slice(prefix.Length, rest.Length).Replace('\\', '/');
            return new string(buf[..(prefix.Length + rest.Length)]);
        }
        return null;
    }

    /// <summary>True when the text equals the lower-case root with either separator in place of /, letters compared as ASCII only.</summary>
    private static bool SepEqualsIgnoreCase(ReadOnlySpan<char> text, string root)
    {
        for (var i = 0; i < root.Length; i++)
        {
            var c = text[i];
            if (root[i] == '/') { if (c is not ('/' or '\\')) return false; }
            else if (c > 127 || char.ToLowerInvariant(c) != root[i]) return false;
        }
        return true;
    }

    private static string StripLeadingSegment(string p)
    {
        // "/device/harddiskvolume3/windows/x" -> "/windows/x" (drop two segments for \Device\HarddiskVolumeN).
        var parts = p.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var skip = parts.Length > 1 && parts[0].Equals("device", StringComparison.OrdinalIgnoreCase) ? 2 : 1;
        return "/" + string.Join('/', parts.Skip(skip));
    }
}
