using System.Text;

namespace ForenSight.Modules.Common;

/// <summary>
/// Normalisers for the identifiers two records must BOTH name before the correlation engine will
/// link them (docs/decisions/correlation-engine.md §3.2). Every method is pure, returns null for a
/// value that cannot identify anything, and never touches the filesystem.
/// </summary>
internal static class JoinKeys
{
    /// <summary>A path folded for equality: no \\?\ prefix, no \Device\HarddiskVolumeN, no \VOLUME{..},
    /// no drive letter, forward slashes, lower case. Dropping the drive is safe on the system volume
    /// only, so a removable-volume join must ALSO match <see cref="VolSerial"/>.</summary>
    public static string? PathKey(string? path) => path is null ? null : PathKey(path.AsSpan());

    public static string? PathKey(ReadOnlySpan<char> path) => PathKeyCore(path);

    /// <summary>A file's SHA-256 as a join key: 64 hex digits, lower case; null for anything else and for the all-zero digest, which names no content.</summary>
    public static string? Sha256(string? digest)
    {
        var t = digest?.Trim();
        return t is { Length: 64 } && t.All(char.IsAsciiHexDigit) && !t.All(c => c == '0') ? t.ToLowerInvariant() : null;
    }

    /// <summary>The other party of a message or call (docs/manual/12-data-formats.md <c>counterpart</c>): an e-mail folded
    /// to lower case, or the last ten digits of a phone number, so "+91 98765 44102" and "09876544102" are one
    /// person. Null for a short code ("VK-HDFCBK") or anything with fewer than six digits — not an identity — and
    /// for a group: several addresses ("+911…; +912…", "a@x, b@y") or an iMessage group-chat id ("chat123…"),
    /// whose digits would otherwise key on one arbitrary member.</summary>
    public static string? Counterpart(string? address)
    {
        if (string.IsNullOrWhiteSpace(address))
            return null;
        var trimmed = address.Trim();
        if (trimmed.IndexOfAny(GroupSeparators) >= 0 || IsGroupChatId(trimmed))
            return null;
        if (address.Contains('@'))
            return address.Trim().ToLowerInvariant();
        var digits = new string(address.Where(char.IsAsciiDigit).ToArray());
        if (digits.Length < 6)
            return null;
        return digits.Length > 10 ? digits[^10..] : digits;
    }

    private static readonly char[] GroupSeparators = { ';', ',' };

    /// <summary>"chat" + digits and no '@' — so chatterjee.r@gmail.com is still a person.</summary>
    private static bool IsGroupChatId(string s) =>
        s.Length > 4 && s.StartsWith("chat", StringComparison.OrdinalIgnoreCase) && s.AsSpan(4).IndexOfAnyExcept("0123456789") < 0;

    /// <summary>A macOS-only fold of a PathKey: /private/var, /private/tmp and /private/etc are /var, /tmp and /etc; Linux and Windows keep /private as an ordinary folder.</summary>
    public static string? MacAlias(string? k) => k is not null && k.StartsWith("/private/", StringComparison.Ordinal) && IsPrivateAlias(k) ? k[8..] : k;

    private static bool IsPrivateAlias(string k) => k.AsSpan(9).StartsWith("var/") || k.AsSpan(9).StartsWith("tmp/") || k.AsSpan(9).StartsWith("etc/") || k is "/private/var" or "/private/tmp" or "/private/etc";

    private static string? PathKeyCore(ReadOnlySpan<char> path)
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
        if (c.Length > 1 && c[0] is '-' or '@' or '+' or '!' && c[1] == '/') c = c[1..];   // systemd ExecStart= prefixes
        if (c.StartsWith("\"")) { var q = c[1..].IndexOf('"'); var end = q >= 0 ? q + 1 : -1; return PathKey(end > 1 ? c[1..end] : c[1..]); }
        foreach (var ext in CommandExts)
        {
            var at = c.IndexOf(ext, StringComparison.OrdinalIgnoreCase);
            if (at > 0) return PathKey(c[..(at + ext.Length)]);
        }
        var sp = c.IndexOf(' ');
        return PathKey(sp > 0 ? c[..sp] : c);
    }

    /// <summary>The path of a file:// URL (an XBEL href), percent-decoded and folded like <see cref="PathKey"/>; null for any other scheme.</summary>
    public static string? FileUrlPath(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return null;
        var u = url.AsSpan().Trim();
        if (!u.StartsWith("file://", StringComparison.OrdinalIgnoreCase)) return null;
        u = u[7..];
        var slash = u.IndexOf('/');
        if (slash < 0) return null;
        return PathKey(Uri.UnescapeDataString(u[slash..].ToString()));   // file://host/path: the host is dropped
    }

    private static readonly HashSet<string> ShellWrappers = new(StringComparer.Ordinal)
    {
        "sudo", "doas", "nohup", "env", "exec", "time", "nice", "setsid", "bash", "sh", "dash", "zsh", "ksh", "fish", "python", "python3", "perl", "ruby", "node",
        "chmod", "chown", "source", ".", "xargs", "xattr", "open",
    };

    /// <summary>The first absolute path a shell command line names: its program, or (after a wrapper such as sudo, bash or chmod) the first absolute argument. A bare command, a relative or ~ path, and an environment-built path give null.</summary>
    public static string? ShellPath(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        var rest = command.AsSpan().Trim();
        var wrapped = false;
        for (var n = 0; n < 8 && !rest.IsEmpty; n++)
        {
            var cut = rest.IndexOfAny(' ', '\t');
            var tok = (cut < 0 ? rest : rest[..cut]).Trim('"').Trim('\'');
            rest = cut < 0 ? default : rest[(cut + 1)..].TrimStart();
            if (tok.IsEmpty) continue;
            if (tok[0] == '/') return tok.IndexOfAny("$`*?") >= 0 ? null : PathKey(tok);
            if (!wrapped && tok.Contains('=') && tok[0] != '-') continue;   // VAR=value prefix
            if (!wrapped && !ShellWrappers.Contains(tok.ToString())) return null;   // an ordinary bare command names no path
            wrapped = true;   // after a wrapper the first absolute argument is the target
        }
        return null;
    }

    /// <summary>The whitespace fields of a crontab schedule line and how many of them are the schedule (1 for an @-keyword, else 5); null for an empty line or an environment line.</summary>
    private static string[]? CronParts(string? entry, out int schedule)
    {
        schedule = 0;
        if (string.IsNullOrWhiteSpace(entry)) return null;
        var parts = entry.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
        schedule = parts[0].StartsWith('@') ? 1 : 5;
        return schedule == 5 && !(char.IsDigit(parts[0][0]) || parts[0][0] is '*' or '-' or '/' or ',') ? null : parts;
    }

    /// <summary>The command of a crontab entry: the five schedule fields (or one @-keyword) and, in a system crontab, the user field are dropped, then <see cref="ShellPath"/> names its program. Environment lines give null.</summary>
    public static string? CronCommand(string? entry, bool hasUserField)
    {
        if (CronParts(entry, out var at) is not { } parts) return null;
        var skip = at + (hasUserField ? 1 : 0);
        return parts.Length <= skip ? null : ShellPath(string.Join(' ', parts.Skip(skip)));
    }

    /// <summary>The run-as user of a system crontab entry (the field after the schedule); null when the entry has no user field.</summary>
    public static string? CronUser(string? entry, bool hasUserField) =>
        hasUserField && CronParts(entry, out var at) is { } parts && parts.Length > at + 1 ? AccountName(parts[at]) : null;

    private static readonly System.Text.RegularExpressions.Regex SudoUser = new(@"\bUSER=(\S+)", System.Text.RegularExpressions.RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    /// <summary>The account a sudo row ran as: the merged row's target, else USER= in its own line.</summary>
    public static string? SudoTarget(string? elevatedTo, string? rawLine)
    {
        if (AccountName(elevatedTo) is { } t) return t;
        try { return rawLine is not null && SudoUser.Match(rawLine) is { Success: true } m ? AccountName(m.Groups[1].Value.TrimEnd(';')) : null; }
        catch (System.Text.RegularExpressions.RegexMatchTimeoutException) { return null; }
    }

    /// <summary>The last segment of a reverse-DNS bundle id (com.acme.ForensicTool -> forensictool), the name a user sees on the .app; null for anything not shaped com.vendor.name.</summary>
    public static string? BundleStem(string? bundleId)
    {
        if (string.IsNullOrWhiteSpace(bundleId)) return null;
        var parts = bundleId.Trim().Split('.');
        return parts.Length >= 3 && parts[^1].Length > 0 ? parts[^1].ToLowerInvariant() : null;
    }

    private static readonly string[] AppExts = { ".app", ".dmg", ".pkg", ".zip", ".exe", ".msi" };

    /// <summary>Lower-case name of an application, file or folder without its folder or package extension, so Foo.dmg, Foo.app and Foo name one thing.</summary>
    public static string? AppStem(string? value)
    {
        var n = FileName(value);
        if (n is null) return null;
        foreach (var e in AppExts) if (n.EndsWith(e, StringComparison.Ordinal) && n.Length > e.Length) { n = n[..^e.Length]; break; }
        return n;
    }

    /// <summary><see cref="AppStem"/> without a trailing version, so "VeraCrypt 1.26.30" and VeraCrypt.app name one thing.</summary>
    public static string? AppName(string? value) =>
        AppStem(value) is { } n ? System.Text.RegularExpressions.Regex.Replace(n, @"(?<=.)[ _-]+v?\d+[.\d].*$", "", System.Text.RegularExpressions.RegexOptions.CultureInvariant) : null;

    /// <summary><see cref="BundleStem"/>, or the part before it when the last part is a generic word (com.visicom.ManyCam.application gives manycam).</summary>
    public static string? BundleApp(string? bundleId) =>
        BundleStem(bundleId) is not { } last ? null
        : last is "application" or "app" or "desktop" or "mac" or "macos" or "client" ? BundleStem(bundleId![..bundleId!.LastIndexOf('.')]) : last;

    /// <summary>For an xattr command that deletes the com.apple.quarantine flag: the <see cref="AppStem"/> of the item it names; null for every other command.</summary>
    public static string? QuarantineTarget(string? command)
    {
        if (string.IsNullOrWhiteSpace(command) || !command.Contains("com.apple.quarantine", StringComparison.Ordinal)) return null;
        var tokens = command.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
        var at = Array.FindIndex(tokens, t => t == "xattr" || t.EndsWith("/xattr", StringComparison.Ordinal));
        if (at < 0 || at > 1) return null;
        var delete = false;
        string? target = null;
        for (var i = at + 1; i < tokens.Length; i++)
        {
            var t = tokens[i].Trim('"').Trim('\'');
            if (t.StartsWith('-')) { delete |= !t.StartsWith("--") && (t.Contains('d') || t.Contains('c')); continue; }
            if (t != "com.apple.quarantine") target = t;
        }
        return delete && target is not null ? AppStem(target.TrimEnd('/')) : null;
    }

    /// <summary>The PathKey of the folder a path sits in; null for a root-level item.</summary>
    public static string? ParentDir(string? path)
    {
        var k = PathKey(path);
        var cut = k?.LastIndexOf('/') ?? -1;
        return cut > 0 ? k![..cut] : null;
    }

    /// <summary>An SSH key fingerprint as OpenSSH prints it (SHA256: and 43 base64 characters, no padding); the legacy MD5 form and anything else give null.</summary>
    public static string? Fingerprint(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var t = raw.Trim();
        if (t.Length != 50 || !t.StartsWith("SHA256:", StringComparison.OrdinalIgnoreCase)) return null;
        for (var i = 7; i < t.Length; i++) if (!(char.IsAsciiLetterOrDigit(t[i]) || t[i] is '+' or '/')) return null;
        return "SHA256:" + t[7..];
    }

    private static readonly string[] CommandExts = { ".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr", ".dll" };

    private const int TargetScanChars = 4096, TargetMaxDepth = 4;
    private static readonly char[] TargetBadChars = { '$', '%', '`', '*', '?', '<', '>', '|' };
    private static readonly char[] Seps = { '\\', '/' };
    private static readonly string[] TargetMarkers = { "outfile", "outputpath", "downloadfile", "urlcache", "transfer", "curl", "wget" };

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
        bool curl = false, cert = false, bits = false, wget = false;
        for (var i = 0; i < t.Count; i++)
        {
            var w = t[i];
            if (w is null) { curl = cert = bits = wget = false; continue; }
            curl |= IsTool(w, "curl"); cert |= IsTool(w, "certutil"); bits |= IsTool(w, "bitsadmin"); wget |= IsTool(w, "wget");
            string? cand = null;
            if (w.Equals("-outfile", StringComparison.OrdinalIgnoreCase) || w.Equals("-outputpath", StringComparison.OrdinalIgnoreCase) || (curl && (w == "-o" || w == "--output")))
                cand = i + 1 < t.Count ? t[i + 1] : null;
            else if (wget && (w is "-O" or "--output-document" || (w.Length > 2 && w[0] == '-' && w[1] != '-' && w[^1] == 'O')))
                cand = i + 1 < t.Count ? t[i + 1] : null;   // wget -O P, wget -qO P
            else if (wget && w.StartsWith("--output-document=", StringComparison.Ordinal)) cand = w[18..];
            else if (wget && w.StartsWith("-O", StringComparison.Ordinal) && w.Length > 2) cand = w[2..];
            else if ((curl || wget) && w[0] == '>' && !w.StartsWith(">&", StringComparison.Ordinal))   // curl URL > P, wget -qO- URL >P
            {
                var r = w.TrimStart('>');
                cand = r.Length > 0 ? r : i + 1 < t.Count ? t[i + 1] : null;
            }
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
