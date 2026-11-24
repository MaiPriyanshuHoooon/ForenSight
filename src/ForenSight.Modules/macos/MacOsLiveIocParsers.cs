using System.Globalization;

namespace ForenSight.Modules.MacOS;

/// <summary>One parsed process row from `ps -axo pid=,ppid=,user=,command=`.</summary>
internal readonly record struct PsProcessRow(int Pid, int? Ppid, string? User, string? CommandLine);

/// <summary>One parsed connection row from `lsof -i -n -P` or the `netstat -anv` fallback.</summary>
internal readonly record struct SocketRow(string Proto, string LocalAddress, string? RemoteAddress, string? State, int? Pid, string? OwnerCommand);

/// <summary>One parsed row from `arp -an`.</summary>
internal readonly record struct ArpRow(string Ip, string? Mac, string Interface);

/// <summary>
/// PURE parsers for macOS live-response command output (docs/decisions/live-ioc.md §6 Q6:
/// native-first, arg-array `lsof`/`netstat`/`ps`/`arp` CLI as the locked v1 mechanism — this is
/// the dev host, so these are validated against REAL captured output, not fabricated fixtures).
/// Every parser tolerates truncated/garbage/header lines by yielding nothing for that line, never
/// throwing — the orchestrating collector in <see cref="MacOsLiveIocCollector"/> stays free of
/// string-wrangling so it can focus on spawns/footprint/fact-shape.
/// </summary>
internal static class MacOsLiveIocParsers
{
    /// <summary>`ps -axo pid=,ppid=,user=,command=` — pid/ppid/user are the first 3 whitespace
    /// tokens (no embedded spaces in practice); everything after is the full command line
    /// (argv0 + args), which legitimately contains spaces so it is never itself tokenized.</summary>
    public static PsProcessRow? ParsePsProcessLine(string line)
    {
        var trimmed = line.TrimStart();
        if (trimmed.Length == 0)
            return null;

        var firstSpace = trimmed.IndexOf(' ');
        if (firstSpace < 0 || !int.TryParse(trimmed[..firstSpace], out var pid))
            return null;
        var rest = trimmed[firstSpace..].TrimStart();

        var secondSpace = rest.IndexOf(' ');
        if (secondSpace < 0)
            return new PsProcessRow(pid, null, null, null);
        int? ppid = int.TryParse(rest[..secondSpace], out var p) ? p : null;
        rest = rest[secondSpace..].TrimStart();

        var thirdSpace = rest.IndexOf(' ');
        if (thirdSpace < 0)
            return new PsProcessRow(pid, ppid, rest.Length > 0 ? rest : null, null);
        var user = rest[..thirdSpace];
        var cmdline = rest[thirdSpace..].TrimStart();

        return new PsProcessRow(pid, ppid, user, cmdline.Length > 0 ? cmdline : null);
    }

    /// <summary>`ps -axo pid=,lstart=` — pid then a 5-token local-time timestamp
    /// ("Sat Jun 13 07:05:25 2026", single-digit days space-padded by libc — collapses under
    /// RemoveEmptyEntries). Returns UTC, or null if the line can't be parsed.</summary>
    public static (int Pid, DateTimeOffset? StartUtc)? ParsePsLstartLine(string line)
    {
        var tokens = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length < 6 || !int.TryParse(tokens[0], out var pid))
            return null;

        var stamp = string.Join(' ', tokens[1..6]);
        if (DateTime.TryParseExact(stamp, "ddd MMM d HH:mm:ss yyyy", CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeLocal, out var local))
            return (pid, new DateTimeOffset(local.ToUniversalTime(), TimeSpan.Zero));

        return (pid, null);
    }

    /// <summary>
    /// `lsof -i -n -P` data row (header row is filtered by the caller): the NODE column (proto)
    /// is always exactly "TCP" or "UDP", located by VALUE rather than a fixed column index so
    /// variable-width hex DEVICE values never shift the parse. NAME (the address pair) is the
    /// token right after it; an optional trailing "(STATE)" token follows for TCP.
    /// Real captured shape: "rapportd 637 priyanshu 18u IPv6 0x80da...5738 0t0 TCP [fe80::..]:55514->[fe80::..]:49385 (ESTABLISHED)"
    /// </summary>
    public static SocketRow? ParseLsofLine(string line)
    {
        var tokens = line.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length < 9)
            return null;
        if (!int.TryParse(tokens[1], out var pid))
            return null; // header row ("COMMAND PID USER ...") or malformed — skip, never throw

        var protoIdx = Array.FindLastIndex(tokens, t => t is "TCP" or "UDP");
        if (protoIdx < 0 || protoIdx + 1 >= tokens.Length)
            return null;

        var proto = tokens[protoIdx];
        var name = tokens[protoIdx + 1];
        string? state = protoIdx + 2 < tokens.Length && tokens[protoIdx + 2].StartsWith('(') && tokens[protoIdx + 2].EndsWith(')')
            ? tokens[protoIdx + 2].Trim('(', ')')
            : null;

        var arrow = name.IndexOf("->", StringComparison.Ordinal);
        var local = arrow >= 0 ? name[..arrow] : name;
        var remote = arrow >= 0 ? name[(arrow + 2)..] : null;

        return new SocketRow(proto, local, remote, state, pid, tokens[0]);
    }

    /// <summary>
    /// `netstat -anv -p tcp`/`-p udp` disclosed fallback when `lsof` itself is unavailable
    /// (Q6). Real captured shape: "tcp4 0 0 172.20.10.3.55976 151.101.105.91.443 ESTABLISHED
    /// 4144 2618 131072 131352 Brave Browser He:894 00102 ..." — proto, recvq, sendq, local,
    /// foreign, [state — TCP only], rxbytes, txbytes, rhiwat, shiwat, then process:pid (which may
    /// itself span MULTIPLE space-separated words, e.g. "Brave Browser He:894" — netstat doesn't
    /// quote/delimit a truncated process name). The pid is found by the LAST "name:digits" token
    /// on the line (robust cut on the LAST ':'), then the command name is reconstructed by
    /// walking BACKWARD from it consuming purely-alphabetic tokens — the numeric/hex columns that
    /// always precede it (shiwat etc.) stop the walk, so a multi-word name is recovered without
    /// over-consuming into the fixed-width numeric fields.
    /// </summary>
    public static SocketRow? ParseNetstatAnvLine(string line)
    {
        var tokens = line.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length < 6 || tokens[0] is not ("tcp4" or "tcp6" or "udp4" or "udp6"))
            return null;

        var proto = tokens[0].StartsWith("tcp", StringComparison.Ordinal) ? "TCP" : "UDP";
        var local = tokens[3];
        var remote = tokens[4];
        var state = proto == "TCP" && tokens.Length > 5 ? tokens[5] : null;

        var pidIdx = Array.FindLastIndex(tokens, t => t.Contains(':') && int.TryParse(t[(t.LastIndexOf(':') + 1)..], out _));
        int? pid = null;
        string? command = null;
        if (pidIdx >= 0)
        {
            var colon = tokens[pidIdx].LastIndexOf(':');
            pid = int.Parse(tokens[pidIdx][(colon + 1)..]);

            var nameParts = new List<string> { tokens[pidIdx][..colon] };
            var i = pidIdx - 1;
            while (i >= 0 && tokens[i].Length > 0 && tokens[i].All(char.IsLetter))
            {
                nameParts.Insert(0, tokens[i]);
                i--;
            }
            command = string.Join(' ', nameParts);
        }

        return new SocketRow(proto, local, remote, state, pid, command);
    }

    /// <summary>
    /// `arp -an` — "? (172.20.10.1) at a6:f6:e8:96:5:64 on en0 ifscope [ethernet]" or
    /// "? (169.254.169.254) at (incomplete) on en0 [ethernet]" for an unresolved entry (no MAC).
    /// </summary>
    public static ArpRow? ParseArpLine(string line)
    {
        var openParen = line.IndexOf('(');
        var closeParen = line.IndexOf(')', openParen + 1);
        if (openParen < 0 || closeParen < 0)
            return null;
        var ip = line[(openParen + 1)..closeParen];

        var atIdx = line.IndexOf(" at ", closeParen, StringComparison.Ordinal);
        if (atIdx < 0)
            return null;
        var afterAt = line[(atIdx + 4)..].TrimStart();
        var macEnd = afterAt.IndexOf(' ');
        var macToken = macEnd >= 0 ? afterAt[..macEnd] : afterAt;

        var onIdx = line.IndexOf(" on ", StringComparison.Ordinal);
        var iface = "unknown";
        if (onIdx >= 0)
        {
            var afterOn = line[(onIdx + 4)..].TrimStart();
            var ifaceEnd = afterOn.IndexOf(' ');
            iface = ifaceEnd >= 0 ? afterOn[..ifaceEnd] : afterOn;
        }

        return new ArpRow(ip, macToken == "(incomplete)" ? null : NormalizeMac(macToken), iface);
    }

    /// <summary>BSD `arp` prints each octet WITHOUT a leading zero (e.g. "a6:f6:e8:96:5:64" —
    /// note the single-digit "5" octet). Zero-pads every colon-delimited octet to 2 hex digits so
    /// downstream OUI-prefix lookups compare like-for-like against a standard IEEE table.</summary>
    public static string NormalizeMac(string raw)
    {
        var octets = raw.Split(':');
        return string.Join(':', octets.Select(o => o.Length == 1 ? "0" + o : o));
    }

    public static string? ParseFirewallGlobalState(string output)
    {
        if (output.Contains("State = 1", StringComparison.Ordinal)) return "enabled";
        if (output.Contains("State = 0", StringComparison.Ordinal)) return "disabled";
        return null;
    }

    public static string? ParseFirewallStealthMode(string output)
    {
        var line = output.Split('\n').FirstOrDefault(l => l.Contains("stealth mode", StringComparison.OrdinalIgnoreCase));
        if (line is null)
            return null;
        var trimmed = line.TrimEnd().TrimEnd('.');
        if (trimmed.EndsWith("on", StringComparison.OrdinalIgnoreCase)) return "on";
        if (trimmed.EndsWith("off", StringComparison.OrdinalIgnoreCase)) return "off";
        return null;
    }

    public static string? ParseFirewallBlockAll(string output)
    {
        var line = output.Split('\n').FirstOrDefault(l => l.Contains("block all", StringComparison.OrdinalIgnoreCase));
        if (line is null)
            return null;
        var trimmed = line.TrimEnd().TrimEnd('.');
        if (trimmed.EndsWith("enabled", StringComparison.OrdinalIgnoreCase)) return "enabled";
        if (trimmed.EndsWith("disabled", StringComparison.OrdinalIgnoreCase)) return "disabled";
        return null;
    }

    public readonly record struct FirewallAllowSignedRow(string? Builtin, string? Downloaded);

    public static FirewallAllowSignedRow ParseFirewallAllowSigned(string output)
    {
        string? builtin = null, downloaded = null;
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim().TrimEnd('.');
            if (line.Length == 0)
                continue;
            string? state = line.EndsWith("enabled", StringComparison.OrdinalIgnoreCase) ? "enabled"
                : line.EndsWith("disabled", StringComparison.OrdinalIgnoreCase) ? "disabled" : null;
            if (state is null)
                continue;
            if (line.Contains("built-in", StringComparison.OrdinalIgnoreCase))
                builtin = state;
            else if (line.Contains("downloaded", StringComparison.OrdinalIgnoreCase))
                downloaded = state;
        }
        return new FirewallAllowSignedRow(builtin, downloaded);
    }

    public readonly record struct FirewallAppRow(string AppPath, string? Permission);

    public static IReadOnlyList<FirewallAppRow> ParseFirewallListApps(string output)
    {
        var rows = new List<FirewallAppRow>();
        var lines = output.Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i].TrimEnd();
            var colon = line.IndexOf(':');
            if (colon <= 0)
                continue;
            if (!int.TryParse(line[..colon].Trim(), out _))
                continue;
            var path = line[(colon + 1)..].Trim();
            if (path.Length == 0)
                continue;

            string? permission = null;
            if (i + 1 < lines.Length)
            {
                var next = lines[i + 1].Trim();
                if (next.StartsWith('(') && next.EndsWith(')'))
                    permission = next[1..^1];
            }
            rows.Add(new FirewallAppRow(path, permission));
        }
        return rows;
    }
}
