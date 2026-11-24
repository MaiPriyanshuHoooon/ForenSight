using System.Net;

namespace ForenSight.Modules.Linux;

/// <summary>One parsed row from /proc/net/{tcp,tcp6,udp,udp6}.</summary>
internal readonly record struct ProcNetRow(string LocalAddress, string? RemoteAddress, string? State, long Inode, string? Uid);

/// <summary>One parsed row from /proc/net/arp.</summary>
internal readonly record struct ProcArpRow(string Ip, string? Mac, string Device);

/// <summary>One parsed /proc/&lt;pid&gt;/stat process row (the subset this module needs).</summary>
internal readonly record struct ProcStatRow(int Pid, int Ppid, long StartTimeTicks);

/// <summary>
/// PURE parsers for Linux `/proc` text formats (docs/decisions/live-ioc.md §6 Q6: Linux = pure
/// `/proc` reads, "fixture-tested real code behind runtime OS gates" — the dev host is macOS, so
/// these are validated against RECORDED real `/proc` output shapes, never a fabricated live run).
/// Kept separate from <see cref="LinuxLiveIocCollector"/>'s file-enumeration/orchestration so the
/// byte/text parsing is unit-testable without a live Linux host — same split as
/// <c>FdeStateParsers</c> (Gateway #5) and <c>MacOsLiveIocParsers</c>.
/// </summary>
internal static class LinuxLiveIocParsers
{
    /// <summary>Linux tcp_states.h — identical numeric codes to the Windows MIB_TCP_STATE table.</summary>
    private static readonly IReadOnlyDictionary<int, string> TcpStates = new Dictionary<int, string>
    {
        [1] = "ESTABLISHED", [2] = "SYN_SENT", [3] = "SYN_RECV", [4] = "FIN_WAIT1", [5] = "FIN_WAIT2",
        [6] = "TIME_WAIT", [7] = "CLOSE", [8] = "CLOSE_WAIT", [9] = "LAST_ACK", [10] = "LISTEN", [11] = "CLOSING",
    };

    /// <summary>
    /// One data row of /proc/net/{tcp,tcp6}: "sl local_address rem_address st tx:rx tr:tm retrnsmt
    /// uid timeout inode ...". Skips the header row (starts with " sl" / "sl") and any short/
    /// malformed line — never throws. <paramref name="hasState"/> false parses a UDP row (no
    /// meaningful connection state).
    /// </summary>
    public static ProcNetRow? ParseProcNetLine(string line, bool hasState)
    {
        var tokens = line.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length < 10 || !tokens[0].EndsWith(':'))
            return null; // header row or malformed

        var local = ParseHexAddressPort(tokens[1]);
        var remote = ParseHexAddressPort(tokens[2]);
        if (local is null)
            return null;

        string? state = null;
        if (hasState && int.TryParse(tokens[3], System.Globalization.NumberStyles.HexNumber, null, out var stateCode))
            state = TcpStates.GetValueOrDefault(stateCode, $"UNKNOWN(0x{tokens[3]})");

        var uid = tokens[7];
        if (!long.TryParse(tokens[9], out var inode))
            return null;

        return new ProcNetRow(local, remote, state, inode, uid);
    }

    /// <summary>
    /// "AABBCCDD:1F90" → "170.187.204.221:8080". The address is 4 (IPv4) or 16 (IPv6) raw bytes
    /// split into 4-byte groups, each group byte-REVERSED (a little-endian-word-in-a-big-endian-
    /// stream kernel quirk — verified against real `/proc/net/tcp` output: "0100007F" is 127.0.0.1,
    /// i.e. the LAST byte of the hex string is the FIRST octet of the address). The port is plain
    /// big-endian hex, no reversal. Returns null on anything that isn't valid hex of the right length.
    /// </summary>
    public static string? ParseHexAddressPort(string token)
    {
        var colon = token.IndexOf(':');
        if (colon != 8 && colon != 32)
            return null; // IPv4 (8 hex chars) or IPv6 (32 hex chars) address field only
        var addrHex = token[..colon];
        var portHex = token[(colon + 1)..];
        if (portHex.Length != 4)
            return null;

        var addrBytes = new byte[addrHex.Length / 2];
        for (var group = 0; group < addrHex.Length; group += 8)
        {
            // Each 8-hex-char (4-byte) group is stored as a little-endian word — reverse it.
            for (var i = 0; i < 4; i++)
            {
                if (!byte.TryParse(addrHex.AsSpan(group + i * 2, 2), System.Globalization.NumberStyles.HexNumber, null, out var b))
                    return null;
                // group counts HEX CHARS (0,8,16,24); addrBytes is indexed in BYTES, so halve it.
                // Without /2 an IPv6 address reaches index 19 of a 16-byte array and throws, which
                // took the whole Network Connections sub-artifact down with it on every Linux host
                // that has an IPv6 socket. IPv4 has a single group at 0, so it never showed there.
                addrBytes[group / 2 + (3 - i)] = b;
            }
        }
        if (!ushort.TryParse(portHex, System.Globalization.NumberStyles.HexNumber, null, out var port))
            return null;

        var ip = new IPAddress(addrBytes).ToString();
        // Bracket IPv6 so "host:port" stays unambiguous — bare "::1:631" cannot be split reliably,
        // and LiveIocAnalyzer.ParseEndpoint already prefers the bracketed form.
        return addrBytes.Length == 16 ? $"[{ip}]:{port}" : $"{ip}:{port}";
    }

    /// <summary>"IP address HW type Flags HW address Mask Device" header, then rows. Flags 0x0
    /// (incomplete) entries carry an all-zero MAC — treated as no-MAC, matching the macOS/Windows
    /// "unresolved ARP entry" convention.</summary>
    public static ProcArpRow? ParseArpLine(string line)
    {
        var tokens = line.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length < 6 || tokens[0].Equals("IP", StringComparison.OrdinalIgnoreCase))
            return null;

        var mac = tokens[3];
        if (mac == "00:00:00:00:00:00")
            mac = null;

        return new ProcArpRow(tokens[0], mac, tokens[5]);
    }

    /// <summary>
    /// /proc/&lt;pid&gt;/stat — "pid (comm) state ppid ... starttime ...". `comm` (in parens) may
    /// itself contain spaces/parens, so parsing anchors on the LAST ')' rather than a naive
    /// whitespace split. Field 22 overall (starttime, clock ticks since boot) is index 19 in the
    /// post-comm field array (state=field3=index0, ppid=field4=index1, ..., starttime=field22=index19).
    /// </summary>
    public static ProcStatRow? ParseStat(string content)
    {
        var firstSpace = content.IndexOf(' ');
        if (firstSpace < 0 || !int.TryParse(content[..firstSpace], out var pid))
            return null;

        var lastParen = content.LastIndexOf(')');
        if (lastParen < 0 || lastParen + 2 > content.Length)
            return null;

        var rest = content[(lastParen + 2)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (rest.Length < 20)
            return null;

        if (!int.TryParse(rest[1], out var ppid) || !long.TryParse(rest[19], out var startTicks))
            return null;

        return new ProcStatRow(pid, ppid, startTicks);
    }

    /// <summary>/proc/&lt;pid&gt;/status "PPid:\t123" / "Uid:\t1000\t1000\t1000\t1000" lines — a
    /// fallback/cross-check source for PPID+UID alongside `stat` (used for UID only here, since
    /// `stat` doesn't carry it).</summary>
    public static string? ParseStatusUid(string content)
    {
        foreach (var line in content.Split('\n'))
        {
            if (!line.StartsWith("Uid:", StringComparison.Ordinal))
                continue;
            var fields = line.Split('\t', StringSplitOptions.RemoveEmptyEntries);
            return fields.Length > 1 ? fields[1].Trim() : null;
        }
        return null;
    }

    /// <summary>/etc/passwd "username:x:uid:gid:comment:home:shell" → uid→username map. Tolerates
    /// malformed lines by skipping them.</summary>
    public static IReadOnlyDictionary<string, string> ParsePasswd(IEnumerable<string> lines)
    {
        var map = new Dictionary<string, string>();
        foreach (var line in lines)
        {
            var fields = line.Split(':');
            if (fields.Length >= 3 && fields[2].Length > 0)
                map[fields[2]] = fields[0];
        }
        return map;
    }

    /// <summary>/proc/&lt;pid&gt;/cmdline is NUL-separated argv with a trailing NUL — split and
    /// re-join with spaces for a human-readable command line.</summary>
    public static string? ParseCmdline(byte[] raw)
    {
        if (raw.Length == 0)
            return null;
        var parts = System.Text.Encoding.UTF8.GetString(raw).Split('\0', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length > 0 ? string.Join(' ', parts) : null;
    }

    public static List<string> SplitNmcliTerseLine(string line)
    {
        var fields = new List<string>();
        var current = new System.Text.StringBuilder();
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (c == '\\' && i + 1 < line.Length)
            {
                current.Append(line[i + 1]);
                i++;
                continue;
            }
            if (c == ':')
            {
                fields.Add(current.ToString());
                current.Clear();
                continue;
            }
            current.Append(c);
        }
        fields.Add(current.ToString());
        return fields;
    }

    public readonly record struct NmcliWifiRow(string? Ssid, string? Bssid, string? Signal, string? Security, string? Channel, string? Freq);

    public static NmcliWifiRow? ParseNmcliWifiListLine(string line)
    {
        if (string.IsNullOrWhiteSpace(line))
            return null;
        var f = SplitNmcliTerseLine(line);
        if (f.Count < 6)
            return null;
        return new NmcliWifiRow(
            string.IsNullOrEmpty(f[0]) ? null : f[0],
            string.IsNullOrEmpty(f[1]) ? null : f[1],
            string.IsNullOrEmpty(f[2]) ? null : f[2],
            string.IsNullOrEmpty(f[3]) ? null : f[3],
            string.IsNullOrEmpty(f[4]) ? null : f[4],
            string.IsNullOrEmpty(f[5]) ? null : f[5]);
    }

    public static string? ParseIwDevInterfaceName(string output)
    {
        foreach (var raw in output.Split('\n'))
        {
            var trimmed = raw.Trim();
            if (trimmed.StartsWith("Interface ", StringComparison.Ordinal))
                return trimmed["Interface ".Length..].Trim();
        }
        return null;
    }

    public readonly record struct IwScanRow(string Bssid, string? Ssid, string? Freq, string? SignalDbm);

    public static IReadOnlyList<IwScanRow> ParseIwScan(string output)
    {
        var rows = new List<IwScanRow>();
        string? bssid = null, ssid = null, freq = null, signal = null;

        void Flush()
        {
            if (bssid is not null)
                rows.Add(new IwScanRow(bssid, ssid, freq, signal));
            ssid = null;
            freq = null;
            signal = null;
        }

        foreach (var raw in output.Split('\n'))
        {
            var trimmed = raw.Trim();
            if (trimmed.StartsWith("BSS ", StringComparison.Ordinal))
            {
                Flush();
                var rest = trimmed["BSS ".Length..];
                var parenIdx = rest.IndexOf('(');
                bssid = (parenIdx >= 0 ? rest[..parenIdx] : rest).Trim();
                continue;
            }
            if (bssid is null)
                continue;

            if (trimmed.StartsWith("freq:", StringComparison.Ordinal))
                freq = trimmed["freq:".Length..].Trim();
            else if (trimmed.StartsWith("signal:", StringComparison.Ordinal))
                signal = trimmed["signal:".Length..].Trim();
            else if (trimmed.StartsWith("SSID:", StringComparison.Ordinal))
                ssid = trimmed["SSID:".Length..].Trim();
        }
        Flush();
        return rows;
    }

    public static string? ParseUfwStatus(string output)
    {
        foreach (var raw in output.Split('\n'))
        {
            var trimmed = raw.Trim();
            if (trimmed.StartsWith("Status:", StringComparison.OrdinalIgnoreCase))
                return trimmed["Status:".Length..].Trim();
        }
        return null;
    }

    public static IReadOnlyDictionary<string, string> ParseIptablesChainPolicies(string output)
    {
        var map = new Dictionary<string, string>();
        foreach (var raw in output.Split('\n'))
        {
            var trimmed = raw.Trim();
            if (!trimmed.StartsWith("Chain ", StringComparison.Ordinal))
                continue;
            var openParen = trimmed.IndexOf('(');
            if (openParen < 0)
                continue;
            var name = trimmed["Chain ".Length..openParen].Trim();
            var policyIdx = trimmed.IndexOf("policy ", openParen, StringComparison.Ordinal);
            if (policyIdx < 0)
                continue;
            var rest = trimmed[(policyIdx + "policy ".Length)..];
            var closeParen = rest.IndexOf(')');
            var policy = closeParen >= 0 ? rest[..closeParen].Trim() : rest.Trim();
            if (name.Length > 0 && policy.Length > 0)
                map[name] = policy;
        }
        return map;
    }
}
