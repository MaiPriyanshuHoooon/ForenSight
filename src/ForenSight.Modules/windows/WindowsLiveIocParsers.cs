using System.Net;

namespace ForenSight.Modules.Windows;

/// <summary>One parsed row from a MIB_TCPTABLE_OWNER_PID buffer (IPv4).</summary>
internal readonly record struct TcpOwnerPidRow(string LocalAddress, string RemoteAddress, string State, uint OwningPid);

/// <summary>One parsed row from a MIB_UDPTABLE_OWNER_PID buffer (IPv4).</summary>
internal readonly record struct UdpOwnerPidRow(string LocalAddress, uint OwningPid);

/// <summary>One parsed row from a MIB_IPNETTABLE buffer (ARP cache, `GetIpNetTable`).</summary>
internal readonly record struct IpNetRow(string Ip, string? Mac, uint Type);

/// <summary>
/// PURE parsers for the raw byte buffers IPHLPAPI's `GetExtendedTcpTable`/`GetExtendedUdpTable`/
/// `GetIpNetTable` fill in, and for `schtasks /query /fo CSV /v` text output
/// (docs/gateways/live-ioc.md §6 Q6: Windows = IPHLPAPI P/Invoke — "fixture-tested real code
/// behind runtime OS gates", NOT hardware-verified on this macOS dev box). Struct layouts are the
/// documented MIB_TCPROW_OWNER_PID / MIB_UDPROW_OWNER_PID / MIB_IPNETROW shapes (iphlpapi.h);
/// keeping the byte-offset math here, separate from the P/Invoke call site in
/// <see cref="WindowsLiveIocCollector"/>, is what makes it testable without a live Windows host —
/// same "PURE parser vs orchestration" split as <c>FdeStateParsers</c> (Gateway #5 precedent).
/// </summary>
internal static class WindowsLiveIocParsers
{
    // MIB_TCPROW_OWNER_PID: DWORD state, localAddr, localPort, remoteAddr, remotePort, owningPid — 24 bytes.
    private const int TcpRowSize = 24;
    // MIB_UDPROW_OWNER_PID: DWORD localAddr, localPort, owningPid — 12 bytes.
    private const int UdpRowSize = 12;
    // MIB_IPNETROW: DWORD dwIndex; DWORD dwPhysAddrLen; BYTE bPhysAddr[8]; DWORD dwAddr; DWORD dwType — 24 bytes.
    private const int IpNetRowSize = 24;

    /// <summary>MIB_TCP_STATE (tcpmib.h) — fixed 1..12 enumeration.</summary>
    private static readonly IReadOnlyDictionary<uint, string> TcpStates = new Dictionary<uint, string>
    {
        [1] = "CLOSED", [2] = "LISTEN", [3] = "SYN_SENT", [4] = "SYN_RCVD", [5] = "ESTABLISHED",
        [6] = "FIN_WAIT1", [7] = "FIN_WAIT2", [8] = "CLOSE_WAIT", [9] = "CLOSING",
        [10] = "LAST_ACK", [11] = "TIME_WAIT", [12] = "DELETE_TCB",
    };

    public static string TcpStateName(uint state) => TcpStates.GetValueOrDefault(state, $"UNKNOWN({state})");

    /// <summary>Parses a raw MIB_TCPTABLE_OWNER_PID buffer: 4-byte dwNumEntries, then that many
    /// 24-byte rows. Address DWORDs are already network-byte-order (read as 4 raw bytes, no swap);
    /// port DWORDs store the value in the low 16 bits, byte-swapped vs the surrounding little-endian
    /// DWORD (documented IPHLPAPI quirk). Tolerates a short/truncated buffer by yielding whatever
    /// whole rows fit — never throws on adversarial/corrupt input.</summary>
    public static IReadOnlyList<TcpOwnerPidRow> ParseTcpOwnerPidTable(ReadOnlySpan<byte> buffer)
    {
        var rows = new List<TcpOwnerPidRow>();
        if (buffer.Length < 4)
            return rows;
        var count = ReadU32(buffer, 0);
        var offset = 4;
        for (uint i = 0; i < count && offset + TcpRowSize <= buffer.Length; i++, offset += TcpRowSize)
        {
            var state = ReadU32(buffer, offset);
            var localAddr = FormatIPv4(buffer.Slice(offset + 4, 4));
            var localPort = ReadPort(buffer, offset + 8);
            var remoteAddr = FormatIPv4(buffer.Slice(offset + 12, 4));
            var remotePort = ReadPort(buffer, offset + 16);
            var pid = ReadU32(buffer, offset + 20);
            rows.Add(new TcpOwnerPidRow($"{localAddr}:{localPort}", $"{remoteAddr}:{remotePort}", TcpStateName(state), pid));
        }
        return rows;
    }

    /// <summary>Parses a raw MIB_UDPTABLE_OWNER_PID buffer: 4-byte dwNumEntries, then that many
    /// 12-byte rows (UDP is connectionless — no state/remote-endpoint fields).</summary>
    public static IReadOnlyList<UdpOwnerPidRow> ParseUdpOwnerPidTable(ReadOnlySpan<byte> buffer)
    {
        var rows = new List<UdpOwnerPidRow>();
        if (buffer.Length < 4)
            return rows;
        var count = ReadU32(buffer, 0);
        var offset = 4;
        for (uint i = 0; i < count && offset + UdpRowSize <= buffer.Length; i++, offset += UdpRowSize)
        {
            var localAddr = FormatIPv4(buffer.Slice(offset, 4));
            var localPort = ReadPort(buffer, offset + 4);
            var pid = ReadU32(buffer, offset + 8);
            rows.Add(new UdpOwnerPidRow($"{localAddr}:{localPort}", pid));
        }
        return rows;
    }

    /// <summary>Parses a raw MIB_IPNETTABLE buffer (ARP cache): 4-byte dwNumEntries, then that many
    /// 24-byte rows. Only the first 6 bytes of the 8-byte bPhysAddr are a real Ethernet MAC; a
    /// dwPhysAddrLen of 0 (e.g. a loopback/incomplete entry) yields a null Mac.</summary>
    public static IReadOnlyList<IpNetRow> ParseIpNetTable(ReadOnlySpan<byte> buffer)
    {
        var rows = new List<IpNetRow>();
        if (buffer.Length < 4)
            return rows;
        var count = ReadU32(buffer, 0);
        var offset = 4;
        for (uint i = 0; i < count && offset + IpNetRowSize <= buffer.Length; i++, offset += IpNetRowSize)
        {
            var physAddrLen = ReadU32(buffer, offset + 4);
            string? mac = null;
            if (physAddrLen is > 0 and <= 6)
            {
                var macBytes = buffer.Slice(offset + 8, (int)physAddrLen);
                mac = string.Join(':', macBytes.ToArray().Select(b => b.ToString("x2")));
            }
            var ip = FormatIPv4(buffer.Slice(offset + 16, 4));
            var type = ReadU32(buffer, offset + 20);
            rows.Add(new IpNetRow(ip, mac, type));
        }
        return rows;
    }

    /// <summary>
    /// Minimal RFC4180-ish CSV line splitter for `schtasks /query /fo CSV /v` (no BCL CSV parser,
    /// and one hand-rolled function is smaller than a new dependency for this — Ponytail rung 6).
    /// Handles double-quoted fields (with "" as an escaped quote) and plain comma-separated fields.
    /// Never throws on malformed input; an unterminated quote just captures the rest of the line.
    /// </summary>
    public static List<string> ParseCsvLine(string line)
    {
        var fields = new List<string>();
        var current = new System.Text.StringBuilder();
        var inQuotes = false;

        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (inQuotes)
            {
                if (c == '"' && i + 1 < line.Length && line[i + 1] == '"') { current.Append('"'); i++; }
                else if (c == '"') { inQuotes = false; }
                else { current.Append(c); }
            }
            else
            {
                if (c == '"') inQuotes = true;
                else if (c == ',') { fields.Add(current.ToString()); current.Clear(); }
                else current.Append(c);
            }
        }
        fields.Add(current.ToString());
        return fields;
    }

    private static uint ReadU32(ReadOnlySpan<byte> buffer, int offset) =>
        BitConverter.ToUInt32(buffer.Slice(offset, 4));

    /// <summary>IPHLPAPI stores the port in the low 16 bits of the DWORD, in network (big-endian)
    /// byte order — i.e. the DWORD's first two bytes ARE the port's high/low bytes directly, unlike
    /// the little-endian DWORD interpretation you'd get from a naive BitConverter.ToUInt16 read.</summary>
    private static ushort ReadPort(ReadOnlySpan<byte> buffer, int offset) =>
        (ushort)((buffer[offset] << 8) | buffer[offset + 1]);

    private static string FormatIPv4(ReadOnlySpan<byte> fourBytes) =>
        new IPAddress(fourBytes).ToString();
}
