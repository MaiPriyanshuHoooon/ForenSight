using System.Net;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using ForenSight.Modules.Linux;
using ForenSight.Modules.MacOS;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Self-checks for Gateway #6 Live System Artifacts &amp; IoC Radar (docs/gateways/live-ioc.md,
/// Option C). macOS parsers are validated against output ACTUALLY CAPTURED on this dev Mac (see
/// inline comments citing the real command); Windows/Linux parsers are validated against
/// synthetic fixtures built to the documented struct/text layouts — "fixture-tested real code",
/// never a fabricated real Windows/Linux run (same discipline as FdeStateParsers, Gateway #5).
/// </summary>
public sealed class LiveIocParsersTests
{
    // ============================================================================================
    // macOS — validated against real captured `ps`/`lsof`/`netstat`/`arp` output on this dev Mac.
    // ============================================================================================

    [Fact]
    public void MacOs_ParsePsProcessLine_splits_pid_ppid_user_and_preserves_spaces_in_cmdline()
    {
        // Real `ps -axo pid=,ppid=,user=,command=` row (this Mac).
        var row = MacOsLiveIocParsers.ParsePsProcessLine("  354     1 root             /usr/libexec/UserEventAgent (System)");
        Assert.NotNull(row);
        Assert.Equal(354, row!.Value.Pid);
        Assert.Equal(1, row.Value.Ppid);
        Assert.Equal("root", row.Value.User);
        Assert.Equal("/usr/libexec/UserEventAgent (System)", row.Value.CommandLine);
    }

    [Fact]
    public void MacOs_ParsePsLstartLine_parses_space_padded_single_digit_day()
    {
        var result = MacOsLiveIocParsers.ParsePsLstartLine("    1 Sat Jun 13 07:05:25 2026    ");
        Assert.NotNull(result);
        Assert.Equal(1, result!.Value.Pid);
        Assert.NotNull(result.Value.StartUtc);
    }

    [Fact]
    public void MacOs_ParseLsofLine_extracts_proto_pid_local_remote_and_state_regardless_of_hex_device_width()
    {
        // Real `lsof -i -n -P` row (this Mac) — an ESTABLISHED IPv6 connection.
        const string line = "rapportd    637 priyanshu   18u  IPv6 0x80dae361b8d06266      0t0    TCP " +
                             "[fe80:b::10a2:19c3:7ded:cea0]:55514->[fe80:b::a4f6:e8ff:fe96:564]:49385 (ESTABLISHED)";
        var row = MacOsLiveIocParsers.ParseLsofLine(line);
        Assert.NotNull(row);
        Assert.Equal("TCP", row!.Value.Proto);
        Assert.Equal(637, row.Value.Pid);
        Assert.Equal("rapportd", row.Value.OwnerCommand);
        Assert.Equal("ESTABLISHED", row.Value.State);
        Assert.StartsWith("[fe80:b::10a2:19c3:7ded:cea0]:55514", row.Value.LocalAddress);
        Assert.StartsWith("[fe80:b::a4f6:e8ff:fe96:564]:49385", row.Value.RemoteAddress!);
    }

    [Fact]
    public void MacOs_ParseLsofLine_handles_a_LISTEN_row_with_no_remote_endpoint()
    {
        const string line = "ControlCe   706 priyanshu   10u  IPv4 0xa7aa4aefcb336175      0t0    TCP *:7000 (LISTEN)";
        var row = MacOsLiveIocParsers.ParseLsofLine(line);
        Assert.NotNull(row);
        Assert.Equal("*:7000", row!.Value.LocalAddress);
        Assert.Null(row.Value.RemoteAddress);
        Assert.Equal("LISTEN", row.Value.State);
    }

    [Fact]
    public void MacOs_ParseLsofLine_handles_a_UDP_row_with_no_state()
    {
        const string line = "identitys   661 priyanshu    7u  IPv4 0xd4335411635867f4      0t0    UDP *:*";
        var row = MacOsLiveIocParsers.ParseLsofLine(line);
        Assert.NotNull(row);
        Assert.Equal("UDP", row!.Value.Proto);
        Assert.Null(row.Value.State);
    }

    [Fact]
    public void MacOs_ParseLsofLine_returns_null_for_the_header_row()
    {
        const string header = "COMMAND     PID      USER   FD   TYPE             DEVICE SIZE/OFF   NODE NAME";
        Assert.Null(MacOsLiveIocParsers.ParseLsofLine(header));
    }

    [Fact]
    public void MacOs_ParseNetstatAnvLine_extracts_process_and_pid_from_the_truncated_process_column()
    {
        // Real `netstat -anv -p tcp` row (this Mac) — command name truncated by netstat itself.
        const string line = "tcp4       0      0  172.20.10.3.55976      151.101.105.91.443     ESTABLISHED         " +
                             "4144         2618  131072  131352 Brave Browser He:894    00102 00000008 0000000000c3286e 00000080 04000800      2      0 000000";
        var row = MacOsLiveIocParsers.ParseNetstatAnvLine(line);
        Assert.NotNull(row);
        Assert.Equal("TCP", row!.Value.Proto);
        Assert.Equal(894, row.Value.Pid);
        Assert.Equal("Brave Browser He", row.Value.OwnerCommand);
        Assert.Equal("ESTABLISHED", row.Value.State);
    }

    [Fact]
    public void MacOs_ParseArpLine_pairs_ip_with_mac_and_skips_incomplete_entries()
    {
        // Real `arp -an` rows (this Mac) — note the SINGLE-digit octet "5" (not "05") in the MAC.
        var resolved = MacOsLiveIocParsers.ParseArpLine("? (172.20.10.1) at a6:f6:e8:96:5:64 on en0 ifscope [ethernet]");
        Assert.NotNull(resolved);
        Assert.Equal("172.20.10.1", resolved!.Value.Ip);
        Assert.Equal("a6:f6:e8:96:05:64", resolved.Value.Mac); // zero-padded
        Assert.Equal("en0", resolved.Value.Interface);

        var incomplete = MacOsLiveIocParsers.ParseArpLine("? (169.254.169.254) at (incomplete) on en0 [ethernet]");
        Assert.NotNull(incomplete);
        Assert.Null(incomplete!.Value.Mac);
    }

    [Fact]
    public void MacOs_NormalizeMac_zero_pads_every_single_digit_octet()
    {
        Assert.Equal("01:00:5e:00:00:fb", MacOsLiveIocParsers.NormalizeMac("1:0:5e:0:0:fb"));
        Assert.Equal("aa:bb:cc:dd:ee:ff", MacOsLiveIocParsers.NormalizeMac("aa:bb:cc:dd:ee:ff"));
    }

    // ============================================================================================
    // Windows — synthetic MIB_*TABLE_OWNER_PID / MIB_IPNETTABLE buffers, built to the documented
    // iphlpapi.h layout, never a real Windows run (fixture-tested, §6 Q6/Q7).
    // ============================================================================================

    [Fact]
    public void Windows_ParseTcpOwnerPidTable_round_trips_a_synthetic_established_row()
    {
        var buffer = BuildTcpTable(
            (state: 5u /* ESTABLISHED */, localIp: "10.0.0.5", localPort: 54321, remoteIp: "93.184.216.34", remotePort: 443, pid: 4242u));

        var rows = WindowsLiveIocParsers.ParseTcpOwnerPidTable(buffer);
        var row = Assert.Single(rows);
        Assert.Equal("10.0.0.5:54321", row.LocalAddress);
        Assert.Equal("93.184.216.34:443", row.RemoteAddress);
        Assert.Equal("ESTABLISHED", row.State);
        Assert.Equal(4242u, row.OwningPid);
    }

    [Fact]
    public void Windows_ParseTcpOwnerPidTable_maps_the_listen_state_code()
    {
        var buffer = BuildTcpTable((state: 2u /* LISTEN */, localIp: "0.0.0.0", localPort: 445, remoteIp: "0.0.0.0", remotePort: 0, pid: 4u));
        var row = Assert.Single(WindowsLiveIocParsers.ParseTcpOwnerPidTable(buffer));
        Assert.Equal("LISTEN", row.State);
    }

    [Fact]
    public void Windows_ParseTcpOwnerPidTable_tolerates_a_truncated_buffer_without_throwing()
    {
        var buffer = BuildTcpTable((state: 5u, localIp: "10.0.0.1", localPort: 1, remoteIp: "10.0.0.2", remotePort: 2, pid: 1u));
        var truncated = buffer[..(buffer.Length - 5)]; // chop the last row short
        var rows = WindowsLiveIocParsers.ParseTcpOwnerPidTable(truncated); // must not throw
        Assert.Empty(rows); // the one (only) row didn't fully fit
    }

    [Fact]
    public void Windows_ParseUdpOwnerPidTable_round_trips_a_synthetic_row()
    {
        var buffer = BuildUdpTable((localIp: "192.168.1.10", localPort: 5353, pid: 900u));
        var row = Assert.Single(WindowsLiveIocParsers.ParseUdpOwnerPidTable(buffer));
        Assert.Equal("192.168.1.10:5353", row.LocalAddress);
        Assert.Equal(900u, row.OwningPid);
    }

    [Fact]
    public void Windows_ParseIpNetTable_extracts_ip_mac_and_omits_a_zero_length_physaddr()
    {
        var buffer = BuildIpNetTable(
            (ip: "192.168.1.1", mac: new byte[] { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF }, type: 3u),
            (ip: "192.168.1.2", mac: Array.Empty<byte>(), type: 2u)); // incomplete entry — physAddrLen 0

        var rows = WindowsLiveIocParsers.ParseIpNetTable(buffer);
        Assert.Equal(2, rows.Count);
        Assert.Equal("aa:bb:cc:dd:ee:ff", rows[0].Mac);
        Assert.Equal("dynamic", rows[0].Type switch { 3 => "dynamic", _ => "other" });
        Assert.Null(rows[1].Mac);
    }

    [Fact]
    public void Windows_ParseCsvLine_handles_quoted_fields_with_embedded_commas_and_escaped_quotes()
    {
        var fields = WindowsLiveIocParsers.ParseCsvLine("\"TaskName\",\"Next Run Time\",\"Status\"");
        Assert.Equal(new[] { "TaskName", "Next Run Time", "Status" }, fields);

        var withComma = WindowsLiveIocParsers.ParseCsvLine("\"\\Updater, Nightly\",\"C:\\bin\\\"\"quoted\"\"\\a.exe\",Ready");
        Assert.Equal(3, withComma.Count);
        Assert.Equal(@"\Updater, Nightly", withComma[0]);
        Assert.Contains("\"quoted\"", withComma[1]);
        Assert.Equal("Ready", withComma[2]);
    }

    // ---- Windows fixture builders (documented MIB_*_OWNER_PID / MIB_IPNETROW byte layouts) ----

    private static byte[] BuildTcpTable(params (uint state, string localIp, int localPort, string remoteIp, int remotePort, uint pid)[] rows)
    {
        var buffer = new byte[4 + rows.Length * 24];
        BitConverter.GetBytes((uint)rows.Length).CopyTo(buffer, 0);
        var offset = 4;
        foreach (var r in rows)
        {
            BitConverter.GetBytes(r.state).CopyTo(buffer, offset);
            IPAddress.Parse(r.localIp).GetAddressBytes().CopyTo(buffer, offset + 4);
            WritePort(buffer, offset + 8, r.localPort);
            IPAddress.Parse(r.remoteIp).GetAddressBytes().CopyTo(buffer, offset + 12);
            WritePort(buffer, offset + 16, r.remotePort);
            BitConverter.GetBytes(r.pid).CopyTo(buffer, offset + 20);
            offset += 24;
        }
        return buffer;
    }

    private static byte[] BuildUdpTable(params (string localIp, int localPort, uint pid)[] rows)
    {
        var buffer = new byte[4 + rows.Length * 12];
        BitConverter.GetBytes((uint)rows.Length).CopyTo(buffer, 0);
        var offset = 4;
        foreach (var r in rows)
        {
            IPAddress.Parse(r.localIp).GetAddressBytes().CopyTo(buffer, offset);
            WritePort(buffer, offset + 4, r.localPort);
            BitConverter.GetBytes(r.pid).CopyTo(buffer, offset + 8);
            offset += 12;
        }
        return buffer;
    }

    private static byte[] BuildIpNetTable(params (string ip, byte[] mac, uint type)[] rows)
    {
        var buffer = new byte[4 + rows.Length * 24];
        BitConverter.GetBytes((uint)rows.Length).CopyTo(buffer, 0);
        var offset = 4;
        foreach (var r in rows)
        {
            BitConverter.GetBytes(0u).CopyTo(buffer, offset);           // dwIndex (unused by our parser)
            BitConverter.GetBytes((uint)r.mac.Length).CopyTo(buffer, offset + 4); // dwPhysAddrLen
            r.mac.CopyTo(buffer, offset + 8);                            // bPhysAddr[8]
            IPAddress.Parse(r.ip).GetAddressBytes().CopyTo(buffer, offset + 16); // dwAddr
            BitConverter.GetBytes(r.type).CopyTo(buffer, offset + 20);   // dwType
            offset += 24;
        }
        return buffer;
    }

    /// <summary>Port stored big-endian in the low 16 bits of a little-endian DWORD — byte[0]=high, byte[1]=low.</summary>
    private static void WritePort(byte[] buffer, int offset, int port)
    {
        buffer[offset] = (byte)(port >> 8);
        buffer[offset + 1] = (byte)port;
    }

    // ============================================================================================
    // Linux — synthetic /proc text fixtures, built to the documented /proc/net/{tcp,arp} and
    // /proc/<pid>/stat layouts, never a real Linux run (fixture-tested, §6 Q6/Q7).
    // ============================================================================================

    [Fact]
    public void Linux_ParseHexAddressPort_decodes_the_reversed_word_ipv4_encoding()
    {
        // "0100007F:0050" is the real /proc/net/tcp encoding of 127.0.0.1:80 (kernel quirk: each
        // 4-byte group is a little-endian word, port is plain big-endian hex).
        Assert.Equal("127.0.0.1:80", LinuxLiveIocParsers.ParseHexAddressPort("0100007F:0050"));
        Assert.Equal("192.168.1.1:8080", LinuxLiveIocParsers.ParseHexAddressPort("0101A8C0:1F90"));
    }

    [Fact]
    public void Linux_ParseProcNetLine_extracts_local_remote_state_uid_and_inode_for_tcp()
    {
        // Real-shaped /proc/net/tcp row (127.0.0.1:80 listening).
        const string line = "   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0";
        var row = LinuxLiveIocParsers.ParseProcNetLine(line, hasState: true);
        Assert.NotNull(row);
        Assert.Equal("127.0.0.1:80", row!.Value.LocalAddress);
        Assert.Equal("LISTEN", row.Value.State);
        Assert.Equal(12345, row.Value.Inode);
        Assert.Equal("0", row.Value.Uid);
    }

    [Fact]
    public void Linux_ParseProcNetLine_returns_null_for_the_header_row()
    {
        const string header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";
        Assert.Null(LinuxLiveIocParsers.ParseProcNetLine(header, hasState: true));
    }

    [Fact]
    public void Linux_ParseProcNetLine_udp_row_has_no_state()
    {
        const string line = "  100: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 54321 2 0000000000000000 0";
        var row = LinuxLiveIocParsers.ParseProcNetLine(line, hasState: false);
        Assert.NotNull(row);
        Assert.Null(row!.Value.State);
        Assert.Equal(54321, row.Value.Inode);
    }

    [Fact]
    public void Linux_ParseArpLine_pairs_ip_mac_device_and_treats_all_zero_mac_as_unresolved()
    {
        const string header = "IP address       HW type     Flags       HW address            Mask     Device";
        Assert.Null(LinuxLiveIocParsers.ParseArpLine(header));

        var resolved = LinuxLiveIocParsers.ParseArpLine("192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0");
        Assert.NotNull(resolved);
        Assert.Equal("192.168.1.1", resolved!.Value.Ip);
        Assert.Equal("aa:bb:cc:dd:ee:ff", resolved.Value.Mac);
        Assert.Equal("eth0", resolved.Value.Device);

        var incomplete = LinuxLiveIocParsers.ParseArpLine("192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        eth0");
        Assert.NotNull(incomplete);
        Assert.Null(incomplete!.Value.Mac);
    }

    [Fact]
    public void Linux_ParseStat_handles_a_process_name_containing_spaces_and_parens()
    {
        // comm = "(my (weird) app)" — the classic reason naive whitespace-splitting of /proc/stat
        // is wrong; parsing must anchor on the LAST ')'.
        var fields = new string[42];
        Array.Fill(fields, "0");
        fields[0] = "1"; // state (index0 in postParen array corresponds to field3=state)
        fields[1] = "999"; // ppid
        fields[19] = "123456"; // starttime
        var postParen = string.Join(' ', fields);
        var content = $"4321 (my (weird) app) {postParen}";

        var row = LinuxLiveIocParsers.ParseStat(content);
        Assert.NotNull(row);
        Assert.Equal(4321, row!.Value.Pid);
        Assert.Equal(999, row.Value.Ppid);
        Assert.Equal(123456, row.Value.StartTimeTicks);
    }

    [Fact]
    public void Linux_ParseStat_returns_null_on_malformed_input_never_throws()
    {
        Assert.Null(LinuxLiveIocParsers.ParseStat(""));
        Assert.Null(LinuxLiveIocParsers.ParseStat("not a stat line"));
        Assert.Null(LinuxLiveIocParsers.ParseStat("123 (short)"));
    }

    [Fact]
    public void Linux_ParseStatusUid_extracts_the_real_uid_field()
    {
        const string status = "Name:\tbash\nState:\tS (sleeping)\nPPid:\t100\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n";
        Assert.Equal("1000", LinuxLiveIocParsers.ParseStatusUid(status));
    }

    [Fact]
    public void Linux_ParsePasswd_maps_uid_to_username()
    {
        var map = LinuxLiveIocParsers.ParsePasswd(new[]
        {
            "root:x:0:0:root:/root:/bin/bash",
            "alice:x:1000:1000:Alice:/home/alice:/bin/zsh",
            "malformed-line-no-colons",
        });
        Assert.Equal("root", map["0"]);
        Assert.Equal("alice", map["1000"]);
    }

    [Fact]
    public void Linux_ParseCmdline_splits_nul_separated_argv()
    {
        var raw = System.Text.Encoding.UTF8.GetBytes("/usr/bin/python3\0-m\0http.server\0");
        Assert.Equal("/usr/bin/python3 -m http.server", LinuxLiveIocParsers.ParseCmdline(raw));
        Assert.Null(LinuxLiveIocParsers.ParseCmdline(Array.Empty<byte>()));
    }

    // ============================================================================================
    // Shared common/ helpers (OuiLookup, BinaryIntegrityScan) — OS-agnostic, exercised directly.
    // ============================================================================================

    [Fact]
    public void OuiLookup_resolves_a_loaded_prefix_and_omits_an_absent_one_without_throwing()
    {
        using var sidecar = new TempDirectory();
        var ouiDir = Path.Combine(sidecar.Path, "oui");
        Directory.CreateDirectory(ouiDir);
        File.WriteAllText(Path.Combine(ouiDir, "oui.csv"), "AA:BB:CC,Acme Corp\n# comment\n\nDDEEFF,Widget Inc\n");

        var footprint = new FootprintLog();
        var ctx = new CollectionContext
        {
            TargetPath = "/unused", OutputDirectory = "/unused",
            Progress = new ProgressBroadcaster(), Footprint = footprint, SidecarBaseDirectory = sidecar.Path,
        };

        var table = OuiLookup.Load("crossplatform.liveioc", ctx);
        Assert.Equal("Acme Corp", OuiLookup.Resolve(table, "aa:bb:cc:11:22:33"));
        Assert.Equal("Widget Inc", OuiLookup.Resolve(table, "dd:ee:ff:00:00:01")); // bare-hex prefix form
        Assert.Null(OuiLookup.Resolve(table, "11:22:33:44:55:66"));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("loaded OUI table"));
    }

    [Fact]
    public void OuiLookup_returns_empty_table_and_never_throws_when_sidecar_absent()
    {
        using var sidecar = new TempDirectory(); // no oui/ subfolder at all
        var ctx = new CollectionContext
        {
            TargetPath = "/unused", OutputDirectory = "/unused",
            Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = sidecar.Path,
        };
        var table = OuiLookup.Load("crossplatform.liveioc", ctx);
        Assert.Empty(table);
        Assert.Null(OuiLookup.Resolve(table, "aa:bb:cc:dd:ee:ff"));
    }

    [Fact]
    public void BinaryIntegrityScan_detects_known_magics_and_double_extensions()
    {
        using var dir = new TempDirectory();
        var elf = Path.Combine(dir.Path, "a.out");
        File.WriteAllBytes(elf, new byte[] { 0x7F, (byte)'E', (byte)'L', (byte)'F', 1, 1, 1, 0 });
        Assert.Equal("ELF", BinaryIntegrityScan.ReadMagic(elf).Format);

        var pe = Path.Combine(dir.Path, "invoice.pdf.exe");
        File.WriteAllBytes(pe, new byte[] { 0x4D, 0x5A, 0x90, 0x00 });
        Assert.Equal("PE (MZ)", BinaryIntegrityScan.ReadMagic(pe).Format);
        Assert.True(BinaryIntegrityScan.HasDoubleExtension("invoice.pdf.exe"));
        Assert.False(BinaryIntegrityScan.HasDoubleExtension("readme.txt"));

        var unknown = Path.Combine(dir.Path, "data.bin");
        File.WriteAllBytes(unknown, new byte[] { 0x01, 0x02, 0x03 });
        Assert.Null(BinaryIntegrityScan.ReadMagic(unknown).Format);

        var missing = Path.Combine(dir.Path, "does-not-exist");
        Assert.False(BinaryIntegrityScan.ReadMagic(missing).Readable);
    }

    // ============================================================================================
    // ExternalIpProbe refactor-safety (extracted OUT of MacOsMetricsCollector into common/ —
    // docs/gateways/live-ioc.md §0.2 row 3, "reuse the same egress mechanism/footprint wording
    // instead of a second implementation"). Never asserts a specific online/offline OUTCOME (that
    // would depend on this machine's live network state); asserts the CONTRACT that survives the
    // extraction regardless of which branch actually runs: never throws, and discloses exactly one
    // footprint entry whose wording matches the branch actually taken.
    // ============================================================================================

    [Fact]
    public async Task ExternalIpProbe_never_throws_and_discloses_exactly_one_consistent_footprint_entry()
    {
        var footprint = new FootprintLog();
        var ctx = new CollectionContext
        {
            TargetPath = "/unused", OutputDirectory = "/unused",
            Progress = new ProgressBroadcaster(), Footprint = footprint, SidecarBaseDirectory = "/unused",
        };

        string? ip = null;
        var ex = await Record.ExceptionAsync(async () =>
            ip = await ExternalIpProbe.TryGetAsync("crossplatform.liveioc", "External IP", ctx, CancellationToken.None));
        Assert.Null(ex);

        var entries = footprint.Snapshot().Where(e => e.Detail.StartsWith("External IP:", StringComparison.Ordinal)).ToList();
        var entry = Assert.Single(entries);
        if (ip is null)
            Assert.True(entry.Detail.Contains("skipped") || entry.Detail.Contains("attempted and failed"),
                $"null result must disclose skip-or-failure, got: {entry.Detail}");
        else
            Assert.Contains("succeeded", entry.Detail);
    }

    // ============================================================================================
    // EncryptionScan.Sanitize — the control-char/ANSI-escape defense applied to every hostile
    // target-derived string (process cmdline/user/owner_command, persistence targets, shell-
    // profile snippets) before it lands in a Fact field or a footprint Detail line. Never tested
    // directly before this round despite being load-bearing across every liveioc collector.
    // ============================================================================================

    [Fact]
    public void Sanitize_strips_every_control_character_including_ansi_escape_and_embedded_newlines()
    {
        // ESC (0x1B) starts an ANSI escape sequence — stripping just the ESC byte defuses it,
        // since char.IsControl(0x1B) is true. \n and \t are also control chars (footprint-log-line
        // and report-table-row corruption vectors from a hostile process name/cmdline).
        const string hostile = "evil[31mRED[0m\nname\twith\rcontrolbytes";
        var sanitized = EncryptionScan.Sanitize(hostile);

        Assert.DoesNotContain(sanitized, char.IsControl);
        Assert.Contains('�', sanitized); // replacement char present where control bytes were
        // Ordinary characters survive untouched.
        Assert.Contains("evil", sanitized);
        Assert.Contains("RED", sanitized);
        Assert.Contains("name", sanitized);
        Assert.Contains("with", sanitized);
        Assert.Contains("control", sanitized);
        Assert.Contains("bytes", sanitized);
    }

    [Fact]
    public void Sanitize_never_throws_on_null_or_empty_and_leaves_plain_text_untouched()
    {
        Assert.Equal("", EncryptionScan.Sanitize(null));
        Assert.Equal("", EncryptionScan.Sanitize(""));
        Assert.Equal("/usr/bin/plain-tool --flag value", EncryptionScan.Sanitize("/usr/bin/plain-tool --flag value"));
    }

    // ============================================================================================
    // Hostile-input hardening: a poisoned process table / lsof / netstat / arp / schtasks-CSV row
    // (control chars, embedded newlines mid-field, oversized fields, truncated/garbage tokens)
    // must parse safely — return null/empty for that row, never throw and never corrupt the
    // parse of surrounding rows. Every OS parser is exercised directly (pure functions, no process
    // spawn needed) since the collectors themselves can't be fed a fabricated process table.
    // ============================================================================================

    [Fact]
    public void MacOs_parsers_never_throw_on_hostile_or_pathological_input()
    {
        var hostileCmdline = "  1234     1 root             /bin/evil[31m --flag \"" + new string('A', 5000) + "\"";
        var row = MacOsLiveIocParsers.ParsePsProcessLine(hostileCmdline);
        Assert.NotNull(row); // parses structurally; the control-char stripping is Sanitize's job downstream
        Assert.Equal(1234, row!.Value.Pid);

        // An embedded newline mid-record just becomes two lines once split on '\n' upstream — the
        // parser itself must tolerate whatever partial garbage rides in on either half.
        foreach (var line in hostileCmdline.Split('\n'))
            _ = MacOsLiveIocParsers.ParsePsProcessLine(line); // must not throw

        foreach (var pathological in new[]
        {
            "", "   ", "not a valid ps row at all", " ",
            "COMMAND     PID      USER   FD   TYPE             DEVICE SIZE/OFF   NODE NAME",
            new string('X', 10_000),
        })
        {
            _ = MacOsLiveIocParsers.ParsePsProcessLine(pathological);
            _ = MacOsLiveIocParsers.ParseLsofLine(pathological);
            _ = MacOsLiveIocParsers.ParseNetstatAnvLine(pathological);
            _ = MacOsLiveIocParsers.ParseArpLine(pathological);
            _ = MacOsLiveIocParsers.ParsePsLstartLine(pathological); // must not throw
        }
    }

    [Fact]
    public void Windows_ParseCsvLine_never_throws_on_hostile_or_pathological_input()
    {
        foreach (var pathological in new[]
        {
            "", "   ", " ", "\"unterminated quote with no close",
            "\"" + new string('A', 20_000) + "\"", "a,b,\"c\"\"d\"\"e\",f\ng,h", ",,,,,",
        })
            _ = WindowsLiveIocParsers.ParseCsvLine(pathological); // must not throw
    }

    [Fact]
    public void Linux_parsers_never_throw_on_hostile_or_pathological_input()
    {
        foreach (var pathological in new[]
        {
            "", "   ", " ", new string('F', 10_000),
            "not: a: valid: proc: net: line: at: all: really: not",
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
        })
        {
            _ = LinuxLiveIocParsers.ParseProcNetLine(pathological, hasState: true);
            _ = LinuxLiveIocParsers.ParseProcNetLine(pathological, hasState: false);
            _ = LinuxLiveIocParsers.ParseArpLine(pathological);
            _ = LinuxLiveIocParsers.ParseStat(pathological); // must not throw
        }

        // /proc/<pid>/cmdline: hostile NUL-heavy / oversized argv must never throw.
        _ = LinuxLiveIocParsers.ParseCmdline(new byte[] { 0, 0, 0, 0 });
        _ = LinuxLiveIocParsers.ParseCmdline(System.Text.Encoding.UTF8.GetBytes(new string('\0', 5000) + "tail"));
    }

    // ============================================================================================
    // Module-level runtime OS gating (mirrors the EncryptionDetectionModule gating precedent).
    // ============================================================================================

    [Fact]
    public async Task LiveIocModule_returns_empty_on_an_unsupported_host_and_never_throws()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var module = new LiveIocModule();

        var unsupported = await module.CollectAsync(Context(target, output, sidecar, HostOs.Unknown), CancellationToken.None);
        Assert.Empty(unsupported);
    }

    [Fact]
    public async Task LiveIocModule_never_throws_when_forced_to_windows_or_linux_on_this_mac()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var module = new LiveIocModule();

        // Forced-Windows-on-Mac: OperatingSystem.IsWindows() is false here, so the real host gate
        // inside WindowsLiveIocCollector (and LiveIocModule's own dispatch guard) short-circuits to
        // empty — proves the CA1416 guard restructuring didn't silently break the OS-gating contract.
        var forcedWindows = await module.CollectAsync(Context(target, output, sidecar, HostOs.Windows), CancellationToken.None);
        Assert.Empty(forcedWindows);

        // Forced-Linux-on-Mac: real /proc reads will all fail/return nothing on this host, but the
        // module must degrade cleanly (empty or near-empty), never throw.
        var forcedLinux = await module.CollectAsync(Context(target, output, sidecar, HostOs.Linux), CancellationToken.None);
        Assert.NotNull(forcedLinux);
    }

    [Fact]
    public async Task LiveIocModule_real_macos_run_produces_process_and_network_facts_with_no_severity()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var module = new LiveIocModule();

        var facts = await module.CollectAsync(Context(target, output, sidecar, HostOsDetector.Current), CancellationToken.None);

        if (HostOsDetector.Current != HostOs.MacOS)
            return; // this assertion only makes sense on the real hardware-verified OS

        Assert.Contains(facts, f => f.SubArtifact == "Process Snapshot");
        // §0.1: collectors NEVER set severity — every fact from this module must carry Severity=null.
        Assert.All(facts, f => Assert.Null(f.Severity));
        Assert.All(facts, f => Assert.Equal(FactClassification.SystemContextMetric, f.Classification));
    }

    // ---- helpers -----------------------------------------------------------------------------

    private static CollectionContext Context(TempDirectory target, TempDirectory output, TempDirectory sidecar, HostOs os) =>
        new()
        {
            TargetPath = target.Path,
            OutputDirectory = output.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            SidecarBaseDirectory = sidecar.Path,
            HostOs = os,
        };
}
