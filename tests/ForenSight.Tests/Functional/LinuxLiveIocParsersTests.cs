using ForenSight.Modules.Linux;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// /proc/net/{tcp,tcp6,udp,udp6} row parsing. These lines are verbatim from the real Ubuntu 26.04
/// ARM64 host — the IPv6 case is the regression that mattered: the byte-index bug below threw
/// IndexOutOfRangeException, which matched no catch filter in the collector and therefore zeroed the
/// entire Network Connections sub-artifact, IPv4 rows included. It surfaced only as an empty result
/// plus one footprint line, so it had never been noticed on any Linux host.
/// </summary>
public sealed class LinuxLiveIocParsersTests
{
    [Fact]
    public void ParseHexAddressPort_decodes_an_ipv4_address_with_the_kernel_byte_reversal()
    {
        // "0100007F" is 127.0.0.1 — last hex byte is the FIRST octet. 0x0277 = 631.
        Assert.Equal("127.0.0.1:631", LinuxLiveIocParsers.ParseHexAddressPort("0100007F:0277"));
    }

    [Fact]
    public void ParseHexAddressPort_decodes_an_ipv6_address_without_running_off_the_byte_array()
    {
        // Regression: addrBytes is 16 bytes but was indexed by HEX-char offset (0,8,16,24), so the
        // third group wrote to index 19 and threw. IPv4 has one group at 0 and so never tripped it.
        Assert.Equal("[::1]:631", LinuxLiveIocParsers.ParseHexAddressPort("00000000000000000000000001000000:0277"));
        Assert.Equal("[::]:0", LinuxLiveIocParsers.ParseHexAddressPort("00000000000000000000000000000000:0000"));
    }

    [Fact]
    public void ParseProcNetLine_decodes_a_real_tcp6_listener_row()
    {
        const string line = "   0: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 " +
                            "0A 00000000:00000000 00:00000000 00000000     0        0 114567 1 ffff00008d168a00 100 0 0 10 0";

        var row = LinuxLiveIocParsers.ParseProcNetLine(line, hasState: true);

        Assert.NotNull(row);
        Assert.Equal("[::1]:631", row!.Value.LocalAddress);
        Assert.Equal("LISTEN", row.Value.State);
        Assert.Equal(114567, row.Value.Inode);
        Assert.Equal("0", row.Value.Uid);
    }

    [Fact]
    public void ParseProcNetLine_decodes_a_real_tcp4_listener_row()
    {
        const string line = "   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     " +
                            "0        0 37064 1 ffff00008ac71c80 100 0 0 10 0";

        var row = LinuxLiveIocParsers.ParseProcNetLine(line, hasState: true);

        Assert.NotNull(row);
        Assert.Equal("0.0.0.0:22", row!.Value.LocalAddress);
        Assert.Equal("LISTEN", row.Value.State);
    }

    [Fact]
    public void ParseProcNetLine_returns_null_for_the_header_row_and_junk()
    {
        const string header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";

        Assert.Null(LinuxLiveIocParsers.ParseProcNetLine(header, hasState: true));
        Assert.Null(LinuxLiveIocParsers.ParseProcNetLine("", hasState: true));
        Assert.Null(LinuxLiveIocParsers.ParseProcNetLine("   0: nonsense", hasState: true));
    }
}
