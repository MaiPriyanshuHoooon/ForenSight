using ForenSight.Modules.MacOS;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Checks for <see cref="MacOsVolatileStateParsers"/> — the §8.2 logical volatile-state pure
/// parsers (docs/decisions/ram-acquisition.md §6 Q3). Fixtures here are SYNTHETIC strings built to
/// the documented `vm_stat`/`memory_pressure -Q`/`sysctl vm.swapusage`/`system_profiler
/// SPHardwareDataType`/`vmmap --summary`/`ps -axo pid=,rss=,comm=` output shapes — never real case
/// data. (<see cref="RamAcquisitionModuleTests"/> separately exercises these same parsers against
/// REAL captured output on this Apple-Silicon dev host, end to end through the collector.)
/// </summary>
public sealed class MacOsVolatileStateParsersTests
{
    // ---- vm_stat ------------------------------------------------------------------------------

    [Fact]
    public void ParseVmStat_normalizes_page_counts_to_bytes_using_the_page_size_header()
    {
        const string output = """
        Mach Virtual Memory Statistics: (page size of 16384 bytes)
        Pages free:                             12345.
        Pages active:                           67890.
        Pages inactive:                         111.
        Pages speculative:                      222.
        Pages wired down:                       333.
        "Pages occupied by compressor":         444.
        Anonymous pages:                        555.
        File-backed pages:                      666.
        """;

        var (pageSize, pages) = MacOsVolatileStateParsers.ParseVmStat(output);

        Assert.Equal(16384, pageSize);
        Assert.Equal(12345, pages["Pages free"]);
        Assert.Equal(67890, pages["Pages active"]);
        // The quoted key form must have its surrounding quotes trimmed off.
        Assert.Equal(444, pages["Pages occupied by compressor"]);
        Assert.Equal(555, pages["Anonymous pages"]);
    }

    [Fact]
    public void ParseVmStat_returns_zero_page_size_and_empty_pages_on_empty_or_malformed_input()
    {
        var (pageSize1, pages1) = MacOsVolatileStateParsers.ParseVmStat("");
        Assert.Equal(0, pageSize1);
        Assert.Empty(pages1);

        var (pageSize2, pages2) = MacOsVolatileStateParsers.ParseVmStat("not vm_stat output at all\nneither is this");
        Assert.Equal(0, pageSize2);
        Assert.Empty(pages2);
    }

    // ---- memory_pressure -Q --------------------------------------------------------------------

    [Fact]
    public void ParseMemoryPressure_extracts_total_pages_pagesize_and_free_percent()
    {
        const string output =
            "System-wide memory free percentage: 55%\n" +
            "The system has 12345678 (753 pages with a page size of 16384) bytes free memory.\n";

        var (total, pages, pageSize, freePct) = MacOsVolatileStateParsers.ParseMemoryPressure(output);

        Assert.Equal(12345678, total);
        Assert.Equal(753, pages);
        Assert.Equal(16384, pageSize);
        Assert.Equal(55, freePct);
    }

    [Fact]
    public void ParseMemoryPressure_returns_all_nulls_on_malformed_input_never_throws()
    {
        var (total, pages, pageSize, freePct) = MacOsVolatileStateParsers.ParseMemoryPressure("garbage, not the expected shape at all");
        Assert.Null(total);
        Assert.Null(pages);
        Assert.Null(pageSize);
        Assert.Null(freePct);
    }

    // ---- sysctl vm.swapusage --------------------------------------------------------------------

    [Fact]
    public void ParseSwapUsage_extracts_total_used_free_and_flags_encrypted_when_present()
    {
        const string output = "vm.swapusage: total = 2048.00M  used = 512.00M  free = 1536.00M  (encrypted)\n";
        var swap = MacOsVolatileStateParsers.ParseSwapUsage(output);

        Assert.NotNull(swap);
        Assert.Equal("2048.00M", swap!.Value.Total);
        Assert.Equal("512.00M", swap.Value.Used);
        Assert.Equal("1536.00M", swap.Value.Free);
        Assert.True(swap.Value.Encrypted);
    }

    [Fact]
    public void ParseSwapUsage_treats_absence_of_the_encrypted_marker_as_not_encrypted()
    {
        const string output = "vm.swapusage: total = 0.00M  used = 0.00M  free = 0.00M\n";
        var swap = MacOsVolatileStateParsers.ParseSwapUsage(output);

        Assert.NotNull(swap);
        Assert.False(swap!.Value.Encrypted);
    }

    [Fact]
    public void ParseSwapUsage_returns_null_on_malformed_input_never_throws()
    {
        Assert.Null(MacOsVolatileStateParsers.ParseSwapUsage(""));
        Assert.Null(MacOsVolatileStateParsers.ParseSwapUsage("not the expected sysctl shape"));
    }

    // ---- system_profiler SPHardwareDataType ------------------------------------------------------

    [Fact]
    public void ParseHardware_extracts_key_value_pairs_from_the_indented_block()
    {
        const string output = """
        Hardware:

            Hardware Overview:

              Model Name: MacBook Pro
              Model Identifier: Mac14,7
              Chip: Apple M2
              Total Number of Cores: 8 (4 performance and 4 efficiency)
              Memory: 16 GB
        """;

        var hw = MacOsVolatileStateParsers.ParseHardware(output);

        Assert.Equal("MacBook Pro", hw["Model Name"]);
        Assert.Equal("Mac14,7", hw["Model Identifier"]);
        Assert.Equal("Apple M2", hw["Chip"]);
        Assert.Equal("16 GB", hw["Memory"]);
        Assert.Contains("8", hw["Total Number of Cores"]);
    }

    [Fact]
    public void ParseHardware_returns_empty_map_on_empty_input_never_throws()
    {
        Assert.Empty(MacOsVolatileStateParsers.ParseHardware(""));
        Assert.Empty(MacOsVolatileStateParsers.ParseHardware("no colons here at all"));
    }

    // ---- vmmap --summary <pid> -------------------------------------------------------------------

    [Fact]
    public void ParseVmmapTotal_extracts_the_total_rows_four_size_fields()
    {
        const string output = """
        ==== Summary for process 1234
        Virtual Memory Map of process 1234
        REGION TYPE                      VIRTUAL
        ===========                      =======
        TOTAL                            831.7M   445.2M    12.3M    0K
        """;

        var total = MacOsVolatileStateParsers.ParseVmmapTotal(output);

        Assert.NotNull(total);
        Assert.Equal("831.7M", total!.Value.Virtual);
        Assert.Equal("445.2M", total.Value.Resident);
        Assert.Equal("12.3M", total.Value.Dirty);
        Assert.Equal("0K", total.Value.Swapped);
    }

    [Fact]
    public void ParseVmmapTotal_returns_null_when_no_total_row_present()
    {
        Assert.Null(MacOsVolatileStateParsers.ParseVmmapTotal("permission denied\n"));
        Assert.Null(MacOsVolatileStateParsers.ParseVmmapTotal(""));
    }

    // ---- ps -axo pid=,rss=,comm= ------------------------------------------------------------------

    [Fact]
    public void ParsePsRssLine_extracts_pid_rss_and_preserves_spaces_in_the_command()
    {
        var row = MacOsVolatileStateParsers.ParsePsRssLine("  1234   56789 /Applications/Some App.app/Contents/MacOS/Some App");
        Assert.NotNull(row);
        Assert.Equal(1234, row!.Value.Pid);
        Assert.Equal(56789, row.Value.RssKb);
        Assert.Equal("/Applications/Some App.app/Contents/MacOS/Some App", row.Value.Command);
    }

    [Fact]
    public void ParsePsRssLine_returns_null_on_malformed_or_empty_lines()
    {
        Assert.Null(MacOsVolatileStateParsers.ParsePsRssLine(""));
        Assert.Null(MacOsVolatileStateParsers.ParsePsRssLine("   "));
        Assert.Null(MacOsVolatileStateParsers.ParsePsRssLine("notanumber alsonotanumber /bin/x"));
        Assert.Null(MacOsVolatileStateParsers.ParsePsRssLine("1234 56789")); // missing command field
    }

    // ---- hostile/garbage input across every parser — never throw ----------------------------------

    [Fact]
    public void Every_parser_never_throws_on_hostile_or_pathological_input()
    {
        foreach (var pathological in new[]
        {
            "", "   ", "\n\n\n", new string('X', 20_000),
            " control\tbytes\rembedded",
            "TOTAL not enough tokens",
            ":::::::",
        })
        {
            _ = MacOsVolatileStateParsers.ParseVmStat(pathological);
            _ = MacOsVolatileStateParsers.ParseMemoryPressure(pathological);
            _ = MacOsVolatileStateParsers.ParseSwapUsage(pathological);
            _ = MacOsVolatileStateParsers.ParseHardware(pathological);
            _ = MacOsVolatileStateParsers.ParseVmmapTotal(pathological);
            _ = MacOsVolatileStateParsers.ParsePsRssLine(pathological); // must not throw
        }
    }
}
