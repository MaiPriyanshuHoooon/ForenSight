using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using ForenSight.Modules.Linux;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #1 OS Artifacts — the Windows and Linux sub-collectors (previously stubs, osm-1).
///
/// The two PATH TRIPWIRES below exist because of this codebase's own blind spot (CLAUDE.md, the
/// FsEventsCollector bug): "degrade to empty and disclose" makes a BROKEN collector and a legitimately
/// EMPTY one indistinguishable, and a synthetic-fixture test builds its own tree so it never touches
/// the real OS location at all. These assert the actual candidate paths resolve on the matching host,
/// and skip cleanly elsewhere — so a wrong path fails a test instead of silently reporting nothing.
/// </summary>
public sealed class OsMetricsCollectorTests
{
    // ---- path tripwires (real host, matching OS only) --------------------------------------------

    [Fact]
    public void Windows_hive_paths_actually_resolve_on_a_real_windows_host()
    {
        if (!OperatingSystem.IsWindows()) return;

        var config = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "config");
        Assert.True(File.Exists(Path.Combine(config, "SOFTWARE")),
            $"The SOFTWARE hive does not exist at '{config}' — every hive-backed OS Artifacts sub-artifact " +
            "would return a silent empty result on this host.");
        Assert.True(File.Exists(Path.Combine(config, "SYSTEM")),
            $"The SYSTEM hive does not exist at '{config}'.");

        var usersRoot = Directory.GetParent(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile))?.FullName;
        Assert.True(usersRoot is not null && Directory.Exists(usersRoot),
            "The Users root could not be resolved — per-user NTUSER.DAT reads (mapped drives, per-user " +
            "installed apps) would silently collect nothing.");
    }

    [Fact]
    public void Linux_config_paths_actually_resolve_on_a_real_linux_host()
    {
        if (!OperatingSystem.IsLinux()) return;

        // These three exist on every systemd-era Linux regardless of distribution or privilege.
        Assert.True(File.Exists("/etc/os-release") || File.Exists("/usr/lib/os-release"),
            "Neither /etc/os-release nor /usr/lib/os-release exists — OS Install Info would return empty.");
        Assert.True(File.Exists("/proc/mounts"), "/proc/mounts does not exist — Mapped Network Drives would return empty.");
        Assert.True(Directory.Exists("/sys/bus/usb/devices"), "/sys/bus/usb/devices does not exist — USB devices would return empty.");

        // Distribution-dependent, so not an assertion — but at least ONE package source must exist,
        // or this host's installed-application list comes from nowhere at all.
        Assert.True(File.Exists("/var/lib/dpkg/status") || Directory.Exists("/var/lib/rpm"),
            "Neither the dpkg status database nor an RPM database exists — no installed-package source " +
            "on this host is covered by this build (Arch/Alpine/NixOS are known-uncovered).");
    }

    /// <summary>Guards the whole module against a vacuous pass: on its OWN host it must produce facts.
    /// Windows/Linux runs happen on the VMs; on the macOS dev host this covers the macOS collector.</summary>
    [Fact]
    public async Task Os_artifacts_produces_facts_on_the_host_it_is_running_on()
    {
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = OperatingSystem.IsWindows() ? "C:" : "/",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
        };

        var facts = await new OsMetricsModule().CollectAsync(context, CancellationToken.None);

        Assert.NotEmpty(facts);
        Assert.Contains(footprint.Snapshot(), e => e.Kind == FootprintKind.Elevation);
    }

    /// <summary>A wrong-OS host must gate to empty cleanly, never throw (§4).</summary>
    [Theory]
    [InlineData(HostOs.Windows)]
    [InlineData(HostOs.MacOS)]
    [InlineData(HostOs.Linux)]
    public async Task A_foreign_host_os_gates_to_empty_instead_of_throwing(HostOs hostOs)
    {
        if (hostOs == HostOsDetector.Current) return;

        var context = new CollectionContext
        {
            TargetPath = hostOs == HostOs.Windows ? "C:" : "/",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = hostOs,
        };

        Assert.Empty(await new OsMetricsModule().CollectAsync(context, CancellationToken.None));
    }

    // ---- Windows parsers -------------------------------------------------------------------------

    [Fact]
    public void NetworkList_SYSTEMTIME_blob_decodes_to_the_recorded_local_moment()
    {
        // 2024-03-07 14:09:33.512, the on-disk SYSTEMTIME layout the NetworkList keys use:
        // year, month, dayOfWeek, day, hour, minute, second, milliseconds — all UInt16 LE.
        var raw = new byte[16];
        void Put(int offset, ushort v) => BitConverter.GetBytes(v).CopyTo(raw, offset);
        Put(0, 2024); Put(2, 3); Put(4, 4); Put(6, 7);
        Put(8, 14); Put(10, 9); Put(12, 33); Put(14, 512);

        // Rendered as recorded, with no 'Z' — the registry never claimed UTC (see the decoder's doc).
        Assert.Equal("2024-03-07T14:09:33.512 (machine local time)",
            WindowsOsMetricsParsers.SystemTimeToLocalString(raw));
    }

    [Theory]
    [InlineData(null)]
    [InlineData(0)]
    [InlineData(8)]
    public void A_malformed_SYSTEMTIME_blob_yields_null_rather_than_a_fabricated_date(int? length)
    {
        Assert.Null(WindowsOsMetricsParsers.SystemTimeToLocalString(length is null ? null : new byte[length.Value]));
    }

    [Fact]
    public void An_out_of_range_SYSTEMTIME_month_yields_null_rather_than_throwing()
    {
        var raw = new byte[16];
        BitConverter.GetBytes((ushort)2024).CopyTo(raw, 0);
        BitConverter.GetBytes((ushort)77).CopyTo(raw, 2); // month 77
        BitConverter.GetBytes((ushort)1).CopyTo(raw, 6);

        Assert.Null(WindowsOsMetricsParsers.SystemTimeToLocalString(raw));
    }

    [Fact]
    public void Netsh_profile_list_and_key_content_are_parsed_from_english_labels()
    {
        const string profiles = """

            Profiles on interface Wi-Fi:

            User profiles
            -------------
                All User Profile     : HomeNet
                All User Profile     : Cafe Wi-Fi 5G

            """;
        Assert.Equal(new[] { "HomeNet", "Cafe Wi-Fi 5G" }, WindowsOsMetricsParsers.ParseProfileNames(profiles));

        const string profileDetail = """
            Security settings
            -----------------
                Authentication         : WPA2-Personal
                Key Content            : hunter2:with:colons
            """;
        Assert.Equal("hunter2:with:colons", WindowsOsMetricsParsers.ParseLabelled(profileDetail, "Key Content"));
        Assert.Null(WindowsOsMetricsParsers.ParseLabelled(profileDetail, "Cost"));
    }

    [Fact]
    public void Localized_netsh_output_parses_to_nothing_rather_than_to_wrong_values()
    {
        // The exact shape that silently emitted zero facts on a non-English Windows once before —
        // the collector's own disclosure covers it; this pins that it never mis-parses instead.
        const string german = "    Profil für alle Benutzer  : Heimnetz";
        Assert.Empty(WindowsOsMetricsParsers.ParseProfileNames(german));
    }

    [Theory]
    // The exact value the first real Windows VM run reported as "4294966966": Bias is a SIGNED
    // minute count in a REG_DWORD, and India (UTC+5:30) stores it as 0xfffffeb6 = -330.
    [InlineData("4294966966", "-330", "UTC+05:30")]
    [InlineData("0", "0", "UTC+00:00")]
    [InlineData("300", "300", "UTC-05:00")]   // US Eastern standard time
    [InlineData("4294966096", "-1200", null)]  // beyond any real offset — no offset claimed
    [InlineData("not-a-number", null, null)]
    public void TimeZone_bias_is_read_as_a_signed_value_not_an_unsigned_one(string raw, string? bias, string? offset)
    {
        var decoded = WindowsOsMetricsParsers.DecodeTimeZoneBias(raw);
        Assert.Equal(bias, decoded.BiasMinutes);
        Assert.Equal(offset, decoded.UtcOffset);
    }

    // ---- Linux parsers ---------------------------------------------------------------------------

    [Fact]
    public void Dpkg_status_stanzas_yield_only_the_installed_packages()
    {
        const string status = """
            Package: coreutils
            Status: install ok installed
            Version: 8.32-4.1ubuntu1
            Maintainer: Ubuntu Developers <foo@example.com>
            Architecture: amd64
            Installed-Size: 7180
            Description: core utilities
             a continuation line: not a field
             Status: install ok installed

            Package: removed-but-configured
            Status: deinstall ok config-files
            Version: 1.0

            Package: half-installed-thing
            Status: install ok half-installed
            Version: 2.0

            Package: last-stanza-no-trailing-blank-line
            Status: install ok installed
            Version: 3.0
            """;

        var facts = LinuxOsMetricsCollector.ParseDpkgStatus(
            status.Split('\n'), "crossplatform.osmetrics", "/var/lib/dpkg/status", out var skipped, CancellationToken.None);

        Assert.Equal(new[] { "coreutils", "last-stanza-no-trailing-blank-line" },
            facts.Select(f => f.Fields["name"]));
        Assert.Equal(2, skipped); // the deinstall record and the half-installed one
        Assert.Equal("8.32-4.1ubuntu1", facts[0].Fields["version"]);
        Assert.Equal("7180", facts[0].Fields["installed_size_kb"]);
        // The indented "Status:" inside Description must not overwrite the real Status field.
        Assert.Equal("install ok installed", facts[0].Fields["status"]);
    }

    [Theory]
    [InlineData(@"/mnt/share", "/mnt/share")]
    [InlineData(@"/mnt/my\040share", "/mnt/my share")]
    [InlineData(@"/mnt/tab\011here", "/mnt/tab\there")]
    [InlineData(@"/mnt/back\\slash", @"/mnt/back\\slash")]  // not a valid octal escape — untouched
    [InlineData(@"/mnt/trailing\", @"/mnt/trailing\")]      // truncated escape must not throw
    public void Proc_mounts_octal_escapes_are_decoded_without_choking_on_invalid_ones(string raw, string expected)
    {
        Assert.Equal(expected, LinuxOsMetricsCollector.UnescapeMountPath(raw));
    }
}
