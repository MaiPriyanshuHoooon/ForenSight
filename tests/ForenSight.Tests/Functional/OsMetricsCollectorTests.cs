using ForenSight.Core;
using ForenSight.Modules.Common;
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
// On Windows these build the real volume's full $MFT index; run in parallel on a multi-million-file
// CI disk they starve each other past the hang detector. One at a time, still on the real volume.
[Collection("RealWindowsVolume")]
public sealed class OsMetricsCollectorTests
{
    [Fact]
    public void Outgoing_rdp_merges_the_server_and_recent_lists_into_one_row_per_host()
    {
        var root = new SyntheticKey("ROOT");
        var client = root.Key(@"Software\Microsoft\Terminal Server Client");
        var server = client.Key(@"Servers\10.0.0.5").Str("UsernameHint", @"CORP\alice");
        server.LastWriteUtc = new(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc);
        client.Key("Default").Str("MRU0", "10.0.0.5").Str("MRU1", "files.example");

        var rows = OutgoingRdpCollector.FromHive("windows.artifacts", "bob", SyntheticHive.Build(root)).ToDictionary(f => f.Fields["remote_computer"]!, f => f.Fields);
        Assert.Equal(2, rows.Count);
        Assert.Equal(@"CORP\alice", rows["10.0.0.5"]["signed_in_as"]);
        Assert.Equal("1", rows["10.0.0.5"]["recent_position"]);
        Assert.StartsWith("2026-01-02T03:04:05", rows["10.0.0.5"]["last_saved_utc"]);
        Assert.Null(rows["files.example"]["last_saved_utc"]);
    }

    [Fact]
    public void Bluetooth_devices_decode_on_all_three_systems_and_never_carry_the_pairing_key()
    {
        var root = new SyntheticKey("ROOT");
        var p = root.Key(@"ControlSet001\Services\BTHPORT\Parameters");
        p.Key(@"Devices\a4f6e859e5f8").Bin("Name", "Pixel\0"u8.ToArray()).FileTime("LastConnected", new(2026, 5, 6, 7, 8, 9, DateTimeKind.Utc));
        p.Key(@"Devices\001122334455").Bin("Name", "Heard only\0"u8.ToArray());
        p.Key(@"Keys\ffeeddccbbaa").Bin("a4f6e859e5f8", [0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD]);
        var win = BluetoothDevices.FromWindowsHive("m", SyntheticHive.Build(root), "ControlSet001").ToDictionary(f => f.Fields["name"]!, f => f.Fields);
        Assert.Equal(("A4:F6:E8:59:E5:F8", "yes"), (win["Pixel"]["address"], win["Pixel"]["paired"]));
        Assert.StartsWith("2026-05-06T07:08:09", win["Pixel"]["last_connected_utc"]);
        Assert.Equal("no", win["Heard only"]["paired"]);
        Assert.DoesNotContain(win.Values.SelectMany(f => f.Values), v => v is not null && v.Contains("DEAD", StringComparison.OrdinalIgnoreCase));

        using var tmp = new TempDirectory();
        string Folder(string address) => OperatingSystem.IsWindows() ? address.Replace(':', '-') : address; // Windows allows no ":" in a name
        var dir = Directory.CreateDirectory(Path.Combine(tmp.Path, Folder("FF:EE:DD:CC:BB:AA"), Folder("A4:F6:E8:59:E5:F8"))).FullName;
        File.WriteAllText(Path.Combine(dir, "info"), "[General]\nName=Car Kit\nClass=0x240420\n\n[LinkKey]\nKey=DEADBEEF\nName=wrong\n");
        Directory.CreateDirectory(Path.Combine(tmp.Path, Folder("FF:EE:DD:CC:BB:AA"), "cache"));
        var ctx = new CollectionContext { TargetPath = tmp.Path, OutputDirectory = tmp.Path, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog() };
        var linux = Assert.Single(BluetoothDevices.FromLinux("m", ctx, tmp.Path)).Fields;
        Assert.Equal(("Car Kit", "yes", "Audio or video: car audio"), (linux["name"], linux["paired"], linux["device_type"]));
        Assert.DoesNotContain("DEADBEEF", linux.Values);

        var mac = Assert.Single(BluetoothDevices.ParseMac("m", """{"SPBluetoothDataType":[{"device_connected":[{"Buds":{"device_address":"90:DA:07:9F:5D:DE","device_minorType":"Headset"}}]}]}""")).Fields;
        Assert.Equal(("Buds", "yes"), (mac["name"], mac["connected_now"]));
    }

    [Fact]
    public void System_format_date_is_the_creation_time_of_mft_record_zero()
    {
        var record = new byte[1024];
        "FILE"u8.CopyTo(record);
        BitConverter.GetBytes((ushort)0x38).CopyTo(record, 0x14);
        record[0x38] = 0x10;
        BitConverter.GetBytes((ushort)0x18).CopyTo(record, 0x38 + 0x14);
        BitConverter.GetBytes(new DateTime(2024, 3, 2, 1, 0, 0, DateTimeKind.Utc).ToFileTimeUtc()).CopyTo(record, 0x50);
        Assert.StartsWith("2024-03-02T01:00:00", WindowsOsMetricsParsers.MftCreatedUtc(record));
        Assert.Null(WindowsOsMetricsParsers.MftCreatedUtc(new byte[1024]));
        Assert.Contains("clock", WindowsOsMetricsParsers.FormatDateNote("2026-09-01T09:07:07.4636701Z", "2026-09-01T08:18:57.0000000Z"));
        Assert.Null(WindowsOsMetricsParsers.FormatDateNote("2024-03-02T01:00:00.0000000Z", "2026-09-01T08:18:57.0000000Z"));
        Assert.Null(WindowsOsMetricsParsers.FormatDateNote(null, "2026-09-01T08:18:57.0000000Z"));
    }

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

        // Nothing auto-installed: every installed stanza is a package a person asked for.
        var facts = LinuxOsMetricsCollector.ParseDpkgStatus(
            status.Split('\n'), "crossplatform.osmetrics", "/var/lib/dpkg/status",
            new HashSet<string>(), new HashSet<string>(), new Dictionary<string, string>(),
            out var skipped, out var plumbing, CancellationToken.None);

        Assert.Equal(new[] { "coreutils", "last-stanza-no-trailing-blank-line" },
            facts.Select(f => f.Fields["application"]));
        Assert.Equal(2, skipped); // the deinstall record and the half-installed one
        Assert.Equal(0, plumbing);
        Assert.Equal("8.32-4.1ubuntu1", facts[0].Fields["version"]);
        Assert.Equal("7180", facts[0].Fields["installed_size_kb"]);
        // The two columns that held one identical value on every row of a real host are gone.
        Assert.False(facts[0].Fields.ContainsKey("status"));
        Assert.False(facts[0].Fields.ContainsKey("source"));
    }

    /// <summary>The relevance rule from CLAUDE.md §2b, including the case that makes it non-obvious:
    /// a PRE-INSTALLED application the suspect could have used is kept, while the dependency closure
    /// around it is dropped.</summary>
    [Fact]
    public void Only_user_installed_packages_and_launchable_preinstalled_apps_survive()
    {
        const string status = """
            Package: docker-ce
            Status: install ok installed
            Version: 27.3.1

            Package: firefox
            Status: install ok installed
            Version: 133.0

            Package: libc6
            Status: install ok installed
            Version: 2.40-1

            Package: adwaita-icon-theme
            Status: install ok installed
            Version: 50.0-1
            """;

        // firefox ships with Ubuntu (auto-installed) but owns a desktop entry; libc6 and the icon
        // theme are auto-installed plumbing with nothing launchable in them.
        var auto = new HashSet<string> { "firefox", "libc6", "adwaita-icon-theme" };
        var launchable = new HashSet<string> { "firefox", "docker-ce" };
        var dates = new Dictionary<string, string> { ["docker-ce"] = "2026-06-02" };

        var facts = LinuxOsMetricsCollector.ParseDpkgStatus(
            status.Split('\n'), "crossplatform.osmetrics", "/var/lib/dpkg/status",
            auto, launchable, dates, out _, out var plumbing, CancellationToken.None);

        Assert.Equal(new[] { "docker-ce", "firefox" }, facts.Select(f => f.Fields["application"]));
        Assert.Equal(2, plumbing);
        Assert.Equal("User-installed", facts[0].Fields["install_type"]);
        Assert.Equal("2026-06-02", facts[0].Fields["installed_on"]);
        Assert.Equal("Pre-installed (launchable)", facts[1].Fields["install_type"]);
        // Not in the retained dpkg log window: blank, never invented.
        Assert.Null(facts[1].Fields["installed_on"]);
    }

    /// <summary>With apt's marker file absent nothing may be excluded on that basis — the failure
    /// mode must be a BROADER list, never a silently empty one.</summary>
    [Fact]
    public void Missing_extended_states_excludes_nothing()
    {
        const string status = """
            Package: libc6
            Status: install ok installed
            Version: 2.40-1
            """;

        var facts = LinuxOsMetricsCollector.ParseDpkgStatus(
            status.Split('\n'), "crossplatform.osmetrics", "/var/lib/dpkg/status",
            new HashSet<string>(), new HashSet<string>(), new Dictionary<string, string>(),
            out _, out var plumbing, CancellationToken.None);

        Assert.Single(facts);
        Assert.Equal(0, plumbing);
    }

    /// <summary>Debian's base system is absent from extended_states because it is nothing's
    /// dependency -- so without an explicit test it reads as hand-picked. Measured on the real host:
    /// grep, dash, init, util-linux and seven more surfaced as "User-installed".</summary>
    [Fact]
    public void Debian_base_system_packages_are_not_reported_as_user_installed()
    {
        const string status = """
            Package: grep
            Status: install ok installed
            Priority: required
            Version: 3.12-1

            Package: util-linux
            Status: install ok installed
            Essential: yes
            Version: 2.41-4

            Package: nano
            Status: install ok installed
            Priority: important
            Version: 8.3-1

            Package: cmatrix
            Status: install ok installed
            Priority: optional
            Version: 2.0-6build1
            """;

        // None of them is auto-installed -- that is precisely why the old rule let them through.
        var facts = LinuxOsMetricsCollector.ParseDpkgStatus(
            status.Split('\n'), "crossplatform.osmetrics", "/var/lib/dpkg/status",
            new HashSet<string>(), new HashSet<string>(), new Dictionary<string, string>(),
            out _, out var plumbing, CancellationToken.None);

        Assert.Equal(new[] { "cmatrix" }, facts.Select(f => f.Fields["application"]));
        Assert.Equal("User-installed", facts[0].Fields["install_type"]);
        Assert.Equal(3, plumbing);
    }

    /// <summary>Launchable beats every exclusion: a stock browser the suspect used is evidence
    /// however it arrived, base-system marking included.</summary>
    [Fact]
    public void A_base_system_package_that_ships_a_desktop_entry_is_still_reported()
    {
        const string status = """
            Package: xterm
            Status: install ok installed
            Priority: required
            Version: 401-1
            """;

        var facts = LinuxOsMetricsCollector.ParseDpkgStatus(
            status.Split('\n'), "crossplatform.osmetrics", "/var/lib/dpkg/status",
            new HashSet<string> { "xterm" }, new HashSet<string> { "xterm" },
            new Dictionary<string, string>(), out _, out var plumbing, CancellationToken.None);

        Assert.Single(facts);
        Assert.Equal("Pre-installed (launchable)", facts[0].Fields["install_type"]);
        Assert.Equal(0, plumbing);
    }

    [Fact]
    public void Auto_installed_marker_is_read_per_stanza_not_per_file()
    {
        const string extendedStates = """
            Package: libc6
            Architecture: arm64
            Auto-Installed: 1

            Package: docker-ce
            Architecture: arm64
            Auto-Installed: 0

            Package: fonts-noto
            Architecture: all
            Auto-Installed: 1
            """;

        var auto = LinuxOsMetricsCollector.ReadAutoInstalledPackages(extendedStates.Split('\n'));

        Assert.Equal(new[] { "fonts-noto", "libc6" }, auto.OrderBy(x => x));
        Assert.DoesNotContain("docker-ce", auto); // explicitly 0 must not leak in from the stanza above
    }

    [Fact]
    public void Dpkg_log_yields_the_earliest_install_date_per_package()
    {
        const string log = """
            2026-06-02 18:07:11 install docker-ce:arm64 <none> 27.3.1
            2026-06-02 18:07:19 status installed docker-ce:arm64 27.3.1
            2026-07-14 09:22:33 upgrade docker-ce:arm64 27.3.1 27.4.0
            2026-08-01 10:00:00 install docker-ce:arm64 <none> 28.0.0
            2026-07-14 09:31:02 install code:arm64 <none> 1.96.2
            """;

        var dates = LinuxOsMetricsCollector.ReadFirstInstallDates(log.Split('\n'));

        // Reinstalled in August, but it first arrived in June -- that is the fact being reported.
        Assert.Equal("2026-06-02", dates["docker-ce"]);
        Assert.Equal("2026-07-14", dates["code"]);
        // `upgrade` and `status` lines describe a package already present, so they add nothing.
        Assert.Equal(2, dates.Count);
    }

    [Fact]
    public void Cpu_name_resolves_on_arm_ppc_and_riscv_cpuinfo_layouts_not_just_x86()
    {
        // Verbatim field sets off real hosts: "model name" exists ONLY on x86, so the ARM64 case is
        // the one that silently produced a blank cpu_type before.
        var x86 = Cpuinfo(("model name", "Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz"), ("vendor_id", "GenuineIntel"));
        var arm = Cpuinfo(("BogoMIPS", "48.00"), ("CPU implementer", "0x61"), ("CPU part", "0x000"));
        var armUnknownVendor = Cpuinfo(("CPU implementer", "0xff"));
        var ppc = Cpuinfo(("cpu", "POWER9, altivec supported"));
        var riscv = Cpuinfo(("uarch", "sifive,u74-mc"));

        Assert.Equal("Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz", LinuxOsMetricsCollector.DescribeCpu(x86));
        Assert.Equal("Apple (ARM implementer 0x61, part 0x000)", LinuxOsMetricsCollector.DescribeCpu(arm));
        Assert.Equal("unknown vendor (ARM implementer 0xff)", LinuxOsMetricsCollector.DescribeCpu(armUnknownVendor));
        Assert.Equal("POWER9, altivec supported", LinuxOsMetricsCollector.DescribeCpu(ppc));
        Assert.Equal("sifive,u74-mc", LinuxOsMetricsCollector.DescribeCpu(riscv));

        // No recognisable field at all stays null — honestly unknown, not a fabricated value.
        Assert.Null(LinuxOsMetricsCollector.DescribeCpu(Cpuinfo(("processor", "0"))));
        Assert.Null(LinuxOsMetricsCollector.DescribeCpu(null));
    }

    /// <summary>Tripwire: on a real Linux host /proc/cpuinfo must actually yield a CPU name. Blank here
    /// is the broken-vs-legitimately-empty trap — a real CPU always has an identity.</summary>
    [Fact]
    public void Real_linux_host_cpuinfo_actually_yields_a_cpu_name()
    {
        if (!OperatingSystem.IsLinux()) return;

        var cpu = File.ReadLines("/proc/cpuinfo")
            .Select(l => l.Split(':', 2))
            .Where(p => p.Length == 2 && p[0].Trim().Length > 0)
            .GroupBy(p => p[0].Trim(), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First()[1].Trim(), StringComparer.OrdinalIgnoreCase);

        Assert.False(string.IsNullOrWhiteSpace(LinuxOsMetricsCollector.DescribeCpu(cpu)),
            "cpu_type resolved to blank against this host's real /proc/cpuinfo — the collector is not " +
            "reading a field this architecture actually emits.");
    }

    /// <summary>Tripwire for the usr-merge double-count: /lib and /usr/lib are the SAME directory on
    /// every mainstream distro, and resolving only the final path component does not reveal it — which
    /// is how 620 systemd-unit facts were reported where 319 units exist.</summary>
    [Fact]
    public void Usr_merged_lib_paths_canonicalize_to_one_directory()
    {
        if (!OperatingSystem.IsLinux()) return;
        if (new DirectoryInfo("/lib").ResolveLinkTarget(returnFinalTarget: true) is null)
            return; // a genuinely non-usr-merged host: nothing to dedupe

        Assert.Equal(LinuxPaths.Canonicalize("/usr/lib/systemd/system"),
                     LinuxPaths.Canonicalize("/lib/systemd/system"));

        // Distinct directories must still compare distinct — a canonicalizer that collapses
        // everything would silently drop real artifacts.
        Assert.NotEqual(LinuxPaths.Canonicalize("/etc/systemd/system"),
                        LinuxPaths.Canonicalize("/usr/lib/systemd/system"));

        // A path that does not exist must not throw and must round-trip unchanged.
        Assert.Equal("/no/such/dir/here", LinuxPaths.Canonicalize("/no/such/dir/here"));
    }

    private static Dictionary<string, string> Cpuinfo(params (string Key, string Value)[] fields) =>
        fields.ToDictionary(f => f.Key, f => f.Value, StringComparer.OrdinalIgnoreCase);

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
