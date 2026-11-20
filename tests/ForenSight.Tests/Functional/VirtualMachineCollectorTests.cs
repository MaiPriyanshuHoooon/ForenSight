using System.Buffers.Binary;
using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// VM intelligence: which machines are registered (and whether their files are even on this host),
/// and what a virtual disk declares. Fixtures are synthetic headers — never real case data.
/// </summary>
public sealed class VirtualMachineCollectorTests
{
    private static (IReadOnlyList<Fact> Facts, FootprintLog Footprint) Run(
        Action<string> seed, IReadOnlyList<Fact>? walkFacts = null)
    {
        using var home = new TempDirectory();
        seed(home.Path);
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = home.Path,
            OutputDirectory = home.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = home.Path,
            HomeDirectoryOverride = home.Path,
        };

            return (VirtualMachineCollector.Collect("test.module", walkFacts ?? Array.Empty<Fact>(), context), footprint);
    }

    private static Fact DiskWalkFact(string path) =>
        new("test.module", "Virtual Machine Disk Files", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["category"] = "Virtual Machine Disk Files", ["path"] = path });

    [Fact]
    public void A_registered_vm_whose_files_are_not_on_this_host_is_flagged()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        var (facts, footprint) = Run(home =>
        {
            var directory = Path.Combine(home, "Library", "Application Support", "VMware Fusion");
            Directory.CreateDirectory(directory);
            File.WriteAllText(Path.Combine(directory, "vmInventory"),
                """
                vmlist2.config = "/Volumes/NOT-MOUNTED/win11.vmwarevm/win11.vmx"
                vmlist2.DisplayName = "Windows 11 64-bit Arm"
                vmlist2.State = "locked"
                vmlist2.UUID = "56 4d d6 42"
                """);
        });

        var fact = Assert.Single(facts);
        Assert.Equal("Windows 11 64-bit Arm", fact.Fields["vm_name"]);
        // The seizure-scope signal: this VM's whole filesystem is on media that is not here.
        Assert.Equal("False", fact.Fields["config_present"]);
        Assert.Equal("locked", fact.Fields["state"]);
        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("does not resolve on this host", StringComparison.Ordinal));
    }

    [Fact]
    public void No_registry_discloses_that_this_is_not_evidence_of_no_vm()
    {
        var (_, footprint) = Run(_ => { });
        var entry = Assert.Single(footprint.Snapshot(),
            e => e.Detail.Contains("no hypervisor machine registry", StringComparison.Ordinal));
        Assert.Contains("not 'no virtual machine exists'", entry.Detail);
    }

    [Theory]
    [InlineData("qcow2", 220L * 1024 * 1024 * 1024, "QCOW3")]
    [InlineData("vmdk", 80L * 1024 * 1024 * 1024, "VMDK (sparse extent)")]
    [InlineData("vdi", 50L * 1024 * 1024 * 1024, "VDI")]
    public void Disk_headers_yield_format_and_declared_virtual_capacity(string kind, long expected, string format)
    {
        using var directory = new TempDirectory();
        var path = Path.Combine(directory.Path, "image." + kind);
        File.WriteAllBytes(path, kind switch
        {
            "qcow2" => Qcow2(expected),
            "vmdk" => VmdkSparse(expected),
            _ => Vdi(expected),
        });

        var (facts, _) = Run(_ => { }, new[] { DiskWalkFact(path) });
        var fact = Assert.Single(facts);
        Assert.Equal(format, fact.Fields["disk_format"]);
        Assert.Equal(expected.ToString(), fact.Fields["virtual_capacity_bytes"]);
    }

    [Fact]
    public void A_virtual_disk_states_plainly_that_its_contents_were_not_examined()
    {
        using var directory = new TempDirectory();
        var path = Path.Combine(directory.Path, "big.qcow2");
        File.WriteAllBytes(path, Qcow2(220L * 1024 * 1024 * 1024));

        var (facts, footprint) = Run(_ => { }, new[] { DiskWalkFact(path) });
        var fact = Assert.Single(facts);

        // Silence about an unscanned filesystem reads as "nothing found". It must not.
        Assert.Equal("False", fact.Fields["contents_examined"]);
        Assert.Contains("not scanned", fact.Fields["examination_note"]!);
        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("contents were not examined", StringComparison.Ordinal) &&
            e.Detail.Contains("does not show the disk is empty", StringComparison.Ordinal));
    }

    [Fact]
    public void An_unmatched_magic_says_so_rather_than_claiming_the_extension_was_verified()
    {
        using var directory = new TempDirectory();
        var path = Path.Combine(directory.Path, "claimed.vhd");
        File.WriteAllBytes(path, new byte[600]); // VHD's magic is in the FOOTER, not read here

        var (facts, _) = Run(_ => { }, new[] { DiskWalkFact(path) });
        Assert.Contains("magic not matched", Assert.Single(facts).Fields["disk_format"]!);
    }

    private static byte[] Qcow2(long virtualSize)
    {
        var header = new byte[512];
        "QFIû"u8.CopyTo(header);
        header[3] = 0xFB;
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(4, 4), 3);
        BinaryPrimitives.WriteInt64BigEndian(header.AsSpan(24, 8), virtualSize);
        return header;
    }

    private static byte[] VmdkSparse(long virtualSize)
    {
        var header = new byte[512];
        "KDMV"u8.CopyTo(header);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(4, 4), 1);
        BinaryPrimitives.WriteInt64LittleEndian(header.AsSpan(12, 8), virtualSize / 512);
        return header;
    }

    private static byte[] Vdi(long virtualSize)
    {
        var header = new byte[0x200];
        // Written as the LITERAL bytes a real VirtualBox image carries at 0x40. The previous
        // fixture used WriteUInt32LittleEndian(0x7F10DABE), which lays down BE DA 10 7F — a byte
        // order no VirtualBox has ever produced — so it agreed with a collector bug instead of
        // catching it. Building from real bytes is what makes this test able to fail.
        new byte[] { 0x7F, 0x10, 0xDA, 0xBE }.CopyTo(header, 64);
        BinaryPrimitives.WriteInt64LittleEndian(header.AsSpan(0x170, 8), virtualSize);
        return header;
    }

    [Fact]
    public void The_vdi_fixture_carries_the_byte_order_a_real_image_has()
    {
        // Guards the guard: if someone "simplifies" Vdi() back to a WriteUInt32 call, this fails.
        var header = Vdi(1024);
        Assert.Equal(new byte[] { 0x7F, 0x10, 0xDA, 0xBE }, header[64..68]);
        Assert.Equal(0xBEDA107Fu, BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(64, 4)));
    }

    // ---- V1 (CLAUDE.md §2c): one row per logical disk ----

    private static Fact WalkRow(string path, string created, string modified, string verified = "True") =>
        new("test.module", "Virtual Machine Disk Files", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["category"] = "Virtual Machine Disk Files", ["path"] = path, ["matched_name"] = Path.GetFileName(path),
                ["size_bytes"] = new FileInfo(path).Length.ToString(), ["created_utc"] = created, ["modified_utc"] = modified,
                ["accessed_utc"] = modified, ["signatureVerified"] = verified, ["onRemovableMedia"] = "False", ["record_type"] = "installed item",
            });

    [Fact]
    public void A_split_vmware_disk_and_its_snapshot_chain_become_one_row_each_with_every_piece_named()
    {
        using var directory = new TempDirectory();
        var vm = Path.Combine(directory.Path, "Win.vmwarevm");
        Directory.CreateDirectory(vm);
        string W(string name, byte[] bytes) { var p = Path.Combine(vm, name); File.WriteAllBytes(p, bytes); return p; }
        var descriptor = "# Disk DescriptorFile\nversion=1\n"u8.ToArray();
        var walk = new List<Fact>
        {
            WalkRow(W("Virtual Disk.vmdk", descriptor), "2026-01-02T00:00:00Z", "2026-01-02T00:00:00Z"),
            WalkRow(W("Virtual Disk-s001.vmdk", VmdkSparse(1L << 30)), "2026-01-01T00:00:00Z", "2026-03-01T00:00:00Z"),
            WalkRow(W("Virtual Disk-s002.vmdk", VmdkSparse(1L << 30)), "2026-01-03T00:00:00Z", "2026-02-01T00:00:00Z", "False"),
            WalkRow(W("Virtual Disk-s003.vmdk", VmdkSparse(1L << 30)), "2026-01-03T00:00:00Z", "2026-02-01T00:00:00Z"),
            WalkRow(W("Virtual Disk-000002.vmdk", descriptor), "2026-04-01T00:00:00Z", "2026-04-01T00:00:00Z"),
            WalkRow(W("Virtual Disk-000002-s001.vmdk", VmdkSparse(1L << 30)), "2026-04-01T00:00:00Z", "2026-05-01T00:00:00Z"),
            WalkRow(W("Virtual Disk-000002-s002.vmdk", VmdkSparse(1L << 30)), "2026-04-01T00:00:00Z", "2026-05-02T00:00:00Z"),
        };
        var lone = Path.Combine(directory.Path, "lone.qcow2");
        File.WriteAllBytes(lone, Qcow2(1L << 34));
        walk.Add(WalkRow(lone, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"));
        var junk = Path.Combine(directory.Path, "broken.vdi");
        File.WriteAllBytes(junk, new byte[100]);
        walk.Add(WalkRow(junk, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", "False"));

        var (facts, footprint) = Run(_ => { }, walk);
        var disks = facts.Where(f => f.SubArtifact == "Virtual Machine Disk Files").ToDictionary(f => Path.GetFileName(f.Fields["path"]!));
        Assert.Equal(new[] { "Virtual Disk-000002.vmdk", "Virtual Disk.vmdk", "broken.vdi", "lone.qcow2" }, disks.Keys.Order(StringComparer.Ordinal));

        var main = disks["Virtual Disk.vmdk"].Fields;
        Assert.Equal("4", main["extent_count"]);
        Assert.Equal("Virtual Disk-s001.vmdk | Virtual Disk-s002.vmdk | Virtual Disk-s003.vmdk | Virtual Disk.vmdk", main["extents"]);
        Assert.Equal("8", main["record_count"]);
        Assert.Equal((3L << 30).ToString(), main["virtual_capacity_bytes"]); // descriptor carries none; summed over extents
        Assert.Equal("2026-01-01T00:00:00Z", main["created_utc"]);
        Assert.Equal("2026-03-01T00:00:00Z", main["modified_utc"]);
        Assert.Equal("False", main["signatureVerified"]);
        Assert.Equal("virtual disk", main["record_type"]);
        Assert.Contains("header only", main["examination_note"]!);
        Assert.Equal(walk.Take(4).Sum(f => long.Parse(f.Fields["size_bytes"]!)).ToString(), main["size_bytes"]);
        Assert.Equal("3", disks["Virtual Disk-000002.vmdk"].Fields["extent_count"]);
        Assert.Equal("1", disks["lone.qcow2"].Fields["extent_count"]);
        Assert.Equal("QCOW3", disks["lone.qcow2"].Fields["disk_format"]);
        // An unrecognised image still appears, saying its magic was not matched.
        Assert.Contains("magic not matched", disks["broken.vdi"].Fields["disk_format"]!);

        // Every walk row's file is named by exactly one disk row: the module drops only those.
        var covered = disks.Values.SelectMany(VirtualMachineCollector.PiecePaths).ToList();
        Assert.Equal(walk.Select(f => f.Fields["path"]!).Order(StringComparer.Ordinal), covered.Order(StringComparer.Ordinal));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("18 file rows consolidated into 4 disks (5 extents collapsed)", StringComparison.Ordinal));
    }

    [Fact]
    public void Disks_differing_only_by_case_stay_two_disks_and_each_names_its_own_piece()
    {
        using var directory = new TempDirectory();
        Fact Row(string name) => new("test.module", "Virtual Machine Disk Files", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["category"] = "Virtual Machine Disk Files", ["path"] = Path.Combine(directory.Path, name), ["size_bytes"] = "1" });
        var walk = new[] { Row("Disk.vmdk"), Row("disk.vmdk") };   // two files on a case-sensitive volume; never opened here

        var (facts, _) = Run(_ => { }, walk);
        Assert.Equal(2, facts.Count);
        Assert.Equal(walk.Select(f => f.Fields["path"]!).Order(StringComparer.Ordinal),
            facts.SelectMany(VirtualMachineCollector.PiecePaths).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void A_disk_whose_header_cannot_be_read_still_gets_its_row_from_the_walk()
    {
        using var directory = new TempDirectory();
        var gone = Path.Combine(directory.Path, "vanished.vdi");
        var row = new Fact("test.module", "Virtual Machine Disk Files", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["category"] = "Virtual Machine Disk Files", ["path"] = gone, ["size_bytes"] = "42" });

        var (facts, _) = Run(_ => { }, new[] { row });
        var fact = Assert.Single(facts);
        Assert.Equal(gone, fact.Fields["path"]);
        Assert.Equal("42", fact.Fields["size_bytes"]);
        Assert.Null(fact.Fields["disk_format"]);
        Assert.Equal("1", fact.Fields["record_count"]);
    }

    [Theory]
    [InlineData("/v/Virtual Disk-s001.vmdk", "/v/Virtual Disk.vmdk")]
    [InlineData("/v/Virtual Disk-000002-s017.vmdk", "/v/Virtual Disk-000002.vmdk")]
    [InlineData("/v/disk-flat.vmdk", "/v/disk.vmdk")]
    [InlineData("/v/win7-work.qcow2", "/v/win7-work.qcow2")]
    [InlineData("/v/my-s001.vdi", "/v/my-s001.vdi")] // only VMDK extents fold
    public void Extent_files_map_to_their_descriptor(string path, string key)
    {
        if (OperatingSystem.IsWindows()) return; // Path.Combine separators differ
        Assert.Equal(key, VirtualMachineCollector.LogicalDiskKey(path));
    }
}
