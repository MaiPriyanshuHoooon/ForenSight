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
            e.Detail.Contains("does NOT resolve on this host", StringComparison.Ordinal));
    }

    [Fact]
    public void No_registry_discloses_that_this_is_not_evidence_of_no_vm()
    {
        var (_, footprint) = Run(_ => { });
        var entry = Assert.Single(footprint.Snapshot(),
            e => e.Detail.Contains("no hypervisor machine registry", StringComparison.Ordinal));
        Assert.Contains("NOT 'no virtual machine exists'", entry.Detail);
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
        Assert.Contains("NOT scanned", fact.Fields["examination_note"]!);
        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("CONTENTS WERE NOT EXAMINED", StringComparison.Ordinal) &&
            e.Detail.Contains("NOT evidence the disk is clean", StringComparison.Ordinal));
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
}
