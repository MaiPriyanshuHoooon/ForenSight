using System.Text;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #15 phase-1b (docs/gateways/filesystem-system-artifacts.md §6.5, table row "1b"):
/// LNK/JumpLists + Scheduled Tasks. Both money-path parsers here are hand-rolled (no EZ Lnk/JumpList
/// library in the offline mirror; Scheduled Tasks is stdlib XML by design) — <see cref="LnkParser"/>
/// against synthetic/crafted ShellLink byte arrays, <see cref="ScheduledTasksCollector.ParseTaskXml"/>
/// against synthetic/malformed Task Scheduler XML. Neither needs a real Windows host. Never real case
/// data.
/// </summary>
public sealed class WindowsArtifactsPhase1bTests
{
    // ---- LnkParser ---------------------------------------------------------------------------

    private static readonly byte[] ShellLinkClsidBytes =
    {
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
    };

    private const uint FlagHasLinkTargetIDList = 0x0001;
    private const uint FlagHasLinkInfo = 0x0002;

    private static byte[] BuildHeader(
        uint flags, long creationFileTime = 0, long accessFileTime = 0, long writeFileTime = 0, uint fileSize = 0)
    {
        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms);
        w.Write(76u);                    // HeaderSize
        w.Write(ShellLinkClsidBytes);     // LinkCLSID
        w.Write(flags);                  // LinkFlags
        w.Write(0u);                     // FileAttributes
        w.Write(creationFileTime);
        w.Write(accessFileTime);
        w.Write(writeFileTime);
        w.Write(fileSize);
        w.Write(0u);                     // IconIndex
        w.Write(0u);                     // ShowCommand
        w.Write((ushort)0);              // HotKey
        w.Write((ushort)0);              // Reserved1
        w.Write(0u);                     // Reserved2
        w.Write(0u);                     // Reserved3
        return ms.ToArray();
    }

    private static byte[] BuildLnk(byte[] header, byte[]? linkTargetIdList = null, byte[]? linkInfo = null)
    {
        using var ms = new MemoryStream();
        ms.Write(header);
        if (linkTargetIdList is not null)
        {
            using var w = new BinaryWriter(ms, Encoding.ASCII, leaveOpen: true);
            w.Write((ushort)linkTargetIdList.Length);
            ms.Write(linkTargetIdList);
        }
        if (linkInfo is not null)
            ms.Write(linkInfo);
        return ms.ToArray();
    }

    private static byte[] BuildLinkInfoLocalDisk(
        string localBasePath, string commonPathSuffix, uint driveType, uint driveSerial, string volumeLabel)
    {
        var labelBytes = Encoding.ASCII.GetBytes(volumeLabel + "\0");
        using var volumeId = new MemoryStream();
        using (var vw = new BinaryWriter(volumeId, Encoding.ASCII, leaveOpen: true))
        {
            vw.Write(16 + labelBytes.Length); // VolumeIDSize
            vw.Write(driveType);
            vw.Write(driveSerial);
            vw.Write(16);                     // VolumeLabelOffset (ANSI, right after the fixed 16 bytes)
            vw.Write(labelBytes);
        }
        var volumeIdBytes = volumeId.ToArray();

        const int fixedHeaderSize = 28; // LinkInfoHeaderSize 0x1C — no unicode-offset fields
        var volumeIdOffset = fixedHeaderSize;
        var localBasePathBytes = Encoding.ASCII.GetBytes(localBasePath + "\0");
        var localBasePathOffset = volumeIdOffset + volumeIdBytes.Length;
        var suffixBytes = Encoding.ASCII.GetBytes(commonPathSuffix + "\0");
        var suffixOffset = localBasePathOffset + localBasePathBytes.Length;
        var totalSize = suffixOffset + suffixBytes.Length;

        using var ms = new MemoryStream();
        using (var w = new BinaryWriter(ms, Encoding.ASCII, leaveOpen: true))
        {
            w.Write(totalSize);       // LinkInfoSize
            w.Write(0x1C);            // LinkInfoHeaderSize
            w.Write(0x1);             // LinkInfoFlags: VolumeIDAndLocalBasePath
            w.Write(volumeIdOffset);
            w.Write(localBasePathOffset);
            w.Write(0);               // CommonNetworkRelativeLinkOffset (unused)
            w.Write(suffixOffset);
            w.Write(volumeIdBytes);
            w.Write(localBasePathBytes);
            w.Write(suffixBytes);
        }
        return ms.ToArray();
    }

    private static byte[] BuildLinkInfoNetworkShare(string netName, string commonPathSuffix)
    {
        var netNameBytes = Encoding.ASCII.GetBytes(netName + "\0");
        const int netFixedHeaderSize = 20;
        var netNameOffset = netFixedHeaderSize;
        var totalNetSize = netNameOffset + netNameBytes.Length;

        using var net = new MemoryStream();
        using (var nw = new BinaryWriter(net, Encoding.ASCII, leaveOpen: true))
        {
            nw.Write(totalNetSize); // CommonNetworkRelativeLinkSize
            nw.Write(0);            // Flags
            nw.Write(netNameOffset);
            nw.Write(0);            // DeviceNameOffset (unused)
            nw.Write(0);            // NetworkProviderType (unused)
            nw.Write(netNameBytes);
        }
        var netBytes = net.ToArray();

        const int fixedHeaderSize = 28;
        var netOffset = fixedHeaderSize;
        var suffixBytes = Encoding.ASCII.GetBytes(commonPathSuffix + "\0");
        var suffixOffset = netOffset + netBytes.Length;
        var totalSize = suffixOffset + suffixBytes.Length;

        using var ms = new MemoryStream();
        using (var w = new BinaryWriter(ms, Encoding.ASCII, leaveOpen: true))
        {
            w.Write(totalSize);
            w.Write(0x1C);
            w.Write(0x2); // LinkInfoFlags: CommonNetworkRelativeLinkAndPathSuffix
            w.Write(0);   // VolumeIDOffset (unused)
            w.Write(0);   // LocalBasePathOffset (unused)
            w.Write(netOffset);
            w.Write(suffixOffset);
            w.Write(netBytes);
            w.Write(suffixBytes);
        }
        return ms.ToArray();
    }

    [Fact]
    public void Parses_local_disk_lnk_with_volume_info_and_timestamps()
    {
        var creation = new DateTime(2024, 1, 2, 3, 4, 5, DateTimeKind.Utc);
        var write = new DateTime(2024, 6, 7, 8, 9, 10, DateTimeKind.Utc);
        var header = BuildHeader(FlagHasLinkInfo,
            creationFileTime: creation.ToFileTimeUtc(), writeFileTime: write.ToFileTimeUtc(), fileSize: 4096);
        var linkInfo = BuildLinkInfoLocalDisk(@"E:\", "secret.txt", driveType: 2, driveSerial: 0xDEADBEEF, volumeLabel: "USBDRIVE");
        var bytes = BuildLnk(header, linkInfo: linkInfo);

        var parsed = LnkParser.Parse(bytes);

        Assert.NotNull(parsed);
        Assert.Equal(@"E:\secret.txt", parsed!.TargetPath);
        Assert.Equal("Removable", parsed.DriveType);
        Assert.Equal(0xDEADBEEFu, parsed.VolumeSerialNumber);
        Assert.Equal("USBDRIVE", parsed.VolumeLabel);
        Assert.Null(parsed.NetworkShareName);
        Assert.Equal(4096, parsed.FileSize);
        Assert.Equal(creation, parsed.CreationTimeUtc!.Value.UtcDateTime);
        Assert.Equal(write, parsed.WriteTimeUtc!.Value.UtcDateTime);
        Assert.False(parsed.HasTargetIdList);
    }

    [Fact]
    public void Parses_network_share_lnk()
    {
        var header = BuildHeader(FlagHasLinkInfo);
        var linkInfo = BuildLinkInfoNetworkShare(@"\\fileserver\share", "report.docx");
        var bytes = BuildLnk(header, linkInfo: linkInfo);

        var parsed = LnkParser.Parse(bytes);

        Assert.NotNull(parsed);
        Assert.Equal(@"\\fileserver\share", parsed!.NetworkShareName);
        Assert.Equal(@"\\fileserver\share\report.docx", parsed.TargetPath);
    }

    [Fact]
    public void Records_target_id_list_presence_and_size_without_decoding_it()
    {
        var header = BuildHeader(FlagHasLinkTargetIDList);
        var idList = new byte[] { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02 }; // opaque shell-item bytes, never decoded
        var bytes = BuildLnk(header, linkTargetIdList: idList);

        var parsed = LnkParser.Parse(bytes);

        Assert.NotNull(parsed);
        Assert.True(parsed!.HasTargetIdList);
        Assert.Equal(idList.Length, parsed.TargetIdListSize);
        Assert.Null(parsed.TargetPath); // no LinkInfo in this record
    }

    [Fact]
    public void Fails_closed_on_wrong_header_size()
    {
        var bytes = BuildLnk(BuildHeader(0));
        bytes[0] = 0x4D; // corrupt HeaderSize away from the required 0x4C
        Assert.Null(LnkParser.Parse(bytes));
    }

    [Fact]
    public void Fails_closed_on_wrong_clsid()
    {
        var bytes = BuildLnk(BuildHeader(0));
        bytes[4] = 0xFF; // corrupt one CLSID byte
        Assert.Null(LnkParser.Parse(bytes));
    }

    [Fact]
    public void Fails_closed_when_shorter_than_fixed_header()
    {
        Assert.Null(LnkParser.Parse(new byte[40]));
    }

    [Fact]
    public void Truncated_target_id_list_flag_degrades_without_throwing()
    {
        // Flag says a LinkTargetIDList follows but the buffer ends exactly at the header boundary —
        // no room for even the 2-byte size field. Must degrade (HasTargetIdList=false), not throw.
        var bytes = BuildHeader(FlagHasLinkTargetIDList);

        var parsed = LnkParser.Parse(bytes);

        Assert.NotNull(parsed);
        Assert.False(parsed!.HasTargetIdList);
    }

    [Fact]
    public void Hostile_linkinfo_size_beyond_buffer_degrades_without_throwing()
    {
        var header = BuildHeader(FlagHasLinkInfo);
        using var ms = new MemoryStream();
        ms.Write(header);
        using (var w = new BinaryWriter(ms, Encoding.ASCII, leaveOpen: true))
        {
            w.Write(999_999);  // LinkInfoSize claims far more than actually present — must not throw
            w.Write(0x1C);
            w.Write(0x1);
            w.Write(28);
            w.Write(40);
            w.Write(0);
            w.Write(60);
        }
        var bytes = ms.ToArray();

        var parsed = LnkParser.Parse(bytes); // must not throw

        Assert.NotNull(parsed);
        Assert.Null(parsed!.TargetPath); // refused to read past the declared-but-unbacked size
    }

    [Fact]
    public void No_link_info_flag_yields_header_only_facts()
    {
        var bytes = BuildLnk(BuildHeader(0, fileSize: 10));
        var parsed = LnkParser.Parse(bytes);

        Assert.NotNull(parsed);
        Assert.Null(parsed!.TargetPath);
        Assert.Null(parsed.DriveType);
        Assert.False(parsed.HasTargetIdList);
        Assert.Equal(10u, parsed.FileSize);
    }

    // ---- ScheduledTasksCollector.ParseTaskXml ------------------------------------------------

    private const string TaskNs = "http://schemas.microsoft.com/windows/2004/02/mit/task";

    [Fact]
    public void Parses_task_with_single_exec_action()
    {
        var xml = $"""
            <Task version="1.2" xmlns="{TaskNs}">
              <RegistrationInfo>
                <Date>2024-01-01T00:00:00</Date>
                <Author>CONTOSO\Administrator</Author>
                <Description>Nightly sync</Description>
              </RegistrationInfo>
              <Triggers>
                <CalendarTrigger>
                  <StartBoundary>2024-01-01T02:00:00</StartBoundary>
                  <Enabled>true</Enabled>
                </CalendarTrigger>
              </Triggers>
              <Settings>
                <Enabled>true</Enabled>
              </Settings>
              <Actions Context="Author">
                <Exec>
                  <Command>C:\Tools\sync.exe</Command>
                  <Arguments>--quiet</Arguments>
                  <WorkingDirectory>C:\Tools</WorkingDirectory>
                </Exec>
              </Actions>
            </Task>
            """;

        var facts = ScheduledTasksCollector.ParseTaskXml(
            "windows.artifacts", Encoding.UTF8.GetBytes(xml), @"C:\Windows\System32\Tasks\Sync", @"\Sync", "native/x64");

        var fact = Assert.Single(facts);
        Assert.Equal(@"\Sync", fact.Fields["task_name"]);
        Assert.Equal(@"CONTOSO\Administrator", fact.Fields["author"]);
        Assert.Equal(@"C:\Tools\sync.exe", fact.Fields["exec_command"]);
        Assert.Equal("--quiet", fact.Fields["exec_arguments"]);
        Assert.Contains("CalendarTrigger", fact.Fields["trigger_summary"]);
        Assert.Equal("true", fact.Fields["enabled"]);
    }

    [Fact]
    public void Parses_multiple_exec_actions_as_separate_facts()
    {
        var xml = $"""
            <Task version="1.2" xmlns="{TaskNs}">
              <Actions Context="Author">
                <Exec><Command>a.exe</Command></Exec>
                <Exec><Command>b.exe</Command></Exec>
              </Actions>
            </Task>
            """;

        var facts = ScheduledTasksCollector.ParseTaskXml(
            "windows.artifacts", Encoding.UTF8.GetBytes(xml), @"C:\Windows\System32\Tasks\Multi", @"\Multi", "native/x64");

        Assert.Equal(2, facts.Count);
        Assert.Equal("a.exe", facts[0].Fields["exec_command"]);
        Assert.Equal("b.exe", facts[1].Fields["exec_command"]);
    }

    [Fact]
    public void Task_with_no_exec_actions_still_emits_one_fact_with_null_exec_fields()
    {
        var xml = """
            <Task version="1.2" xmlns="REPLACE_NS">
              <RegistrationInfo><Author>SYSTEM</Author></RegistrationInfo>
              <Actions Context="Author">
                <ComHandler><ClassId>{00000000-0000-0000-0000-000000000000}</ClassId></ComHandler>
              </Actions>
            </Task>
            """.Replace("REPLACE_NS", TaskNs);

        var facts = ScheduledTasksCollector.ParseTaskXml(
            "windows.artifacts", Encoding.UTF8.GetBytes(xml), @"C:\Windows\System32\Tasks\ComOnly", @"\ComOnly", "native/x64");

        var fact = Assert.Single(facts);
        Assert.Equal("SYSTEM", fact.Fields["author"]);
        Assert.Null(fact.Fields["exec_command"]);
    }

    [Theory]
    [InlineData("not even xml")]
    [InlineData("<Task><Unclosed></Task>")]
    [InlineData("")]
    public void Malformed_or_incomplete_xml_throws_for_the_caller_to_isolate(string garbage)
    {
        // ScheduledTasksCollector.CollectRoot wraps this call in a try/catch that isolates ONE
        // hostile/malformed task file (§4.3) — this asserts the pure-parsing function actually
        // throws rather than silently returning wrong data, so that isolation path is real.
        Assert.ThrowsAny<Exception>(() => ScheduledTasksCollector.ParseTaskXml(
            "windows.artifacts", Encoding.UTF8.GetBytes(garbage), @"C:\Windows\System32\Tasks\Bad", @"\Bad", "native/x64"));
    }
}
