using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #15 phase-1b (docs/decisions/filesystem-system-artifacts.md §6.5, table row "1b"):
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
    public void VolumeId_label_offset_outside_own_declared_size_is_refused_not_fabricated()
    {
        // M4 regression: VolumeLabelOffset is relative to the VolumeID structure's OWN start and
        // must fall within its OWN declared size (here: 16, i.e. no room for any label at all) —
        // not merely somewhere inside the whole file buffer. This VolumeID's LabelOffset is crafted
        // to point exactly at the byte where the (unrelated) LocalBasePath ANSI string starts in
        // the finished LinkInfo blob — well within data.Length, so the OLD whole-buffer-only bounds
        // check would have "successfully" read "E:\" back as a fabricated-but-plausible volume
        // label. The fix must refuse (return null) instead.
        const int volumeIdOwnSize = 16; // fixed portion only — no label bytes included
        using var volumeId = new MemoryStream();
        using (var vw = new BinaryWriter(volumeId, Encoding.ASCII, leaveOpen: true))
        {
            vw.Write(volumeIdOwnSize); // VolumeIDSize
            vw.Write(2u);              // DriveType: Removable
            vw.Write(0xDEADBEEFu);     // DriveSerial
            vw.Write(volumeIdOwnSize); // VolumeLabelOffset == structSize: exactly one byte OUTSIDE
                                       // this structure's own bounds — happens to land on the
                                       // LocalBasePath string that immediately follows in the file.
        }
        var volumeIdBytes = volumeId.ToArray();
        Assert.Equal(volumeIdOwnSize, volumeIdBytes.Length);

        const int fixedHeaderSize = 28;
        var volumeIdOffset = fixedHeaderSize;
        var localBasePathBytes = Encoding.ASCII.GetBytes(@"E:\" + "\0");
        var localBasePathOffset = volumeIdOffset + volumeIdBytes.Length;
        var suffixBytes = Encoding.ASCII.GetBytes("secret.txt" + "\0");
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
        var linkInfo = ms.ToArray();
        var bytes = BuildLnk(BuildHeader(FlagHasLinkInfo), linkInfo: linkInfo);

        var parsed = LnkParser.Parse(bytes);

        Assert.NotNull(parsed);
        Assert.Null(parsed!.VolumeLabel); // refused — NOT the fabricated "E:\" from LocalBasePath
        Assert.Equal(@"E:\secret.txt", parsed.TargetPath); // the rest of parsing still works fine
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

    // ---- LnkJumpListCollector.FindSignatureSlices (B4: CustomDestinations quadratic-copy DoS) ----

    [Fact]
    public void FindSignatureSlices_bounds_match_count_and_slice_length_on_a_hostile_repeated_signature_buffer()
    {
        // B4 regression: the OLD scan did `bytes.AsSpan(offset).ToArray()` — a copy of the ENTIRE
        // remaining buffer — for EVERY signature match found, with no cap on match count. A file
        // packed with repeated 20-byte fake signatures turned that into millions of large-buffer
        // copies (an effective O(n^2) DoS). The fix must (a) cap the number of matches processed per
        // file and (b) bound each match's slice length to "up to the next match, or a fixed
        // ceiling" — never "the rest of the file". This proves both bounds hold and that a large
        // adversarial buffer completes quickly instead of hanging.
        byte[] signature =
        {
            0x4C, 0x00, 0x00, 0x00,
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
        };
        // 300,000 repeated signatures back-to-back (~5.7MB) — enough that an O(n^2) copy pattern
        // would grind to a halt, cheap for a bounded O(n) scan.
        const int repeats = 300_000;
        var buffer = new byte[signature.Length * repeats];
        for (var i = 0; i < repeats; i++)
            signature.CopyTo(buffer, i * signature.Length);

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var slices = LnkJumpListCollector.FindSignatureSlices(buffer, out var capHit);
        sw.Stop();

        Assert.True(capHit, "expected the per-file match-count cap to be hit on a buffer this dense with fake signatures");
        Assert.True(slices.Count <= 5_000, $"match count cap not respected: {slices.Count}");
        Assert.All(slices, s => Assert.True(s.Length <= 1024 * 1024, $"slice length ceiling not respected: {s.Length}"));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), $"FindSignatureSlices took too long: {sw.Elapsed} — quadratic-copy regression");
    }

    // ---- S3: LnkJumpListCollector.RunCfbParseWithWatchdog (OpenMcdf CFB-cycle DoS watchdog) --------
    // Security-audit finding S3: OpenMcdf 2.3.0's CFB directory red-black-tree traversal has an
    // infinite-loop DoS shape (GHSA-jxpf-xq2m-q525/GHSA-5qwm-7pvp-w988) that NEVER THROWS, so the
    // existing try/catch around CompoundFile/VisitEntries gave zero protection against a hang. Fixed
    // with a bounded wall-clock watchdog. These tests inject a deliberately slow/fast synchronous
    // Func<List<Fact>> factory rather than crafting a real hostile CFB file — mirrors
    // ContentExtractionModule.ExtractWithDeadlineAsync's own test shape for the identical DoS class.

    private static CollectionContext NewTestContext(FootprintLog footprint) => new()
    {
        TargetPath = "C:",
        OutputDirectory = Path.GetTempPath(),
        Progress = new ProgressBroadcaster(),
        Footprint = footprint,
        HostOs = HostOs.Windows,
    };

    // VM P1.5: the CFB's backing MemoryStream used to be scoped to the open-try, so it was disposed
    // before VisitEntries ran. OpenMcdf reads lazily, so every GetData threw ObjectDisposedException
    // and all four of the host's AutomaticDestinations JumpLists produced nothing — disclosed, but
    // disclosed as a data problem when it was a lifetime bug. Parses a real CFB end to end.
    [Fact]
    public void AutomaticDestinations_streams_are_readable_after_the_container_is_opened()
    {
        byte[] container;
        using (var cf = new OpenMcdf.CompoundFile())
        {
            var linkInfo = BuildLinkInfoLocalDisk(@"E:\", "secret.txt", driveType: 2, driveSerial: 0xDEADBEEF, volumeLabel: "USBDRIVE");
            cf.RootStorage.AddStream("1").SetData(BuildLnk(BuildHeader(FlagHasLinkInfo), linkInfo: linkInfo));
            using var ms = new MemoryStream();
            cf.Save(ms);
            container = ms.ToArray();
        }

        var footprint = new FootprintLog();
        var facts = LnkJumpListCollector.ParseAutomaticDestinationsBody(
            "windows.artifacts", NewTestContext(footprint), new LnkJumpListCollector.ProbeBudget(),
            @"C:\Users\x\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\a.automaticDestinations-ms",
            "a", container);

        var fact = Assert.Single(facts);
        Assert.Equal("1", fact.Fields["entry_id"]);
        Assert.Equal(@"E:\secret.txt", fact.Fields["target_path"]);
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("failed to read"));
    }

    // Real Windows 11 host check (VM P0.4): 4 of 6 LNKs under Recent\ carry no LinkInfo at all — the
    // target lives in the shell-item ID list or an ExtraData block this bounded parser does not
    // decode. Those facts used to emit target_status=null with no note: a blank cell indistinguishable
    // from a broken collector. Must be an explicit undeterminable + reason.
    [Fact]
    public void Lnk_with_no_recoverable_target_path_is_undeterminable_with_a_reason_never_blank()
    {
        var parsed = new LnkParser.Parsed(
            CreationTimeUtc: null, AccessTimeUtc: null, WriteTimeUtc: null, FileSize: 0,
            HasTargetIdList: false, TargetIdListSize: 0, TargetPath: null, DriveType: null,
            VolumeSerialNumber: null, VolumeLabel: null, NetworkShareName: null);

        var fact = LnkJumpListCollector.BuildFact(
            "windows.artifacts", NewTestContext(new FootprintLog()), new LnkJumpListCollector.ProbeBudget(),
            "LNK Files", @"C:\Users\x\AppData\Roaming\Microsoft\Windows\Recent\unc.lnk", null, null, parsed);

        Assert.Equal("undeterminable", fact.Fields["target_status"]);
        Assert.Contains("not checked", fact.Fields["target_status_note"]);
    }

    [Fact]
    public void RunCfbParseWithWatchdog_abandons_a_parse_that_exceeds_the_deadline_and_returns_promptly()
    {
        var footprint = new FootprintLog();
        var ctx = NewTestContext(footprint);

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var facts = LnkJumpListCollector.RunCfbParseWithWatchdog(
            "windows.artifacts", ctx, @"C:\Users\x\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\hostile.automaticDestinations-ms",
            TimeSpan.FromMilliseconds(50),
            // Stands in for a hung CFB directory-cycle traversal: deliberately outlives the deadline.
            () => { System.Threading.Thread.Sleep(TimeSpan.FromSeconds(30)); return new List<Fact>(); });
        sw.Stop();

        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), $"RunCfbParseWithWatchdog took {sw.Elapsed} — should return promptly at the 50ms deadline.");
        Assert.Empty(facts);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("time budget") && e.Detail.Contains("hostile.automaticDestinations-ms"));
    }

    [Fact]
    public void RunCfbParseWithWatchdog_returns_real_facts_untouched_when_parse_completes_before_the_deadline()
    {
        var footprint = new FootprintLog();
        var ctx = NewTestContext(footprint);
        var realFact = new Fact("windows.artifacts", "JumpList (AutomaticDestinations)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["target_path"] = @"E:\secret.txt" });

        var facts = LnkJumpListCollector.RunCfbParseWithWatchdog(
            "windows.artifacts", ctx, @"C:\...\good.automaticDestinations-ms",
            TimeSpan.FromSeconds(30),
            () => new List<Fact> { realFact });

        Assert.Same(realFact, Assert.Single(facts));
        Assert.Empty(footprint.Snapshot()); // no timeout — nothing to disclose
    }

    [Fact]
    public void FindSignatureSlices_partitions_a_normal_multi_entry_buffer_correctly()
    {
        byte[] signature =
        {
            0x4C, 0x00, 0x00, 0x00,
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
        };
        // Three "records": signature + 10 bytes of filler each, so slices should span exactly
        // signature.Length + 10 for the first two and run to EOF for the last.
        var record = signature.Concat(new byte[10]).ToArray();
        var buffer = record.Concat(record).Concat(record).ToArray();

        var slices = LnkJumpListCollector.FindSignatureSlices(buffer, out var capHit);

        Assert.False(capHit);
        Assert.Equal(3, slices.Count);
        Assert.Equal((0, record.Length), slices[0]);
        Assert.Equal((record.Length, record.Length), slices[1]);
        Assert.Equal((record.Length * 2, record.Length), slices[2]); // last slice runs to EOF
    }

    // ---- A10: LnkJumpListCollector.ProbeTargetLiveness (tri-state existence, never fabricate) -----

    [Fact]
    public void ProbeTargetLiveness_reports_present_for_a_real_file()
    {
        var tempFile = Path.GetTempFileName();
        try
        {
            var liveness = LnkJumpListCollector.ProbeTargetLiveness(tempFile, TimeSpan.FromSeconds(3));
            Assert.Equal(LnkJumpListCollector.TargetLiveness.Present, liveness);
        }
        finally
        {
            File.Delete(tempFile);
        }
    }

    [Fact]
    public void ProbeTargetLiveness_reports_missing_only_for_a_provably_absent_path()
    {
        // Generous deadline: a starved CI thread pool must not turn Missing into a timeout's Undeterminable.
        var missingPath = Path.Combine(Path.GetTempPath(), $"forensight-a10-missing-{Guid.NewGuid():N}.txt");
        var liveness = LnkJumpListCollector.ProbeTargetLiveness(missingPath, TimeSpan.FromSeconds(60));
        Assert.Equal(LnkJumpListCollector.TargetLiveness.Missing, liveness);
    }

    [Fact]
    public void ProbeTargetLiveness_reports_undeterminable_for_a_null_or_empty_target_path()
    {
        Assert.Equal(LnkJumpListCollector.TargetLiveness.Undeterminable,
            LnkJumpListCollector.ProbeTargetLiveness(null, TimeSpan.FromSeconds(3)));
        Assert.Equal(LnkJumpListCollector.TargetLiveness.Undeterminable,
            LnkJumpListCollector.ProbeTargetLiveness("   ", TimeSpan.FromSeconds(3)));
    }

    [Fact]
    public void ProbeTargetLiveness_never_throws_and_returns_undeterminable_for_an_invalid_path()
    {
        var liveness = LnkJumpListCollector.ProbeTargetLiveness("\0invalid\0path", TimeSpan.FromSeconds(3));
        Assert.Equal(LnkJumpListCollector.TargetLiveness.Undeterminable, liveness);
    }

    [Theory]
    [InlineData(@"\\attacker.example.com\share\bait.docx")]
    [InlineData(@"\\10.0.0.5\c$\x")]
    [InlineData(@"\\?\UNC\server\share\x")]
    [InlineData(@"..\..\Users\Public\x")]
    [InlineData("relative.docx")]
    [InlineData("")]
    public void IsProbeableLocalPath_refuses_every_lnk_target_that_would_make_this_machine_talk_to_the_network(string targetPath)
    {
        Assert.False(LnkJumpListCollector.IsProbeableLocalPath(targetPath));
    }

    [Fact]
    public void IsProbeableLocalPath_still_allows_an_ordinary_local_drive_letter_path()
    {
        var root = OperatingSystem.IsWindows()
            ? Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows))!
            : @"C:\";
        Assert.True(LnkJumpListCollector.IsProbeableLocalPath(root + @"Users\suspect\report.docx"));
    }

    [Fact]
    public void ProbeTargetLiveness_reports_undeterminable_when_the_deadline_is_exceeded_rather_than_fabricating_present_or_missing()
    {
        using var release = new ManualResetEventSlim();
        try
        {
            var liveness = LnkJumpListCollector.ProbeTargetLiveness(@"C:\Users\suspect\report.docx", TimeSpan.FromMilliseconds(50),
                _ => { release.Wait(); return LnkJumpListCollector.TargetLiveness.Present; });
            Assert.Equal(LnkJumpListCollector.TargetLiveness.Undeterminable, liveness);
        }
        finally
        {
            release.Set();
        }
    }

    [Fact]
    public void DiscloseHostRootedTargetCheck_runs_end_to_end_and_discloses_exactly_once_on_any_host_os()
    {
        var footprint = new FootprintLog();
        var ctx = new CollectionContext
        {
            // A non-boot letter on Windows: with target C: the host IS the boot volume, so there is no host/target discrepancy and nothing to disclose.
            TargetPath = WindowsArtifactsTests.NonBootTarget(),
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            HostOs = HostOs.Windows,
        };

        LnkJumpListCollector.Collect("windows.artifacts", ctx, raw: null, CancellationToken.None);

        var hits = footprint.Snapshot().Where(e => e.Detail.Contains("host-rooted") && e.Detail.Contains("target_status")).ToList();
        Assert.Single(hits);
    }
}
