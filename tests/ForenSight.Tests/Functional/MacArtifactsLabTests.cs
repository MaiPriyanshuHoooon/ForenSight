using System.IO.Compression;
using System.Linq;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.MacOS;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #15 phase-2b (docs/gateways/filesystem-system-artifacts.md §1.2, table row "2b"):
/// macOS Lab Artifacts — FSEvents. Spotlight (Gateway #22, docs/gateways/spotlight-store.md) is now
/// built too — see Functional/SpotlightStoreParserTests.cs for its coverage, not here. Unified Logs
/// remains explicitly OUT OF SCOPE this round (deferred, see <see cref="MacArtifactsLabModule"/>'s
/// class doc and the gateway §7 "Phase-2b notes") — nothing here tests it.
///
///  - <see cref="FsEventsParser.Parse"/>: the hand-rolled DLS1/DLS2 page+record parser, against
///    synthetic gzip-compressed byte streams (built the same way a real <c>fseventsd</c> file is:
///    a page header + variable-length records, then gzipped) — fail-closed on an unrecognized
///    page signature, an impossible declared page size, and a truncated record after a valid one
///    (confirming the valid one already parsed is kept), plus multi-page isolation (a corrupt
///    second page does not lose the first page's records).
///  - <see cref="FsEventsParser.DecodeFlags"/>: known + unknown bit decoding.
///  - <see cref="MacArtifactsLabModule"/>: runtime-OS gate and Lab-Mode gate, same pattern
///    <c>MacArtifactsModule_returns_empty_on_non_macos_host</c> already established.
///
/// Never real case data.
/// </summary>
public sealed class MacArtifactsLabTests
{
    // ================================================================================================
    // Synthetic FSEvents stream builder — mirrors the real DLS1/DLS2 page+record layout
    // ================================================================================================

    private static byte[] BuildRecord(string path, ulong eventId, uint flags, ulong? nodeId)
    {
        var pathBytes = Encoding.UTF8.GetBytes(path);
        var trailerLen = nodeId.HasValue ? 20 : 12;
        var buf = new byte[pathBytes.Length + 1 + trailerLen];
        pathBytes.CopyTo(buf, 0);
        buf[pathBytes.Length] = 0; // null terminator
        int cursor = pathBytes.Length + 1;
        BitConverter.GetBytes(eventId).CopyTo(buf, cursor);
        BitConverter.GetBytes(flags).CopyTo(buf, cursor + 8);
        if (nodeId.HasValue)
            BitConverter.GetBytes(nodeId.Value).CopyTo(buf, cursor + 12);
        return buf;
    }

    /// <summary>Builds one page: header (magic/unknown/page_size) + concatenated records.
    /// <paramref name="pageSizeOverride"/> lets a test lie about the declared size.</summary>
    private static byte[] BuildPage(string magic, byte[][] records, uint? pageSizeOverride = null)
    {
        int recordBytes = records.Sum(r => r.Length);
        uint pageSize = pageSizeOverride ?? (uint)(12 + recordBytes);
        var buf = new byte[12 + recordBytes];
        Encoding.ASCII.GetBytes(magic).CopyTo(buf, 0);
        BitConverter.GetBytes(0u).CopyTo(buf, 4); // unknown/padding
        BitConverter.GetBytes(pageSize).CopyTo(buf, 8);
        int cursor = 12;
        foreach (var r in records)
        {
            r.CopyTo(buf, cursor);
            cursor += r.Length;
        }
        return buf;
    }

    private static byte[] Concat(params byte[][] parts)
    {
        var total = parts.Sum(p => p.Length);
        var buf = new byte[total];
        int cursor = 0;
        foreach (var p in parts) { p.CopyTo(buf, cursor); cursor += p.Length; }
        return buf;
    }

    /// <summary>Gzip-compresses <paramref name="raw"/> and decompresses it right back through
    /// <see cref="GZipStream"/> — the exact round-trip <c>FsEventsCollector.ReadGzipCapped</c>
    /// performs — to prove the parser is fed real gzip-sourced bytes, not just a raw buffer.</summary>
    private static byte[] GzipRoundTrip(byte[] raw)
    {
        using var compressed = new MemoryStream();
        using (var gz = new GZipStream(compressed, CompressionLevel.Optimal, leaveOpen: true))
            gz.Write(raw, 0, raw.Length);
        compressed.Position = 0;

        using var gzipIn = new GZipStream(compressed, CompressionMode.Decompress);
        using var outMem = new MemoryStream();
        gzipIn.CopyTo(outMem);
        return outMem.ToArray();
    }

    // ================================================================================================
    // FsEventsParser — valid records, DLS1 and DLS2
    // ================================================================================================

    [Fact]
    public void Parse_DLS1_page_decodes_path_eventid_flags_no_nodeid()
    {
        var rec = BuildRecord("/Users/test/Documents/evidence.docx", eventId: 123456, flags: 0x00000011 /* Created|Modified */, nodeId: null);
        var page = BuildPage("1SLD", new[] { rec });
        var stream = GzipRoundTrip(page);

        var results = FsEventsParser.Parse(stream, out int skipped, out bool truncated);

        Assert.Equal(0, skipped);
        Assert.False(truncated);
        var single = Assert.Single(results);
        Assert.Equal("/Users/test/Documents/evidence.docx", single.Path);
        Assert.Equal(123456ul, single.EventId);
        Assert.Equal(0x00000011u, single.EventFlags);
        Assert.Null(single.NodeId);
        Assert.Equal(FsEventsParser.DlsVersion.V1, single.Version);
    }

    [Fact]
    public void Parse_DLS2_page_decodes_nodeid_too()
    {
        var rec = BuildRecord("/private/var/tmp/deleted_file", eventId: 42, flags: 0x00000002 /* Removed */, nodeId: 987654321);
        var page = BuildPage("2SLD", new[] { rec });
        var stream = GzipRoundTrip(page);

        var results = FsEventsParser.Parse(stream, out int skipped, out bool truncated);

        Assert.Equal(0, skipped);
        Assert.False(truncated);
        var single = Assert.Single(results);
        Assert.Equal(987654321ul, single.NodeId);
        Assert.Equal(FsEventsParser.DlsVersion.V2, single.Version);
    }

    [Fact]
    public void Parse_multiple_records_in_one_page()
    {
        var r1 = BuildRecord("/a", 1, 0x1, 10);
        var r2 = BuildRecord("/b", 2, 0x2, 20);
        var r3 = BuildRecord("/c", 3, 0x8, 30);
        var page = BuildPage("2SLD", new[] { r1, r2, r3 });

        var results = FsEventsParser.Parse(page, out int skipped, out bool truncated);

        Assert.Equal(0, skipped);
        Assert.False(truncated);
        Assert.Equal(3, results.Count);
        Assert.Equal(new[] { "/a", "/b", "/c" }, results.Select(r => r.Path));
    }

    /// <summary>DLS3 24-byte trailer — event id (8) + flags (4) + node id (8) + 4 reserved bytes
    /// (read zero on every sampled real record; skipped, never validated — see class doc).</summary>
    private static byte[] BuildRecordV3(string path, ulong eventId, uint flags, ulong nodeId, uint reserved = 0)
    {
        var pathBytes = Encoding.UTF8.GetBytes(path);
        var buf = new byte[pathBytes.Length + 1 + 24];
        pathBytes.CopyTo(buf, 0);
        buf[pathBytes.Length] = 0;
        int cursor = pathBytes.Length + 1;
        BitConverter.GetBytes(eventId).CopyTo(buf, cursor);
        BitConverter.GetBytes(flags).CopyTo(buf, cursor + 8);
        BitConverter.GetBytes(nodeId).CopyTo(buf, cursor + 12);
        BitConverter.GetBytes(reserved).CopyTo(buf, cursor + 20);
        return buf;
    }

    // ================================================================================================
    // FsEventsParser — DLS3 (macOS 13 Ventura+), added against a real root-probed page/trailer
    // layout (docs/PLAN-SYSTEM-NOISE-FILTERING.md §10.1) — magic "3SLD", page header unchanged,
    // 24-byte trailer (V2's 20 plus 4 reserved).
    // ================================================================================================

    [Fact]
    public void Parse_DLS3_page_decodes_nodeid_and_skips_reserved_bytes()
    {
        var rec = BuildRecordV3("/Users/test/Documents/exfil.zip", eventId: 73940190, flags: 0x00800002, nodeId: 0x0AB05843);
        var page = BuildPage("3SLD", new[] { rec });
        var stream = GzipRoundTrip(page);

        var results = FsEventsParser.Parse(stream, out int skipped, out bool truncated);

        Assert.Equal(0, skipped);
        Assert.False(truncated);
        var single = Assert.Single(results);
        Assert.Equal("/Users/test/Documents/exfil.zip", single.Path);
        Assert.Equal(73940190ul, single.EventId);
        Assert.Equal(0x00800002u, single.EventFlags);
        Assert.Equal(0x0AB05843ul, single.NodeId);
        Assert.Equal(FsEventsParser.DlsVersion.V3, single.Version);
    }

    [Fact]
    public void Parse_DLS3_multiple_records_use_the_full_24_byte_trailer_to_advance()
    {
        // A 20-byte (V2-shaped) trailer would misalign record 2's path onto record 1's own
        // reserved bytes — this proves the cursor advances by the full V3 trailer size.
        var r1 = BuildRecordV3("/a", 1, 0x1, 10);
        var r2 = BuildRecordV3("/b", 2, 0x2, 20, reserved: 0xDEADBEEF);
        var page = BuildPage("3SLD", new[] { r1, r2 });

        var results = FsEventsParser.Parse(page, out int skipped, out bool truncated);

        Assert.Equal(0, skipped);
        Assert.False(truncated);
        Assert.Equal(new[] { "/a", "/b" }, results.Select(r => r.Path));
        Assert.Equal(20ul, results[1].NodeId);
    }

    [Fact]
    public void Parse_multiple_pages_back_to_back()
    {
        var page1 = BuildPage("1SLD", new[] { BuildRecord("/page1/file", 1, 0x1, null) });
        var page2 = BuildPage("2SLD", new[] { BuildRecord("/page2/file", 2, 0x2, 99) });
        var stream = Concat(page1, page2);

        var results = FsEventsParser.Parse(stream, out int skipped, out bool truncated);

        Assert.Equal(0, skipped);
        Assert.False(truncated);
        Assert.Equal(2, results.Count);
        Assert.Equal("/page1/file", results[0].Path);
        Assert.Null(results[0].NodeId);
        Assert.Equal("/page2/file", results[1].Path);
        Assert.Equal(99ul, results[1].NodeId);
    }

    // ================================================================================================
    // Fail-closed cases
    // ================================================================================================

    [Fact]
    public void Parse_unrecognized_magic_stops_but_keeps_nothing_lost_before_it()
    {
        var buf = new byte[16];
        Encoding.ASCII.GetBytes("XBAD").CopyTo(buf, 0);

        var results = FsEventsParser.Parse(buf, out int skipped, out bool truncated);

        Assert.Empty(results);
        Assert.True(truncated);
    }

    [Fact]
    public void Parse_second_page_bad_magic_does_not_discard_first_pages_records()
    {
        var goodPage = BuildPage("2SLD", new[] { BuildRecord("/kept/file", 1, 0x1, 5) });
        var badPage = new byte[12];
        Encoding.ASCII.GetBytes("XBAD").CopyTo(badPage, 0);
        var stream = Concat(goodPage, badPage);

        var results = FsEventsParser.Parse(stream, out int skipped, out bool truncated);

        Assert.True(truncated);
        var single = Assert.Single(results);
        Assert.Equal("/kept/file", single.Path);
    }

    [Fact]
    public void Parse_declared_page_size_smaller_than_header_is_rejected()
    {
        var page = BuildPage("2SLD", new[] { BuildRecord("/x", 1, 0x1, 1) }, pageSizeOverride: 4);

        var results = FsEventsParser.Parse(page, out int skipped, out bool truncated);

        Assert.Empty(results);
        Assert.True(truncated);
    }

    [Fact]
    public void Parse_declared_page_size_past_buffer_end_is_truncated_not_thrown()
    {
        var page = BuildPage("2SLD", new[] { BuildRecord("/x", 1, 0x1, 1) }, pageSizeOverride: 1_000_000);

        // Should not throw despite the wildly over-length declared size.
        var results = FsEventsParser.Parse(page, out int skipped, out bool truncated);

        Assert.True(truncated);
        // The record itself is still fully inside the actual buffer, so it's still recovered —
        // truncation here just means "the page claimed to be bigger than what we actually have".
        Assert.Single(results);
    }

    [Fact]
    public void Parse_truncated_record_after_a_valid_one_keeps_the_valid_one()
    {
        var good = BuildRecord("/valid/file", 1, 0x1, 5);
        // A path with no null terminator and not enough bytes for a trailer — corrupt tail,
        // appended immediately after the first (correctly-bounded) page.
        var badTail = Encoding.UTF8.GetBytes("/corrupt/no_terminator_or_trailer");
        var buf = Concat(BuildPage("2SLD", new[] { good }), badTail);

        var results = FsEventsParser.Parse(buf, out int skipped, out bool truncated);

        var single = Assert.Single(results);
        Assert.Equal("/valid/file", single.Path);
        // The bad tail lives PAST the first page's declared boundary, so it's parsed as its own
        // (unrecognized-magic) "page" — surfaces as truncated=true, not a thrown exception, and
        // the valid record from page 1 survives either way.
        Assert.True(truncated);
    }

    [Fact]
    public void Parse_trailing_zero_padding_is_not_treated_as_corrupt()
    {
        var rec = BuildRecord("/x", 1, 0x1, 1);
        var padded = new byte[rec.Length + 16]; // extra zero padding inside the declared page
        rec.CopyTo(padded, 0);
        var page = BuildPage("2SLD", new[] { padded });

        var results = FsEventsParser.Parse(page, out int skipped, out bool truncated);

        Assert.Equal(0, skipped);
        Assert.False(truncated);
        Assert.Single(results);
    }

    [Fact]
    public void Parse_empty_buffer_yields_no_records_and_is_not_truncated()
    {
        var results = FsEventsParser.Parse(Array.Empty<byte>(), out int skipped, out bool truncated);

        Assert.Empty(results);
        Assert.Equal(0, skipped);
        Assert.False(truncated);
    }

    // ================================================================================================
    // DecodeFlags
    // ================================================================================================

    [Fact]
    public void DecodeFlags_known_bits_are_named()
    {
        var decoded = FsEventsParser.DecodeFlags(0x00000001 | 0x00000010 | 0x01000000); // Created|Modified|IsDirectory

        Assert.Contains("Created", decoded);
        Assert.Contains("Modified", decoded);
        Assert.Contains("IsDirectory", decoded);
    }

    [Fact]
    public void DecodeFlags_unknown_bit_is_surfaced_not_dropped()
    {
        var decoded = FsEventsParser.DecodeFlags(0x00000001 | 0x40000000); // Created + an undocumented high bit

        Assert.Contains("Created", decoded);
        Assert.Contains("unknown_0x40000000", decoded);
    }

    // ================================================================================================
    // MacArtifactsLabModule — runtime OS gate + Lab-Mode gate
    // ================================================================================================

    [Fact]
    public async Task MacArtifactsLabModule_returns_empty_on_non_macos_host()
    {
        var module = new MacArtifactsLabModule();
        var ctx = new CollectionContext
        {
            TargetPath = "/tmp",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Windows,
            LabMode = true,
        };

        var facts = await module.CollectAsync(ctx, CancellationToken.None);

        Assert.Empty(facts);
    }

    [Fact]
    public async Task MacArtifactsLabModule_returns_empty_when_lab_mode_off()
    {
        var module = new MacArtifactsLabModule();
        var ctx = new CollectionContext
        {
            TargetPath = "/tmp",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.MacOS,
            LabMode = false,
        };

        var facts = await module.CollectAsync(ctx, CancellationToken.None);

        Assert.Empty(facts);
    }

    // ================================================================================================
    // Regression guard for the "/.fseventsd doesn't exist on any Catalina+ Mac" silent-degrade bug.
    // A synthetic-fixture-only suite cannot catch this class of bug: "no FSEvents records" is a
    // legitimate outcome, so the collector returning zero facts never throws or fails on its own.
    // This asserts against the REAL host's actual mount layout instead.
    // ================================================================================================

    /// <summary>
    /// Fails if the collector only ever resolves paths that don't exist on this host — exactly what
    /// the old hardcoded-"/.fseventsd"-only code did on every Catalina+ Mac (verified: that literal
    /// path is absent since the System/Data volume split; the real store is at
    /// "/System/Volumes/Data/.fseventsd" on this dev host). Deliberately excludes plain "/.fseventsd"
    /// and any "/Volumes/*" entry from the assertion: an unrelated externally-mounted volume (e.g. a
    /// mounted disk image) can coincidentally already have a real ".fseventsd" of its own, which
    /// would let the actual bug — the boot volume's own Data-split location never being resolved —
    /// pass unnoticed if the assertion were "any candidate exists at all".
    /// </summary>
    [Fact]
    public void CandidateDirectories_resolves_the_boot_volumes_real_data_split_location_on_this_host()
    {
        if (!OperatingSystem.IsMacOS())
            return; // meaningless off a real macOS host's mount layout — runtime-OS-gated like the collector itself

        var ctx = new CollectionContext
        {
            TargetPath = "/",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.MacOS,
        };

        var candidates = FsEventsCollector.CandidateDirectories("macos.artifacts.lab", ctx);

        Assert.Contains("/.fseventsd", candidates); // kept, not replaced — still correct pre-Catalina/non-split

        var dataSplitCandidates = candidates
            .Where(c => c != "/.fseventsd" && !c.StartsWith("/Volumes/", StringComparison.Ordinal))
            .ToList();
        Assert.NotEmpty(dataSplitCandidates); // the actual fix: something beyond the stale root constant was resolved
        Assert.Contains(dataSplitCandidates, Directory.Exists);
    }

    /// <summary>
    /// Fact-count tripwire (CLAUDE.md's Real-Host Verification Gate, mandatory per
    /// docs/PLAN-SYSTEM-NOISE-FILTERING.md §10.1). This collector has already shipped TWO silent
    /// zero-facts bugs on a real Mac with a fully green synthetic-fixture suite: the hardcoded
    /// "/.fseventsd"-only path (absent since Catalina) and, discovered this round, a fail-closed
    /// rejection of the DLS3 page format macOS 13+ actually writes. A fixture test cannot catch
    /// either — "zero records" is a legitimate result for an empty/rotated directory too. This
    /// asserts against the real host's actual bytes: if the real directory resolves AND holds at
    /// least one file this process can actually read, the parse must yield at least one record.
    /// Skips cleanly (no assertion) when unelevated, on another OS, or legitimately empty/absent —
    /// never fails on those, only on "resolved real data but decoded nothing from it".
    /// </summary>
    [Fact]
    public async Task Collect_yields_at_least_one_record_against_real_readable_fseventsd_files_on_this_host()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        const string dir = "/System/Volumes/Data/.fseventsd";
        if (!Directory.Exists(dir))
            return; // legitimately absent on this host's mount layout

        List<string> files;
        try
        {
            files = Directory.EnumerateFiles(dir).Take(1).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return; // unelevated — directory listing itself denied, expected, not a bug
        }
        if (files.Count == 0)
            return; // exists but empty — legitimate

        try
        {
            using var probe = new FileStream(files[0], FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return; // files are mode 0600 root:wheel — unelevated denial is expected, not this bug
        }

        var ctx = new CollectionContext
        {
            TargetPath = "/",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.MacOS,
        };

        var facts = await FsEventsCollector.Collect("macos.artifacts.lab", ctx);

        Assert.NotEmpty(facts);
    }
}
