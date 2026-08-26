using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// P2P intelligence: the resume store, not merely the installed client. Fixtures are synthetic
/// bencode built here — never real case data.
/// </summary>
public sealed class TorrentResumeTests
{
    // ---- bencode: a suspect-controlled file, so malformed input must skip, never crash ----

    [Fact]
    public void Decodes_the_four_bencode_types()
    {
        var map = Bencode.DecodeDictionary(Encoding.ASCII.GetBytes("d3:agei42e4:name5:alice4:tagsl1:a1:bee"));
        Assert.Equal(42, map.Number("age"));
        Assert.Equal("alice", map.Text("name"));
        Assert.Equal(2, Assert.IsType<List<object>>(map["tags"]).Count);
    }

    [Fact]
    public void A_string_length_longer_than_the_buffer_is_rejected_not_read()
    {
        // The planted-length case: without the remaining-bytes check this slices out of range.
        Assert.Throws<InvalidDataException>(() =>
            Bencode.DecodeDictionary(Encoding.ASCII.GetBytes("d4:name999999999:ab")));
    }

    [Fact]
    public void Runaway_nesting_is_capped_rather_than_stack_overflowing()
    {
        var bomb = Encoding.ASCII.GetBytes("d1:al" + string.Concat(Enumerable.Repeat("l", 400)));
        Assert.Throws<InvalidDataException>(() => Bencode.DecodeDictionary(bomb));
    }

    [Fact]
    public void Missing_and_wrong_typed_keys_return_null_rather_than_throwing()
    {
        var map = Bencode.DecodeDictionary(Encoding.ASCII.GetBytes("d4:name5:aliceе".Replace("е", "e")));
        Assert.Null(map.Number("name"));   // present but not an integer
        Assert.Null(map.Text("absent"));
        Assert.Null(map.Map("name"));
    }

    // ---- the collector ----

    private static byte[] Fastresume(string name, string savePath, long added, long completed, long down, long up)
    {
        // Bencode dictionary keys must be emitted in sorted order, as a real client writes them.
        var parts = new SortedDictionary<string, string>(StringComparer.Ordinal)
        {
            ["added_time"] = $"i{added}e",
            ["completed_time"] = $"i{completed}e",
            ["qBt-name"] = Str(name),
            ["qBt-savePath"] = Str(savePath),
            ["total_downloaded"] = $"i{down}e",
            ["total_uploaded"] = $"i{up}e",
        };
        var body = string.Concat(parts.Select(kv => Str(kv.Key) + kv.Value));
        return Encoding.UTF8.GetBytes("d" + body + "e");

        static string Str(string s) => $"{Encoding.UTF8.GetByteCount(s)}:{s}";
    }

    private static (IReadOnlyList<Fact> Facts, FootprintLog Footprint) Run(Action<string> seed)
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
        };

        var previous = Environment.GetEnvironmentVariable("HOME");
        try
        {
            Environment.SetEnvironmentVariable("HOME", home.Path);
            return (TorrentResumeCollector.Collect("test.module", context), footprint);
        }
        finally { Environment.SetEnvironmentVariable("HOME", previous); }
    }

    [Fact]
    public void Reads_name_save_path_timestamps_and_computes_the_share_ratio()
    {
        if (!OperatingSystem.IsMacOS())
            return; // the seeded store path below is the macOS location

        var (facts, _) = Run(home =>
        {
            var store = Path.Combine(home, "Library/Application Support/qBittorrent/BT_backup");
            Directory.CreateDirectory(store);
            File.WriteAllBytes(Path.Combine(store, "a3f1c0de9b8847612d5e0f4a7c9b1e2d3f405162.fastresume"),
                Fastresume("evidence-name", "/Volumes/EXT/media", 1772000000, 1772003600, 1_000_000, 5_000_000));
        });

        var fact = Assert.Single(facts);
        Assert.Equal("qBittorrent", fact.Fields["client"]);
        Assert.Equal("evidence-name", fact.Fields["torrent_name"]);
        Assert.Equal("/Volumes/EXT/media", fact.Fields["save_path"]);
        Assert.Equal("a3f1c0de9b8847612d5e0f4a7c9b1e2d3f405162", fact.Fields["info_hash"]);
        // 5x more sent than received — the possession/distribution distinction.
        Assert.Equal("5.000", fact.Fields["share_ratio"]);
    }

    [Fact]
    public void A_torrent_that_never_completed_reports_no_completion_time_rather_than_1970()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        var (facts, _) = Run(home =>
        {
            var store = Path.Combine(home, "Library/Application Support/qBittorrent/BT_backup");
            Directory.CreateDirectory(store);
            File.WriteAllBytes(Path.Combine(store, "b7e2d1f04a5968723e6f105b8dac2f3e4051627a.fastresume"),
                Fastresume("incomplete", "/tmp", 1772000000, 0, 900_000, 4_800_000));
        });

        Assert.Null(Assert.Single(facts).Fields["completed_utc"]);
    }

    [Fact]
    public void A_malformed_store_entry_is_skipped_and_disclosed_not_thrown()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        var (facts, footprint) = Run(home =>
        {
            var store = Path.Combine(home, "Library/Application Support/qBittorrent/BT_backup");
            Directory.CreateDirectory(store);
            File.WriteAllBytes(Path.Combine(store, "deadbeef.fastresume"), Encoding.ASCII.GetBytes("not bencode"));
        });

        Assert.Empty(facts);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("not valid bencode", StringComparison.Ordinal));
    }

    [Fact]
    public void No_store_discloses_that_this_is_not_evidence_of_no_sharing()
    {
        // The invisible-failure guard: zero torrents must never read as a clean machine.
        var (facts, footprint) = Run(_ => { });
        Assert.Empty(facts);
        var entry = Assert.Single(footprint.Snapshot(), e => e.Detail.Contains("Torrent Activity:", StringComparison.Ordinal));
        Assert.Contains("NOT 'nothing was downloaded or shared'", entry.Detail);
    }
}
