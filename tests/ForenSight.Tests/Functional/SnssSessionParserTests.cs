using System.Text;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Synthetic SNSS files built to the layout verified against real Chrome/Brave session
/// files. Covers the happy path plus the hostile-input cases a target file could carry.</summary>
public class SnssSessionParserTests
{
    private static void Command(BinaryWriter w, byte id, byte[] payload)
    {
        w.Write((ushort)(payload.Length + 1));
        w.Write(id);
        w.Write(payload);
    }

    private static byte[] Ints(params int[] values)
    {
        var bytes = new byte[values.Length * 4];
        for (var i = 0; i < values.Length; i++)
            BitConverter.GetBytes(values[i]).CopyTo(bytes, i * 4);
        return bytes;
    }

    private static byte[] Navigation(int tabId, int navIndex, string url, string title)
    {
        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms);
        w.Write(0); // pickle payload-size header — not read back
        w.Write(tabId);
        w.Write(navIndex);

        var urlBytes = Encoding.UTF8.GetBytes(url);
        w.Write(urlBytes.Length);
        w.Write(urlBytes);
        w.Write(new byte[(4 - urlBytes.Length % 4) % 4]);

        var titleBytes = Encoding.Unicode.GetBytes(title);
        w.Write(title.Length);
        w.Write(titleBytes);
        w.Write(new byte[(4 - titleBytes.Length % 4) % 4]);

        w.Flush();
        return ms.ToArray();
    }

    private static string WriteSession(string dir, Action<BinaryWriter> body)
    {
        var path = Path.Combine(dir, "Session_1");
        using var fs = File.Create(path);
        using var w = new BinaryWriter(fs);
        w.Write(Encoding.ASCII.GetBytes("SNSS"));
        w.Write(3);
        body(w);
        return path;
    }

    [Fact]
    public void Parses_tab_url_title_window_index_active_flag_and_last_active_time()
    {
        using var dir = new TempDirectory();
        var path = WriteSession(dir.Path, w =>
        {
            Command(w, 0, Ints(77, 11));            // tab 11 lives in window 77
            Command(w, 0, Ints(77, 12));            // tab 12 too
            Command(w, 2, Ints(11, 0));             // tab 11 at index 0
            Command(w, 2, Ints(12, 1));             // tab 12 at index 1
            Command(w, 8, Ints(77, 1));             // index 1 is frontmost in window 77
            Command(w, 6, Navigation(11, 0, "https://example.com/one", "One"));
            Command(w, 6, Navigation(12, 0, "https://example.com/two", "Two"));
            // 13350000000000000 microseconds after 1601-01-01 == 2024-02.
            var lastActive = new byte[16];
            BitConverter.GetBytes(12).CopyTo(lastActive, 0);
            BitConverter.GetBytes(13350000000000000L).CopyTo(lastActive, 8);
            Command(w, 21, lastActive);
        });

        var tabs = SnssSessionParser.Parse(path);
        Assert.Equal(2, tabs.Count);

        var first = tabs.Single(t => t.TabId == 11);
        Assert.Equal("https://example.com/one", first.Url);
        Assert.Equal("One", first.Title);
        Assert.Equal(77, first.WindowId);
        Assert.Equal(0, first.TabIndex);
        Assert.False(first.IsActive);

        var second = tabs.Single(t => t.TabId == 12);
        Assert.Equal("Two", second.Title);
        Assert.True(second.IsActive);
        Assert.Equal(2024, second.LastActive!.Value.Year);
    }

    [Fact]
    public void Later_commands_supersede_earlier_ones_because_the_stream_is_a_replay_log()
    {
        using var dir = new TempDirectory();
        var path = WriteSession(dir.Path, w =>
        {
            Command(w, 0, Ints(1, 5));
            Command(w, 6, Navigation(5, 0, "https://old.example/", "Old"));
            Command(w, 6, Navigation(5, 1, "https://new.example/", "New"));
            Command(w, 7, Ints(5, 1)); // the selected navigation is the second one
        });

        var tab = Assert.Single(SnssSessionParser.Parse(path));
        Assert.Equal("https://new.example/", tab.Url);
    }

    [Fact]
    public void Rejects_files_that_are_not_snss_and_never_throws_on_hostile_input()
    {
        using var dir = new TempDirectory();

        var notSnss = Path.Combine(dir.Path, "Session_x");
        File.WriteAllBytes(notSnss, Encoding.ASCII.GetBytes("NOPE\x03\x00\x00\x00junk"));
        Assert.Empty(SnssSessionParser.Parse(notSnss));

        Assert.Empty(SnssSessionParser.Parse(Path.Combine(dir.Path, "does-not-exist")));

        // A declared string length far beyond the payload must drop the command, not over-read.
        var truncated = WriteSession(dir.Path, w =>
        {
            var payload = new byte[16];
            BitConverter.GetBytes(0).CopyTo(payload, 0);
            BitConverter.GetBytes(9).CopyTo(payload, 4);        // tab id
            BitConverter.GetBytes(0).CopyTo(payload, 8);        // nav index
            BitConverter.GetBytes(int.MaxValue).CopyTo(payload, 12); // absurd url length
            Command(w, 6, payload);
        });
        Assert.Empty(SnssSessionParser.Parse(truncated));
    }
}
