using System.IO.Compression;
using System.Text;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

public class CarvingRotatedSystemTextTests
{
    const string Reason = "rotated system log / man page";

    // Gzip with an FNAME header field patched in (GZipStream never writes one).
    static string? Drop(string name, byte[] payload)
    {
        var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true)) gz.Write(payload);
        var g = ms.ToArray();
        var withName = g[..3].Concat(new byte[] { 0x08 }).Concat(g[4..10]).Concat(Encoding.ASCII.GetBytes(name)).Concat(new byte[] { 0 }).Concat(g[10..]).ToArray();
        var v = FormatStructure.Gzip(new MemoryStream(withName), 0, withName.Length);
        Assert.True(v.Complete, v.Note);
        Assert.Equal(name, v.OriginalName);
        return CarvingModule.ContentDropReason(v);
    }

    static readonly byte[] Text = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("[    0.000000] Linux version\n", 40)));
    static readonly byte[] Binary = new byte[] { 0, 1, 2, 3 }.Concat(Text).ToArray();   // NUL inside the sampled head

    [Fact] public void Dmesg_text_is_dropped() => Assert.Equal(Reason, Drop("dmesg.0", Text));
    [Fact] public void Dmesg_binary_is_kept() => Assert.NotEqual(Reason, Drop("dmesg.0", Binary));
    [Fact] public void User_notes_rotation_is_kept() => Assert.NotEqual(Reason, Drop("notes.txt.1", Text));
    [Fact] public void Man_page_is_dropped() => Assert.Equal(Reason, Drop("ls.1", Text));
    [Fact] public void Auth_log_rotation_is_dropped() => Assert.Equal(Reason, Drop("Auth.log.3", Text));
}
