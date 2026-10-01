using System.IO.Compression;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

public class CarvingSiriCatalogTests
{
    static readonly byte[] Prefix = { 0x0A, 0x05, 0x43, 0x41, 0x54, 0x50, 0x42, 0x12 };

    static string? Reason(byte[] payload)
    {
        var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true)) gz.Write(payload);
        var bytes = ms.ToArray();
        var v = FormatStructure.Gzip(new MemoryStream(bytes), 0, bytes.Length);
        Assert.True(v.Complete, v.Note);
        return CarvingModule.ContentDropReason(v);
    }

    static byte[] Body(params byte[] head) => head.Concat(System.Text.Encoding.ASCII.GetBytes("\x01\x00SocialConversation#dal" + new string('x', 200))).ToArray();

    [Fact] public void Siri_catalog_prefix_is_dropped() => Assert.Equal("Siri asset catalog (macOS)", Reason(Body(Prefix)));

    [Fact] public void One_byte_changed_is_kept() { var p = (byte[])Prefix.Clone(); p[7] = 0x13; Assert.NotEqual("Siri asset catalog (macOS)", Reason(Body(p))); }

    [Fact] public void CATPB_later_in_payload_is_kept() =>
        Assert.NotEqual("Siri asset catalog (macOS)", Reason(Body(0x01, 0x02, 0x03).Concat(Prefix).ToArray()));
}
