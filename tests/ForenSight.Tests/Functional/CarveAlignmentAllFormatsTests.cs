using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Stride discipline for every shipped format (the JPEG-only case lives in SignatureCarverTests).</summary>
public sealed class CarveAlignmentAllFormatsTests
{
    private const int Cluster = 4096;

    public static IEnumerable<object[]> Formats() => new (string Name, Func<byte[]> Make)[]
    {
        ("jpeg", () => CarveFixtures.Jpeg(48)), ("png", () => CarveFixtures.Png(48)), ("gif", () => CarveFixtures.Gif(16)),
        ("bmp", () => CarveFixtures.Bmp(16)), ("pdf", () => CarveFixtures.Pdf()), ("zip", () => CarveFixtures.Docx()),
        ("gzip", () => CarveFixtures.Gzip(new byte[2000], "a.txt")), ("sqlite", () => CarveFixtures.Sqlite()),
        ("7z", () => CarveFixtures.SevenZip()), ("wav", () => CarveFixtures.Wav()),
    }.Select(f => new object[] { f.Name, f.Make });

    private static List<SignatureCarver.CarveHit> Carve(byte[] data) =>
        SignatureCarver.Carve(data, SignatureCarver.DefaultSignatures(), 100, long.MaxValue, SignatureCarver.DefaultWindowBytes, strideBytes: Cluster).ToList();

    [Theory]
    [MemberData(nameof(Formats))]
    public void Valid_object_is_found_on_a_cluster_boundary_and_missed_17_bytes_off(string name, Func<byte[]> make)
    {
        var body = make();
        var on = Assert.Single(Carve(CarveFixtures.Concat(CarveFixtures.Noise(Cluster), body, CarveFixtures.Noise(Cluster * 2))), h => true);
        Assert.Equal(Cluster, on.Offset);
        Assert.Empty(Carve(CarveFixtures.Concat(CarveFixtures.Noise(Cluster + 17), body, CarveFixtures.Noise(Cluster * 2))));
        _ = name;
    }

    [Theory]
    [MemberData(nameof(Formats))]
    public void Magic_only_header_on_a_boundary_is_never_carved(string name, Func<byte[]> make)
    {
        var body = make();
        var head = body.AsSpan(0, Math.Min(8, body.Length)).ToArray();
        var data = CarveFixtures.Concat(CarveFixtures.Noise(Cluster), head, CarveFixtures.Noise(Cluster * 3));
        Assert.Empty(Carve(data));
        _ = name;
    }
}
