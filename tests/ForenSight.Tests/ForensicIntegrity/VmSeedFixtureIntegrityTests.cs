using System.Text;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Tripwire for the embedded photo fixtures in <c>tools/vm-seed/</c>. Both seed scripts inline a
/// camera JPEG as base64 and run with <c>$ErrorActionPreference = 'Continue'</c> / no <c>set -e</c>
/// on that line, so a corrupted blob does NOT stop the run: the decode throws, the write throws, the
/// script carries on printing successes, and the VM ends up with no EXIF photo at all. The A9 EXIF
/// check then "fails" against a machine that was never seeded — the empty-vs-broken ambiguity the
/// real-host verification gate exists to kill. Found for real on 2026-08-15: the committed Windows
/// blob was 4605 characters, one past a multiple of 4, and had never decoded on any host.
/// </summary>
public sealed class VmSeedFixtureIntegrityTests
{
    [Theory]
    [InlineData("seed-windows.ps1", "$ExifB64 = (@'", "'@ -replace")]
    [InlineData("seed-linux.sh", "EXIF_B64='", "'")]
    public void Embedded_camera_photo_decodes_to_a_jpeg_that_still_carries_its_exif_make_and_model(
        string script, string openDelimiter, string closeDelimiter)
    {
        var path = Path.Combine(RepoRoot(), "tools", "vm-seed", script);
        var text = File.ReadAllText(path);

        var start = text.IndexOf(openDelimiter, StringComparison.Ordinal);
        Assert.True(start >= 0, $"{script} no longer contains '{openDelimiter}' — update this tripwire or the script.");
        start += openDelimiter.Length;
        var end = text.IndexOf(closeDelimiter, start, StringComparison.Ordinal);
        Assert.True(end > start, $"{script}: unterminated base64 here-string.");

        var blob = new string(text[start..end].Where(c => !char.IsWhiteSpace(c)).ToArray());
        Assert.True(blob.Length % 4 == 0,
            $"{script}: embedded base64 is {blob.Length} chars, not a multiple of 4 — FromBase64String will throw " +
            "and the seeded photo will silently never be written.");

        var bytes = Convert.FromBase64String(blob);

        Assert.Equal(new byte[] { 0xFF, 0xD8 }, bytes[..2]);                 // SOI
        Assert.Equal(new byte[] { 0xFF, 0xD9 }, bytes[^2..]);                // EOI
        var ascii = Encoding.ASCII.GetString(bytes, 0, Math.Min(bytes.Length, 1024));
        Assert.Contains("Exif", ascii);
        Assert.Contains("NIKON CORPORATION", ascii);                          // ExifMake
        Assert.Contains("NIKON D7500", ascii);                                // ExifModel
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln")))
            dir = dir.Parent;
        if (dir is null)
            throw new InvalidOperationException("Could not locate repo root (ForenSight.sln) above " + AppContext.BaseDirectory);
        return dir.FullName;
    }
}
