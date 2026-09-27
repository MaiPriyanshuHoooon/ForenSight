using System.Security.Cryptography;
using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Sidecar reference sets are hashed ONCE per scan and shared — the NSRL index was hashed twice per scan (77 s on a real Mac).</summary>
public sealed class SidecarDigestsTests
{
    [Fact]
    public async Task Every_caller_shares_one_digest_per_file_started_at_scan_start()
    {
        using var dir = new TempDirectory();
        var file = Path.Combine(Directory.CreateDirectory(Path.Combine(dir.Path, "hashsets", "known-good")).FullName, "set.hashidx");
        await File.WriteAllBytesAsync(file, new byte[] { 1, 2, 3 });

        var digests = SidecarDigests.StartFor(dir.Path);

        Assert.Same(digests.Get(file), digests.Get(Path.Combine(dir.Path, "hashsets", "known-good", ".", "set.hashidx")));
        Assert.Equal(Convert.ToHexString(SHA256.HashData(new byte[] { 1, 2, 3 })).ToLowerInvariant(), await digests.Get(file));
    }

    [Fact]
    public void A_missing_file_reads_as_unreadable_not_a_throw() =>
        Assert.StartsWith("(unreadable:", SidecarDigests.Compute("/definitely/not/here.hashidx"));
}
