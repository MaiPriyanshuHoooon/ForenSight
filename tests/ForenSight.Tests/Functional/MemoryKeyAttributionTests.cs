using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Licensing;
using ForenSight.Modules.MemKeys;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Gateway #29 attribution and proof, and the whole stage end to end, on synthetic headers and images.</summary>
public sealed class MemoryKeyAttributionTests
{
    private static byte[] Rnd(int n, int seed) { var b = new byte[n]; new Random(seed).NextBytes(b); return b; }

    private static KeyAgg Agg(byte[] key, long offset) { var a = new KeyAgg { Key = key, Count = 1 }; a.Offsets.Add(offset); return a; }

    private static readonly byte[] Ntfs = BuildNtfsBoot();
    private static byte[] BuildNtfsBoot() { var b = new byte[1536]; "NTFS    "u8.CopyTo(b.AsSpan(3)); b[510] = 0x55; b[511] = 0xAA; return b; }

    private static byte[] Luks1(byte[] masterKey, string uuid)
    {
        var h = new byte[4096];
        h[0] = (byte)'L'; h[1] = (byte)'U'; h[2] = (byte)'K'; h[3] = (byte)'S'; h[4] = 0xBA; h[5] = 0xBE; h[7] = 1;
        Encoding.ASCII.GetBytes("aes").CopyTo(h, 8); Encoding.ASCII.GetBytes("xts-plain64").CopyTo(h, 40); Encoding.ASCII.GetBytes("sha256").CopyTo(h, 72);
        h[108] = 0; h[109] = 0; h[110] = 0; h[111] = (byte)masterKey.Length;
        var salt = Rnd(32, 3);
        salt.CopyTo(h, 132);
        Rfc2898DeriveBytes.Pbkdf2(masterKey, salt, 1000, HashAlgorithmName.SHA256, 20).CopyTo(h, 112);
        h[164] = 0; h[165] = 0; h[166] = 0x03; h[167] = 0xE8;
        Encoding.ASCII.GetBytes(uuid).CopyTo(h, 168);
        return h;
    }

    private static byte[] Luks2(byte[] masterKey, string uuid)
    {
        var salt = Rnd(32, 4);
        var digest = Rfc2898DeriveBytes.Pbkdf2(masterKey, salt, 1000, HashAlgorithmName.SHA256, 32);
        var json = JsonSerializer.Serialize(new
        {
            keyslots = new Dictionary<string, object> { ["0"] = new { type = "luks2", key_size = masterKey.Length } },
            digests = new Dictionary<string, object> { ["0"] = new { type = "pbkdf2", keyslots = new[] { "0" }, segments = new[] { "0" }, hash = "sha256", iterations = 1000, salt = Convert.ToBase64String(salt), digest = Convert.ToBase64String(digest) } },
        });
        var img = new byte[16384];
        img[0] = (byte)'L'; img[1] = (byte)'U'; img[2] = (byte)'K'; img[3] = (byte)'S'; img[4] = 0xBA; img[5] = 0xBE; img[7] = 2;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(img.AsSpan(8), 16384);
        Encoding.ASCII.GetBytes(uuid).CopyTo(img, 168);
        Encoding.ASCII.GetBytes(json).CopyTo(img, 4096);
        return img;
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public void LUKS_master_key_is_confirmed_by_the_header_digest_and_a_wrong_key_is_not(int version)
    {
        var k1 = Rnd(32, 10); var k2 = Rnd(32, 11);
        var master = k1.Concat(k2).ToArray();
        var header = version == 1 ? Luks1(master, "uuid-1234") : Luks2(master, "uuid-1234");
        var other = Agg(Rnd(32, 12), 5000);
        var aes = new[] { Agg(k1, 1000), Agg(k2, 1300), other };
        var (keys, used, summary) = KeyAttributor.Attribute(aes, new[] { new ProofSource("/dev/loop9", () => new MemoryStream(header)) }, false, 2, CancellationToken.None);
        var key = Assert.Single(keys);
        Assert.Equal("LUKS master key", key.KeyType);
        Assert.Equal("Confirmed", key.Confidence);
        Assert.Contains("uuid-1234", key.Unlocks);
        Assert.Equal(master, key.Material);
        Assert.Equal(1, summary.LuksDevices);
        Assert.DoesNotContain(other, used);

        var none = KeyAttributor.Attribute(new[] { Agg(Rnd(32, 20), 1000), Agg(Rnd(32, 21), 1300) }, new[] { new ProofSource("/dev/loop9", () => new MemoryStream(header)) }, false, 2, CancellationToken.None);
        Assert.Empty(none.Keys);
    }

    [Fact]
    public void BitLocker_xts_key_is_confirmed_from_the_relocated_boot_sector()
    {
        var k1 = Rnd(16, 30); var k2 = Rnd(16, 31);
        var vol = new byte[1 << 20];
        "-FVE-FS-"u8.CopyTo(vol.AsSpan(3)); vol[510] = 0x55; vol[511] = 0xAA;
        const long meta = 65536, relocated = 262144;
        BitConverter.GetBytes(meta).CopyTo(vol, 176);
        "-FVE-FS-"u8.CopyTo(vol.AsSpan((int)meta)); BitConverter.GetBytes((ushort)2).CopyTo(vol, (int)meta + 10); BitConverter.GetBytes(relocated).CopyTo(vol, (int)meta + 56);
        var guid = Guid.Parse("11111111-2222-3333-4444-555555555555"); guid.TryWriteBytes(vol.AsSpan((int)meta + 80));
        BitConverter.GetBytes((ushort)0x8004).CopyTo(vol, (int)meta + 100);
        for (var i = 0; i < 3; i++) Xts.Encrypt(k1, k2, Ntfs.AsSpan(i * 512, 512), i).CopyTo(vol, (int)relocated + i * 512);
        var (keys, _, s) = KeyAttributor.Attribute(new[] { Agg(k2, 2000), Agg(k1, 2400) }, new[] { new ProofSource("C:", () => new MemoryStream(vol)) }, true, 1, CancellationToken.None);
        var key = Assert.Single(keys);
        Assert.Equal("BitLocker volume key", key.KeyType);
        Assert.Equal("Confirmed", key.Confidence);
        Assert.Equal(k1.Concat(k2).ToArray(), key.Material);   // data key then tweak key, whatever order memory held them in
        Assert.Contains("{11111111-2222-3333-4444-555555555555}", key.Unlocks);
        Assert.Equal(1, s.BitLockerVolumes);
    }

    [Fact]
    public void VeraCrypt_container_key_is_confirmed_at_the_data_area()
    {
        var k1 = Rnd(32, 40); var k2 = Rnd(32, 41);
        var file = new byte[131072 + 4096];
        for (var i = 0; i < 3; i++) Xts.Encrypt(k1, k2, Ntfs.AsSpan(i * 512, 512), 256 + i).CopyTo(file, 131072 + i * 512);
        var (keys, _, s) = KeyAttributor.Attribute(new[] { Agg(k1, 100), Agg(k2, 500) }, new[] { new ProofSource("D:\\vault.hc", () => new MemoryStream(file), true) }, true, 1, CancellationToken.None);
        var key = Assert.Single(keys);
        Assert.Equal("VeraCrypt master key", key.KeyType);
        Assert.Equal("Confirmed", key.Confidence);
        Assert.Equal(1, s.ContainersTried);
    }

    [Fact]
    public void A_pair_with_a_windows_pool_tag_is_plausible_never_confirmed_and_unrelated_keys_stay_unattributed()
    {
        var a = Agg(Rnd(32, 50), 4000); a.PreContext = Encoding.ASCII.GetBytes("....FVEc....");
        var b = Agg(Rnd(32, 51), 4300);
        var lone = Agg(Rnd(32, 52), 900_000);
        var (keys, used, _) = KeyAttributor.Attribute(new[] { a, b, lone }, Array.Empty<ProofSource>(), true, 1, CancellationToken.None);
        var key = Assert.Single(keys);
        Assert.Equal("Plausible", key.Confidence);
        Assert.Null(key.Unlocks);
        Assert.DoesNotContain(lone, used);
        // the same pair off Windows is not attributed on a tag alone
        Assert.Empty(KeyAttributor.Attribute(new[] { a, b }, Array.Empty<ProofSource>(), false, 1, CancellationToken.None).Keys);
    }

    [Fact]
    public void Trial_decryption_does_not_confirm_random_sectors()
    {
        var vol = Rnd(1 << 20, 60);
        var (keys, _, _) = KeyAttributor.Attribute(new[] { Agg(Rnd(32, 61), 100), Agg(Rnd(32, 62), 300) }, new[] { new ProofSource("/dev/x", () => new MemoryStream(vol)) }, false, 1, CancellationToken.None);
        Assert.Empty(keys);
    }

    private static string Image(TempDirectory dir, byte[] key, byte[]? extra = null)
    {
        var image = Rnd(2 * 1024 * 1024, 70);
        MemoryKeyScanEngineTests.Plant(image, 100_000, key);
        extra?.CopyTo(image, 500_000);
        var p = Path.Combine(dir.Path, "memory-test.raw");
        File.WriteAllBytes(p, image);
        return p;
    }

    private static CollectionContext Ctx(TempDirectory target, TempDirectory output, FootprintLog fp, bool redact = false, bool lab = false) => new()
    {
        TargetPath = target.Path, OutputDirectory = output.Path, Progress = new ProgressBroadcaster(), Footprint = fp, SidecarBaseDirectory = output.Path,
        HostOs = ForenSight.Core.HostOsDetector.Current, CaptureRamOptIn = true, ScanMemoryKeysOptIn = true, RedactSecretsOptIn = redact, LabMode = lab,
    };

    private static async Task<IReadOnlyList<Fact>> Run(CollectionContext ctx, string image) =>
        await (Task<IReadOnlyList<Fact>>)typeof(MemoryScanEngine).Assembly.GetType("ForenSight.Modules.MemKeys.MemoryKeyScanStage")!
            .GetMethod("RunAsync", System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)!
            .Invoke(null, new object?[] { "crossplatform.ramacquisition", ctx, image, new string('a', 64), CancellationToken.None })!;

    [Fact]
    public async Task Stage_emits_the_three_sub_artifacts_with_the_agreed_fields_and_writes_keys_only_under_output()
    {
        using var target = new TempDirectory(); using var output = new TempDirectory(); using var memdir = new TempDirectory();
        using var rsa = RSA.Create(2048);
        var image = Image(memdir, Rnd(32, 80), rsa.ExportRSAPrivateKey());
        var before = (File.GetLastWriteTimeUtc(image), new FileInfo(image).Length, Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(image))));
        var fp = new FootprintLog();
        var facts = await Run(Ctx(target, output, fp), image);
        Assert.All(facts, f => Assert.Null(f.Severity));
        var rsaRow = Assert.Single(facts, f => f.SubArtifact == "Recovered Encryption Keys" && f.Fields["key_type"] == "RSA private key");
        Assert.Equal("Validated", rsaRow.Fields["confidence"]);
        Assert.Equal("2048", rsaRow.Fields["rsa_modulus_bits"]);
        Assert.StartsWith("keys/rsa-", rsaRow.Fields["export_file"]);
        Assert.True(File.Exists(Path.Combine(output.Path, rsaRow.Fields["export_file"]!)));
        var un = Assert.Single(facts, f => f.Fields.GetValueOrDefault("key_type") == "AES key (unattributed)");
        Assert.Equal("1", un.Fields["record_count"]);
        var sum = Assert.Single(facts, f => f.SubArtifact == "Memory Key Scan Summary");
        Assert.Equal("1", sum.Fields["unattributed_aes_count"]);
        Assert.Equal("keys/unattributed-aes-keys.txt", sum.Fields["unattributed_export_file"]);
        Assert.Contains(Convert.ToHexString(Rnd(32, 80)).ToLowerInvariant(), File.ReadAllText(Path.Combine(output.Path, "keys", "unattributed-aes-keys.txt")));
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("holds keys that decrypt evidence"));
        // image untouched, nothing else created beside it or in the target
        Assert.Equal(before, (File.GetLastWriteTimeUtc(image), new FileInfo(image).Length, Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(image)))));
        Assert.Single(Directory.GetFileSystemEntries(memdir.Path));
        Assert.Empty(Directory.GetFileSystemEntries(target.Path));
        Assert.Equal(new[] { "keys" }, Directory.GetFileSystemEntries(output.Path).Select(Path.GetFileName).ToArray());
    }

    [Fact]
    public async Task Redact_secrets_masks_values_and_writes_no_keys_folder()
    {
        using var target = new TempDirectory(); using var output = new TempDirectory(); using var memdir = new TempDirectory();
        var key = Rnd(32, 81);
        var facts = await Run(Ctx(target, output, new FootprintLog(), redact: true), Image(memdir, key));
        Assert.DoesNotContain(facts, f => f.Fields.Values.Any(v => v is not null && v.Contains(Convert.ToHexString(key), StringComparison.OrdinalIgnoreCase)));
        Assert.Empty(Directory.GetFileSystemEntries(output.Path));
    }

    [Fact]
    public async Task The_programs_own_licence_key_is_dropped_by_fingerprint_and_counted()
    {
        using var target = new TempDirectory(); using var output = new TempDirectory(); using var memdir = new TempDirectory();
        var own = Rnd(32, 82);
        RunKeyFingerprints.Note(own);
        var fp = new FootprintLog();
        var facts = await Run(Ctx(target, output, fp), Image(memdir, own));
        Assert.DoesNotContain(facts, f => f.SubArtifact == "Recovered Encryption Keys");
        var sum = Assert.Single(facts, f => f.SubArtifact == "Memory Key Scan Summary");
        Assert.Equal("1", sum.Fields["own_key_drops"]);
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("Self-echo suppression"));
    }
}
