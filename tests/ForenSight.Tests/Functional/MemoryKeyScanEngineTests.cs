using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using ForenSight.Modules.MemKeys;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Gateway #29 engine: synthetic images with planted keys and strings; never a real dump.</summary>
public sealed class MemoryKeyScanEngineTests
{
    private static byte[] Random(int n, int seed = 7) { var b = new byte[n]; new Random(seed).NextBytes(b); return b; }
    private static byte[] Key(int n, int seed) => Random(n, seed);

    private static string Write(TempDirectory dir, byte[] data, string name = "memory.raw") { var p = Path.Combine(dir.Path, name); File.WriteAllBytes(p, data); return p; }

    internal static void Plant(byte[] image, int at, byte[] key) => AesSchedule.Expand(key).CopyTo(image, at);

    private static IEnumerable<string> Wordlist()
    {
        using var r = new StreamReader(typeof(MemoryScanEngine).Assembly.GetManifestResourceStream("ForenSight.Modules.Resources.bip39-english.txt")!);
        return r.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    [Fact]
    public void Sbox_and_expansion_match_FIPS_197()
    {
        Assert.Equal(0x63, AesSchedule.Sbox[0]);
        Assert.Equal(0x7C, AesSchedule.Sbox[1]);
        Assert.Equal(0xED, AesSchedule.Sbox[0x53]);
        var k128 = Convert.FromHexString("2b7e151628aed2a6abf7158809cf4f3c");
        Assert.Equal("d014f9a8c9ee2589e13f0cc8b6630ca6", Convert.ToHexString(AesSchedule.Expand(k128)[160..]).ToLowerInvariant());
        var k256 = Convert.FromHexString("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        Assert.Equal("fe4890d1e6188d0b046df344706c631e", Convert.ToHexString(AesSchedule.Expand(k256)[224..]).ToLowerInvariant());
    }

    [Fact]
    public async Task Planted_schedules_are_found_across_a_chunk_boundary_and_random_data_gives_none()
    {
        using var dir = new TempDirectory();
        var image = Random(4 * 1024 * 1024);
        var k256 = Key(32, 1); var k128 = Key(16, 2); var k192 = Key(24, 3);
        const int chunk = 1024 * 1024;
        Plant(image, chunk - 100, k256);       // straddles the first slice boundary
        Plant(image, 2 * chunk + 4096 + 12, k128);
        Plant(image, 3 * chunk + 64, k192);
        var engine = new MemoryScanEngine();
        var stats = await engine.RunAsync(Write(dir, image), 2, CancellationToken.None, chunk);
        Assert.Equal(DumpFormat.Raw, stats.Format);
        Assert.Equal(3, engine.Aes.Count);
        Assert.Equal(chunk - 100, engine.Aes[Convert.ToHexString(k256)].Offsets.Single());
        Assert.Equal(1, engine.Aes[Convert.ToHexString(k256)].Count);
        Assert.Equal(2 * chunk + 4096 + 12, engine.Aes[Convert.ToHexString(k128)].Offsets.Single());
        Assert.Equal(3 * chunk + 64, engine.Aes[Convert.ToHexString(k192)].Offsets.Single());
    }

    [Fact]
    public async Task Random_and_zeroed_memory_produces_no_keys_no_rsa_and_no_hits()
    {
        using var dir = new TempDirectory();
        var image = new byte[8 * 1024 * 1024];
        new Random(99).NextBytes(image.AsSpan(0, 4 * 1024 * 1024));   // second half stays zero pages
        var engine = new MemoryScanEngine { Patterns = new PatternScanner(Array.Empty<(string, bool, IReadOnlyList<string>)>(), true) };
        var stats = await engine.RunAsync(Write(dir, image), 2, CancellationToken.None);
        Assert.Empty(engine.Aes);
        Assert.Empty(engine.Rsa);
        Assert.Empty(engine.Patterns.Hits);
        Assert.True(stats.ZeroBytesSkipped >= 4 * 1024 * 1024 - 8192);
    }

    [Fact]
    public async Task A_patterned_schedule_of_a_zero_key_is_rejected_by_the_entropy_filter()
    {
        using var dir = new TempDirectory();
        var image = Random(1024 * 1024);
        Plant(image, 8192, new byte[32]);
        Plant(image, 16384, Enumerable.Repeat((byte)0xAB, 16).ToArray());
        var engine = new MemoryScanEngine();
        await engine.RunAsync(Write(dir, image), 1, CancellationToken.None);
        Assert.Empty(engine.Aes);
    }

    [Fact]
    public void Two_schedules_within_a_kilobyte_pair_and_distant_ones_do_not()
    {
        var a = new KeyAgg { Key = Key(32, 1), Count = 1 }; a.Offsets.Add(1000);
        var b = new KeyAgg { Key = Key(32, 2), Count = 1 }; b.Offsets.Add(1300);
        var c = new KeyAgg { Key = Key(32, 3), Count = 1 }; c.Offsets.Add(50_000);
        var pairs = KeyAttributor.FindPairs(new[] { a, b, c }, out _);
        var p = Assert.Single(pairs);
        Assert.Same(a, p.A); Assert.Same(b, p.B);
    }

    [Fact]
    public async Task LiME_ranges_map_to_physical_addresses()
    {
        using var dir = new TempDirectory();
        var k = Key(32, 5);
        var r1 = Random(65536, 11);
        var r2 = Random(65536, 12);
        Plant(r2, 1000, k);
        using var ms = new MemoryStream();
        void Range(long start, byte[] data) { var h = new byte[32]; BitConverter.GetBytes(0x4C694D45u).CopyTo(h, 0); BitConverter.GetBytes(1u).CopyTo(h, 4); BitConverter.GetBytes(start).CopyTo(h, 8); BitConverter.GetBytes(start + data.Length - 1).CopyTo(h, 16); ms.Write(h); ms.Write(data); }
        Range(0x1000, r1); Range(0x10_0000_0000, r2);
        var engine = new MemoryScanEngine();
        var stats = await engine.RunAsync(Write(dir, ms.ToArray(), "m.lime"), 2, CancellationToken.None);
        Assert.Equal(DumpFormat.Lime, stats.Format);
        Assert.Equal(0x10_0000_0000 + 1000, engine.Aes[Convert.ToHexString(k)].Offsets.Single());
    }

    // A snappy frame stream: one literal-only block, then a block using a copy element, then an uncompressed chunk.
    private static byte[] SnappyFrames(byte[] data)
    {
        using var o = new MemoryStream();
        o.Write(new byte[] { 0xFF, 6, 0, 0, (byte)'s', (byte)'N', (byte)'a', (byte)'P', (byte)'p', (byte)'Y' });
        for (var off = 0; off < data.Length; off += 4096)
        {
            var part = data.AsSpan(off, Math.Min(4096, data.Length - off)).ToArray();
            if ((off / 4096) % 2 == 0)
            {
                // literal-only compressed block: varint length, then 2-byte-length literal element(s)
                using var blk = new MemoryStream();
                var n = part.Length; var v = n;
                while (v >= 0x80) { blk.WriteByte((byte)(v | 0x80)); v >>= 7; }
                blk.WriteByte((byte)v);
                blk.WriteByte((byte)(61 << 2)); blk.WriteByte((byte)((n - 1) & 0xFF)); blk.WriteByte((byte)((n - 1) >> 8));
                blk.Write(part);
                var body = blk.ToArray();
                o.Write(new byte[] { 0x00, (byte)((body.Length + 4) & 0xFF), (byte)((body.Length + 4) >> 8), 0, 0, 0, 0, 0 });
                o.Write(body);
            }
            else
            {
                o.Write(new byte[] { 0x01, (byte)((part.Length + 4) & 0xFF), (byte)((part.Length + 4) >> 8), 0, 0, 0, 0, 0 });
                o.Write(part);
            }
        }
        return o.ToArray();
    }

    [Fact]
    public void Snappy_block_with_a_copy_element_decodes()
    {
        // "abcabcabc": literal "abc" then copy len 6 offset 3 (tag 2: len-1<<2 | 2, offset LE16)
        var block = new byte[] { 9, (3 - 1) << 2, (byte)'a', (byte)'b', (byte)'c', (6 - 1) << 2 | 2, 3, 0 };
        var dst = new byte[9];
        Assert.Equal(9, Snappy.DecodeBlock(block, dst));
        Assert.Equal("abcabcabc", Encoding.ASCII.GetString(dst));
        Assert.Equal(-1, Snappy.DecodeBlock(new byte[] { 9, 0, 1 }, dst));   // truncated
    }

    [Fact]
    public async Task AVML_compressed_image_gives_the_same_keys_as_the_raw_one()
    {
        using var dir = new TempDirectory();
        var k = Key(32, 5);
        var data = Random(40000, 21);
        Plant(data, 9000, k);
        var frames = SnappyFrames(data);
        using var ms = new MemoryStream();
        var h = new byte[32]; "AVML"u8.CopyTo(h); BitConverter.GetBytes(2u).CopyTo(h, 4); BitConverter.GetBytes(0x2000L).CopyTo(h, 8); BitConverter.GetBytes(0x2000L + data.Length - 1).CopyTo(h, 16);
        ms.Write(h); ms.Write(frames); ms.Write(BitConverter.GetBytes((ulong)frames.Length));
        var engine = new MemoryScanEngine();
        var stats = await engine.RunAsync(Write(dir, ms.ToArray(), "m.lime"), 2, CancellationToken.None);
        Assert.Equal(DumpFormat.AvmlCompressed, stats.Format);
        Assert.Null(stats.Problem);
        Assert.Equal(0x2000 + 9000, engine.Aes[Convert.ToHexString(k)].Offsets.Single());
    }

    [Fact]
    public async Task RSA_DER_and_CNG_keys_are_found_with_a_modulus_check_and_a_corrupt_prime_is_refused()
    {
        using var dir = new TempDirectory();
        using var rsa = RSA.Create(2048);
        var der = rsa.ExportRSAPrivateKey();
        var p = rsa.ExportParameters(true);
        var image = Random(1024 * 1024, 31);
        der.CopyTo(image, 20000);
        // CNG RSA2 blob: header then exponent, modulus, prime1, prime2 (big-endian)
        using var cng = new MemoryStream();
        cng.Write("RSA2"u8); cng.Write(BitConverter.GetBytes(2048)); cng.Write(BitConverter.GetBytes(p.Exponent!.Length)); cng.Write(BitConverter.GetBytes(p.Modulus!.Length)); cng.Write(BitConverter.GetBytes(p.P!.Length)); cng.Write(BitConverter.GetBytes(p.Q!.Length));
        cng.Write(p.Exponent); cng.Write(p.Modulus); cng.Write(p.P); cng.Write(p.Q);
        using var rsa2 = RSA.Create(2048);
        var p2 = rsa2.ExportParameters(true);
        using var cng2 = new MemoryStream();
        cng2.Write("RSA2"u8); cng2.Write(BitConverter.GetBytes(2048)); cng2.Write(BitConverter.GetBytes(p2.Exponent!.Length)); cng2.Write(BitConverter.GetBytes(p2.Modulus!.Length)); cng2.Write(BitConverter.GetBytes(p2.P!.Length)); cng2.Write(BitConverter.GetBytes(p2.Q!.Length));
        cng2.Write(p2.Exponent); cng2.Write(p2.Modulus); cng2.Write(p2.P); cng2.Write(p2.P);   // wrong second prime: p*q != n
        cng.ToArray().CopyTo(image, 100000);
        cng2.ToArray().CopyTo(image, 200000);
        var engine = new MemoryScanEngine();
        await engine.RunAsync(Write(dir, image), 2, CancellationToken.None);
        Assert.Single(engine.Rsa);   // the DER key and the CNG blob are the same key: one distinct modulus
        var agg = engine.Rsa.Values.Single();
        Assert.Equal(2048, agg.Key.Bits);
        Assert.StartsWith("sha256:", agg.Key.PublicFingerprint);
        Assert.Equal(2, agg.Offsets.Count);
        // the rebuilt PKCS#1 loads back into the framework
        using var back = RSA.Create(); back.ImportRSAPrivateKey(agg.Key.Der, out _);
        Assert.Equal(p.Modulus, back.ExportParameters(false).Modulus);
    }

    [Fact]
    public async Task Pattern_scan_finds_seed_wallet_key_pem_and_keyword_in_ascii_and_utf16_and_drops_its_own_wordlist()
    {
        using var dir = new TempDirectory();
        var image = Random(2 * 1024 * 1024, 41);
        void Put(int at, string s) => Encoding.ASCII.GetBytes(s).CopyTo(image, at);
        // fillers around planted text are random bytes, so each plant is its own run
        const string seed = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        Put(10_000, "\0" + seed + "\0");
        var u16 = Encoding.Unicode.GetBytes("zebra " + seed + " tail"); u16.CopyTo(image, 300_000);
        Put(50_000, "\0key=5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ\0");
        Put(80_000, "\0-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\nu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyehkd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdgcKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbcmw\n-----END PRIVATE KEY-----\0");
        Put(120_000, "\0meeting at the usual place about the shipment\0");
        Put(150_000, "\0" + string.Join(' ', Wordlist().Take(30)) + "\0");
        var scanner = new PatternScanner(new[] { ("Operatives", false, (IReadOnlyList<string>)new[] { "the usual place" }) }, urlsAndEmails: false);
        var engine = new MemoryScanEngine { Patterns = scanner };
        await engine.RunAsync(Write(dir, image), 2, CancellationToken.None);
        var kinds = scanner.Hits.Values.Select(h => (h.Kind, h.Encoding)).ToList();
        Assert.Contains(("Seed phrase", "ASCII"), kinds);
        Assert.Contains(("Seed phrase", "UTF-16"), kinds);
        Assert.Contains(scanner.Hits.Values, h => h.Kind == "Wallet private key" && h.Value.StartsWith("5HueCGU8"));
        Assert.Contains(scanner.Hits.Values, h => h.Kind == "Private key block" && h.Value.EndsWith("-----END PRIVATE KEY-----"));
        Assert.Contains(scanner.Hits.Values, h => h.Kind == "Keyword: Operatives" && h.Value == "the usual place");
        Assert.True(scanner.WordlistEchoDrops >= 1);   // 30 wordlist words in alphabetical order
        Assert.DoesNotContain(scanner.Hits.Values, h => h.Kind == "Seed phrase" && h.Value.StartsWith("abandon ability"));
    }

    [Fact]
    public async Task URLs_and_emails_are_collected_only_when_asked()
    {
        using var dir = new TempDirectory();
        var image = Random(512 * 1024, 51);
        Encoding.ASCII.GetBytes("\0see https://example.org/path?q=1 and mail jo.doe@example.org now\0").CopyTo(image, 1000);
        var path = Write(dir, image);
        var off = new PatternScanner(Array.Empty<(string, bool, IReadOnlyList<string>)>(), false);
        await new MemoryScanEngine { Patterns = off }.RunAsync(path, 1, CancellationToken.None);
        Assert.Empty(off.Hits);
        var on = new PatternScanner(Array.Empty<(string, bool, IReadOnlyList<string>)>(), true);
        await new MemoryScanEngine { Patterns = on }.RunAsync(path, 1, CancellationToken.None);
        Assert.Contains(on.Hits.Values, h => h.Kind == "URL" && h.Value == "https://example.org/path?q=1");
        Assert.Contains(on.Hits.Values, h => h.Kind == "Email address" && h.Value == "jo.doe@example.org");
    }

    [Fact]
    public async Task Hash_list_lines_and_bare_key_headers_are_dropped_but_a_labelled_key_is_kept()
    {
        using var dir = new TempDirectory();
        var image = Random(512 * 1024, 61);
        void Put(int at, string s) => Encoding.ASCII.GetBytes(s).CopyTo(image, at);
        var h = Enumerable.Range(0, 4).Select(k => new string((char)('a' + k), 63) + "1").ToArray();
        Put(1000, "\0private hashes follow\n" + string.Join("\n", h) + "\0");
        const string key = "86071f75bb07bb1b50df3fe82860d9a6f5f55f2808384e86100e3546dd8504a8";
        Put(4000, "\0{\"privateKey\": \"" + key + "\"}\0");
        Put(8000, "\0some text with private in it and far away from the value padded out" + new string('.', 60) + "c34d5901f2fbc511b45bf5f763e9bc65bd50748300aa82fdbc054296ad9a22bf\0");
        Put(12000, "\0-----BEGIN RSA PRIVATE KEY-----Trojan:Win64/AbuseCommMain.KG\0");
        Put(14000, "\0-----BEGIN RSA PRIVATE KEY-----END RSA PRIVATE KEY-----\0");   // empty block: END abuts the header
        var scanner = new PatternScanner(Array.Empty<(string, bool, IReadOnlyList<string>)>(), false);
        await new MemoryScanEngine { Patterns = scanner }.RunAsync(Write(dir, image), 1, CancellationToken.None);
        var keys = scanner.Hits.Values.Where(x => x.Kind == "Wallet private key").Select(x => x.Value).ToList();
        Assert.Equal(new[] { key }, keys);
        Assert.Equal(4, scanner.HashListDrops);
        Assert.DoesNotContain(scanner.Hits.Values, x => x.Kind == "Private key block");
        Assert.Equal(2, scanner.HeaderOnlyKeyDrops);
    }
}
