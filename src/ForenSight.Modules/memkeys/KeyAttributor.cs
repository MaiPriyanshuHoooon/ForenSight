using System.Security.Cryptography;

namespace ForenSight.Modules.MemKeys;

/// <summary>A place a key may be proven against: a raw device or container file, opened read-only on demand.</summary>
internal sealed record ProofSource(string Label, Func<Stream?> Open, bool IsContainerFile = false);

internal sealed class RecoveredKey
{
    public required string KeyType, Algorithm, Confidence, ExportKind;
    public required int KeyBits;
    public required byte[] Material;
    public string? Unlocks, UnlocksReason, RsaPublicFingerprint;
    public int RsaBits;
    public long Occurrences;
    public List<long> Offsets = new();
    public string Fingerprint => "sha256:" + Convert.ToHexString(SHA256.HashData(Material)).ToLowerInvariant()[..16];
}

internal sealed record AttributionSummary(int Pairs, int PairsTried, bool PairCapHit, int LuksDevices, int BitLockerVolumes, int ContainersTried, int ProofReads, int NonAesCeilingHint);

/// <summary>Turns raw AES schedules into named keys: pairs XTS halves, proves them against the selected volumes, and says what stays unproven.</summary>
internal static class KeyAttributor
{
    private const int PairCap = 4000, MaxPairDistance = 1024;

    internal sealed record Pair(KeyAgg A, KeyAgg B)
    {
        public int Size => A.Key.Length;
    }

    public static List<Pair> FindPairs(IReadOnlyCollection<KeyAgg> keys, out bool capHit)
    {
        var list = new List<Pair>();
        capHit = false;
        var byAddr = keys.SelectMany(k => k.Offsets.Select(o => (o, k))).OrderBy(x => x.o).ToList();
        for (var i = 0; i < byAddr.Count && !capHit; i++)
            for (var j = i + 1; j < byAddr.Count && byAddr[j].o - byAddr[i].o <= MaxPairDistance; j++)
            {
                var (a, b) = (byAddr[i].k, byAddr[j].k);
                if (a == b || a.Key.Length != b.Key.Length || a.Key.AsSpan().SequenceEqual(b.Key)) continue;
                if (list.Any(p => ReferenceEquals(p.A, a) && ReferenceEquals(p.B, b))) continue;
                list.Add(new Pair(a, b));
                if (list.Count >= PairCap) { capHit = true; break; }
            }
        return list;
    }

    private static byte[] Cat(byte[] a, byte[] b) => [.. a, .. b];

    /// <summary>Attributes keys against <paramref name="sources"/>. <paramref name="windows"/> enables the pool-tag hint for BitLocker keys.</summary>
    public static (List<RecoveredKey> Keys, HashSet<KeyAgg> Used, AttributionSummary Summary) Attribute(
        IReadOnlyCollection<KeyAgg> aes, IReadOnlyList<ProofSource> sources, bool windows, int workers, CancellationToken ct)
    {
        var result = new List<RecoveredKey>();
        var used = new HashSet<KeyAgg>(ReferenceEqualityComparer.Instance);
        var pairs = FindPairs(aes, out var capHit);
        int luks = 0, fveVols = 0, containers = 0, reads = 0;
        var po = new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, workers), CancellationToken = ct };

        foreach (var src in sources)
        {
            ct.ThrowIfCancellationRequested();
            using var s = src.Open();
            if (s is null) continue;
            reads++;
            if (!src.IsContainerFile && VolumeProbes.ReadLuks(s) is { } li)
            {
                luks++;
                byte[]? found = null; KeyAgg[]? members = null;
                // Single schedule (CBC/ESSIV) or an XTS pair in either order; the header digest decides.
                var cands = new List<(byte[] Key, KeyAgg[] From)>();
                foreach (var k in aes.Where(k => k.Key.Length == li.KeyBytes)) cands.Add((k.Key, [k]));
                foreach (var p in pairs.Where(p => p.Size * 2 == li.KeyBytes)) { cands.Add((Cat(p.A.Key, p.B.Key), [p.A, p.B])); cands.Add((Cat(p.B.Key, p.A.Key), [p.A, p.B])); }
                Parallel.ForEach(cands, po, (c, state) => { if (li.Verify(c.Key)) { found = c.Key; members = c.From; state.Stop(); } });
                if (found is not null)
                {
                    foreach (var m in members!) used.Add(m);
                    result.Add(Make($"LUKS master key", $"AES-{(members!.Length == 2 ? "XTS-" + members[0].Key.Length * 8 : "CBC-" + found.Length * 8)}", members.Length == 2 ? members[0].Key.Length * 8 : found.Length * 8,
                        found, "luks", "Confirmed", $"{src.Label} (LUKS{li.Version}, UUID {li.Uuid})", "Volume header digest matches", members));
                }
                continue;
            }
            if (!src.IsContainerFile && VolumeProbes.ReadFve(s) is { } fve)
            {
                fveVols++;
                var xts = fve.Method is 0x8004 or 0x8005;
                var want = fve.Method == 0x8004 ? 16 : 32;
                if (!xts) continue;   // AES-CBC with the Elephant diffuser (Windows 7): the schedule is found but not proven here
                foreach (var p in pairs.Where(p => p.Size == want))
                    foreach (var (k1, k2) in new[] { (p.A.Key, p.B.Key), (p.B.Key, p.A.Key) })
                        if (VolumeProbes.TrialBitLocker(s, fve, k1, k2) is { } fs)
                        {
                            used.Add(p.A); used.Add(p.B);
                            result.Add(Make("BitLocker volume key", $"AES-XTS-{want * 8}", want * 8, Cat(k1, k2), "bitlocker", "Confirmed",
                                $"{src.Label} (BitLocker, volume GUID {fve.VolumeGuid})", $"The relocated boot sector decrypts to {fs} boot sector", [p.A, p.B]));
                            goto nextSource;
                        }
                continue;
            }
            // VeraCrypt/TrueCrypt (partition or file container) and dm-crypt plain: AES-XTS pairs, data tweaked by absolute sector.
            if (src.IsContainerFile) containers++;
            foreach (var p in pairs)
                foreach (var (k1, k2) in new[] { (p.A.Key, p.B.Key), (p.B.Key, p.A.Key) })
                {
                    var vc = VolumeProbes.TrialVeraCrypt(s, k1, k2);
                    if (vc is not null)
                    {
                        used.Add(p.A); used.Add(p.B);
                        result.Add(Make("VeraCrypt master key", $"AES-XTS-{p.Size * 8}", p.Size * 8, Cat(k1, k2), "veracrypt", "Confirmed",
                            src.IsContainerFile ? $"{src.Label} (VeraCrypt or TrueCrypt container)" : $"{src.Label} (VeraCrypt or TrueCrypt volume)", $"Data area decrypts to {vc}", [p.A, p.B]));
                        goto nextSource;
                    }
                }
            if (!src.IsContainerFile)
                foreach (var p in pairs)
                    foreach (var (k1, k2) in new[] { (p.A.Key, p.B.Key), (p.B.Key, p.A.Key) })
                        if (VolumeProbes.TrialPlain(s, k1, k2) is { } fs2)
                        {
                            used.Add(p.A); used.Add(p.B);
                            result.Add(Make("dm-crypt key", $"AES-XTS-{p.Size * 8}", p.Size * 8, Cat(k1, k2), "dmcrypt", "Confirmed", $"{src.Label} (dm-crypt plain)", $"First sector decrypts to {fs2}", [p.A, p.B]));
                            goto nextSource;
                        }
            nextSource:;
        }

        // Structure hint without proof: a Windows pool tag in the 64 bytes before the key.
        if (windows)
            foreach (var p in pairs.Where(p => p.Size is 16 or 32 && !used.Contains(p.A) && !used.Contains(p.B)))
                if (Tag(p.A) is not null || Tag(p.B) is not null)
                {
                    var t = Tag(p.A) ?? Tag(p.B)!;
                    var first = p.A.Offsets[0] <= p.B.Offsets[0] ? p : new Pair(p.B, p.A);
                    used.Add(p.A); used.Add(p.B);
                    result.Add(Make("BitLocker volume key", $"AES-XTS-{p.Size * 8}", p.Size * 8, Cat(first.A.Key, first.B.Key), "bitlocker", "Plausible",
                        null, $"Pool tag {t} beside the key; no volume on the selected drive was proven against it", [p.A, p.B]));
                }
        return (result, used, new AttributionSummary(pairs.Count, pairs.Count, capHit, luks, fveVols, containers, reads, 0));
    }

    private static string? Tag(KeyAgg k)
    {
        var pre = k.PreContext.AsSpan();
        if (pre.IndexOf("FVEc"u8) >= 0) return "FVEc";
        if (pre.IndexOf("Cngb"u8) >= 0) return "Cngb";
        return null;
    }

    private static RecoveredKey Make(string type, string algo, int bits, byte[] material, string kind, string confidence, string? unlocks, string reason, KeyAgg[] from) => new()
    {
        KeyType = type, Algorithm = algo, KeyBits = bits, Material = material, ExportKind = kind, Confidence = confidence, Unlocks = unlocks, UnlocksReason = reason,
        Occurrences = from.Min(k => k.Count), Offsets = from.SelectMany(k => k.Offsets).OrderBy(o => o).Take(16).ToList(),
    };
}
