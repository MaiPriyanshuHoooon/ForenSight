using System.Buffers;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MemKeys;

internal sealed class PatternAgg
{
    public required string Kind, Encoding, Value, Snippet;
    public long Count;
    public readonly List<long> Offsets = new();
}

internal sealed record KeywordEntry(string ListName, bool WholeWord, byte[] Lower);

/// <summary>What the pattern pass keeps from the image: only runs worth judging. The analyzers rate them afterwards, exactly as they rate any fact.</summary>
internal sealed class PatternScanner
{
    private const int MinRun = 8, MaxRun = 8192, MaxOffsets = 16, CapOther = 50_000, CapSecrets = 5_000;
    private static readonly System.Buffers.SearchValues<byte> Printable = System.Buffers.SearchValues.Create(
        Enumerable.Range(0x20, 0x5F).Select(i => (byte)i).Concat(new byte[] { 9, 10, 13 }).ToArray());
    private const string B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    private readonly Dictionary<ushort, List<KeywordEntry>> _kw = new();
    private readonly List<string> _echoPairs = new();
    private readonly bool _urlsAndEmails;
    public readonly ConcurrentDictionary<(string Kind, string Enc, string Value), PatternAgg> Hits = new();
    public long WordlistEchoDrops, KeywordListEchoDrops, HashListDrops, HeaderOnlyKeyDrops, CapDrops, RunsExamined;
    public int KeywordCount;

    public PatternScanner(IReadOnlyList<(string List, bool WholeWord, IReadOnlyList<string> Lines)> keywordLists, bool urlsAndEmails)
    {
        _urlsAndEmails = urlsAndEmails;
        foreach (var (list, whole, lines) in keywordLists)
        {
            for (var i = 0; i < lines.Count; i++)
            {
                var k = lines[i];
                if (k.Length < 3 || k.Any(c => c > 0x7E)) continue;   // ASCII keywords only; shorter ones would match everywhere
                var lower = Encoding.ASCII.GetBytes(k.ToLowerInvariant());
                var key = (ushort)(lower[0] | (lower[1] << 8));
                if (!_kw.TryGetValue(key, out var l)) _kw[key] = l = new();
                l.Add(new KeywordEntry(list, whole, lower));
                KeywordCount++;
                if (i + 1 < lines.Count) { _echoPairs.Add(k + "\n" + lines[i + 1]); _echoPairs.Add(k + "\r\n" + lines[i + 1]); }
            }
        }
    }

    public void ScanSegment(DumpSegment seg)
    {
        var buf = seg.Buffer.AsSpan(0, seg.Length);
        var textStart = seg.CarryLength - seg.OpenRunLength;
        ScanAscii(buf, Math.Max(0, textStart), seg.BaseAddress, seg.Final);
        ScanUtf16(buf, Math.Max(0, textStart), seg.BaseAddress, seg.Final);
    }

    private void ScanAscii(ReadOnlySpan<byte> buf, int from, long baseAddr, bool final)
    {
        var i = from;
        while (i < buf.Length)
        {
            var s = buf[i..].IndexOfAny(Printable);
            if (s < 0) return;
            s += i;
            var e = buf[s..].IndexOfAnyExcept(Printable);
            var open = e < 0;
            var end = open ? buf.Length : s + e;
            if (open && !final) return;   // the run continues in the next slice, which re-reads it from the carry
            if (end - s >= MinRun) Process(buf.Slice(s, Math.Min(end - s, MaxRun)), baseAddr + s, "ASCII");
            i = end;
        }
    }

    private void ScanUtf16(ReadOnlySpan<byte> buf, int from, long baseAddr, bool final)
    {
        var i = from + (int)((baseAddr + from) & 1);   // UTF-16 text is 2-byte aligned in physical memory
        var low = ArrayPool<byte>.Shared.Rent(MaxRun);
        try
        {
            while (i + 1 < buf.Length)
            {
                if (!(TextRuns.IsText(buf[i]) && buf[i + 1] == 0)) { i += 2; continue; }
                var s = i; var n = 0;
                while (i + 1 < buf.Length && TextRuns.IsText(buf[i]) && buf[i + 1] == 0)
                {
                    if (n < MaxRun) low[n++] = buf[i];
                    i += 2;
                }
                if (i + 1 >= buf.Length && !final) return;
                if (n >= MinRun) Process(low.AsSpan(0, n), baseAddr + s, "UTF-16");
            }
        }
        finally { ArrayPool<byte>.Shared.Return(low); }
    }

    private void Process(ReadOnlySpan<byte> run, long addr, string enc)
    {
        Interlocked.Increment(ref RunsExamined);
        if (run.IndexOf("-----BEGIN"u8) >= 0) PrivateBlock(run, addr, enc);
        if (run.Length >= 47) Words(run, addr, enc);
        if (run.Length >= 51) WalletKeys(run, addr, enc);
        if (_kw.Count > 0) Keywords(run, addr, enc);
        if (_urlsAndEmails)
        {
            if (run.IndexOf("://"u8) >= 0) Urls(run, addr, enc);
            if (run.IndexOf((byte)'@') >= 0) Emails(run, addr, enc);
        }
    }

    private void PrivateBlock(ReadOnlySpan<byte> run, long addr, string enc)
    {
        var b = run.IndexOf("-----BEGIN"u8);
        var text = Encoding.ASCII.GetString(run[b..]);
        var hdrEnd = text.IndexOf("-----", 10, StringComparison.Ordinal);
        if (hdrEnd < 0 || !text[..(hdrEnd + 5)].Contains("PRIVATE KEY", StringComparison.Ordinal)) return;
        var endMark = text.IndexOf("-----END", hdrEnd + 5, StringComparison.Ordinal);
        var close = endMark < 0 ? -1 : text.IndexOf("-----", endMark + 8, StringComparison.Ordinal);
        var block = close >= 0 ? text[..(close + 5)] : text;
        // A header with no key body (library strings, AV signatures) holds no key material.
        var body = 0;
        foreach (var c in block.AsSpan((hdrEnd + 5)..(endMark < 0 ? block.Length : endMark))) if (char.IsAsciiLetterOrDigit(c) || c is '+' or '/') body++;
        if (body < 64) { Interlocked.Increment(ref HeaderOnlyKeyDrops); return; }
        Add("Private key block", enc, block.Trim(), block[..Math.Min(block.Length, 40)], addr + b, CapSecrets);
    }

    private void Words(ReadOnlySpan<byte> run, long addr, string enc)
    {
        var spaces = 0;
        foreach (var c in run) if (c == (byte)' ') spaces++;
        if (spaces < 11) return;
        var text = Encoding.ASCII.GetString(run);
        var words = new List<(string W, int At)>();
        var runWords = new List<int>();
        var runStart = 0;
        void Flush()
        {
            if (runWords.Count >= 12)
            {
                var strictlyIncreasing = true;
                for (var k = 1; k < runWords.Count && strictlyIncreasing; k++) strictlyIncreasing = runWords[k] > runWords[k - 1];
                if (strictlyIncreasing) Interlocked.Increment(ref WordlistEchoDrops);   // the wordlist loaded in this program's own heap
                else if (JsonHelpers.Bip39WordsVaried(runWords.Take(24).ToList()))
                {
                    var take = Math.Min(runWords.Count, 24);
                    var phrase = string.Join(' ', words.Skip(runStart).Take(take).Select(x => x.W));
                    Add("Seed phrase", enc, phrase, phrase[..Math.Min(phrase.Length, 24)], addr + words[runStart].At, CapSecrets);
                }
            }
            runWords.Clear();
        }
        var pos = 0;
        while (pos < text.Length)
        {
            while (pos < text.Length && (text[pos] == ' ' || text[pos] == '\n' || text[pos] == '\r' || text[pos] == '\t')) pos++;
            var st = pos;
            while (pos < text.Length && text[pos] is not (' ' or '\n' or '\r' or '\t')) pos++;
            if (pos == st) break;
            var w = text[st..pos];
            var idx = w.Length is >= 3 and <= 8 && w.All(char.IsAsciiLetterLower) ? JsonHelpers.Bip39Index(w) : -1;
            if (idx < 0) { Flush(); continue; }
            if (runWords.Count == 0) runStart = words.Count;
            words.Add((w, st));
            runWords.Add(idx);
        }
        Flush();
    }

    private void WalletKeys(ReadOnlySpan<byte> run, long addr, string enc)
    {
        var text = Encoding.ASCII.GetString(run);
        var i = 0;
        while (i < text.Length)
        {
            while (i < text.Length && !char.IsAsciiLetterOrDigit(text[i])) i++;
            var st = i;
            while (i < text.Length && char.IsAsciiLetterOrDigit(text[i])) i++;
            var len = i - st;
            if (len == 51 || len == 52) { if (text[st] is '5' or 'K' or 'L' && Base58CheckValid(text.AsSpan(st, len), 0x80)) Add("Wallet private key", enc, text.Substring(st, len), "WIF", addr + st, CapSecrets); }
            else if (len == 111 && text.AsSpan(st, 4).SequenceEqual("xprv") && Base58CheckValid(text.AsSpan(st, len), null)) Add("Wallet private key", enc, text.Substring(st, len), "xprv", addr + st, CapSecrets);
            else if (len == 64 && text.AsSpan(st, len).IndexOfAnyExcept("0123456789abcdefABCDEF") < 0)
            {
                if (IsHex64Neighbour(text, st - 1, -1) || IsHex64Neighbour(text, i, 1)) { Interlocked.Increment(ref HashListDrops); continue; }
                var win = string.Concat(text.AsSpan(Math.Max(0, st - 40), st - Math.Max(0, st - 40)), " ", text.AsSpan(i, Math.Min(40, text.Length - i)));
                if (win.Contains("priv", StringComparison.OrdinalIgnoreCase) || win.Contains("secret", StringComparison.OrdinalIgnoreCase)) Add("Wallet private key", enc, text.Substring(st, len), "64 hex digits beside the word private or secret", addr + st, CapSecrets);
            }
        }
    }

    // Another 64-hex token within a few separator characters: a hash list line, not a lone key.
    private static bool IsHex64Neighbour(string text, int from, int dir)
    {
        var j = from;
        for (var k = 0; k < 4 && j >= 0 && j < text.Length && !char.IsAsciiLetterOrDigit(text[j]); k++) j += dir;
        if (j < 0 || j >= text.Length || !char.IsAsciiHexDigit(text[j])) return false;
        var n = 0;
        while (j >= 0 && j < text.Length && char.IsAsciiHexDigit(text[j])) { n++; j += dir; }
        return n == 64 && (j < 0 || j >= text.Length || !char.IsAsciiLetterOrDigit(text[j]));
    }

    private static bool Base58CheckValid(ReadOnlySpan<char> s, byte? version)
    {
        System.Numerics.BigInteger v = 0;
        foreach (var c in s)
        {
            var d = B58.IndexOf(c);
            if (d < 0) return false;
            v = v * 58 + d;
        }
        var raw = v.ToByteArray(isUnsigned: true, isBigEndian: true);
        var lead = 0;
        while (lead < s.Length && s[lead] == '1') lead++;
        var bytes = new byte[lead + raw.Length];
        raw.CopyTo(bytes, lead);
        if (bytes.Length < 5) return false;
        var payload = bytes.AsSpan(0, bytes.Length - 4);
        var sum = SHA256.HashData(SHA256.HashData(payload));
        return sum.AsSpan(0, 4).SequenceEqual(bytes.AsSpan(bytes.Length - 4)) && (version is null || payload[0] == version);
    }

    private void Keywords(ReadOnlySpan<byte> run, long addr, string enc)
    {
        List<(KeywordEntry K, int At)>? found = null;
        for (var i = 0; i + 1 < run.Length; i++)
        {
            var b0 = run[i] is >= (byte)'A' and <= (byte)'Z' ? (byte)(run[i] + 32) : run[i];
            var b1 = run[i + 1] is >= (byte)'A' and <= (byte)'Z' ? (byte)(run[i + 1] + 32) : run[i + 1];
            if (!_kw.TryGetValue((ushort)(b0 | (b1 << 8)), out var list)) continue;
            foreach (var k in list)
            {
                if (i + k.Lower.Length > run.Length) continue;
                var ok = true;
                for (var j = 2; j < k.Lower.Length && ok; j++)
                {
                    var c = run[i + j];
                    ok = (c is >= (byte)'A' and <= (byte)'Z' ? c + 32 : c) == k.Lower[j];
                }
                if (!ok) continue;
                if (k.WholeWord && ((i > 0 && char.IsAsciiLetterOrDigit((char)run[i - 1])) || (i + k.Lower.Length < run.Length && char.IsAsciiLetterOrDigit((char)run[i + k.Lower.Length])))) continue;
                (found ??= new()).Add((k, i));
            }
        }
        if (found is null) return;
        var text = Encoding.ASCII.GetString(run);
        if (_echoPairs.Any(p => text.Contains(p, StringComparison.Ordinal)))
        {
            Interlocked.Increment(ref KeywordListEchoDrops);   // this program's own copy of the keyword list file
            return;
        }
        foreach (var (k, at) in found)
        {
            var from = Math.Max(0, at - 48);
            var snip = text.Substring(from, Math.Min(text.Length - from, k.Lower.Length + 96));
            Add("Keyword: " + k.ListName, enc, text.Substring(at, k.Lower.Length), snip, addr + at, CapOther);
        }
    }

    private void Urls(ReadOnlySpan<byte> run, long addr, string enc)
    {
        var text = Encoding.ASCII.GetString(run);
        var from = 0;
        while (true)
        {
            var at = text.IndexOf("://", from, StringComparison.Ordinal);
            if (at < 0) return;
            from = at + 3;
            var s = at;
            while (s > 0 && char.IsAsciiLetter(text[s - 1])) s--;
            var e = from;
            while (e < text.Length && text[e] is not (' ' or '"' or '\'' or '<' or '>' or '\r' or '\n' or '\t')) e++;
            if (s == at || at - s > 10 || e - from < 4 || !text.AsSpan(from, e - from).Contains('.')) continue;
            Add("URL", enc, text[s..e], text[s..e], addr + s, CapOther);
        }
    }

    private void Emails(ReadOnlySpan<byte> run, long addr, string enc)
    {
        var text = Encoding.ASCII.GetString(run);
        for (var at = text.IndexOf('@'); at >= 0; at = text.IndexOf('@', at + 1))
        {
            var s = at;
            while (s > 0 && (char.IsAsciiLetterOrDigit(text[s - 1]) || text[s - 1] is '.' or '_' or '-' or '+')) s--;
            var e = at + 1;
            while (e < text.Length && (char.IsAsciiLetterOrDigit(text[e]) || text[e] is '.' or '-')) e++;
            var domain = text[(at + 1)..e].TrimEnd('.');
            var dot = domain.LastIndexOf('.');
            if (s == at || dot < 1 || domain.Length - dot - 1 < 2 || !domain[(dot + 1)..].All(char.IsAsciiLetter)) continue;
            var v = text[s..(at + 1 + domain.Length)];
            Add("Email address", enc, v, v, addr + s, CapOther);
        }
    }

    private readonly ConcurrentDictionary<string, int> _kindCounts = new();

    private void Add(string kind, string enc, string value, string snippet, long addr, int cap)
    {
        if (!Hits.TryGetValue((kind, enc, value), out var agg))
        {
            if (_kindCounts.AddOrUpdate(kind, 1, (_, n) => n + 1) > cap) { Interlocked.Increment(ref CapDrops); return; }
            agg = Hits.GetOrAdd((kind, enc, value), _ => new PatternAgg { Kind = kind, Encoding = enc, Value = value, Snippet = snippet });
        }
        lock (agg)
        {
            agg.Count++;
            if (agg.Offsets.Count < MaxOffsets && !agg.Offsets.Contains(addr)) agg.Offsets.Add(addr);
        }
    }
}
