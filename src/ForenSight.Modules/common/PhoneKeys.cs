using System.Text.RegularExpressions;

namespace ForenSight.Modules.Common;

/// <summary>
/// Identifiers a phone message body can name (one-time code, link, payee number) for the phone playbooks. Pure, bounded
/// regexes with timeouts (message text is untrusted); each returns null when the body names nothing usable.
/// </summary>
internal static class PhoneKeys
{
    private const RegexOptions O = RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
    private static readonly TimeSpan T = TimeSpan.FromSeconds(1);   // bounded patterns on a 4,000-char cap; 100 ms dropped a real payee on a slow osx-x64 runner (v0.9.10)
    private const int MaxBody = 4000;

    private static readonly Regex CodeWording = new(@"\botp\b|one[- ]time|verification code|\b(?:whatsapp|telegram|signal) code", O, T);
    private static readonly Regex SplitCode = new(@"\b(\d{3})-(\d{3})\b", O, T);   // WhatsApp writes 482-913
    private static readonly Regex Digits = new(@"\b\d{4,8}\b", O, T);
    private static readonly Regex Link = new(@"\b(?:https?://|www\.)[^\s<>""'\)\]]+", O, T);
    private static readonly Regex Payee = new(@"(?:\bto\b|\bpaid\b)[^\d@\n]{0,25}?(?:\+?91[ -]?)?\b([6-9]\d{9})\b", O, T);
    private static readonly Regex PayVpa = new(@"(?:\bto\b|\bpaid\b)[^\n@]{0,25}?\b([a-z0-9][a-z0-9._\-]{1,40}@[a-z]{2,15})\b(?!\.[a-z])", O, T);
    private static readonly Regex AnyVpa = new(@"\b([a-z0-9][a-z0-9._\-]{1,40}@[a-z]{2,15})\b(?!\.[a-z])", O, T);
    private static readonly Regex BankFooter = new(@"not you|if not done by you|sms block|\bcall\s", O, T);   // the bank's anti-fraud footer names its own numbers
    private static readonly Regex Wallet = new(@"\b(0x[0-9a-fA-F]{40}|bc1[a-z0-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b", RegexOptions.Compiled | RegexOptions.CultureInvariant, T);
    private static readonly string[] DebitWords = { "debited", "paid", "sent", "transferred", "payment", "txn" };
    private static readonly string[] AmountMarks = { "rs", "rs.", "inr", "₹", "$", "usd", "amount", "amt" };

    /// <summary>The 4-8 digit code a body names: incoming needs OTP / one-time / verification-code wording (the digits nearest it win); outgoing takes the first plausible code. Years, amounts and parts of longer numbers never count.</summary>
    public static string? Code(string? body, string? direction)
    {
        if (string.IsNullOrEmpty(body) || direction is not ("incoming" or "outgoing")) return null;
        if (body.Length > MaxBody) body = body[..MaxBody];
        try
        {
            body = SplitCode.Replace(body, "$1$2");
            var words = direction == "incoming" ? CodeWording.Matches(body) : null;
            if (words is { Count: 0 }) return null;
            string? best = null;
            var bestDist = int.MaxValue;
            foreach (Match m in Digits.Matches(body))
            {
                if (!PlausibleCode(body, m)) continue;
                if (words is null) return m.Value;
                foreach (Match w in words)
                {
                    var d = Math.Abs(m.Index - w.Index);
                    if (d < bestDist) { bestDist = d; best = m.Value; }
                }
            }
            return best;
        }
        catch (RegexMatchTimeoutException) { return null; }
    }

    private static bool PlausibleCode(string b, Match m)
    {
        var at = m.Index;
        var end = at + m.Length;
        var prev = at > 0 ? b[at - 1] : ' ';
        var next = end < b.Length ? b[end] : ' ';
        if (prev is '+' or '.' or ',' or '-' or '/') return false;
        if (next is '-' or '/' || (next is '.' or ',') && end + 1 < b.Length && char.IsAsciiDigit(b[end + 1])) return false;
        if (m.Length == 4 && (m.Value.StartsWith("19", StringComparison.Ordinal) || m.Value.StartsWith("20", StringComparison.Ordinal))) return false;
        if (prev == ' ' && at >= 2 && char.IsAsciiDigit(b[at - 2])) return false;
        if (next == ' ' && end + 1 < b.Length && char.IsAsciiDigit(b[end + 1])) return false;
        var before = b.AsSpan(Math.Max(0, at - 10), Math.Min(10, at)).TrimEnd();
        foreach (var a in AmountMarks) if (before.EndsWith(a, StringComparison.OrdinalIgnoreCase)) return false;
        return true;
    }

    /// <summary>The first link in a body, folded for equality: scheme, leading www., trailing slash and host case dropped; path case and query stay. A bare domain names no page, so it is null.</summary>
    public static string? Url(string? text)
    {
        if (string.IsNullOrEmpty(text)) return null;
        if (text.Length > MaxBody) text = text[..MaxBody];
        try
        {
            var m = Link.Match(text);
            if (!m.Success) return null;
            var u = m.Value.TrimEnd('.', ',', ';', ':', '!', '?');
            var s = u.IndexOf("://", StringComparison.Ordinal);
            if (s >= 0) u = u[(s + 3)..];
            var cut = u.AsSpan().IndexOfAny('/', '?', '#');
            var host = (cut < 0 ? u : u[..cut]).ToLowerInvariant();
            var rest = cut < 0 ? "" : u[cut..].TrimEnd('/');
            if (host.StartsWith("www.", StringComparison.Ordinal)) host = host[4..];
            return host.Length >= 4 && host.Contains('.') && rest.Length > 0 ? host + rest : null;   // a homepage visit must not join any message naming the site
        }
        catch (RegexMatchTimeoutException) { return null; }
    }

    /// <summary>The payee a debit message names: the Indian mobile number ("to 98xxxxxxxx", "to VPA 98xxxxxxxx@ybl", last ten digits), else the exact UPI id, else a checksum-valid wallet address; null when the body is not a payment or an OTP.</summary>
    public static string? PayeeNumber(string? body)
    {
        if (string.IsNullOrEmpty(body)) return null;
        if (body.Length > MaxBody) body = body[..MaxBody];
        try
        {
            if (BankFooter.Match(body) is { Success: true } cut) body = body[..cut.Index];
            var debit = false;
            foreach (var w in DebitWords) if (body.Contains(w, StringComparison.OrdinalIgnoreCase)) { debit = true; break; }
            if (!debit) return null;
            var credited = body.Contains("credited", StringComparison.OrdinalIgnoreCase) || body.Contains("received", StringComparison.OrdinalIgnoreCase);
            if (credited && !(body.Contains("debited", StringComparison.OrdinalIgnoreCase) || body.Contains("paid", StringComparison.OrdinalIgnoreCase) || body.Contains("sent", StringComparison.OrdinalIgnoreCase))) return null;   // money in is not a payment
            if (CodeWording.IsMatch(body)) return null;
            string? best = null;
            var at = int.MaxValue;
            if (Payee.Match(body) is { Success: true } m) { best = m.Groups[1].Value; at = m.Groups[1].Index; }
            if (PayVpa.Match(body) is { Success: true } v && v.Groups[1].Index < at) { best = VpaKey(v.Groups[1].Value); at = v.Groups[1].Index; }
            if (WalletIn(body, out var wi) is { } wa && wi < at) best = wa;
            return best;   // the earliest payee wins
        }
        catch (RegexMatchTimeoutException) { return null; }
    }

    /// <summary>A payment id an ordinary message hands over ("pay me on raj@ybl", a wallet address): the number inside a VPA, else the VPA, else a valid wallet.</summary>
    public static string? PaymentId(string? body)
    {
        if (string.IsNullOrEmpty(body)) return null;
        if (body.Length > MaxBody) body = body[..MaxBody];
        try { return AnyVpa.Match(body) is { Success: true } v ? VpaKey(v.Groups[1].Value) : WalletIn(body, out _); }
        catch (RegexMatchTimeoutException) { return null; }
    }

    private static string VpaKey(string vpa) => vpa.Split('@')[0] is { Length: 10 } l && l[0] is >= '6' and <= '9' && l.All(char.IsAsciiDigit) ? l : vpa.ToLowerInvariant();

    private static string? WalletIn(string body, out int index)
    {
        index = int.MaxValue;
        foreach (Match m in Wallet.Matches(body))
        {
            var a = m.Value;
            if (a.StartsWith("0x", StringComparison.Ordinal) ? Analyzers.Checksums.Eip55(a) : a.StartsWith("bc1", StringComparison.Ordinal) ? Analyzers.Checksums.Bech32Checksum(a) : Analyzers.Checksums.Base58CheckBitcoin(a)) { index = m.Index; return a; }
        }
        return null;
    }

    /// <summary>The first attachment SHA-256 of a message's ";"-joined list, lower case; null when it is not 64 hex digits.</summary>
    public static string? Sha256(string? list)
    {
        var first = (list ?? "").Split(';', 2)[0].Trim();
        if (first.Length != 64) return null;
        foreach (var c in first) if (!char.IsAsciiHexDigit(c)) return null;
        return first.ToLowerInvariant();
    }

    /// <summary>A sender ID such as VK-HDFCBK, folded to lower case with the two-letter operator prefix dropped (VK-HDFCBK = AX-HDFCBK = HDFCBK); null for a number or an e-mail.</summary>
    public static string? SenderId(string? counterpart)
    {
        if (counterpart is not { Length: >= 3 } c || c.Contains('@') || !c.Any(char.IsLetter)) return null;
        c = c.Trim().ToLowerInvariant();
        return c.Length >= 6 && c[2] == '-' && char.IsAsciiLetter(c[0]) && char.IsAsciiLetter(c[1]) && c.Skip(3).Any(char.IsLetter) ? c[3..] : c;
    }

    /// <summary>A counterpart that is an Indian mobile number, in the same ten-digit form as <see cref="PayeeNumber"/>.</summary>
    public static string? MobileNumber(string? counterpart) =>
        JoinKeys.Counterpart(counterpart) is { Length: 10 } c && c[0] is >= '6' and <= '9' && char.IsAsciiDigit(c[9]) && !c.Contains('@') ? c : null;
}
