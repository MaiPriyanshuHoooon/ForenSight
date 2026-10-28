using System.Text.RegularExpressions;

namespace ForenSight.Modules.Common;

/// <summary>
/// Identifiers a phone message body can name (one-time code, link, payee number) for the phone playbooks. Pure, bounded
/// regexes with timeouts (message text is untrusted); each returns null when the body names nothing usable.
/// </summary>
internal static class PhoneKeys
{
    private const RegexOptions O = RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
    private static readonly TimeSpan T = TimeSpan.FromMilliseconds(100);
    private const int MaxBody = 4000;

    private static readonly Regex CodeWording = new(@"\botp\b|one[- ]time|verification code", O, T);
    private static readonly Regex Digits = new(@"\b\d{4,8}\b", O, T);
    private static readonly Regex Link = new(@"\b(?:https?://|www\.)[^\s<>""'\)\]]+", O, T);
    private static readonly Regex Payee = new(@"(?:\bto\b|\bpaid\b)[^\d@\n]{0,25}?(?:\+?91[ -]?)?\b([6-9]\d{9})\b", O, T);
    private static readonly string[] DebitWords = { "debited", "paid", "sent", "transferred", "payment", "txn" };
    private static readonly string[] AmountMarks = { "rs", "rs.", "inr", "₹", "$", "usd", "amount", "amt" };

    /// <summary>The 4-8 digit code a body names: incoming needs OTP / one-time / verification-code wording (the digits nearest it win); outgoing takes the first plausible code. Years, amounts and parts of longer numbers never count.</summary>
    public static string? Code(string? body, string? direction)
    {
        if (string.IsNullOrEmpty(body) || direction is not ("incoming" or "outgoing")) return null;
        if (body.Length > MaxBody) body = body[..MaxBody];
        try
        {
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

    /// <summary>The first link in a body, folded for equality: scheme, leading www., trailing slash and case dropped; the query stays.</summary>
    public static string? Url(string? text)
    {
        if (string.IsNullOrEmpty(text)) return null;
        if (text.Length > MaxBody) text = text[..MaxBody];
        try
        {
            var m = Link.Match(text);
            if (!m.Success) return null;
            var u = m.Value.TrimEnd('.', ',', ';', ':', '!', '?').ToLowerInvariant();
            var s = u.IndexOf("://", StringComparison.Ordinal);
            if (s >= 0) u = u[(s + 3)..];
            if (u.StartsWith("www.", StringComparison.Ordinal)) u = u[4..];
            u = u.TrimEnd('/');
            return u.Length >= 4 && u.Contains('.') ? u : null;
        }
        catch (RegexMatchTimeoutException) { return null; }
    }

    /// <summary>The Indian mobile number a debit message pays ("to 98xxxxxxxx", "to VPA 98xxxxxxxx@ybl"), as the last ten digits; null when the body is not a payment.</summary>
    public static string? PayeeNumber(string? body)
    {
        if (string.IsNullOrEmpty(body)) return null;
        if (body.Length > MaxBody) body = body[..MaxBody];
        var debit = false;
        foreach (var w in DebitWords) if (body.Contains(w, StringComparison.OrdinalIgnoreCase)) { debit = true; break; }
        if (!debit) return null;
        try { return !CodeWording.IsMatch(body) && Payee.Match(body) is { Success: true } m ? m.Groups[1].Value : null; }
        catch (RegexMatchTimeoutException) { return null; }
    }

    /// <summary>A counterpart that is an Indian mobile number, in the same ten-digit form as <see cref="PayeeNumber"/>.</summary>
    public static string? MobileNumber(string? counterpart) =>
        JoinKeys.Counterpart(counterpart) is { Length: 10 } c && c[0] is >= '6' and <= '9' && char.IsAsciiDigit(c[9]) && !c.Contains('@') ? c : null;
}
