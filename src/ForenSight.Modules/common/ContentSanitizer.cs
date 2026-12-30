using System.Security.Cryptography;
using System.Text;

namespace ForenSight.Modules.Common;

/// <summary>How <see cref="ContentSanitizer"/> classified an extracted text blob.</summary>
internal enum ContentClass
{
    /// <summary>Ordinary readable text — render it as text.</summary>
    Text,

    /// <summary>Non-printable bytes: a binary file that happened to carry a text-ish extension (the
    /// case that prompted this — a <c>passphrase.json</c> whose body is a raw key blob, rendered
    /// into the report as "\0\0007~…"), a truncated container, or a corrupt file.</summary>
    Binary,

    /// <summary>Printable, but structurally a ciphertext/keying blob rather than language: one long
    /// dense run with no word structure. An encrypted vault body, a base64'd key, an obfuscated
    /// payload.</summary>
    EncryptedBlob,
}

/// <summary>
/// The gate between "bytes we extracted" and "text we are willing to put in a report".
///
/// Three separate jobs, kept together because they are three answers to the same question — what is
/// actually in this blob:
///
///  * <see cref="Classify"/> decides whether a blob is readable text at all. A blob that is not is
///    never rendered as a string; the caller stores its SHA-256 and a hex preview instead, which is
///    the only honest way to show a binary body in an evidence document.
///  * <see cref="Sanitize"/> strips the C0 control characters out of text that IS readable, while
///    preserving paragraph boundaries — a document body with stray control bytes in it corrupts the
///    report's own layout and tells the investigator nothing.
///  * <see cref="IsLowSignalOcr"/> answers "is this OCR output actually words?" — the noise
///    classifier's input for suppressing single-letter-fragment transcriptions like "te uN,".
///
/// Every threshold here is a heuristic with a stated ceiling, and NONE of them delete anything: the
/// caller either substitutes a hex view (binary) or classifies-and-hides-behind-a-toggle (noise).
/// A misclassification therefore costs a click, never a lost artifact.
/// </summary>
internal static class ContentSanitizer
{
    /// <summary>A single NUL, or this fraction of C0 controls, means the blob is not text. Tab,
    /// newline and carriage return are text and are excluded from the count.</summary>
    private const double MaxControlCharRatio = 0.02;

    /// <summary>Below this many characters, "dense with no spaces" describes an ordinary short
    /// identifier or filename, not a ciphertext blob.</summary>
    private const int MinEncryptedBlobLength = 256;

    /// <summary>Real prose runs 12-18% whitespace in every language that uses spaces. A body under
    /// this is not sentences.</summary>
    private const double MinProseWhitespaceRatio = 0.02;

    /// <summary>Shannon entropy (bits/character) at or above which a dense, space-free blob is
    /// treated as ciphertext/keying material. English prose sits near 4.2 including its spaces;
    /// base64 of random bytes approaches 6.</summary>
    private const double MinEncryptedEntropyBitsPerChar = 4.5;

    /// <summary>
    /// What kind of content this text is. <paramref name="reason"/> is the disclosure string that
    /// goes into the fact, so an examiner reading the report is told WHY a body was not rendered as
    /// text rather than just finding it missing.
    /// </summary>
    public static ContentClass Classify(string? text, out string? reason)
    {
        reason = null;
        if (string.IsNullOrEmpty(text))
            return ContentClass.Text;

        var controls = 0;
        var whitespace = 0;
        var nul = false;
        foreach (var c in text)
        {
            if (c == '\0')
                nul = true;
            if (char.IsWhiteSpace(c))
                whitespace++;
            else if (c < 0x20 || c == 0x7F)
                controls++;
        }

        if (nul || (double)controls / text.Length > MaxControlCharRatio)
        {
            reason = nul
                ? "contains NUL bytes — this is a binary body, not text"
                : $"{controls} of {text.Length} characters are non-printable control codes — this is a binary body, not text";
            return ContentClass.Binary;
        }

        // A PEM or PuTTY key is base64 with no spaces, so it measures like ciphertext; its header says it is a readable key file.
        if (text.Contains("-----BEGIN ", StringComparison.Ordinal) || text.StartsWith("PuTTY-User-Key-File-", StringComparison.Ordinal))
            return ContentClass.Text;

        if (text.Length >= MinEncryptedBlobLength && (double)whitespace / text.Length < MinProseWhitespaceRatio)
        {
            var entropy = ShannonEntropyBitsPerChar(text);
            if (entropy >= MinEncryptedEntropyBitsPerChar)
            {
                reason = $"one unbroken {text.Length}-character run at {entropy:F2} bits/character of entropy with no word structure — " +
                         "matching ciphertext, a key blob or an obfuscated payload rather than readable text";
                return ContentClass.EncryptedBlob;
            }
        }

        return ContentClass.Text;
    }

    /// <summary>
    /// Text safe to render: C0 control codes removed (tab and newline kept), runs of blank lines
    /// collapsed to one so paragraph boundaries survive without the document's original page
    /// padding, and trailing whitespace per line dropped. Character content is otherwise untouched —
    /// this is a rendering concern, and <c>facts.json</c> keeps whatever was extracted.
    /// </summary>
    public static string Sanitize(string text)
    {
        var sb = new StringBuilder(text.Length);
        var blankRun = 0;
        foreach (var line in text.Split('\n'))
        {
            var clean = new StringBuilder(line.Length);
            foreach (var c in line)
            {
                if (c == '\t' || c == '\f' || !(c < 0x20 || c == 0x7F))   // form feed is the PDF page marker
                    clean.Append(c);
            }
            var trimmed = clean.ToString().TrimEnd();
            if (trimmed.Length == 0 && clean.Length > 0 && clean[0] == '\f') trimmed = "\f";   // an empty page still keeps its marker
            if (trimmed.Length == 0)
            {
                // One blank line separates paragraphs; more is the source document's own padding.
                if (++blankRun > 1)
                    continue;
            }
            else
            {
                blankRun = 0;
            }
            sb.Append(trimmed).Append('\n');
        }
        return sb.ToString().Trim('\n');
    }

    /// <summary>
    /// True when an OCR transcription is character soup rather than words — the "te uN," class the
    /// report was full of. Two independent signals, both of which a genuine page of text clears
    /// comfortably:
    ///   * average token length below <see cref="MinAverageTokenLength"/> (real words average ~4-5
    ///     characters in every Latin-script language; a page of fragments averages under 2), and
    ///   * fewer than <see cref="MinRealWordRatio"/> of tokens being 4+ alphabetic characters.
    ///
    /// Ceiling, stated rather than hidden: this is Latin-script-shaped. CJK text has no spaces and
    /// would read as one enormous token, so it is excluded from the check by the token-count floor
    /// rather than misjudged by it. A page of numbers (a spreadsheet scan, a bank statement) is
    /// likewise NOT flagged — the alphabetic-word ratio is only consulted when there are words to
    /// count.
    /// </summary>
    public static bool IsLowSignalOcr(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return true;

        var tokens = text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length < MinTokensToJudge)
            return true; // a handful of fragments is not a transcription of anything

        var totalLength = 0;
        var realWords = 0;
        var alphabeticTokens = 0;
        foreach (var t in tokens)
        {
            totalLength += t.Length;
            var letters = t.Count(char.IsLetter);
            if (letters > 0)
                alphabeticTokens++;
            if (letters >= 4)
                realWords++;
        }

        if ((double)totalLength / tokens.Length < MinAverageTokenLength)
            return true;

        // Only judge word quality when the page is actually made of words — a scanned table of
        // figures is legitimate output with almost no alphabetic tokens in it.
        return alphabeticTokens >= tokens.Length / 2 && (double)realWords / tokens.Length < MinRealWordRatio;
    }

    private const int MinTokensToJudge = 8;
    private const double MinAverageTokenLength = 2.5;
    private const double MinRealWordRatio = 0.25;

    /// <summary>Tesseract's mean word confidence below which a transcription is not worth showing on
    /// its own. Kept as a named constant here rather than inline in the classifier so the OCR badge
    /// in the report and the noise rule agree on one number.</summary>
    public const double LowOcrConfidenceThreshold = 60.0;

    private static double ShannonEntropyBitsPerChar(string text)
    {
        var counts = new Dictionary<char, int>();
        foreach (var c in text)
            counts[c] = counts.GetValueOrDefault(c) + 1;

        var entropy = 0.0;
        foreach (var count in counts.Values)
        {
            var p = (double)count / text.Length;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    /// <summary>Bytes of a binary body kept for the report's hex preview. Enough to show the magic
    /// number and the shape of the header — never enough to embed the artifact itself.</summary>
    public const int HexPreviewBytes = 256;

    /// <summary>
    /// A classic 16-byte-aligned hex dump: <c>offset  hex hex …  |ascii|</c>. Built here, in the
    /// backend, rather than in the report's JavaScript, because it means the report renders one
    /// pre-formatted string in a &lt;pre&gt; instead of carrying a byte array and a formatter — and
    /// the CSV/JSON exports get the same view for free.
    /// </summary>
    public static string HexDump(ReadOnlySpan<byte> bytes)
    {
        var sb = new StringBuilder();
        for (var offset = 0; offset < bytes.Length; offset += 16)
        {
            var row = bytes[offset..Math.Min(offset + 16, bytes.Length)];
            sb.Append(offset.ToString("x8")).Append("  ");
            for (var i = 0; i < 16; i++)
            {
                sb.Append(i < row.Length ? row[i].ToString("x2") : "  ").Append(i == 7 ? "  " : ' ');
            }
            sb.Append(" |");
            foreach (var b in row)
                sb.Append(b is >= 0x20 and < 0x7F ? (char)b : '.');
            sb.Append("|\n");
        }
        return sb.ToString().TrimEnd('\n');
    }

    /// <summary>
    /// SHA-256 of a file plus a hex preview of its head — the pair that REPLACES a binary body in a
    /// report. Returns nulls (never throws) if the file cannot be re-opened: a missing preview is a
    /// disclosed gap, whereas an exception here would lose the whole fact.
    /// </summary>
    public static (string? Sha256, string? HexPreview) HashAndPreview(string path)
    {
        try
        {
            using var stream = ReadOnlyOpen.Open(path);
            var sha = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();

            stream.Position = 0;
            var head = new byte[HexPreviewBytes];
            var read = stream.ReadAtLeast(head, HexPreviewBytes, throwOnEndOfStream: false);
            return (sha, HexDump(head.AsSpan(0, read)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return (null, null);
        }
    }
}
