using System.Text;

namespace ForenSight.Modules.Common;

/// <summary>
/// Decodes the C-style byte escapes some live-system tools emit inside otherwise human-readable
/// text. `lsof` escapes any non-printable-or-space byte in its COMMAND column as <c>\xHH</c>, so a
/// real process name reaches the report as <c>Code\x20Helper</c> instead of <c>Code Helper</c>;
/// `/proc` and `ps` output carry the same convention in places. Displaying the escape is showing
/// the reader the transport encoding rather than the evidence.
///
/// Deliberately NOT folded into <see cref="EncryptionScan.Sanitize"/>: that runs over every string
/// this tool reports, including document bodies where a literal "\x41" is the evidence and must
/// survive verbatim. This is applied only where the producing tool is known to escape.
/// </summary>
internal static class TextEscapes
{
    /// <summary>Decodes <c>\xHH</c>, <c>\NNN</c> (octal), <c>\\</c> and the usual <c>\n\r\t</c>,
    /// then control-sanitizes the result. An unrecognized escape is left exactly as written — this
    /// never guesses, and never throws on untrusted target-derived text.
    /// <paramref name="keepLineBreaks"/> keeps newlines/tabs intact for multi-line bodies (a shell
    /// profile snippet); the default collapses them like every other single-line field does.</summary>
    public static string Decode(string? raw, bool keepLineBreaks = false)
    {
        if (string.IsNullOrEmpty(raw))
            return raw ?? "";
        if (!raw.Contains('\\'))
            return Sanitize(raw, keepLineBreaks);

        var sb = new StringBuilder(raw.Length);
        for (var i = 0; i < raw.Length; i++)
        {
            if (raw[i] != '\\' || i + 1 >= raw.Length)
            {
                sb.Append(raw[i]);
                continue;
            }

            var next = raw[i + 1];
            if ((next == 'x' || next == 'X') && i + 3 < raw.Length &&
                Uri.IsHexDigit(raw[i + 2]) && Uri.IsHexDigit(raw[i + 3]))
            {
                sb.Append((char)Convert.ToInt32(raw.Substring(i + 2, 2), 16));
                i += 3;
            }
            else if (next is >= '0' and <= '7' && i + 3 < raw.Length &&
                     raw[i + 2] is >= '0' and <= '7' && raw[i + 3] is >= '0' and <= '7')
            {
                sb.Append((char)Convert.ToInt32(raw.Substring(i + 1, 3), 8));
                i += 3;
            }
            else
            {
                switch (next)
                {
                    case 'n': sb.Append('\n'); i++; break;
                    case 'r': sb.Append('\r'); i++; break;
                    case 't': sb.Append('\t'); i++; break;
                    case '\\': sb.Append('\\'); i++; break;
                    default: sb.Append(raw[i]); break; // unrecognized — left verbatim, never guessed
                }
            }
        }
        return Sanitize(sb.ToString(), keepLineBreaks);
    }

    /// <summary>Control-character sanitization that can spare the three whitespace controls. The
    /// project-wide <see cref="EncryptionScan.Sanitize"/> replaces newlines too, which is right for
    /// a one-line table cell and wrong for a snippet whose line structure IS its readability.</summary>
    private static string Sanitize(string s, bool keepLineBreaks)
    {
        if (!keepLineBreaks)
            return EncryptionScan.Sanitize(s);
        var sb = new StringBuilder(s.Length);
        foreach (var c in s)
            sb.Append(char.IsControl(c) && c is not ('\n' or '\r' or '\t') ? '�' : c);
        return sb.ToString();
    }
}
