namespace ForenSight.Modules.Mobile.Android;

/// <summary>
/// Parses <c>adb shell content query --uri … --projection a:b:c</c> output — the per-artifact ADB fallback
/// (Gateway #26 §4 Option A) used when the Collector app cannot read a provider.
///
/// The format is ambiguous by construction: <c>Row: 0 _id=1, address=+91…, body=hi, how are you</c>. A
/// value can itself contain <c>", key="</c>, and a body can span lines. Two rules make it exact enough:
/// the caller asks for the projection in a FIXED order with the single free-text column LAST, and the
/// parser splits only on the separator for the NEXT expected column, so a comma inside the body never
/// starts a new field. Lines that do not open with <c>Row: N </c> continue the previous row's last value.
/// </summary>
internal static class ContentQueryParser
{
    /// <summary>Parses the rows. A <c>Row:</c> line opens a row ONLY when N is exactly the next index; any other
    /// is text inside a value. A value can still forge the NEXT index (a crafted SMS body containing
    /// "\nRow: 5 …"), but then the genuine row 5 that follows arrives out of sequence, so
    /// <paramref name="ambiguous"/> is set and the caller must not trust ANY row of this output.</summary>
    public static List<Dictionary<string, string?>> Parse(string text, IReadOnlyList<string> projection) => Parse(text, projection, out _);

    public static List<Dictionary<string, string?>> Parse(string text, IReadOnlyList<string> projection, out bool ambiguous)
    {
        var reader = new Streaming(projection);
        foreach (var line in text.Replace("\r\n", "\n").Split('\n'))
            reader.Add(line);
        var rows = reader.Finish();
        ambiguous = reader.Ambiguous;
        return rows;
    }

    /// <summary>The same parser fed one line at a time, so a large provider streams through
    /// <c>stdoutLineSink</c> instead of being captured whole (and hitting the process capture cap).</summary>
    public sealed class Streaming
    {
        private readonly IReadOnlyList<string> _projection;
        private readonly List<Dictionary<string, string?>> _rows = new();
        private readonly System.Text.StringBuilder _current = new();
        private bool _inRow;
        private long _next;

        public Streaming(IReadOnlyList<string> projection) => _projection = projection;

        public bool Ambiguous { get; private set; }

        /// <summary>adb's own "No result found." line was seen: the provider answered and is empty.</summary>
        public bool NoResult { get; private set; }

        public void Add(string rawLine)
        {
            rawLine = rawLine.TrimEnd('\r');
            if (!_inRow && rawLine.StartsWith("No result found", StringComparison.Ordinal))
                NoResult = true;
            if (IsRowStart(rawLine, out var index, out var rest))
            {
                if (index == _next)
                {
                    if (_inRow)
                        _rows.Add(ParseRow(_current.ToString(), _projection));
                    _current.Clear().Append(rest);
                    _inRow = true;
                    _next++;
                    return;
                }
                // Out of sequence: either a value that contains "Row: N " or a repeat of an index a
                // value already claimed. Either way the split cannot be trusted.
                Ambiguous = true;
            }
            if (_inRow)
                _current.Append('\n').Append(rawLine);
        }

        public List<Dictionary<string, string?>> Finish()
        {
            if (_inRow)
                _rows.Add(ParseRow(_current.ToString().TrimEnd('\n'), _projection));
            _inRow = false;
            _current.Clear();
            return _rows;
        }
    }

    private static bool IsRowStart(string line, out long index, out string rest)
    {
        rest = "";
        index = -1;
        if (!line.StartsWith("Row: ", StringComparison.Ordinal))
            return false;
        var space = line.IndexOf(' ', 5);
        if (space < 0 || !long.TryParse(line.AsSpan(5, space - 5), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out index))
            return false;
        rest = line[(space + 1)..];
        return true;
    }

    private static Dictionary<string, string?> ParseRow(string row, IReadOnlyList<string> projection)
    {
        var map = new Dictionary<string, string?>(StringComparer.Ordinal);
        var pos = 0;
        for (var i = 0; i < projection.Count; i++)
        {
            var key = projection[i] + "=";
            if (!row.AsSpan(pos).StartsWith(key, StringComparison.Ordinal))
                break; // shape changed (provider ignored the projection) — keep what parsed
            pos += key.Length;
            int end;
            if (i == projection.Count - 1)
                end = row.Length;
            else
            {
                end = row.IndexOf(", " + projection[i + 1] + "=", pos, StringComparison.Ordinal);
                if (end < 0)
                    end = row.Length;
            }
            var value = row[pos..end];
            map[projection[i]] = value == "NULL" ? null : value;
            pos = Math.Min(row.Length, end + 2);
        }
        return map;
    }

    public static long? Long(IReadOnlyDictionary<string, string?> row, string key) =>
        row.TryGetValue(key, out var v) && long.TryParse(v, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var n) ? n : null;
}
