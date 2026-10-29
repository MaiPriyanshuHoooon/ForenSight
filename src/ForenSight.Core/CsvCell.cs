namespace ForenSight.Core;

public static class CsvCell
{
    /// <summary>RFC 4180 quoting plus spreadsheet formula neutralisation; target paths are untrusted.</summary>
    public static string Quote(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return "";
        if (value[0] is '=' or '+' or '-' or '@' or '\t' or '\r')
            value = "'" + value;
        return value.AsSpan().IndexOfAny(",\"\r\n") >= 0 ? '"' + value.Replace("\"", "\"\"") + '"' : value;
    }
}
