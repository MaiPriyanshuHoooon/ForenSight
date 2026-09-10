using System.IO.Compression;

namespace ForenSight.Tests;

/// <summary>
/// Reads report.html's data island the way the front-end's <c>readInjectedData()</c> does:
/// base64 -> gzip -> UTF-8 JSON (docs/report-data-contract.md §"The injection token").
///
/// Exists because the island became gzip+base64: a test that greps report.html's RAW text for a
/// value now finds nothing whatever the payload says, which turns a leak assertion
/// (<c>Assert.DoesNotContain(secret, html)</c>) into one that can never fail. Every test that
/// asserts on payload CONTENT must go through here; only assertions about the injected bytes
/// themselves (that base64 cannot express '&lt;') read the raw form.
/// </summary>
internal static class ReportIsland
{
    private const string IslandOpen = "<script id=\"forensight-data\" type=\"application/json\">";

    /// <summary>The island's raw injected text — base64. Empty string if there is no island.</summary>
    public static string Raw(string html)
    {
        var start = html.IndexOf(IslandOpen, StringComparison.Ordinal);
        if (start < 0) return "";
        start += IslandOpen.Length;
        // Base64's alphabet cannot contain '<', so the first "</script>" is always the true close.
        var end = html.IndexOf("</script>", start, StringComparison.Ordinal);
        return end < 0 ? "" : html[start..end];
    }

    /// <summary>The island decoded to JSON. Empty string if there is no island to decode.</summary>
    public static string Json(string html)
    {
        var raw = Raw(html);
        if (raw.Length == 0) return "";
        using var compressed = new MemoryStream(Convert.FromBase64String(raw));
        using var gzip = new GZipStream(compressed, CompressionMode.Decompress);
        using var reader = new StreamReader(gzip);
        return reader.ReadToEnd();
    }
}
