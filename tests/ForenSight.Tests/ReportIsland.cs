using System.IO.Compression;
using System.Text.Json.Nodes;

namespace ForenSight.Tests;

/// <summary>
/// Reads report.html's data islands the way the front-end does: base64 -> gzip -> UTF-8 JSON
/// (docs/manual/12-data-formats.md §"The injection token").
///
/// Exists because the island became gzip+base64: a test that greps report.html's RAW text for a
/// value now finds nothing whatever the payload says, which turns a leak assertion
/// (<c>Assert.DoesNotContain(secret, html)</c>) into one that can never fail. Every test that
/// asserts on payload CONTENT must go through here; only assertions about the injected bytes
/// themselves (that base64 cannot express '&lt;') read the raw form.
///
/// The payload is now SPLIT across islands — a small shell plus one facts island per module —
/// so <see cref="Json"/> reassembles them into the single-rooted object tests already assert
/// against, which is exactly what the front-end does logically as it decodes each one.
/// </summary>
internal static class ReportIsland
{
    private const string IslandOpen = "<script id=\"forensight-data\" type=\"application/json\">";
    private const string ModuleIslandOpen = "<script id=\"forensight-data-m";

    /// <summary>The shell island's raw injected text — base64. Empty string if there is no island.</summary>
    public static string Raw(string html) => Slice(html, html.IndexOf(IslandOpen, StringComparison.Ordinal), IslandOpen.Length);

    /// <summary>Every island's raw injected text, shell first — all of it must be base64.</summary>
    public static List<string> RawAll(string html)
    {
        var all = new List<string>();
        var shell = Raw(html);
        if (shell.Length > 0) all.Add(shell);
        var at = 0;
        while ((at = html.IndexOf(ModuleIslandOpen, at, StringComparison.Ordinal)) >= 0)
        {
            var open = html.IndexOf('>', at);
            if (open < 0) break;
            all.Add(Slice(html, open, 1));
            at = open;
        }
        return all;
    }

    private static string Slice(string html, int tagStart, int openLength)
    {
        if (tagStart < 0) return "";
        var start = tagStart + openLength;
        // Base64's alphabet cannot contain '<', so the first "</script>" is always the true close.
        var end = html.IndexOf("</script>", start, StringComparison.Ordinal);
        return end < 0 ? "" : html[start..end];
    }

    /// <summary>The shell island alone, decoded — the manifest and precomputed counts live here.</summary>
    public static string ShellJson(string html)
    {
        var raw = Raw(html);
        return raw.Length == 0 ? "" : Decode(raw);
    }

    /// <summary>The whole payload decoded to JSON — the shell with every module's facts spliced
    /// back into one `Facts` array, in island order. Empty string if there is no island.</summary>
    public static string Json(string html)
    {
        var islands = RawAll(html);
        if (islands.Count == 0) return "";
        var root = JsonNode.Parse(Decode(islands[0]))!.AsObject();
        var facts = new JsonArray();
        for (var i = 1; i < islands.Count; i++)
            foreach (var fact in JsonNode.Parse(Decode(islands[i]))!.AsArray().ToList())
            {
                fact.Parent!.AsArray().Remove(fact);
                facts.Add(fact);
            }
        root["Facts"] = facts;
        return root.ToJsonString();
    }

    private static string Decode(string base64)
    {
        using var compressed = new MemoryStream(Convert.FromBase64String(base64));
        using var gzip = new GZipStream(compressed, CompressionMode.Decompress);
        using var reader = new StreamReader(gzip);
        return reader.ReadToEnd();
    }
}
