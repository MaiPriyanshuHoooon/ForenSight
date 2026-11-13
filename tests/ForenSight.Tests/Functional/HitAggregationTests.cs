using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>One act, one row: a value repeated on every page or saved at several paths is ONE hit fact with the count, pages and occurrences (CLAUDE.md 2c).</summary>
public sealed class HitAggregationTests
{
    private static Fact Doc(string path, string text, string? sha = null, string format = "pdf") =>
        new("crossplatform.contentextraction", "Document Content", FactClassification.SystemContextMetric, new Dictionary<string, string?>
        { ["path"] = path, ["format"] = format, ["text_content"] = text, ["source_doc_sha256"] = sha });

    private static string Pages(int n, Func<int, string> body) => string.Concat(Enumerable.Range(1, n).Select(i => "\f" + body(i) + "\n"));

    private static async Task<List<Fact>> Run(IEnumerable<Fact> facts, string? sidecar = null)
    {
        var ctx = new AnalysisContext { Facts = facts.ToList(), Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = sidecar ?? "/nonexistent-sidecar" };
        return (await new KeywordHashAnalyzerModule().AnalyzeAsync(ctx, CancellationToken.None)).ToList();
    }

    [Fact]
    public async Task Watermark_email_on_50_pages_is_one_fact_with_pages_and_capped_occurrences()
    {
        var text = Pages(50, i => $"Page {i} body. Licensed to Owner@Example-Corp.com for review.");
        var hits = (await Run(new[] { Doc("/Users/x/Documents/report.pdf", text) })).Where(h => h.SubArtifact == "PII Hit" && h.Fields["matchKind"] == "pii:Email").ToList();
        var h1 = Assert.Single(hits);
        Assert.Equal("50", h1.Fields["occurrenceCount"]);
        Assert.Equal("1–50", h1.Fields["pages"]);
        Assert.Equal("1", h1.Fields["firstPage"]);
        using var occ = System.Text.Json.JsonDocument.Parse(h1.Fields["occurrences"]!);
        Assert.Equal(25, occ.RootElement.GetArrayLength());   // capped list, full count above
        Assert.Equal(1, occ.RootElement[0].GetProperty("page").GetInt32());
    }

    [Fact]
    public async Task Same_email_in_different_case_and_phone_in_different_format_are_one_value()
    {
        var text = Pages(3, i => i == 1 ? "mail Owner@Example-Corp.com" : i == 2 ? "mail owner@example-corp.com" : "x");
        var hits = (await Run(new[] { Doc("/Users/x/Documents/a.pdf", text) })).Where(h => h.Fields.GetValueOrDefault("matchKind") == "pii:Email").ToList();
        Assert.Equal("2", Assert.Single(hits).Fields["occurrenceCount"]);
        Assert.Equal("1–2", hits[0].Fields["pages"]);
    }

    [Fact]
    public async Task Byte_identical_copies_at_several_paths_collapse_to_one_fact_listing_the_other_paths()
    {
        var text = Pages(2, i => "contact owner@example-corp.com");
        var facts = new[] { Doc("/Users/x/Documents/a.pdf", text, "abc"), Doc("/Users/x/Downloads/a (1).pdf", text, "abc"), Doc("/Users/x/Desktop/other.pdf", text, "def") };
        var hits = (await Run(facts)).Where(h => h.Fields.GetValueOrDefault("matchKind") == "pii:Email").ToList();
        Assert.Equal(2, hits.Count);   // two distinct contents, not three files
        var dup = Assert.Single(hits, h => h.Fields.ContainsKey("alsoFoundAt"));
        Assert.Equal("2", dup.Fields["pathCount"]);
        Assert.Equal("2", dup.Fields["occurrenceCount"]);   // the same two occurrences, not doubled by the copy
    }

    [Fact]
    public async Task Keyword_repeats_collapse_but_the_distinct_term_lift_still_counts_distinct_terms()
    {
        using var sidecar = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(sidecar.Path, "keywords"));
        File.WriteAllText(Path.Combine(sidecar.Path, "keywords", "terms.txt"), "alpha\nbravo\ncharlie\n");
        // One term on 40 pages must NOT reach 3 distinct terms; three terms must.
        var one = Doc("/Users/x/Documents/one.pdf", Pages(40, _ => "the alpha shipment"));
        var three = Doc("/Users/x/Documents/three.pdf", Pages(40, i => i % 3 == 0 ? "alpha" : i % 3 == 1 ? "bravo" : "charlie"));
        var hits = (await Run(new[] { one, three }, sidecar.Path)).Where(h => h.SubArtifact == "Keyword Hit").ToList();
        Assert.Equal(4, hits.Count);
        var a = Assert.Single(hits, h => h.Fields["path"]!.EndsWith("one.pdf"));
        Assert.Equal("40", a.Fields["occurrenceCount"]);
        var lifted = hits.Where(h => h.Fields["path"]!.EndsWith("three.pdf")).ToList();
        Assert.Equal(3, lifted.Count);
        Assert.All(lifted, h => Assert.Contains("3 distinct list terms", h.Fields["confidence"]));
        Assert.True(lifted[0].Severity > a.Severity);
    }

    [Fact]
    public async Task Pathless_records_are_each_their_own_place_never_one_scan_wide_bucket()
    {
        using var sidecar = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(sidecar.Path, "keywords"));
        File.WriteAllText(Path.Combine(sidecar.Path, "keywords", "terms.txt"), "alpha\nbravo\ncharlie\n");
        static Fact Term(string t) => new("crossplatform.browserartifacts", "Search Terms", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["term"] = t });
        var hits = (await Run(new[] { Term("alpha plan"), Term("alpha plan"), Term("bravo"), Term("charlie") }, sidecar.Path)).Where(h => h.SubArtifact == "Keyword Hit").ToList();
        Assert.Equal(4, hits.Count);   // two searches for the same term are two acts, not one hit with occurrenceCount 2
        Assert.All(hits, h => Assert.False(h.Fields.ContainsKey("occurrenceCount")));
        Assert.All(hits, h => Assert.DoesNotContain("distinct list terms", h.Fields.GetValueOrDefault("confidence") ?? ""));   // no co-occurrence across unrelated records
    }

    [Fact]
    public async Task Copies_past_the_listed_cap_are_counted_and_named_as_more()
    {
        var text = Pages(1, _ => "contact owner@example-corp.com");
        var facts = Enumerable.Range(0, 202).Select(i => Doc($"/Users/x/Documents/copy{i}.pdf", text, "same")).ToArray();
        var hit = Assert.Single((await Run(facts)).Where(h => h.Fields.GetValueOrDefault("matchKind") == "pii:Email"));
        Assert.Equal("202", hit.Fields["pathCount"]);
        Assert.EndsWith("; and 2 more", hit.Fields["alsoFoundAt"]);   // 200 listed (one is the headline), 201 others in all
    }

    [Fact]
    public void Compact_pages_ranges()
    {
        Assert.Equal("1–3, 7, 9–10", KeywordHashAnalyzerModule.CompactPages(new[] { 1, 2, 3, 7, 9, 10 }));
    }

    [Fact]
    public async Task Pdf_extraction_marks_each_page_so_hits_can_name_it()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "multi.pdf");
        File.WriteAllBytes(path, BuildPdf(Enumerable.Range(1, 4).Select(i => $"page {i} owner@example-corp.com").ToArray()));
        var ctx = new CollectionContext
        {
            TargetPath = dir.Path, OutputDirectory = Path.Combine(Path.GetTempPath(), "fs-tests-out-" + Guid.NewGuid().ToString("N")),
            Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), HostOs = HostOsDetector.Current, LabMode = true, ContentExtractionEnabled = true,
            SidecarBaseDirectory = Path.Combine(Path.GetTempPath(), "fs-tests-empty-" + Guid.NewGuid().ToString("N")),
        };
        var fact = Assert.Single(await ContentExtraction.ExtractAsync("test", path, ctx, dir.Path, 0, null, CancellationToken.None));
        Assert.Equal(4, fact.Fields["text_content"]!.Count(c => c == '\f'));
        var hit = Assert.Single((await Run(new[] { fact })).Where(h => h.Fields.GetValueOrDefault("matchKind") == "pii:Email"));
        Assert.Equal("4", hit.Fields["occurrenceCount"]);
        Assert.Equal("1–4", hit.Fields["pages"]);
    }

    /// <summary>Hand-built multi-page PDF, one Tj per page (PdfPig is read-only, so no writer library exists here).</summary>
    internal static byte[] BuildPdf(string[] pageTexts)
    {
        var n = pageTexts.Length;
        var objs = new List<string> { "<< /Type /Catalog /Pages 2 0 R >>", $"<< /Type /Pages /Kids [{string.Join(" ", Enumerable.Range(0, n).Select(i => $"{5 + 2 * i} 0 R"))}] /Count {n} >>", "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>", "<< >>" };
        for (var i = 0; i < n; i++)
        {
            var body = $"BT /F1 12 Tf 20 150 Td ({pageTexts[i]}) Tj ET";
            objs.Add($"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >> /MediaBox [0 0 300 300] /Contents {6 + 2 * i} 0 R >>");
            objs.Add($"<< /Length {body.Length} >>\nstream\n{body}\nendstream");
        }
        var sb = new StringBuilder("%PDF-1.4\n");
        var offs = new List<int>();
        for (var i = 0; i < objs.Count; i++) { offs.Add(sb.Length); sb.Append($"{i + 1} 0 obj\n{objs[i]}\nendobj\n"); }
        var xref = sb.Length;
        sb.Append($"xref\n0 {objs.Count + 1}\n0000000000 65535 f \n");
        foreach (var o in offs) sb.Append($"{o:D10} 00000 n \n");
        sb.Append($"trailer\n<< /Size {objs.Count + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF");
        return Encoding.ASCII.GetBytes(sb.ToString());
    }
}
