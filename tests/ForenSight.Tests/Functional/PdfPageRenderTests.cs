using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Licensing;
using ForenSight.Tests.ForensicIntegrity;
using SixLabors.ImageSharp;
using SixLabors.ImageSharp.PixelFormats;
using UglyToad.PdfPig.Content;
using UglyToad.PdfPig.Core;
using UglyToad.PdfPig.Fonts.Standard14Fonts;
using UglyToad.PdfPig.Writer;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Synthetic PDFs, a stub helper and a manifest signed with the committed DEV release seed — never the production key.</summary>
internal static class PdfRenderFixture
{
    /// <summary>One page per entry; each page carries its lines at (72, 700 - 20*i) in 12pt Helvetica on A4.</summary>
    public static string Pdf(string dir, string name, params string[][] pages)
    {
        var builder = new PdfDocumentBuilder();
        var font = builder.AddStandard14Font(Standard14Font.Helvetica);
        foreach (var lines in pages)
        {
            var page = builder.AddPage(PageSize.A4);
            for (var i = 0; i < lines.Length; i++)
                page.AddText(lines[i], 12, new PdfPoint(72, 700 - 20 * i), font);
        }
        var path = Path.Combine(dir, name);
        File.WriteAllBytes(path, builder.Build());
        return path;
    }

    public static string Slot => OcrSidecarRunner.PlatformSidecarDirectories()[0];

    /// <summary>A POSIX stub standing in for pdf-render: writes a mid-grey raw page of the requested size and appends to <paramref name="marker"/> so a test can prove whether it ran.</summary>
    public static string StubSidecar(string root, string marker)
    {
        var slot = Path.Combine(root, PdfPageRender.SidecarFolder, Slot);
        Directory.CreateDirectory(slot);
        var helper = Path.Combine(slot, PdfPageRender.HelperFile);
        File.WriteAllText(helper, $"#!/bin/sh\necho ran >> '{marker}'\nhead -c $(($3 * $4 * 3)) /dev/zero | LC_ALL=C tr '\\0' '\\200' > \"$5\"\n");
        File.WriteAllText(Path.Combine(slot, PdfPageRender.LibraryFile), "stub pdfium");
        return slot;
    }

    /// <summary>The real manifest check over a manifest pinning <paramref name="pins"/>, signed with the committed DEV release seed and verified against the embedded release key.</summary>
    public static Func<string, string, (bool, string)> DevSignedVerifier(IReadOnlyDictionary<string, byte[]> pins)
    {
        var seed = Convert.FromBase64String(JsonDocument.Parse(File.ReadAllText(DevLicense.ReleaseBundlePath)).RootElement.GetProperty("ed25519_seed_b64").GetString()!);
        var (json, sig) = AcquirerManifest.Build(pins, seed);
        var manifest = Encoding.UTF8.GetBytes(json);
        return (name, sha) => AcquirerManifest.VerifyDigest(name, sha, manifest, sig, LicenseAnchor.EmbeddedReleaseKey());
    }

    /// <summary>Pins every file in a sidecar slot by the name PdfPageRender asks for.</summary>
    public static Dictionary<string, byte[]> PinsFor(string slotDir) =>
        Directory.GetFiles(slotDir).ToDictionary(f => $"{PdfPageRender.SidecarFolder}/{Slot}/{Path.GetFileName(f)}", File.ReadAllBytes);

    public static Fact Hit(string path, string value, string? snippet = null, Severity severity = Severity.Medium) =>
        new("analyzers.pii", "PII Hit", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?> { ["path"] = path, ["matchedValue"] = value, ["contextSnippet"] = snippet ?? value, ["sourceModuleId"] = "crossplatform.contentextraction" }, severity);
}

/// <summary>Gateway #16 §A.1 Option A: PDF page previews through the signed sidecar helper, snippet card otherwise.</summary>
public sealed class PdfPageRenderTests
{
    [Fact]
    public void Locate_finds_the_page_and_boxes_the_match_in_page_pixels()
    {
        using var t = new TempDirectory();
        var pdf = PdfRenderFixture.Pdf(t.Path, "two.pdf", new[] { "cover page" }, new[] { "intro line", "mail alice@example.com now" });

        var at = PdfPageRender.Locate(pdf, new[] { new PdfRenderRequest(pdf, "alice@example.com", null) })[0];

        Assert.Null(at.Fail);
        Assert.Equal(1, at.Page);
        Assert.Equal(640, at.Height); // A4 portrait: the long edge is the height
        Assert.InRange(at.Width, 450, 455);
        var box = at.Region!.Split(',').Select(int.Parse).ToArray();
        var scale = 640 / 842.0;
        Assert.InRange(box[0], (int)((72 + 20) * scale), (int)((72 + 40) * scale)); // starts after "mail "
        Assert.InRange(box[1], (int)((842 - 680 - 14) * scale), (int)((842 - 680) * scale)); // second line's top
        Assert.InRange(box[2], 60, 110);
        Assert.InRange(box[3], 6, 16);
    }

    [Fact]
    public void The_snippet_picks_the_right_page_when_the_value_repeats()
    {
        using var t = new TempDirectory();
        var pdf = PdfRenderFixture.Pdf(t.Path, "rep.pdf", new[] { "call 9876543210 today" }, new[] { "invoice for 9876543210 paid" });

        var at = PdfPageRender.Locate(pdf, new[]
        {
            new PdfRenderRequest(pdf, "9876543210", "…invoice for 9876543210 paid"),
            new PdfRenderRequest(pdf, "9876543210", "unrelated text"),
        });

        Assert.Equal(1, at[0].Page);
        Assert.Equal(0, at[1].Page); // no snippet match: first page carrying the value
    }

    [Fact]
    public void A_value_off_the_text_layer_fails_on_a_multi_page_pdf_and_previews_without_a_box_on_a_single_page()
    {
        using var t = new TempDirectory();
        var multi = PdfRenderFixture.Pdf(t.Path, "m.pdf", new[] { "a" }, new[] { "b" });
        var single = PdfRenderFixture.Pdf(t.Path, "s.pdf", new[] { "scan" });

        var m = PdfPageRender.Locate(multi, new[] { new PdfRenderRequest(multi, "ocr-only-value", null) })[0];
        var s = PdfPageRender.Locate(single, new[] { new PdfRenderRequest(single, "ocr-only-value", null) })[0];

        Assert.Contains("not on a PDF text layer", m.Fail);
        Assert.Null(s.Fail);
        Assert.Null(s.Region);
    }

    [Fact]
    public void Without_a_provisioned_helper_pdf_hits_keep_the_snippet_card_and_nothing_is_written()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var pdf = PdfRenderFixture.Pdf(target.Path, "a.pdf", new[] { "secret 4111111111111111" });
        var footprint = new FootprintLog();

        var result = ThumbnailStage.Attach(new[] { PdfRenderFixture.Hit(pdf, "4111111111111111") }, footprint, output.Path, 2, CancellationToken.None,
            PdfPageRender.Render, sidecar.Path, _ => true);

        Assert.DoesNotContain(ThumbnailStage.FileField, result[0].Fields.Keys);
        Assert.Empty(Directory.GetFileSystemEntries(output.Path));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("helper not provisioned"));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("1 PDF render helper not provisioned on the sidecar"));
    }

    [Fact]
    public void A_helper_not_matching_the_embedded_manifest_is_never_executed_and_the_footprint_says_so()
    {
        if (OperatingSystem.IsWindows()) return; // stub is a POSIX shell script
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        using var scratch = new TempDirectory();
        var marker = Path.Combine(scratch.Path, "ran.txt");
        PdfRenderFixture.StubSidecar(sidecar.Path, marker);
        var pdf = PdfRenderFixture.Pdf(target.Path, "a.pdf", new[] { "secret 4111111111111111" });
        var footprint = new FootprintLog();

        // Production delegate: the stub matches no pdf-render pin in the embedded manifest (unpinned slot or swapped bytes).
        var result = ThumbnailStage.Attach(new[] { PdfRenderFixture.Hit(pdf, "4111111111111111"), PdfRenderFixture.Hit(pdf, "4111111111111111") },
            footprint, output.Path, 2, CancellationToken.None, PdfPageRender.Render, sidecar.Path, _ => true);

        Assert.False(File.Exists(marker));
        Assert.All(result, f => Assert.DoesNotContain(ThumbnailStage.FileField, f.Fields.Keys));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("PDF render helper not in signed manifest: 2 PDF hits shown as snippets"));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("The helper was not executed"));
        Assert.Empty(Directory.GetFileSystemEntries(output.Path)); // work folder purged, no thumbs/
    }

    [Fact]
    public void A_helper_whose_digest_does_not_match_the_signed_pin_is_refused()
    {
        if (OperatingSystem.IsWindows()) return;
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        using var scratch = new TempDirectory();
        var marker = Path.Combine(scratch.Path, "ran.txt");
        var slot = PdfRenderFixture.StubSidecar(sidecar.Path, marker);
        var pins = PdfRenderFixture.PinsFor(slot);
        File.AppendAllText(Path.Combine(slot, PdfPageRender.HelperFile), "# swapped after signing\n");
        var pdf = PdfRenderFixture.Pdf(scratch.Path, "a.pdf", new[] { "x 4111111111111111" });
        var footprint = new FootprintLog();

        var r = PdfPageRender.Render(new[] { new PdfRenderRequest(pdf, "4111111111111111", null) }, Path.Combine(output.Path, ThumbnailStage.ThumbsFolder),
            sidecar.Path, footprint, 1, CancellationToken.None, PdfRenderFixture.DevSignedVerifier(pins));

        Assert.Equal(ThumbnailStage.PdfHelperUntrusted, r[0].FailReason);
        Assert.False(File.Exists(marker));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("not cleared by the Ed25519-signed acquirer manifest"));
    }

    [Fact]
    public void Running_the_helper_discloses_the_host_execution_traces_with_the_executed_path()
    {
        if (OperatingSystem.IsWindows()) return; // stub is a POSIX shell script
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        using var scratch = new TempDirectory();
        var slot = PdfRenderFixture.StubSidecar(sidecar.Path, Path.Combine(scratch.Path, "ran.txt"));
        var pdf = PdfRenderFixture.Pdf(scratch.Path, "a.pdf", new[] { "x 4111111111111111" });
        var footprint = new FootprintLog();

        PdfPageRender.Render(new[] { new PdfRenderRequest(pdf, "4111111111111111", null) }, Path.Combine(output.Path, ThumbnailStage.ThumbsFolder),
            sidecar.Path, footprint, 1, CancellationToken.None, PdfRenderFixture.DevSignedVerifier(PdfRenderFixture.PinsFor(slot)));

        var line = Assert.Single(footprint.Snapshot(), e => e.Detail.Contains("Unavoidable traces")).Detail;
        Assert.Matches(@"executed 1 time from '.+pdf-render'", line);
        if (OperatingSystem.IsMacOS()) Assert.Contains("syspolicyd", line);
    }

    [Fact]
    public void Locate_uses_the_analyzers_first_page_before_searching()
    {
        using var t = new TempDirectory();
        var pdf = PdfRenderFixture.Pdf(t.Path, "p.pdf", new[] { "call 9876543210" }, new[] { "filler" }, new[] { "again 9876543210" });

        var at = PdfPageRender.Locate(pdf, new[] { new PdfRenderRequest(pdf, "9876543210", "9876543210", FirstPage: 3) })[0];

        Assert.Equal(2, at.Page);   // 0-based page 3, not the first page that carries the value
    }

    [Fact]
    public void A_signed_helper_renders_each_page_once_into_thumbs_with_a_region_per_hit()
    {
        if (OperatingSystem.IsWindows()) return;
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        using var scratch = new TempDirectory();
        var marker = Path.Combine(scratch.Path, "ran.txt");
        var slot = PdfRenderFixture.StubSidecar(sidecar.Path, marker);
        var pdf = PdfRenderFixture.Pdf(target.Path, "doc.pdf", new[] { "bob@example.com and 9876543210" }, new[] { "carol@example.com" });
        var footprint = new FootprintLog();
        var verifier = PdfRenderFixture.DevSignedVerifier(PdfRenderFixture.PinsFor(slot));
        PdfPageRenderDelegate renderer = (q, d, s, fp, w, ct) => PdfPageRender.Render(q, d, s, fp, w, ct, verifier);
        var facts = new[]
        {
            PdfRenderFixture.Hit(pdf, "bob@example.com", severity: Severity.High),
            PdfRenderFixture.Hit(pdf, "9876543210"),
            PdfRenderFixture.Hit(pdf, "carol@example.com"),
            PdfRenderFixture.Hit(pdf, "not-in-the-pdf"),
        };

        var result = ThumbnailStage.Attach(facts, footprint, output.Path, 2, CancellationToken.None, renderer, sidecar.Path, _ => true);

        Assert.True(result[0].Fields.ContainsKey(ThumbnailStage.FileField), string.Join("\n", footprint.Snapshot().Select(e => e.Detail)));
        Assert.Equal(2, File.ReadAllLines(marker).Length); // two distinct pages, two spawns
        Assert.Equal(result[0].Fields[ThumbnailStage.FileField], result[1].Fields[ThumbnailStage.FileField]);
        Assert.NotEqual(result[0].Fields[ThumbnailStage.FileField], result[2].Fields[ThumbnailStage.FileField]);
        Assert.NotEqual(result[0].Fields[ThumbnailStage.MatchRegionField], result[1].Fields[ThumbnailStage.MatchRegionField]);
        Assert.DoesNotContain(ThumbnailStage.FileField, result[3].Fields.Keys);
        foreach (var f in result.Take(3))
        {
            Assert.Equal("image/jpeg", f.Fields[ThumbnailStage.MimeField]);
            Assert.Equal("640", f.Fields[ThumbnailStage.SourceHeightField]);
            using var img = Image.Load<Rgb24>(Path.Combine(output.Path, f.Fields[ThumbnailStage.FileField]!));
            Assert.Equal(int.Parse(f.Fields[ThumbnailStage.SourceWidthField]!), img.Width);
        }
        Assert.Equal(new[] { Path.Combine(output.Path, ThumbnailStage.ThumbsFolder) }, Directory.GetFileSystemEntries(output.Path)); // work folder purged
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("PDF page previews: 3 of 4 hits") && e.Detail.Contains("1 match not on a PDF text layer"));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("cleared to exec"));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("purged."));
    }

    /// <summary>Real pdfium end to end, when a built helper is pointed at (FORENSIGHT_PDF_RENDER_DIR = folder holding pdf-render + pdfium). Skips cleanly otherwise (CI, a fresh clone).</summary>
    [Fact]
    public void Real_helper_renders_a_page_with_ink_where_the_text_is()
    {
        var dir = Environment.GetEnvironmentVariable("FORENSIGHT_PDF_RENDER_DIR");
        if (string.IsNullOrEmpty(dir) || !File.Exists(Path.Combine(dir, PdfPageRender.HelperFile)))
            return;
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        using var target = new TempDirectory();
        var slot = Path.Combine(sidecar.Path, PdfPageRender.SidecarFolder, PdfRenderFixture.Slot);
        Directory.CreateDirectory(slot);
        foreach (var f in new[] { PdfPageRender.HelperFile, PdfPageRender.LibraryFile })
            File.Copy(Path.Combine(dir, f), Path.Combine(slot, f));
        var pdf = PdfRenderFixture.Pdf(target.Path, "real.pdf", new[] { "WWWWWWWWWWWWWWWWWWWW" });

        var r = PdfPageRender.Render(new[] { new PdfRenderRequest(pdf, "WWWWWWWWWWWWWWWWWWWW", null) }, Path.Combine(output.Path, ThumbnailStage.ThumbsFolder),
            sidecar.Path, new FootprintLog(), 1, CancellationToken.None, PdfRenderFixture.DevSignedVerifier(PdfRenderFixture.PinsFor(slot)))[0];

        Assert.Null(r.FailReason);
        using var img = Image.Load<Rgb24>(Path.Combine(output.Path, r.RelativeFile!));
        var b = r.MatchRegion!.Split(',').Select(int.Parse).ToArray();
        long Ink(int x0, int y0, int w, int h) { long n = 0; for (var y = y0; y < y0 + h; y++) for (var x = x0; x < x0 + w; x++) if (img[x, y].R < 128) n++; return n; }
        Assert.True(Ink(b[0], b[1], b[2], b[3]) > 50, "no dark pixels inside the match box");
        Assert.Equal(0, Ink(0, img.Height - 60, img.Width, 60)); // the page bottom is blank
    }
}
