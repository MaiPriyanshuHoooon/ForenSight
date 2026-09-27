using System.IO.Compression;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gap-closing hardening tests for Document + OCR Content Extraction (Gateway #9,
/// docs/gateways/doc-ocr-content-extraction.md §0.2/§4): the dev's own happy-path tests
/// (<see cref="ContentExtractionModuleTests"/>) prove each format parses correctly and that ONE
/// oversized/absent-sidecar case degrades honestly. This file proves the load-bearing claim next
/// to it — "every parse in try/catch -> skip-and-log, never throw... one malformed file never
/// aborts the run" — against a hostile-shaped input PER format family named in §4's threat list
/// (malformed/truncated PDF, decompression-bomb-shaped OOXML, malformed OLE2), and then against
/// all of them landing in the SAME module run alongside a genuinely good file, proving the run
/// completes and the good file's fact is unharmed by its hostile neighbours.
///
/// Synthetic fixtures only, generated in-test — no real case data.
/// </summary>
// On Windows these build the real volume's full $MFT index; run in parallel on a multi-million-file
// CI disk they starve each other past the hang detector. One at a time, still on the real volume.
[Collection("RealWindowsVolume")]
public sealed class ContentExtractionHardeningTests
{
    private static CollectionContext NewContext(string targetPath) => new()
    {
        TargetPath = targetPath,
        // D-C1: a dedicated subfolder, never the raw OS temp ROOT -- see ContentExtractionModuleTests.
        OutputDirectory = Path.Combine(Path.GetTempPath(), "forensight-tests-fake-output-" + Guid.NewGuid().ToString("N")),
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        HostOs = HostOsDetector.Current,
        LabMode = true,
        ContentExtractionEnabled = true,
        // Deliberately empty/nonexistent sidecar: these tests exercise Tier-1 managed parsers and
        // their error paths only, never the OCR tier.
        SidecarBaseDirectory = Path.Combine(Path.GetTempPath(), "forensight-tests-empty-sidecar-" + Guid.NewGuid().ToString("N")),
    };

    // ---- one hostile file per format family, each in isolation --------------------------------

    [Fact]
    public async Task Malformed_truncated_pdf_degrades_to_an_honest_fact_and_never_throws()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "corrupt.pdf");
        // Real PDF magic, then garbage — a truncated/malformed xref table PdfPig must reject.
        File.WriteAllBytes(path, Encoding.ASCII.GetBytes("%PDF-1.4\n").Concat(new byte[] { 0x00, 0xFF, 0x13, 0x37, 0x00, 0x01 }).ToArray());

        var context = NewContext(dir.Path);
        var facts = await ContentExtraction.ExtractAsync("test", path, context, dir.Path, 0, null, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal("pdf", fact.Fields["format"]);
        Assert.Null(fact.Fields["text_content"]);
        Assert.NotNull(fact.Fields["extraction_error"]);
        Assert.Null(fact.Severity); // still a collector fact — never scored, even on failure
    }

    [Fact]
    public async Task Decompression_bomb_shaped_docx_is_bounded_and_flagged_truncated_never_hangs()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "bomb.docx");
        // A single <w:t> run of 3,000,000 repeated characters compresses to a few KB (a genuine
        // zip-bomb *shape*: tiny on disk, huge inflated) — the defense under test is
        // ContentExtraction.AppendTextNodes bounding bytes READ from the decompression stream to
        // MaxExtractedTextChars*8, independent of the entry's true/declared size.
        BuildZipBombDocx(path, bombChars: 3_000_000);

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var context = NewContext(dir.Path);
        var facts = await ContentExtraction.ExtractAsync("test", path, context, dir.Path, 0, null, CancellationToken.None);
        sw.Stop();

        var fact = Assert.Single(facts);
        Assert.Equal("docx", fact.Fields["format"]);
        Assert.Equal(ContentExtraction.MaxExtractedTextChars, fact.Fields["text_content"]!.Length);
        Assert.Equal("True", fact.Fields["truncated"], ignoreCase: true);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(20), $"bounded extraction took {sw.Elapsed} — the output cap should make this fast regardless of the bomb's inflated size.");
    }

    [Fact]
    public async Task Decompression_bomb_shaped_xlsx_is_bounded_and_flagged_truncated_never_hangs()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "bomb.xlsx");
        BuildZipBombXlsx(path, bombChars: 3_000_000);

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var context = NewContext(dir.Path);
        var facts = await ContentExtraction.ExtractAsync("test", path, context, dir.Path, 0, null, CancellationToken.None);
        sw.Stop();

        var fact = Assert.Single(facts);
        Assert.Equal("xlsx", fact.Fields["format"]);
        Assert.Equal(ContentExtraction.MaxExtractedTextChars, fact.Fields["text_content"]!.Length);
        Assert.Equal("True", fact.Fields["truncated"], ignoreCase: true);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(20), $"bounded extraction took {sw.Elapsed}.");
    }

    [Fact]
    public async Task Malformed_ole2_container_named_doc_degrades_cleanly_not_a_crash()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "notreally.doc");
        // Real .doc files are OLE2/CFB (magic D0 CF 11 E0 ...) — this is neither that nor anything
        // else recognizable, the "renamed random file" hostile case.
        File.WriteAllBytes(path, Enumerable.Range(0, 512).Select(i => (byte)(i % 256)).ToArray());

        var context = NewContext(dir.Path);
        var facts = await ContentExtraction.ExtractAsync("test", path, context, dir.Path, 0, null, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal("doc", fact.Fields["format"]);
        Assert.Null(fact.Fields["text_content"]);
        Assert.NotNull(fact.Fields["extraction_error"]);
        Assert.Null(fact.Fields.GetValueOrDefault("heuristic_extraction")); // never claims a heuristic parse that didn't happen
    }

    [Fact]
    public async Task Malformed_ole2_container_named_ppt_degrades_cleanly_not_a_crash()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "notreally.ppt");
        File.WriteAllBytes(path, Enumerable.Range(0, 512).Select(i => (byte)(i % 256)).ToArray());

        var context = NewContext(dir.Path);
        var facts = await ContentExtraction.ExtractAsync("test", path, context, dir.Path, 0, null, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal("ppt", fact.Fields["format"]);
        Assert.Null(fact.Fields["text_content"]);
        Assert.NotNull(fact.Fields["extraction_error"]);
    }

    [Fact]
    public async Task Content_scope_reads_only_the_chosen_folders_and_says_what_it_left_out()
    {
        using var dir = new TempDirectory();
        var chosen = Directory.CreateDirectory(Path.Combine(dir.Path, "Documents")).FullName;
        var skipped = Directory.CreateDirectory(Path.Combine(dir.Path, "Other")).FullName;
        File.WriteAllText(Path.Combine(chosen, "in.txt"), "INSIDE-SCOPE");
        File.WriteAllText(Path.Combine(skipped, "out.txt"), "OUTSIDE-SCOPE");
        var footprint = new FootprintLog();

        var facts = await new ContentExtractionModule().CollectAsync(new CollectionContext
        {
            TargetPath = dir.Path,
            OutputDirectory = Path.Combine(Path.GetTempPath(), "forensight-tests-fake-output-" + Guid.NewGuid().ToString("N")),
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            HostOs = HostOsDetector.Current,
            LabMode = true,
            ContentExtractionEnabled = true,
            ContentScopeRoots = new[] { chosen },
            SidecarBaseDirectory = Path.Combine(Path.GetTempPath(), "forensight-tests-empty-sidecar-" + Guid.NewGuid().ToString("N")),
        }, CancellationToken.None);

        Assert.Contains("INSIDE-SCOPE", Assert.Single(facts).Fields["text_content"]);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("WAS NOT CONTENT-EXTRACTED", StringComparison.Ordinal)
                                                   && e.Detail.Contains(chosen, StringComparison.Ordinal));
    }

    // ---- the load-bearing claim: one bad file never aborts the rest of the run ----------------

    [Fact]
    public async Task Full_module_run_survives_every_hostile_file_and_still_reports_the_good_ones()
    {
        using var dir = new TempDirectory();

        var goodPath = Path.Combine(dir.Path, "good.txt");
        File.WriteAllText(goodPath, "The legitimate memo says HELLO-SURVIVOR-9000.");

        var badPdf = Path.Combine(dir.Path, "corrupt.pdf");
        File.WriteAllBytes(badPdf, Encoding.ASCII.GetBytes("%PDF-1.4\n").Concat(new byte[] { 0x00, 0xFF, 0x13 }).ToArray());

        var bombDocx = Path.Combine(dir.Path, "bomb.docx");
        BuildZipBombDocx(bombDocx, bombChars: 1_000_000);

        var badDoc = Path.Combine(dir.Path, "notreally.doc");
        File.WriteAllBytes(badDoc, Enumerable.Range(0, 256).Select(i => (byte)i).ToArray());

        var context = new CollectionContext
        {
            TargetPath = dir.Path,
            OutputDirectory = Path.Combine(Path.GetTempPath(), "forensight-tests-fake-output-" + Guid.NewGuid().ToString("N")),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOsDetector.Current,
            LabMode = true,
            ContentExtractionEnabled = true,
            SidecarBaseDirectory = Path.Combine(Path.GetTempPath(), "forensight-tests-empty-sidecar-" + Guid.NewGuid().ToString("N")),
        };

        var facts = await new ContentExtractionModule().CollectAsync(context, CancellationToken.None);

        Assert.Equal(4, facts.Count); // every file produced exactly one fact — none silently dropped, none aborted the walk

        var goodFact = Assert.Single(facts, f => f.Fields["path"] == goodPath);
        Assert.Contains("HELLO-SURVIVOR-9000", goodFact.Fields["text_content"]);
        Assert.Null(goodFact.Fields["extraction_error"]);

        var pdfFact = Assert.Single(facts, f => f.Fields["path"] == badPdf);
        Assert.NotNull(pdfFact.Fields["extraction_error"]);

        var docxFact = Assert.Single(facts, f => f.Fields["path"] == bombDocx);
        Assert.Equal("True", docxFact.Fields["truncated"], ignoreCase: true);

        var docFact = Assert.Single(facts, f => f.Fields["path"] == badDoc);
        Assert.NotNull(docFact.Fields["extraction_error"]);

        // No collector fact is ever pre-scored, success or failure alike.
        Assert.All(facts, f => Assert.Null(f.Severity));
    }

    // ---- HIGH-1: per-file wall-clock deadline ---------------------------------------------------

    [Fact]
    public async Task Extraction_exceeding_the_deadline_yields_a_degraded_fact_a_footprint_line_and_returns_promptly()
    {
        var footprint = new FootprintLog();
        const string path = "/fake/hostile.doc"; // never actually opened — the injected factory stands in for it

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var facts = await ContentExtractionModule.ExtractWithDeadlineAsync(
            "test", path, TimeSpan.FromMilliseconds(50), footprint,
            // Stands in for a hung synchronous OLE2/CFB parse: deliberately outlives the deadline.
            async ct => { await Task.Delay(TimeSpan.FromSeconds(30), CancellationToken.None); return Array.Empty<Fact>(); },
            CancellationToken.None);
        sw.Stop();

        // The WORKER continues promptly — it does not wait anywhere near the injected 30s "hang".
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), $"ExtractWithDeadlineAsync took {sw.Elapsed} — should return promptly at the 50ms deadline.");

        var fact = Assert.Single(facts);
        Assert.Equal("Document Content", fact.SubArtifact);
        Assert.Null(fact.Severity); // still a collector fact — timeouts are never scored either
        Assert.Contains("timed out", fact.Fields["extraction_error"]);
        Assert.Null(fact.Fields["text_content"]); // never a fabricated transcription/partial result

        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("wall-clock deadline") && e.Detail.Contains(path));
    }

    [Fact]
    public async Task Extraction_completing_before_the_deadline_returns_the_real_facts_untouched()
    {
        var footprint = new FootprintLog();
        var realFact = new Fact("test", "Document Content", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["path"] = "/fake/good.txt", ["text_content"] = "hello" });

        var facts = await ContentExtractionModule.ExtractWithDeadlineAsync(
            "test", "/fake/good.txt", TimeSpan.FromSeconds(30), footprint,
            ct => Task.FromResult<IReadOnlyList<Fact>>(new[] { realFact }),
            CancellationToken.None);

        Assert.Same(realFact, Assert.Single(facts));
        Assert.Empty(footprint.Snapshot()); // no timeout — nothing to disclose
    }

    // ---- MEDIUM-1: aggregate OCR budget shared across an attachment tree -----------------------

    [Fact]
    public async Task Ocr_budget_exhaustion_skips_further_image_ocr_with_an_honest_degrade()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "scan.png");
        File.WriteAllBytes(path, MinimalPngBytes());

        var context = NewContext(dir.Path); // no sidecar tesseract provisioned either way

        // Pass an ALREADY-EXHAUSTED budget directly (bypasses waiting out a real 180s) — proves the
        // exhaustion check itself, independent of how long it actually takes to exhaust in prod.
        var exhaustedBudget = new ContentExtraction.OcrBudget(TimeSpan.Zero);

        var facts = await ContentExtraction.ExtractAsync("test", path, context, dir.Path, 0, null, CancellationToken.None, exhaustedBudget);

        var fact = Assert.Single(facts);
        Assert.Equal("image", fact.Fields["format"]);
        Assert.Null(fact.Fields["text_content"]);
        Assert.Contains("aggregate per-file/container OCR time budget exhausted", fact.Fields["extraction_error"]);
        // Short-circuited BEFORE ever reaching the "sidecar not provisioned" check — proves the
        // budget gate runs first, not just that OCR happened to fail for an unrelated reason.
        Assert.DoesNotContain(context.Footprint.Snapshot(), e => e.Detail.Contains("not provisioned"));
        Assert.Contains(context.Footprint.Snapshot(), e => e.Detail.Contains("OCR SKIPPED") && e.Detail.Contains("aggregate per-top-level-file OCR budget"));
    }

    [Fact]
    public async Task Ocr_budget_is_shared_across_every_attachment_in_one_top_level_files_tree()
    {
        using var dir = new TempDirectory();
        var eml = Path.Combine(dir.Path, "mail.eml");
        BuildEmlWithTwoImageAttachments(eml);

        var context = NewContext(dir.Path);
        var exhaustedBudget = new ContentExtraction.OcrBudget(TimeSpan.Zero);

        // depth 0, budget passed explicitly — mirrors what ExtractAsync does internally for a
        // top-level file, but injected here so BOTH attachments provably see the SAME exhausted
        // clock rather than each getting its own fresh budget.
        var facts = await ContentExtraction.ExtractAsync("test", eml, context, dir.Path, 0, null, CancellationToken.None, exhaustedBudget);

        var imageFacts = facts.Where(f => f.Fields["format"] == "image").ToList();
        Assert.Equal(2, imageFacts.Count);
        Assert.All(imageFacts, f => Assert.Contains("aggregate per-file/container OCR time budget exhausted", f.Fields["extraction_error"]));
    }

    // ---- MEDIUM-2: lower memory-amplification cap for OLE2/NPOI whole-file loads -----------------

    [Fact]
    public async Task Oversized_doc_is_rejected_by_the_lower_OLE2_cap_before_the_general_200MB_cap_would_apply()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "big.doc");
        using (var fs = new FileStream(path, FileMode.Create))
        {
            fs.Seek(ContentExtraction.MaxWholeFileLoadBytes + 1, SeekOrigin.Begin);
            fs.WriteByte(0);
        }
        Assert.True(ContentExtraction.MaxWholeFileLoadBytes < ContentExtraction.MaxInputBytes, "the whole point of MEDIUM-2 is a LOWER cap than the general one");

        var context = NewContext(dir.Path);
        var facts = await ContentExtraction.ExtractAsync("test", path, context, dir.Path, 0, null, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Null(fact.Fields["text_content"]);
        Assert.Contains("whole-file-load cap", fact.Fields["extraction_error"]);
        Assert.Contains(context.Footprint.Snapshot(), e => e.Detail.Contains("memory-amplification"));
    }

    // ---- LOW-2: explicit read-only shared handles tolerate a concurrent reader -------------------

    [Fact]
    public async Task Pdf_extraction_opens_an_explicit_read_only_shared_handle_tolerating_a_concurrent_reader()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "doc.pdf");
        File.WriteAllBytes(path, ContentExtractionModuleTests.BuildMinimalPdfBytes("Concurrent Reader OK"));

        // Held open for the DURATION of the extraction call below — only survives if
        // ContentExtraction's own PdfPig open uses a non-exclusive FileShare (LOW-2).
        using var concurrentReader = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

        var context = NewContext(dir.Path);
        var facts = await ContentExtraction.ExtractAsync("test", path, context, dir.Path, 0, null, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Contains("Concurrent Reader OK", fact.Fields["text_content"]);
    }

    // ---- LOW-3: scratch purge failure is disclosed, not swallowed --------------------------------

    [Fact]
    public void Scratch_purge_failure_is_disclosed_with_the_residual_path_named()
    {
        if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux())
            return; // Unix-permission-bit trick below; skip cleanly on Windows rather than fail
        if (TestElevation.IsRoot)
            return; // root's CAP_DAC_OVERRIDE deletes regardless of the stripped bits — premise gone.

        using var parent = new TempDirectory();
        var scratchDir = Path.Combine(parent.Path, "scratch");
        Directory.CreateDirectory(scratchDir);
        File.WriteAllText(Path.Combine(scratchDir, "leftover.bin"), "residual decoded attachment bytes");

        // Deleting a directory entry requires write+execute on its PARENT directory, not on the
        // child file itself — stripping those from scratchDir forces the recursive delete below to
        // genuinely fail with UnauthorizedAccessException, not a contrived mock.
        File.SetUnixFileMode(scratchDir, UnixFileMode.UserRead);
        try
        {
            var footprint = new FootprintLog();
            ContentExtractionModule.PurgeScratchDir(scratchDir, footprint, "test");

            Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("FAILED to purge") && e.Detail.Contains(scratchDir));
            Assert.True(Directory.Exists(scratchDir), "the directory should still exist — the delete genuinely failed");
        }
        finally
        {
            // Restore permissions so TempDirectory's own Dispose() can actually clean up.
            File.SetUnixFileMode(scratchDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    // ---- helpers --------------------------------------------------------------------------------

    private static byte[] MinimalPngBytes()
    {
        const string base64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
        return Convert.FromBase64String(base64);
    }

    private static void BuildEmlWithTwoImageAttachments(string path)
    {
        var message = new MimeKit.MimeMessage();
        message.From.Add(new MimeKit.MailboxAddress("Sender", "sender@example.test"));
        message.To.Add(new MimeKit.MailboxAddress("Recipient", "recipient@example.test"));
        message.Subject = "Two images";

        var builder = new MimeKit.BodyBuilder { TextBody = "See attached." };
        var png = MinimalPngBytes();
        builder.Attachments.Add("first.png", png, MimeKit.ContentType.Parse("image/png"));
        builder.Attachments.Add("second.png", png, MimeKit.ContentType.Parse("image/png"));
        message.Body = builder.ToMessageBody();

        message.WriteTo(path);
    }

    private static void BuildZipBombDocx(string path, int bombChars)
    {
        using var stream = new FileStream(path, FileMode.Create);
        using var archive = new ZipArchive(stream, ZipArchiveMode.Create);
        var entry = archive.CreateEntry("word/document.xml", CompressionLevel.SmallestSize);
        using var writer = new StreamWriter(entry.Open());
        writer.Write(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>" +
            "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">" +
            "<w:body><w:p><w:r><w:t>");
        writer.Write(new string('A', bombChars)); // highly compressible: tiny on disk, huge inflated
        writer.Write("</w:t></w:r></w:p></w:body></w:document>");
    }

    private static void BuildZipBombXlsx(string path, int bombChars)
    {
        using var stream = new FileStream(path, FileMode.Create);
        using var archive = new ZipArchive(stream, ZipArchiveMode.Create);
        var entry = archive.CreateEntry("xl/sharedStrings.xml", CompressionLevel.SmallestSize);
        using var writer = new StreamWriter(entry.Open());
        writer.Write("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><sst><si><t>");
        writer.Write(new string('B', bombChars));
        writer.Write("</t></si></sst>");
    }

    /// <summary>The KYC-ledger shape that drove this: a header row plus PII columns. Before, xlsx
    /// went through the shared-string POOL and came out as every header followed by every value with
    /// nothing tying a value to its column.</summary>
    [Fact]
    public async Task A_spreadsheet_extracts_as_labelled_lines_not_one_run_on_string()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "payout-ledger.xlsx");
        BuildWorkbook(path, "Payouts",
            new[] { "name", "email", "phone" },
            new[] { "Raj Kapoor", "raj.kapoor@example.com", "+91 98765 43210" },
            new[] { "Asha Rao", "asha.rao@example.com", "+91 91234 56780" });

        var facts = await ContentExtraction.ExtractAsync("test", path, NewContext(dir.Path), dir.Path, 0, null, CancellationToken.None);
        var text = Assert.Single(facts).Fields["text_content"]!;

        Assert.Contains("[Sheet: Payouts]", text);
        Assert.Contains("name | email | phone", text);
        // Each value on its own line, labelled with the column it came from.
        Assert.Contains("  name: Raj Kapoor\n", text);
        Assert.Contains("  email: raj.kapoor@example.com\n", text);
        Assert.Contains("  phone: +91 98765 43210\n", text);
        Assert.Contains("  name: Asha Rao\n", text);
        // The old failure mode: headers and values glued into one line.
        Assert.DoesNotContain("nameemailphone", text);
        Assert.DoesNotContain("phoneRaj Kapoor", text);
    }

    /// <summary>A sheet whose first row is data keeps row and column boundaries without inventing
    /// labels for columns that have none.</summary>
    [Fact]
    public async Task A_headerless_sheet_still_keeps_its_rows_and_columns()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "raw.xlsx");
        BuildNumericWorkbook(path, "Data", new[] { 10d, 20d }, new[] { 30d, 40d });

        var facts = await ContentExtraction.ExtractAsync("test", path, NewContext(dir.Path), dir.Path, 0, null, CancellationToken.None);
        var text = Assert.Single(facts).Fields["text_content"]!;

        Assert.Contains("10 | 20", text);
        Assert.Contains("30 | 40", text);
        Assert.DoesNotContain("Row 1:", text);
    }

    /// <summary>Numeric cells throughout — a sheet whose first row is numbers has no header.</summary>
    private static void BuildNumericWorkbook(string path, string sheetName, params double[][] rows)
    {
        var wb = new NPOI.XSSF.UserModel.XSSFWorkbook();
        var sheet = wb.CreateSheet(sheetName);
        for (var r = 0; r < rows.Length; r++)
        {
            var row = sheet.CreateRow(r);
            for (var c = 0; c < rows[r].Length; c++)
                row.CreateCell(c).SetCellValue(rows[r][c]);
        }
        using var fs = new FileStream(path, FileMode.Create);
        wb.Write(fs, leaveOpen: false);
    }

    private static void BuildWorkbook(string path, string sheetName, params string[][] rows)
    {
        var wb = new NPOI.XSSF.UserModel.XSSFWorkbook();
        var sheet = wb.CreateSheet(sheetName);
        for (var r = 0; r < rows.Length; r++)
        {
            var row = sheet.CreateRow(r);
            for (var c = 0; c < rows[r].Length; c++)
                row.CreateCell(c).SetCellValue(rows[r][c]);
        }
        using var fs = new FileStream(path, FileMode.Create);
        wb.Write(fs, leaveOpen: false);
    }

}
