using System.Security.Cryptography;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Mobile;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Find retention (Gateway Review 30, Q7 and §10b) on synthetic files only; one class so the shared ledger and total cap are never raced.</summary>
[Collection("PhoneCopyLedger")]
public sealed class FindRetentionTests
{
    private static CollectionContext Ctx(string target, string output) => new()
    {
        TargetPath = target, OutputDirectory = output, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
    };

    private static Fact Row(string path, string module = "crossplatform.contentextraction", string sub = "Document Content", string? sha = null) =>
        new(module, sub, FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["path"] = path, ["sha256"] = sha });

    private static Fact Finding(string sub, string path, string? matchKind = null) =>
        new("analyzers.keywordhash", sub, FactClassification.ThreatAnomaly, new Dictionary<string, string?> { ["path"] = path, ["matchKind"] = matchKind });

    private static FindRetentionRequest Req(TempDirectory root, string out_, CollectionContext ctx, bool phone = false, Func<string, bool>? rule = null) =>
        new(out_, ctx.TargetPath, phone, ctx, ctx.Footprint, rule, CancellationToken.None);

    private static string Hex(byte[] b) => Convert.ToHexString(SHA256.HashData(b)).ToLowerInvariant();

    private static string Footprint(CollectionContext c) => string.Join("\n", c.Footprint.Snapshot().Select(e => e.Detail));

    [Fact]
    public void Laptop_copies_only_files_with_a_secret_or_list_hit_hashes_them_and_sets_export_file()
    {
        using var t = new TempDirectory();
        var target = Directory.CreateDirectory(Path.Combine(t.Path, "vol")).FullName;
        var output = Directory.CreateDirectory(Path.Combine(t.Path, "out")).FullName;
        var secret = Path.Combine(target, "docs", "wallet.txt"); Directory.CreateDirectory(Path.GetDirectoryName(secret)!);
        var kw = Path.Combine(target, "kw.txt"); var plain = Path.Combine(target, "plain.txt"); var pii = Path.Combine(target, "phone.txt");
        File.WriteAllText(secret, "legal winner thank year"); File.WriteAllText(kw, "keyword body"); File.WriteAllText(plain, "nothing"); File.WriteAllText(pii, "x");
        var facts = new List<Fact>
        {
            Row(secret), Row(kw, sub: "Document Content"), Row(plain), Row(pii),
            Finding("Seed Phrases", secret), Finding("Keyword Hit", kw), Finding("PII Hit", pii, "pii:Phone"),
        };
        var ctx = Ctx(target, output);

        var result = FindRetention.Apply(facts, Req(t, output, ctx, rule: _ => true));

        var copy = Path.Combine(output, FindRetention.LaptopFolder, secret.TrimStart('/').Replace('/', Path.DirectorySeparatorChar));
        if (OperatingSystem.IsWindows()) copy = Path.Combine(output, FindRetention.LaptopFolder, Path.GetPathRoot(secret)!.Replace(":", "").Replace("\\", ""), secret[Path.GetPathRoot(secret)!.Length..]);
        Assert.True(File.Exists(copy));
        Assert.Equal("legal winner thank year", File.ReadAllText(copy));
        Assert.Equal(2, Directory.EnumerateFiles(Path.Combine(output, FindRetention.LaptopFolder), "*", SearchOption.AllDirectories).Count(f => !f.EndsWith("evidence-manifest.csv")));
        Assert.False(Directory.EnumerateFiles(output, "plain.txt", SearchOption.AllDirectories).Any());
        Assert.False(Directory.EnumerateFiles(output, "phone.txt", SearchOption.AllDirectories).Any()); // a non-secret PII hit is not a keep reason

        var exported = result.Where(f => f.Fields.ContainsKey("export_file")).Select(f => f.Fields["path"]).ToHashSet();
        Assert.Equal(new[] { kw, secret }.ToHashSet(), exported);
        Assert.Equal(Hex(File.ReadAllBytes(secret)), result.First(f => f.Fields["path"] == secret && f.ModuleId.StartsWith("crossplatform")).Fields["export_sha256"]);
        var manifest = File.ReadAllText(Path.Combine(output, FindRetention.LaptopFolder, "evidence-manifest.csv"));
        Assert.Contains(Hex(File.ReadAllBytes(secret)), manifest);
        Assert.Contains("held a key or secret", manifest);
        Assert.Contains("held a keyword or regex match", manifest);
        Assert.Contains("2 files with keys, secrets or keyword matches were copied to files-with-finds/", Footprint(ctx));
        Assert.Contains("can update its last-access time on macOS and Windows", Footprint(ctx));
        Assert.Matches(@"Copy-out finished in \d+\.\d s\.", Footprint(ctx));
    }

    [Fact]
    public void Laptop_never_follows_links_and_skips_outside_volume_and_own_output()
    {
        using var t = new TempDirectory();
        var target = Directory.CreateDirectory(Path.Combine(t.Path, "vol")).FullName;
        var elsewhere = Directory.CreateDirectory(Path.Combine(t.Path, "other")).FullName;
        var output = Directory.CreateDirectory(Path.Combine(target, "out")).FullName; // output inside the volume, as a real scan can be
        var real = Path.Combine(target, "real.txt"); File.WriteAllText(real, "a");
        var outside = Path.Combine(elsewhere, "outside.txt"); File.WriteAllText(outside, "b");
        var own = Path.Combine(output, "report.txt"); File.WriteAllText(own, "c");
        var paths = new List<string> { real, outside, own };
        if (!OperatingSystem.IsWindows())
        {
            var link = Path.Combine(target, "link.txt"); File.CreateSymbolicLink(link, real); paths.Add(link);
        }
        var facts = paths.SelectMany(p => new[] { Row(p), Finding("Keyword Hit", p) }).ToList();
        var ctx = Ctx(target, output);

        var result = FindRetention.Apply(facts, Req(t, output, ctx, rule: p => p.Contains(Path.DirectorySeparatorChar + "vol" + Path.DirectorySeparatorChar)));

        var stored = Directory.EnumerateFiles(Path.Combine(output, FindRetention.LaptopFolder), "*", SearchOption.AllDirectories).Where(f => !f.EndsWith("evidence-manifest.csv")).ToList();
        Assert.Single(stored); // only real.txt
        var fp = Footprint(ctx);
        Assert.Contains("1 outside the selected volume", fp);
        Assert.Contains("1 inside this scan's own output", fp);
        if (!OperatingSystem.IsWindows()) Assert.Contains("1 a link (not followed)", fp);
        Assert.DoesNotContain(result, f => f.Fields["path"] == outside && f.Fields.ContainsKey("export_file"));
    }

    [Fact]
    public void Laptop_per_file_cap_and_total_cap_take_secret_files_first()
    {
        using var t = new TempDirectory();
        var target = Directory.CreateDirectory(Path.Combine(t.Path, "vol")).FullName;
        var output = Directory.CreateDirectory(Path.Combine(t.Path, "out")).FullName;
        var big = Path.Combine(target, "big.bin");
        using (var fs = File.Create(big)) fs.SetLength(FindRetention.LaptopPerFileBytes + 1); // sparse: over the 50 MB per-file cap
        var kw = Path.Combine(target, "a-keyword.txt"); var sec = Path.Combine(target, "z-secret.txt");
        File.WriteAllBytes(kw, new byte[100]); File.WriteAllBytes(sec, new byte[100]);
        var facts = new List<Fact> { Row(big), Row(kw), Row(sec), Finding("Keyword Hit", big), Finding("Keyword Hit", kw), Finding("Seed Phrases", sec) };
        var ctx = Ctx(target, output);
        var saved = FindRetention.LaptopTotalBytes;
        try
        {
            FindRetention.LaptopTotalBytes = 150; // room for one 100-byte file
            FindRetention.Apply(facts, Req(t, output, ctx, rule: _ => true));
        }
        finally { FindRetention.LaptopTotalBytes = saved; }

        var stored = Directory.EnumerateFiles(Path.Combine(output, FindRetention.LaptopFolder), "*", SearchOption.AllDirectories).Where(f => !f.EndsWith("evidence-manifest.csv")).Select(Path.GetFileName).ToList();
        Assert.Equal(new[] { "z-secret.txt" }, stored); // the secret file wins the budget though it sorts last by name
        Assert.Contains("2 limit", Footprint(ctx));
    }

    [Fact]
    public void Laptop_names_a_container_not_the_member_and_writes_nothing_when_no_finds()
    {
        using var t = new TempDirectory();
        var target = Directory.CreateDirectory(Path.Combine(t.Path, "vol")).FullName;
        var output = Directory.CreateDirectory(Path.Combine(t.Path, "out")).FullName;
        var zip = Path.Combine(target, "box.zip"); File.WriteAllText(zip, "zip bytes");
        var member = new Fact("crossplatform.contentextraction", "Document Content", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["path"] = zip + "!/inner.txt", ["container_path"] = zip });
        var facts = new List<Fact> { Row(zip), member, Finding("Keyword Hit", zip + "!/inner.txt") };
        var ctx = Ctx(target, output);
        // the finding's path is the member; it only resolves when a row carries exactly that path
        var result = FindRetention.Apply(facts, Req(t, output, ctx, rule: _ => true));
        Assert.Contains(result, f => f.Fields["path"] == zip && f.Fields.ContainsKey("export_file"));

        var ctx2 = Ctx(target, output);
        FindRetention.Apply(new List<Fact> { Row(zip) }, Req(t, Path.Combine(t.Path, "out2"), ctx2));
        Assert.False(Directory.Exists(Path.Combine(t.Path, "out2", FindRetention.LaptopFolder)));
    }

    [Fact]
    public void Phone_copy_is_kept_only_when_its_row_fed_a_secret_or_list_hit()
    {
        using var t = new TempDirectory();
        var output = Directory.CreateDirectory(Path.Combine(t.Path, "out")).FullName;
        var scratch = Directory.CreateDirectory(Path.Combine(CollectionContext.ScratchRootFor(output), "phone-documents-x")).FullName;
        var kept = Path.Combine(scratch, "k.bin"); var gone = Path.Combine(scratch, "g.bin");
        File.WriteAllText(kept, "seed words"); File.WriteAllText(gone, "shopping list");
        PhoneCopyLedger.Clear();
        PhoneCopyLedger.Register("aa" + new string('1', 62), kept, PhoneCopyLedger.DocumentsFolder, "wallet.txt");
        PhoneCopyLedger.Register("bb" + new string('2', 62), gone, PhoneCopyLedger.DocumentsFolder, "list.txt");
        var facts = new List<Fact>
        {
            Row("/On My iPhone/wallet.txt", "mobile.ios", PhoneDocuments.SubArtifact, "aa" + new string('1', 62)),
            Row("/On My iPhone/list.txt", "mobile.ios", PhoneDocuments.SubArtifact, "bb" + new string('2', 62)),
            Finding("Seed Phrases", "/On My iPhone/wallet.txt"),
        };
        var ctx = Ctx(t.Path, output);

        var result = FindRetention.Apply(facts, Req(t, output, ctx, phone: true));

        Assert.False(File.Exists(gone));
        Assert.False(File.Exists(kept)); // moved, not copied
        var rel = result.Single(f => f.Fields["path"] == "/On My iPhone/wallet.txt" && f.ModuleId == "mobile.ios").Fields["export_file"]!;
        Assert.True(File.Exists(Path.Combine(output, rel.Replace('/', Path.DirectorySeparatorChar))));
        Assert.StartsWith("phone/documents/", rel);
        Assert.DoesNotContain(result, f => f.Fields["path"] == "/On My iPhone/list.txt" && f.Fields.ContainsKey("export_file"));
        Assert.Contains("1 document copies kept because they held keys, secrets or keyword matches; 1 deleted after reading (deleted, not overwritten) in", Footprint(ctx));
        Assert.Contains("wallet.txt", File.ReadAllText(Path.Combine(output, "phone", "retained-copies-manifest.csv")));
        Assert.Empty(PhoneCopyLedger.Snapshot()); // the ledger is cleared for the next scan
    }

    [Fact]
    public void Laptop_refuses_a_file_reached_through_a_linked_parent_folder()
    {
        if (OperatingSystem.IsWindows()) return; // creating a directory link needs a privilege there
        using var t = new TempDirectory();
        var target = Directory.CreateDirectory(Path.Combine(t.Path, "vol")).FullName;
        var other = Directory.CreateDirectory(Path.Combine(t.Path, "other")).FullName;
        var output = Directory.CreateDirectory(Path.Combine(t.Path, "out")).FullName;
        File.WriteAllText(Path.Combine(other, "secret.txt"), "not on the selected volume");
        Directory.CreateSymbolicLink(Path.Combine(target, "Docs"), other);
        var viaLink = Path.Combine(target, "Docs", "secret.txt");
        var ctx = Ctx(target, output);

        var result = FindRetention.Apply(new List<Fact> { Row(viaLink), Finding("Seed Phrases", viaLink) }, Req(t, output, ctx, rule: _ => true));

        Assert.DoesNotContain(result, f => f.Fields.ContainsKey("export_file"));
        Assert.False(Directory.Exists(Path.Combine(output, FindRetention.LaptopFolder)) && Directory.EnumerateFiles(Path.Combine(output, FindRetention.LaptopFolder), "secret.txt", SearchOption.AllDirectories).Any());
        Assert.Contains("1 reached through a folder link", Footprint(ctx));
    }

    [Fact]
    public void Laptop_own_output_is_skipped_under_another_spelling_of_its_path()
    {
        if (!OperatingSystem.IsMacOS()) return; // /var and /private/var, and a case-insensitive volume
        using var t = new TempDirectory();
        var target = Directory.CreateDirectory(Path.Combine(t.Path, "vol")).FullName;
        var output = Directory.CreateDirectory(Path.Combine(target, "out")).FullName;
        File.WriteAllText(Path.Combine(output, "report.txt"), "c");
        var alias = (output.StartsWith("/private/", StringComparison.Ordinal) ? output : "/private" + output).ToUpperInvariant().Replace("/PRIVATE/", "/private/");
        var viaAlias = Path.Combine(alias, "report.txt");
        var ctx = Ctx(target, output);

        var result = FindRetention.Apply(new List<Fact> { Row(viaAlias), Finding("Keyword Hit", viaAlias) }, Req(t, output, ctx, rule: _ => true));

        Assert.DoesNotContain(result, f => f.Fields.ContainsKey("export_file"));
        Assert.Contains("1 inside this scan's own output", Footprint(ctx));
    }

    [Fact]
    public void Laptop_sources_that_map_to_one_destination_are_both_kept_and_the_manifest_name_is_reserved()
    {
        using var t = new TempDirectory();
        var target = Directory.CreateDirectory(Path.Combine(t.Path, "vol")).FullName;
        var output = Directory.CreateDirectory(Path.Combine(t.Path, "out")).FullName;
        var a = Path.Combine(target, "a:b.txt"); var b = Path.Combine(target, "a_b.txt"); var m = Path.Combine(target, "evidence-manifest.csv");
        var files = new[] { (a, "first"), (b, "second"), (m, "third") };
        foreach (var (p, text) in files) File.WriteAllText(p, text);
        var facts = files.SelectMany(f => new[] { Row(f.Item1), Finding("Keyword Hit", f.Item1) }).ToList();
        var ctx = Ctx(target, output);

        var result = FindRetention.Apply(facts, Req(t, output, ctx, rule: _ => true));

        var copies = Directory.EnumerateFiles(Path.Combine(output, FindRetention.LaptopFolder), "*", SearchOption.AllDirectories).Select(File.ReadAllText).ToList();
        foreach (var (_, text) in files) Assert.Contains(text, copies); // none was overwritten
        var manifest = File.ReadAllText(Directory.EnumerateFiles(Path.Combine(output, FindRetention.LaptopFolder), "evidence-manifest.csv", SearchOption.AllDirectories).First(f => File.ReadAllText(f).StartsWith("Original Path")));
        Assert.Equal(3, result.Count(f => f.Fields.ContainsKey("export_file") && f.ModuleId.StartsWith("crossplatform")));
        Assert.Equal(3, result.Where(f => f.Fields.ContainsKey("export_file")).Select(f => f.Fields["export_file"]).Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.Contains("first", string.Join("", copies));
        Assert.Equal(3, manifest.Split("\r\n", StringSplitOptions.RemoveEmptyEntries).Length - 1);
    }

    [Fact]
    public void Laptop_copy_stops_at_the_cap_even_when_the_file_is_longer_than_its_size_check_said()
    {
        using var src = new MemoryStream(new byte[1000]);
        using var dst = new MemoryStream();
        using var hash = System.Security.Cryptography.IncrementalHash.CreateHash(System.Security.Cryptography.HashAlgorithmName.SHA256);

        Assert.ThrowsAny<Exception>(() => FindRetention.CopyLimited(src, dst, hash, 600));
        src.Position = 0; dst.SetLength(0);
        Assert.Equal(1000, FindRetention.CopyLimited(src, dst, hash, 1000));
    }

    [Theory]
    [InlineData("CON", "_CON")]
    [InlineData("nul.txt", "_nul.txt")]
    [InlineData("Com1.tar.gz", "_Com1.tar.gz")]
    [InlineData("report. ", "report")]
    [InlineData("notes.txt", "notes.txt")]
    [InlineData("console.txt", "console.txt")]
    public void Copy_out_names_avoid_windows_device_names_and_trailing_dots(string name, string expected) => Assert.Equal(expected, FindRetention.SafeName(name));

    [Fact]
    public void Laptop_one_bad_path_does_not_stop_the_step()
    {
        using var t = new TempDirectory();
        var target = Directory.CreateDirectory(Path.Combine(t.Path, "vol")).FullName;
        var output = Directory.CreateDirectory(Path.Combine(t.Path, "out")).FullName;
        var good = Path.Combine(target, "good.txt"); File.WriteAllText(good, "ok");
        var bad = Path.Combine(target, "bad\0name.txt");
        var ctx = Ctx(target, output);

        var result = FindRetention.Apply(new List<Fact> { Row(bad), Finding("Keyword Hit", bad), Row(good), Finding("Keyword Hit", good) }, Req(t, output, ctx, rule: _ => true));

        Assert.Contains(result, f => f.Fields["path"] == good && f.Fields.ContainsKey("export_file"));
        Assert.Contains("1 unreadable", Footprint(ctx));
    }

    [Fact]
    public async Task Laptop_file_that_changed_since_its_digest_is_copied_and_flagged_not_counted_as_not_copied()
    {
        using var t = new TempDirectory();
        var target = Directory.CreateDirectory(Path.Combine(t.Path, "vol")).FullName;
        var output = Directory.CreateDirectory(Path.Combine(t.Path, "out")).FullName;
        var f = Path.Combine(target, "moved.txt"); File.WriteAllText(f, "aaaa");
        var stamp = File.GetLastWriteTimeUtc(f);
        var ctx = Ctx(target, output);
        await ContentIdentity.For(ctx).Sha256Async(f, CancellationToken.None);
        File.WriteAllText(f, "bbbb"); File.SetLastWriteTimeUtc(f, stamp); // same size and time, other bytes

        FindRetention.Apply(new List<Fact> { Row(f), Finding("Keyword Hit", f) }, Req(t, output, ctx, rule: _ => true));

        var fp = Footprint(ctx);
        Assert.Contains("1 file with keys, secrets or keyword matches was copied", fp);
        Assert.Contains("; 0 not copied (none)", fp);
        Assert.Contains("flagged in the manifest as changed while copying", fp);
    }

    [Fact]
    public void Laptop_makes_no_copy_and_says_so_when_the_selected_volume_is_unknown()
    {
        using var t = new TempDirectory();
        var target = Directory.CreateDirectory(Path.Combine(t.Path, "vol")).FullName;
        var output = Directory.CreateDirectory(Path.Combine(t.Path, "out")).FullName;
        var f = Path.Combine(target, "a.txt"); File.WriteAllText(f, "x");
        var ctx = Ctx(target, output);

        var result = FindRetention.Apply(new List<Fact> { Row(f), Finding("Keyword Hit", f) }, Req(t, output, ctx, rule: null));

        Assert.DoesNotContain(result, r => r.Fields.ContainsKey("export_file"));
        Assert.False(Directory.Exists(Path.Combine(output, FindRetention.LaptopFolder)));
        Assert.Contains("selected volume could not be determined", Footprint(ctx));
    }

    [Fact]
    public void Laptop_footprint_says_kept_copies_are_unredacted_when_redact_secrets_is_on()
    {
        using var t = new TempDirectory();
        var target = Directory.CreateDirectory(Path.Combine(t.Path, "vol")).FullName;
        var output = Directory.CreateDirectory(Path.Combine(t.Path, "out")).FullName;
        var f = Path.Combine(target, "a.txt"); File.WriteAllText(f, "x");
        var ctx = new CollectionContext { TargetPath = target, OutputDirectory = output, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), RedactSecretsOptIn = true };

        FindRetention.Apply(new List<Fact> { Row(f), Finding("Keyword Hit", f) }, Req(t, output, ctx, rule: _ => true));

        Assert.Contains("the kept copies are the original, unredacted files", Footprint(ctx));
    }

    [Fact]
    public void Phone_ledger_entry_outside_this_scans_scratch_is_never_moved_or_deleted()
    {
        using var t = new TempDirectory();
        var output = Directory.CreateDirectory(Path.Combine(t.Path, "out")).FullName;
        var earlierCase = Directory.CreateDirectory(Path.Combine(t.Path, "earlier-case")).FullName;
        var stale = Path.Combine(earlierCase, "k.bin"); File.WriteAllText(stale, "previous case evidence");
        PhoneCopyLedger.Clear();
        PhoneCopyLedger.Register("cc" + new string('3', 62), stale, PhoneCopyLedger.DocumentsFolder, "old.txt");
        var ctx = Ctx(t.Path, output);

        FindRetention.Apply(new List<Fact> { Row("/On My iPhone/x.txt", "mobile.ios", PhoneDocuments.SubArtifact, "cc" + new string('3', 62)), Finding("Seed Phrases", "/On My iPhone/x.txt") }, Req(t, output, ctx, phone: true));

        Assert.True(File.Exists(stale));
        Assert.Equal("previous case evidence", File.ReadAllText(stale));
        Assert.False(Directory.Exists(Path.Combine(output, "phone")));
    }

    [Fact]
    public void Phone_document_and_screenshot_sharing_a_digest_are_kept_or_deleted_on_their_own_rows()
    {
        using var t = new TempDirectory();
        var output = Directory.CreateDirectory(Path.Combine(t.Path, "out")).FullName;
        var scratch = Directory.CreateDirectory(Path.Combine(CollectionContext.ScratchRootFor(output), "x")).FullName;
        var doc = Path.Combine(scratch, "d.bin"); var shot = Path.Combine(scratch, "s.bin");
        File.WriteAllText(doc, "same"); File.WriteAllText(shot, "same");
        var sha = "dd" + new string('4', 62);
        PhoneCopyLedger.Clear();
        PhoneCopyLedger.Register(sha, doc, PhoneCopyLedger.DocumentsFolder, "d.txt");
        PhoneCopyLedger.Register(sha, shot, PhoneCopyLedger.ScreenshotsFolder, "s.png");
        var facts = new List<Fact>
        {
            Row("/On My iPhone/d.txt", "mobile.ios", PhoneDocuments.SubArtifact, sha),
            Row("/DCIM/s.png", "mobile.ios", ScreenshotOcr.SubArtifact, sha),
            Finding("Seed Phrases", "/On My iPhone/d.txt"), // only the document has a find
        };
        var ctx = Ctx(t.Path, output);

        var result = FindRetention.Apply(facts, Req(t, output, ctx, phone: true));

        Assert.StartsWith("phone/documents/", result.Single(f => f.SubArtifact == PhoneDocuments.SubArtifact).Fields["export_file"]);
        Assert.False(result.Single(f => f.SubArtifact == ScreenshotOcr.SubArtifact).Fields.ContainsKey("export_file"));
        Assert.False(File.Exists(shot));
    }
}
