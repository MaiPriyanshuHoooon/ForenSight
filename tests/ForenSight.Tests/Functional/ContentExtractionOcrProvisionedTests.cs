using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The "OCR IS provisioned" branch of Gateway #9's honesty requirement (docs/decisions/
/// doc-ocr-content-extraction.md §6 Q9): "If a real tesseract IS present, the fact carries the
/// probabilistic caveat." <see cref="ContentExtractionModuleTests.Image_ocr_degrades_honestly_when_tesseract_sidecar_is_absent"/>
/// already covers the absent-sidecar degrade; this file covers the other half, for real, on any
/// dev/CI host that happens to have a system `tesseract` installed — it does NOT fake or mock the
/// OCR result. When no such binary is discoverable the test skips cleanly (not fail) rather than
/// asserting on a capability this host cannot exercise, the same discipline as the OS-gated CLI
/// integrity fixtures skip on the wrong platform.
///
/// The synthetic fixture is a small PNG rendered at test-authoring time from plain text via
/// Pillow (not checked in as a "real" scanned document, not real case data) and embedded as a
/// base64 constant — the same "hand-built real artifact, no mock" discipline
/// <c>ContentExtractionModuleTests.BuildMinimalPdfBytes</c> already uses for its PDF fixture.
/// </summary>
public sealed class ContentExtractionOcrProvisionedTests
{
    // A real, tiny (520x120) grayscale PNG reading "FORENSIGHTOCR TEST 42" once run through
    // tesseract (verified against a real tesseract 5.5.1 install while authoring this test:
    // `tesseract fixture.png stdout` -> "FORENSIGHTOCR TEST 42"). Not a scanned document, not
    // real case data — synthetic text rendered purely to give a real OCR engine something to read.
    private const string OcrFixturePngBase64 =
        "iVBORw0KGgoAAAANSUhEUgAAAggAAAB4CAAAAACyKlVXAAAQUUlEQVR4nO2c2XMcx32Av+6Z2RPHLo7FQRAAKR46eAkSBYKXaUO0" +
        "JdGKYsuOK3ZiyYqTh+Q19t+QSiqJKy95cFVsJU7KpUSxS5EsWyIoKrxEkQQpyjzMG6QIElgQxy4WuztHdx52ACxJoGRHjmMX+ntA" +
        "DWa6f79fDb6d7enpgdAYDCD/vwsw/HZgRDAARgRDiBHBABgRDCFGBANgRDCEGBEMgBHBEGJEMABGBEOIEcEAGBEMIUYEA2BEMIQY" +
        "EQyAEcEQYkQwAEYEQ4gRwQAYEQwhRgQDYEQwhBgRDIARwRBiRDAARgRDiBHBABgRDCFGBANgRDCEGBEMgBHBEGJEMABGBEOIEcEA" +
        "GBEMIUYEAwD2wru1RlS2BGi0QIvKHq0RaASiqlW4XflFVeya/b99AhRCgAYtKjvmW81u6bDHfIO7s97Vt7oGqvrqSpbqygEdJr8n" +
        "fhhIhtHnoi1RFhZB+UpIDUgpUEpBZVtUjqC1sKSYayUsqT0lLEsAyseWoHVQOSRQvnYEWlfiCEvOtwKUJ2ypAx3+NRBSSKjKKrmv" +
        "b6UGKaUAlFbzfQmUFJXKEVqpuRrUPfEBdBAIW6K10nPRliriY//hpv6Ep+f+/p8k4ietxrAIHz9GUPObutoatYBC87v0XLfg3kML" +
        "9rw3kK7ervot0Is1ux8VzG0tnORjdywhFrgiaEHh+pSIqgAr2dAo/ezojEQlWhscmL6eE1HtBvXtaaZvhK0SmYbiUN5qabGB3BBd" +
        "dUDh5qSEhvYYU0Oiqw5K49miFE5DmzPXSiHJXZPdNTOjU67UGiFUJJVK2uCOj8xnpTw+UrSkaOhwoFKddoP6jnogKExMVvoSJJvU" +
        "+LR0dICdSKcdpm9OSWjscApjk2VrLn6NhUZoQfaG3V2HdiezOZVelvpNnvjfNu4fIyg/wtDfDTYsdwvUrty+NTm8992bMUodT/Yt" +
        "i8ir3zmV6vKzxQeffUYMfWcw1ekWqOl6evvwPwzWf+H3W4GLf62/tZkg+PmPz0S07vniw5z/W/7yCV28euTgcNSOPf6FlcCFv+Hb" +
        "j+ER5cJfRb+9cfQnJ+5E3CzNEbdp8+Y1SeFfP7zvoxil5f19nTbe1UP7byVtq+fLDwDX/v5kqsvPFh/64pYaQfnq+0fHIm6WZqew" +
        "5tPTb5zPZIICtQ/09aY4/V9nIkr1faX7o/3HstHZ+E+sTaAEgT399j81futxZq4fP3K+uOnZLQ3hMGIpssBgUUF279DG5SgBQt3e" +
        "u28U4NbA9K4HyQ4Mre9CuVf2t6/Pv3txfSdKagWThz+gdWsLguyAfgHGzx8f1sqdPFWfXJ7b772AGHrneBZmbnnpoLWW0b3iG5Wv" +
        "jexA5CUIAsgeZusyAg1CD719dBhgeGDmyZVc3/feCPi5M5lyRx2je4c2dKHcqwdkTxqlUZW+7UB2YLQnE9ZUOHvoplblyQ8ym3yo" +
        "jg8o2y4ff2Vg2Tfh1junptBX3qUvjVqq99MLiCAgEOmXdqoZO5JMF//7teJzPRI1+PpPEqtsLetf2qWnpw8djq9IRpIv7VJF23Y6" +
        "0HEo3ViWjCFjWsCNV25ve8yavnpqv/1SfX3BwTu+Xz//kDVy4sM3x5+rhZi0wgqSUpPZ/YSU713gq1uUbmqM6fH333Sf65GoE6+/" +
        "mUrrEwPu8xvsmZuDb9348sO4OvWNXXp6+sixidY0dndqE/K9C3y1N0g2qWj6xe26aNvRTPLSv93Y/pg1feXMwK09T20pW5X4NDVE" +
        "QSgY2XeQTAyG3i1/aaX/1tGJzjRKmCtCFbKu+TPrAPAPHSts2NMNtF0+fbLn4URDqn89ELxy6M9qGuRnNoQ9dLLu4bazTk8Mu1Hb" +
        "kN3Pn++AXPyNKRKNNXXq3Af+pj0t0DHzRrlvNXajdCr39k6ztkk8CES7+VQla+70ydL6Pd1A68XLZ+OcDx76/DKYcY/kPwPUZZ5c" +
        "B+j/zH4ZrFSqe75va0Prp9eFNY0M8Bc7IPfazyZru7qq46OF5d85OxZLZOKoiXLL9m4mXx0dA2X9us/w7wgLi6B9NQVKwkd7r/Q+" +
        "1QbQ9oX46bdWJsXMFEDSm/ZEUJqa7VGerNvdceRWW4P0XaEgKOIDdT3FlU6p4CRKA5d6nmoCHth4oOQCge/52sMWnivC6aJCmUIl" +
        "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";

    private sealed record DiscoveredOcr(string BinaryPath, string TessdataDir);

    /// <summary>
    /// Looks for a real, usable system `tesseract` — via PATH, then a handful of common
    /// package-manager tessdata layouts (Homebrew's Cellar layout on macOS, the Debian/Ubuntu
    /// apt layout on Linux, plus TESSDATA_PREFIX). Returns null (never throws) if either half is
    /// missing, so the test can skip cleanly rather than fail on a host without OCR provisioned —
    /// this is genuinely optional tooling, not a build requirement.
    /// </summary>
    private static DiscoveredOcr? Discover()
    {
        var binaryName = OperatingSystem.IsWindows() ? "tesseract.exe" : "tesseract";
        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
        string? binaryPath = null;
        foreach (var dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            var candidate = Path.Combine(dir, binaryName);
            if (File.Exists(candidate)) { binaryPath = candidate; break; }
        }
        if (binaryPath is null)
            return null;

        // Resolve symlinks (Homebrew's /opt/homebrew/bin/tesseract -> Cellar/tesseract/<ver>/bin/tesseract)
        // so a "../share/tessdata" sibling-of-bin probe actually lands on the real install dir.
        var resolved = ResolveSymlink(binaryPath);
        var binDir = Path.GetDirectoryName(resolved)!;

        var candidates = new List<string>
        {
            Path.Combine(binDir, "..", "share", "tessdata"),
            Path.Combine(binDir, "..", "share", "tesseract-ocr", "tessdata"),
        };
        var tessdataPrefix = Environment.GetEnvironmentVariable("TESSDATA_PREFIX");
        if (!string.IsNullOrEmpty(tessdataPrefix))
            candidates.Insert(0, tessdataPrefix);
        // Debian/Ubuntu apt layout: /usr/share/tesseract-ocr/<major>/tessdata
        if (Directory.Exists("/usr/share/tesseract-ocr"))
            foreach (var majorDir in Directory.EnumerateDirectories("/usr/share/tesseract-ocr"))
                candidates.Add(Path.Combine(majorDir, "tessdata"));

        foreach (var c in candidates)
        {
            var full = Path.GetFullPath(c);
            if (Directory.Exists(full) && File.Exists(Path.Combine(full, "eng.traineddata")))
                return new DiscoveredOcr(resolved, full);
        }
        return null;
    }

    private static string ResolveSymlink(string path)
    {
        var info = new FileInfo(path);
        var seen = 0;
        while (info.LinkTarget is { } target && seen++ < 10)
        {
            info = new FileInfo(Path.IsPathRooted(target) ? target : Path.Combine(info.DirectoryName!, target));
        }
        return info.FullName;
    }

    [Fact]
    public async Task Real_tesseract_when_provisioned_transcribes_and_carries_the_probabilistic_caveat()
    {
        var ocr = Discover();
        if (ocr is null)
            return; // PLATFORM-UNREACHABLE on this host: no system tesseract found — skip, don't fake.

        using var dir = new TempDirectory();
        var imagePath = Path.Combine(dir.Path, "scan.png");
        File.WriteAllBytes(imagePath, Convert.FromBase64String(OcrFixturePngBase64));

        var sidecarDir = Path.Combine(dir.Path, "sidecar");
        var ocrSidecar = Path.Combine(sidecarDir, "ocr");
        Directory.CreateDirectory(Path.Combine(ocrSidecar, "tessdata"));
        File.Copy(ocr.BinaryPath, Path.Combine(ocrSidecar, OperatingSystem.IsWindows() ? "tesseract.exe" : "tesseract"));
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(Path.Combine(ocrSidecar, "tesseract"), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        File.Copy(Path.Combine(ocr.TessdataDir, "eng.traineddata"), Path.Combine(ocrSidecar, "tessdata", "eng.traineddata"));
        // DELIBERATELY provision ONLY the language data — no 'configs/' directory. This test used
        // to copy <tessdata>/configs/* here, and that copy was HIDING A REAL BUG rather than
        // testing around a quirk: OcrSidecarRunner passed a bare "tsv" argument, which tesseract
        // resolves as a CONFIG NAME under <tessdata-dir>/configs/tsv. Real sidecar provisioning
        // ships eng.traineddata and nothing else, so on a real run tesseract printed
        // "read_params_file: Can't open tsv", fell back to plain-text stdout, and STILL EXITED 0 —
        // after which ParseTsv found no TSV rows and produced an empty transcription with no error.
        // Verified on a real macOS arm64 host: every image and every scanned PDF silently yielded
        // no text. The runner now asks for TSV via '-c tessedit_create_tsv=1', which needs no
        // config file at all. Copying configs/ here again would re-hide that bug, so: do not.

        var context = new CollectionContext
        {
            TargetPath = dir.Path,
            // D-C1: a dedicated subfolder, never the raw OS temp ROOT -- see ContentExtractionModuleTests.
            OutputDirectory = Path.Combine(Path.GetTempPath(), "forensight-tests-fake-output-" + Guid.NewGuid().ToString("N")),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOsDetector.Current,
            LabMode = true,
            ContentExtractionEnabled = true,
            SidecarBaseDirectory = sidecarDir,
        };

        var facts = await ContentExtraction.ExtractAsync("test", imagePath, context, dir.Path, 0, null, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal("image", fact.Fields["format"]);
        Assert.Equal("ocr-tesseract", fact.Fields["extraction_method"]);
        Assert.NotNull(fact.Fields["text_content"]);
        Assert.Contains("FORENSIGHT", fact.Fields["text_content"]!.ToUpperInvariant());
        // The court-defensibility caveat (§6 Q9): every OCR-derived hit must be marked
        // probabilistic — this is the ONE place that flag can come from, so its presence here IS
        // the proof it would reach a real report.
        Assert.Equal("true", fact.Fields["probabilistic_transcription"]);
        Assert.Null(fact.Fields["extraction_error"]);

        // THE TRIPWIRE for the bug above. Confidence is only ever populated from parsed TSV rows,
        // so a non-null ocr_confidence is the one assertion that can tell "tesseract really emitted
        // TSV and we read it" apart from "tesseract fell back to plain text and we silently kept
        // nothing". Without this the sidecar can regress to producing empty transcriptions on every
        // real run while this test still passes — exactly the failure this file exists to catch.
        Assert.NotNull(fact.Fields["ocr_confidence"]);
        Assert.True(double.TryParse(fact.Fields["ocr_confidence"], System.Globalization.CultureInfo.InvariantCulture, out var confidence),
            $"ocr_confidence should parse as a number, was '{fact.Fields["ocr_confidence"]}'");
        Assert.InRange(confidence, 0d, 100d);

        // Gateway #7 M1 discipline: the sidecar binary is hashed + footprint-disclosed BEFORE exec.
        var entries = context.Footprint.Snapshot();
        Assert.Contains(entries, e => e.Detail.Contains("hashed and logged before it was run"));
        Assert.Contains(entries, e => e.Detail.Contains("sha256="));
    }
}
