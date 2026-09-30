using System.Linq;

namespace ForenSight.Modules.Common;

/// <summary>What Stage 1+2 decided about one candidate file.</summary>
internal enum FormatVerdict
{
    /// <summary>Extension claims a flat, non-container format AND the header agrees — skip, no hash.</summary>
    Inert,
    /// <summary>Anything else — hash it and let KFF/YARA judge.</summary>
    Hash,
    /// <summary>The extension lied: header is a known executable/container magic. Hash it AND flag it.</summary>
    ExtensionMismatch,
}

/// <summary>
/// Stages 1 and 2 of the malware-detection pipeline (docs/PLAN-MALWARE-DETECTION-PIPELINE.md §1–§2).
///
/// THIS IS A FORMAT FILTER, NOT A PATH FILTER. It has no path list, no directory rules and no
/// knowledge of what the system-noise pipeline excluded — deliberately, per plan §0. A file may be
/// hidden from the File Activity Timeline as system churn and reported here as a Critical malware
/// finding at the same time; that is the correct outcome. If you ever find yourself importing
/// <c>NtfsCollectionScope</c> or <c>ServicingArtifactFilter</c> here, stop: System32 and the
/// servicing store are where real attackers plant binaries BECAUSE they blend into noise.
///
/// Stage 2 asks one question only — "did the extension tell the truth?" — never "do these bytes
/// look trustworthy". Malware that actually runs must have a well-formed header or the OS will not
/// load it; a malicious DLL has the same MZ header as a legitimate one, so a well-formedness test
/// would only flag corrupt files, the least likely to be a working threat.
/// </summary>
internal static class InertFormatFilter
{
    // Stage 1 — the ONLY extensions eligible for the skip bucket: flat, non-container formats that
    // cannot structurally carry executable code. A null value means "no magic exists for this
    // format" (plain text), so confirmation falls back to the text-shape check below.
    //
    // Deliberately absent, and never to be added (plan §2): .exe .dll .sys .ocx .scr .ps1 .vbs .js
    // .bat .cmd (loadable code); .zip .7z .rar .tar .gz .iso .vhd .vhdx (containers — a genuine
    // archive header says nothing about the .exe inside); .docx .xlsx .pptx .docm (ZIP containers,
    // macro delivery); .pdf (embedded JavaScript); .lnk (executes an arbitrary target); and .tmp
    // above all — the extension asserts NOTHING, and installers/browsers routinely stage a real
    // .exe as something.tmp. .tmp is the canonical case for Stage 2, never a skip.
    private static readonly IReadOnlyDictionary<string, byte[][]?> InertExtensions =
        new Dictionary<string, byte[][]?>(StringComparer.OrdinalIgnoreCase)
        {
            [".txt"] = null,
            [".log"] = null,
            [".ini"] = null,
            [".csv"] = null,
            [".xml"] = null,
            [".mum"] = null,
            [".cat"] = new[] { new byte[] { 0x30, 0x82 }, new byte[] { 0x30, 0x80 } }, // PKCS#7 DER
            [".png"] = new[] { new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A } },
            [".jpg"] = new[] { new byte[] { 0xFF, 0xD8, 0xFF } },
            [".jpeg"] = new[] { new byte[] { 0xFF, 0xD8, 0xFF } },
            [".gif"] = new[] { "GIF87a"u8.ToArray(), "GIF89a"u8.ToArray() },
            [".bmp"] = new[] { "BM"u8.ToArray() },
            [".tif"] = new[] { new byte[] { 0x49, 0x49, 0x2A, 0x00 }, new byte[] { 0x4D, 0x4D, 0x00, 0x2A } },
            [".tiff"] = new[] { new byte[] { 0x49, 0x49, 0x2A, 0x00 }, new byte[] { 0x4D, 0x4D, 0x00, 0x2A } },
        };

    // Headers that mean "this is loadable code or a container", whatever the name claims. A hit
    // here on a Stage-1 extension IS the extension-spoofing finding (plan §6 — X-Ways calls it
    // file-type verification). Kept small on purpose: every entry must be a format that carries
    // or launches code, so a match is always worth an investigator's attention. Paired with a
    // plain-language name so <see cref="DetectContentType"/> can stamp a decoded `content_type`
    // fact (CLAUDE.md §4B) instead of a raw magic-byte dump.
    private static readonly (byte[] Magic, string Name)[] ExecutableOrContainerSignatures =
    {
        ("MZ"u8.ToArray(), "PE/DOS executable"),
        (new byte[] { 0x7F, 0x45, 0x4C, 0x46 }, "ELF executable"),
        (new byte[] { 0xFE, 0xED, 0xFA, 0xCE }, "Mach-O executable"),
        (new byte[] { 0xFE, 0xED, 0xFA, 0xCF }, "Mach-O executable"),
        (new byte[] { 0xCE, 0xFA, 0xED, 0xFE }, "Mach-O executable"),
        (new byte[] { 0xCF, 0xFA, 0xED, 0xFE }, "Mach-O executable"),
        (new byte[] { 0xCA, 0xFE, 0xBA, 0xBE }, "Mach-O universal binary / Java class"),
        (new byte[] { 0x50, 0x4B, 0x03, 0x04 }, "ZIP container"),
        ("%PDF"u8.ToArray(), "PDF document"),
        (new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }, "OLE/CFB container (legacy Office/MSI)"),
        (new byte[] { 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C }, "7-Zip archive"),
        ("Rar!"u8.ToArray(), "RAR archive"),
        (new byte[] { 0x1F, 0x8B }, "gzip archive"),
        ("BZh"u8.ToArray(), "bzip2 archive"),
        (new byte[] { 0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00 }, "xz archive"),
        (new byte[] { 0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00 }, "Windows shortcut (LNK)"),
    };

    private static readonly byte[][] ExecutableOrContainerMagic =
        ExecutableOrContainerSignatures.Select(s => s.Magic).ToArray();

    /// <summary>Human-readable value for the fact's Risk Indicator column when the extension lied.</summary>
    public const string MismatchRiskIndicator = "Extension/Content Mismatch — header is an executable or container";

    /// <summary>
    /// Classifies one file by NAME then, only for a Stage-1 candidate, by a bounded 32-byte header
    /// read. An unreadable header returns <see cref="FormatVerdict.Hash"/>, never Inert — a file we
    /// could not verify is never assumed harmless.
    /// </summary>
    public static FormatVerdict Classify(string path)
    {
        if (!InertExtensions.TryGetValue(Path.GetExtension(path), out var expected))
            return FormatVerdict.Hash;

        if (FileSignatures.TryReadHeader(path) is not { } header)
            return FormatVerdict.Hash;

        if (Matches(header, ExecutableOrContainerMagic))
            return FormatVerdict.ExtensionMismatch;

        if (expected is null)
            return LooksLikeText(header) ? FormatVerdict.Inert : FormatVerdict.Hash;

        return Matches(header, expected) ? FormatVerdict.Inert : FormatVerdict.Hash;
    }

    /// <summary>
    /// Plain-language decode of the header when it matches a known executable/container format,
    /// or null otherwise — a DECODED FACT (CLAUDE.md §4B), never a score. Independent of
    /// <see cref="Classify"/>'s extension gate: an extensionless Mach-O/ELF (the norm on
    /// macOS/Linux) never reaches Classify's header read at all, since Classify only opens a file
    /// whose extension is a Stage-1 candidate. This does its own bounded 32-byte read so callers
    /// can stamp every hashed file's real content type, not just the ones Stage-1/2 already
    /// inspected. A second small read on a file already destined for a full-content hash is
    /// negligible.
    /// </summary>
    public static string? DetectContentType(string path)
    {
        if (FileSignatures.TryReadHeader(path) is not { } header)
            return null;

        foreach (var (magic, name) in ExecutableOrContainerSignatures)
        {
            if (header.Length >= magic.Length && header.AsSpan(0, magic.Length).SequenceEqual(magic))
                return name;
        }
        return null;
    }

    private static bool Matches(byte[] header, byte[][] candidates)
    {
        foreach (var magic in candidates)
        {
            if (header.Length >= magic.Length && header.AsSpan(0, magic.Length).SequenceEqual(magic))
                return true;
        }
        return false;
    }

    // Text formats have no magic, so "did the extension tell the truth" becomes "is this text at
    // all". Control bytes outside the whitespace set mean it is not, and the file goes on to be
    // hashed — a packed payload named .log must never land in the skip bucket. UTF-16 is checked by
    // BOM first, since its NUL padding would otherwise read as binary.
    private static bool LooksLikeText(byte[] header)
    {
        if (header.Length >= 2 && ((header[0] == 0xFF && header[1] == 0xFE) || (header[0] == 0xFE && header[1] == 0xFF)))
            return true;

        foreach (var b in header)
        {
            if (b < 0x09 || (b > 0x0D && b < 0x20))
                return false;
        }
        return true;
    }
}
