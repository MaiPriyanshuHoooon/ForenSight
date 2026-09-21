using System.Text.RegularExpressions;

namespace ForenSight.Modules.Common;

/// <summary>
/// The Windows extension/name noise rules for the three whole-volume NTFS record walks ($MFT
/// timeline, $MFT deleted-record walk, $UsnJrnl) — docs/PLAN-SYSTEM-NOISE-FILTERING.md §3, step 1
/// of its build order. A sibling of <see cref="ServicingArtifactFilter"/>, applied at the same three
/// call sites and disclosed through the same tally.
///
/// THE OPERATOR DECISION IT IMPLEMENTS (2026-09-04): exclude framework/library/asset files from these
/// modules EVEN WHEN they belong to user-installed software. The application's presence is already
/// reported by <c>Installed Applications</c> — the module whose job that is. A deleted-files view
/// should show documents and user artifacts, not the 111 framework DLLs an app shipped with. It is
/// the same judgement the Linux pass reached about distro-shipped library packages: report the
/// application, not its payload.
///
/// WHY THIS IS NOT THE PATH DENYLIST GATEWAY #19 §1 REJECTED. <see cref="IsFrameworkArtifact"/> is a
/// statement about WHAT a file is — a compiled library, a debug database, a resource index — decided
/// from its own name with no reference to where it sits. <see cref="IsApplicationAsset"/> does read
/// the path, but not as a denylist: an asset extension is noise or evidence depending on which side
/// of the user/application boundary it fell on, and the rule is written so a user's own .png under
/// Desktop/Documents/Downloads/Pictures survives unconditionally. A record whose path did NOT resolve
/// is always KEPT (§2 of the plan: filter by what a record IS, never by whether its path resolved —
/// the 52% unlocated records are the rm -rf signature and the most interesting rows in the set).
///
/// MEASURED, real Windows 11 host, full-forensic-sweep-20260903T001118Z:
///   - NTFS $MFT (Deleted), 798 rows: .dll 111, .tmp 84, .png 77, .metadata 73, .xml 69, .pckgdep 15.
///   - File Activity Timeline, 17,320 rows: .json 923, .js 916, .png 888, .dll 864, .svg 694,
///     .xml 519, .pak 269, .tmp 212, .log1/.log2 181 each.
///
/// SEPARATE FROM THE MALWARE PIPELINE. A .dll hidden here as boring is still hashed and YARA-scanned
/// in full by docs/PLAN-MALWARE-DETECTION-PIPELINE.md, which keeps its own exclusion list and never
/// consults this one.
///
/// docs/ANALYSIS-WINDOWS-NOISE.md (2026-09-13) added three more, measured on a real Windows 11
/// sweep AFTER everything above already ran: <see cref="IsSidecarFile"/> (W-SIDECAR, shared with
/// $UsnJrnl), <see cref="IsVsCodeExtensionPath"/> (W-VSCODE) and <see cref="IsUnderVendorPayloadRoot"/>
/// (W-VENDORROOT). Unlike the rules above, their drop counts are disclosed by their CALLERS every run
/// — even when zero (CLAUDE.md §2a) — rather than folded into this file's own gated tally line.
/// </summary>
public static class MetadataNoiseRules
{
    /// <summary>Compiled code, debug and build-output extensions, plus the OS's own scratch/rollback
    /// bookkeeping. None is ever a document a person authored: .dll/.winmd compiled libraries, .pdb
    /// debug databases, .pckgdep/.metadata/.pri package dependency and resource indexes,
    /// .regtrans-ms/.log1/.log2 registry transaction logs, .pak content bundles.</summary>
    private static readonly HashSet<string> FrameworkExtensions =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ".dll", ".winmd", ".pdb", ".pckgdep", ".metadata", ".pri", ".pak", ".regtrans-ms", ".log1", ".log2",
            // Measured on the 2026-09-05 host, all shipped payload of an installed package, never authored
            // by a person: .resw string-resource tables, .cdxml/.psd1/.ps1xml PowerShell cmdlet-definition,
            // module-manifest and format files, .ctb/.utb IME conversion tables, .xrm-ms licence blobs.
            // NOTE .ps1 is deliberately NOT here — a script is exactly what an investigator wants.
            ".resw", ".cdxml", ".psd1", ".ps1xml", ".ctb", ".utb", ".xrm-ms",
            // Second measured pass, 2026-09-05: what still reached the File Activity Timeline inside the
            // Edge/Defender/Update trees after everything above. .etl event traces, .msix/.msixbundle
            // package installers, .xbf compiled XAML and .xaml markup, .wprp trace profiles, .man/.mfl
            // manifests and MOF localisation, .vdm AV signature deltas, .hyb IME dictionaries, .odl
            // OneDrive diagnostic logs, .pma/.lkg Edge state.
            // DELIBERATELY NOT HERE, and they must stay out: .ps1, .psm1, .mof. All three are things an
            // attacker WRITES — a script, a module, and a MOF that mofcomp.exe compiles into WMI
            // persistence. Filing an attacker's own code as "framework payload" is the one mistake this
            // filter must never make.
            ".etl", ".msix", ".msixbundle", ".xbf", ".xaml", ".wprp", ".man", ".mfl", ".vdm", ".hyb",
            ".odl", ".pma", ".lkg",
            // Third measured pass: .mun MUI resource splits (imageres.dll.mun), .uti/.dis IME and
            // Braille translation tables — the same family as .ctb/.utb already above.
            ".mun", ".uti", ".dis",
        };

    /// <summary>Machine-generated .tmp name shapes ONLY — a bare .tmp is never suppressed, because a
    /// user's mid-save document is legitimately named .tmp. APPX* is MSIX staging, ~&lt;16 hex&gt; is
    /// the Office/shell atomic-replace shape, $dpx$* is the delta-patch extractor.</summary>
    /// A bare or braced GUID standing as the whole name stem: <c>6ea298ad-6a2d-4436-a5b6-766ce679e59d.tmp</c>,
    /// <c>{5122EFB7-4233-4B85-8F77-53B358605F38}</c>. A GUID is generated, never chosen — no person
    /// names a document this. Measured on the 2026-09-05 host as the dominant surviving .tmp shape.
    private static readonly Regex GuidName = new(
        @"^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?(\.[a-z0-9]{1,8})?$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// An MSIX/AppX package full name always ends in the publisher-id hash — a 13-character base32
    /// string Windows derives from the publisher certificate (<c>8wekyb3d8bbwe</c> is Microsoft's,
    /// <c>cw5n1h2txyewy</c> the platform's). It appears in package folder and state-file names such as
    /// <c>...Photos_8wekyb3d8bbwe</c> and <c>...oobe_cw5n1h2txyewy</c>. Windows maintains it, so it is
    /// a native signal rather than a hand-built list — the §2b standard.
    private static readonly Regex MsixPackageIdentity = new(
        @"_[a-z0-9]{13}$", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex MachineGeneratedTemp = new(
        @"^(appx[^\\/]*|~[0-9a-f]{16}|\$dpx\$[^\\/]*)\.tmp$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>Extensions that are application payload under a vendor/app root and EVIDENCE under a
    /// user document folder. Never suppressed on name alone.
    ///
    /// Step 16 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §7.7 added the second row, measured on the
    /// 2026-09-05 host's Program Files (x86) bucket (.data 123, .sig 13, .sccd 4, .table 4, .pb 3,
    /// .ttf 2, .wav 4 — 153 of 330 rows) as vendor signature-database/config-blob/font/media shapes.
    /// TWO of the plan's nine proposed extensions are DELIBERATELY NOT here, both because this set is
    /// evaluated under a vendor root INCLUDING every user's own AppData (see <see cref="IsApplicationAsset"/>
    /// below): `.mof` is a MOF file mofcomp.exe compiles into WMI persistence — the exact attacker-
    /// writable shape `FrameworkExtensions`' own doc comment above already refuses to file as noise, and
    /// `MetadataNoiseRulesTests.User_content_is_never_suppressed_on_name` already asserts it stays
    /// visible; `.dat` is the canonical extension of a cryptocurrency wallet file
    /// (`AppData\Roaming\Bitcoin\wallet.dat`), and this codebase runs its own crypto-wallet detection
    /// elsewhere in the pipeline — hard-excluding every `.dat` under AppData at collection would make a
    /// wallet file permanently unrecoverable evidence, not noise.</summary>
    private static readonly HashSet<string> AssetExtensions =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ".js", ".css", ".svg", ".xml", ".json", ".png",
            ".data", ".sig", ".sccd", ".table", ".pb", ".ttf", ".wav",
        };

    /// <summary>Volume-relative top-level trees that hold installed-application payload rather than
    /// anything a person authored. \Windows is here for the subtrees the collection scope still walks
    /// (\Windows\Temp staging, \Windows\INF); the rest of \Windows is already out of scope.</summary>
    private static readonly string[] ApplicationRoots =
        { "Program Files", "Program Files (x86)", "ProgramData", "Windows" };

    /// <summary>W-VENDORROOT — Windows' own reserved vendor-payload roots, deliberately narrower than
    /// <see cref="ApplicationRoots"/> above (no \Windows: that root is asset-extension-gated only,
    /// since the walks still cover \Windows\Temp/\Windows\INF, which can hold user-relevant drops).
    /// Describes WHERE THE OS ITSELF PUTS VENDOR PAYLOAD, not a name denylist — a statement about the
    /// object's location by OS convention. docs/ANALYSIS-WINDOWS-NOISE.md §2, MEASURED real-host File
    /// Activity Timeline: 30,154 rows (the 6 apparent "Desktop" hits are a Visual Studio folder
    /// literally named Desktop; verified, not a false positive against user content).</summary>
    private static readonly string[] VendorPayloadRoots =
        { "Program Files", "Program Files (x86)", "ProgramData" };

    /// <summary>W-SIDECAR — SQLite's own naming convention for a write-staging file: <c>-wal</c>
    /// (write-ahead log), <c>-shm</c> (shared-memory index) and <c>-journal</c> (rollback journal) are
    /// never the document itself, only its in-flight write staging — CLAUDE.md §1a names this class
    /// verbatim ("atomic-write staging, lock files, WAL/SHM/journal sidecars — the write, not the
    /// document"). Path-free, name-only: describes what the OBJECT IS. Shared by both whole-volume
    /// walks. MEASURED: 579 rows (File Activity Timeline), 517 rows ($UsnJrnl). FP against user
    /// content: 0 — a person never authors a file ending in one of these three suffixes.</summary>
    public static bool IsSidecarFile(string? fileName) =>
        fileName is not null
        && (fileName.EndsWith("-wal", StringComparison.OrdinalIgnoreCase)
            || fileName.EndsWith("-shm", StringComparison.OrdinalIgnoreCase)
            || fileName.EndsWith("-journal", StringComparison.OrdinalIgnoreCase));

    /// <summary>W-VSCODE — the VS Code marketplace's own <c>&lt;publisher&gt;.&lt;id&gt;-&lt;semver&gt;</c>
    /// install-directory convention under <c>\.vscode\extensions\</c>, maintained by the installer, not
    /// hand-built here. VS Code installs extensions under the USER PROFILE, not AppData, so
    /// <see cref="IsApplicationAsset"/>'s AppData-gated root check above never reaches it — this rule
    /// exists specifically to close that gap. Requires a resolved path (an unlocated record cannot be
    /// proven to sit under this tree). MEASURED: 11,963 rows. FP: 0.</summary>
    public static bool IsVsCodeExtensionPath(string? path) =>
        path is not null && path.Contains(@"\.vscode\extensions\", StringComparison.OrdinalIgnoreCase);

    /// <summary>W-VENDORROOT — the path's FIRST component is one of <see cref="VendorPayloadRoots"/>.
    /// Requires a resolved path. MEASURED: 30,154 rows. FP: 0.</summary>
    public static bool IsUnderVendorPayloadRoot(string? path)
    {
        if (string.IsNullOrEmpty(path))
            return false;
        var sep = path.IndexOf('\\');
        var first = sep < 0 ? path : path[..sep];
        return VendorPayloadRoots.Contains(first, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>W-APPXPKG — the fixed file names Microsoft's Appx/MSIX package format reserves for a
    /// package's own structural members. Unlike every other rule in this file this one is a NAME and
    /// nothing else, which is why it is scoped to $UsnJrnl alone (see <c>UsnJrnlCollector</c>): it exists
    /// to reach that artifact's pathless rows, where no locational signal survives. Operator decision
    /// 2026-09-21, taken over a recorded objection — the ceiling is that a suspect controls file names,
    /// and is disclosed at the call site every run. MEASURED on the W12 real-host sweep: 472 pathless
    /// rows (AppxBlockMap.xml 138, AppxManifest.xml 122, Package.appx 108, AppxSignature.p7x 47,
    /// AppxMetadata 34, AppxBundleManifest.xml 23). FP evidence: all 6 rows carrying one of these names
    /// whose path DID resolve sat under Program Files (x86)\Microsoft\{Edge,Copilot}\Application.</summary>
    private static readonly HashSet<string> AppxPackageMembers =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "AppxBlockMap.xml", "AppxManifest.xml", "AppxSignature.p7x",
            "AppxBundleManifest.xml", "AppxMetadata", "Package.appx",
        };

    /// <summary>W-APPXPKG — see <see cref="AppxPackageMembers"/>. Name-only, by design and by decision.</summary>
    public static bool IsAppxPackageMember(string? fileName) =>
        fileName is not null && AppxPackageMembers.Contains(fileName);

    /// <summary>MSIX/AppX resource qualifiers — Windows' own MRT naming convention, appended by the
    /// packaging toolchain and emitted nowhere else: <c>Square150x150Logo.scale-200.png</c>,
    /// <c>AppList.targetsize-96_altform-lightunplated.png</c>,
    /// <c>LargeTile.scale-125_altform-colorful_theme-light.png</c>. Preferring the OS's own convention
    /// over a hand-built name list is the §2b standard (the same call the Linux pass made in using
    /// apt's auto-installed marker and the freedesktop desktop-entry rule).</summary>
    private static readonly Regex ResourceQualifier = new(
        @"[._](scale-\d+|targetsize-\d+|altform-[a-z]+|theme-[a-z]+|contrast-[a-z]+|layoutdir-[a-z]+)(?=[._])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>A BCP-47 language tag standing alone as a whole, extension-less name: <c>zh-TW</c>,
    /// <c>ar-SA</c>, <c>ml-IN</c>. That is a localisation resource folder — MUI/MRT satellite payload,
    /// one per shipped language. 1,204 of them on the measured host.</summary>
    private static readonly Regex LanguageTagName = new(
        @"^[a-z]{2,3}(-[a-z0-9]{2,8}){1,3}$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>Step 16 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §7.1: Windows Update ships the same
    /// per-language resource convention <see cref="LanguageTagName"/> matches ('zh-TW') in its BARE,
    /// non-regional form too — 'de', 'fr', 'ja'. Measured on the real host: 325 of 342 unlocated,
    /// extension-less $UsnJrnl names were exactly this shape, a closed set of 13 two-letter codes each
    /// appearing exactly 25 times.
    ///
    /// A CLOSED SET, DELIBERATELY, unlike every other rule in this file. Two broader shapes were tried
    /// and rejected against this same host before landing here:
    ///   1. A regex allowing a THREE-letter bare code matched 'SAM' and 'BBI' under
    ///      'Windows\System32\config' — the registry hive files §7.1 explicitly keeps visible
    ///      ("Registry hive writes are exactly the persistence surface... left visible on purpose") —
    ///      plus this tool's own 'forensight\bin' build tree.
    ///   2. Narrowing to exactly two letters still matched 'go' — a real ISO 639-1 code (Konkani) but
    ///      also an ordinary English word, and
    ///      `MetadataNoiseRulesTests.Human_chosen_names_survive_the_machine_name_rules` already
    ///      documents it as a name a person could choose. An unconstrained `[a-z]{2}` also matches
    ///      strings that are not even valid language codes at all ('js', for one) — broader than the
    ///      convention it claims to represent, not narrower.
    /// CLAUDE.md's own hard rule for this pass is "hard-exclude ONLY where no suspect could have
    /// planted anything... if unsure, classify instead" — and an unbounded two-letter class leaves
    /// real doubt. This set is exactly the 13 strings measured on the real host, each confirmed
    /// Windows Update's own per-language resource-folder convention (25 occurrences apiece, no
    /// resident content, no path). Narrower than a genuinely different target machine's language pack
    /// might justify, and disclosed as such rather than generalised past what was actually verified.</summary>
    private static readonly HashSet<string> BareLanguageCodes =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "cs", "da", "de", "es", "fr", "it", "ja", "ko", "nl", "pl", "pt", "ru", "tr",
        };

    /// <summary>An extension-less name that is nothing but hex and contains at least one DIGIT:
    /// <c>51574BC0</c>, <c>00010000000219494BF12371</c> — a cache-shard or handle identity. The digit
    /// requirement is what keeps a user file called 'deadbeef' or 'facade' out of it.</summary>
    private static readonly Regex HexIdentityName = new(
        @"^(?=[0-9a-f]*[0-9])[0-9a-f]{8,32}$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>A bundler's numbered chunk — <c>24.js</c>, <c>6.css</c>. A whole name that is only a
    /// number carries no human meaning; webpack and its peers emit thousands per application.</summary>
    private static readonly Regex NumberedChunk = new(
        @"^\d{1,5}\.(js|mjs|css)(\.map)?$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>Windows Update component-database cabinets AND their uncompressed sibling:
    /// <c>DesktopTargetCompDB_sk-SK.xml.cab</c>, <c>DesktopBaselessCompDB_FOD_el-GR.CompDB.xml.cab</c>,
    /// and — step 16 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §7.1 — plain
    /// <c>DesktopTargetCompDB_ar-sa.xml</c>: Windows Update ships the SAME component-database payload
    /// as bare .xml too. Measured: 360 of 375 unlocated .xml names in $UsnJrnl on the real host.
    /// Matched on the CompDB token rather than on the extension, because a .cab or .xml a person
    /// downloaded is evidence.</summary>
    private static readonly Regex ComponentDatabaseCab = new(
        @"CompDB[^\\/]*\.(cab|xml)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>True when the NAME is one the machine generated by convention rather than one a person
    /// chose — a package resource qualifier, a language-tag resource folder, a hex cache-shard identity,
    /// a numbered bundle chunk, or an update component-database cabinet. Path-free, which is the point:
    /// 92% of the deleted records on the measured host resolve to no path at all, so a path-keyed rule
    /// cannot reach them and a name-keyed one can.</summary>
    public static bool IsMachineGeneratedName(string? fileName)
    {
        if (string.IsNullOrEmpty(fileName))
            return false;

        return ResourceQualifier.IsMatch(fileName)
               || GuidName.IsMatch(fileName)
               || MsixPackageIdentity.IsMatch(fileName)
               || NumberedChunk.IsMatch(fileName)
               || ComponentDatabaseCab.IsMatch(fileName)
               || (!fileName.Contains('.') && (LanguageTagName.IsMatch(fileName) || BareLanguageCodes.Contains(fileName) || HexIdentityName.IsMatch(fileName)));
    }

    /// <summary>True for a deleted DIRECTORY record that holds nothing and whose name carries no human
    /// meaning — zero bytes and at most two characters. Measured on the 2026-09-05 host: 24,740 of the
    /// walk's 38,824 records were exactly this, 8,232 identical <c>f</c>/<c>r</c>/<c>n</c> triples
    /// created within the same second as siblings of consecutive parent records. A directory has no
    /// $DATA stream, so there is no content to recover from one; the only thing a deleted directory
    /// contributes is its NAME, and these have none worth reading. A folder a person named — 'tax_2024',
    /// 'photos' — is longer than two characters and is always kept.</summary>
    public static bool IsEmptyScratchDirectory(string? fileName, bool isDirectory, long? sizeBytes) =>
        isDirectory && sizeBytes is null or 0 && fileName is { Length: > 0 and <= 2 };

    /// <summary>True when the name alone identifies framework/build/OS-scratch payload. Path-free, so
    /// it applies to an unlocated deleted record exactly as it does to a resolved one.</summary>
    public static bool IsFrameworkArtifact(string? fileName)
    {
        if (string.IsNullOrEmpty(fileName))
            return false;

        var dot = fileName.LastIndexOf('.');
        if (dot >= 0 && FrameworkExtensions.Contains(fileName[dot..]))
            return true;

        return MachineGeneratedTemp.IsMatch(fileName);
    }

    /// <summary>True when the record is an application's own asset file — an asset extension sitting
    /// under an installed-application root. Requires a resolved, volume-relative path
    /// (<c>Users\alice\AppData\Local\Foo\icon.png</c>): a null/unresolved path returns FALSE and the
    /// record is kept, because an unlocated record cannot be proven to be an app's payload.</summary>
    public static bool IsApplicationAsset(string? fileName, string? path)
    {
        if (string.IsNullOrEmpty(fileName) || string.IsNullOrEmpty(path))
            return false;

        var dot = fileName.LastIndexOf('.');
        if (dot < 0 || !AssetExtensions.Contains(fileName[dot..]))
            return false;

        var segments = path.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
            return false;

        // Inside a user profile the boundary is AppData and nothing else: Desktop, Documents,
        // Downloads, Pictures and any folder the user made themselves all fall through and are kept,
        // whatever the extension. A .png on the Desktop is a picture someone saved.
        if (segments[0].Equals("Users", StringComparison.OrdinalIgnoreCase))
            return segments.Length > 2 && segments[2].Equals("AppData", StringComparison.OrdinalIgnoreCase);

        return ApplicationRoots.Contains(segments[0], StringComparer.OrdinalIgnoreCase);
    }
}
