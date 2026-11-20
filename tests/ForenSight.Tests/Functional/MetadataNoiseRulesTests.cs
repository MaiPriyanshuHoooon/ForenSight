using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The Windows extension/name noise rules (docs/PLAN-SYSTEM-NOISE-FILTERING.md §3). Every suppressed
/// name here is one of the extensions measured on the real Windows 11 host; every kept name is either
/// the user evidence these walks exist to surface, or a case the plan explicitly calls out as a
/// must-not-drop.
/// </summary>
public sealed class MetadataNoiseRulesTests
{
    [Theory]
    [InlineData("msvcp140.dll")]           // 111 of 798 deleted records, 864 of the timeline
    [InlineData("Foo.winmd")]
    [InlineData("app.pdb")]
    [InlineData("Bar.pckgdep")]            // 15 deleted records
    [InlineData("x.metadata")]             // 73 deleted records
    [InlineData("resources.pri")]
    [InlineData("chrome_100_percent.pak")] // 269 timeline rows
    [InlineData("NTUSER.DAT{guid}.regtrans-ms")]
    [InlineData("settings.dat.LOG1")]      // 181 rows each for .log1/.log2
    [InlineData("settings.dat.LOG2")]
    // Machine-generated temp shapes only.
    [InlineData("APPX1A2B.tmp")]
    [InlineData("~0123456789abcdef.tmp")]
    [InlineData("$dpx$.tmp_abc.tmp")]
    public void Framework_and_machine_scratch_are_suppressed_on_name_alone(string name) =>
        Assert.True(MetadataNoiseRules.IsFrameworkArtifact(name), name);

    [Theory]
    [InlineData("statement.pdf")]
    [InlineData("wallet.dat")]             // .dat was 42 deleted records and is NOT on the list
    [InlineData("mimikatz.exe")]
    [InlineData("notes")]
    [InlineData("Document1.tmp")]          // a user's mid-save document — a bare .tmp is never noise
    [InlineData("recovery seed.tmp")]
    [InlineData("payload.dll.txt")]        // .dll mid-name, real extension is .txt
    // The three attacker-writable types that must never be filed as framework payload.
    [InlineData("Invoke-Mimikatz.ps1")]
    [InlineData("PowerView.psm1")]
    [InlineData("persistence.mof")]        // mofcomp.exe compiles this into WMI persistence
    public void User_content_is_never_suppressed_on_name(string name) =>
        Assert.False(MetadataNoiseRules.IsFrameworkArtifact(name), name);

    [Theory]
    [InlineData("icon.png", @"Program Files\Vendor\App\assets\icon.png")]
    [InlineData("chunk.js", @"Program Files (x86)\Vendor\resources\chunk.js")]
    [InlineData("theme.css", @"ProgramData\Vendor\theme.css")]
    [InlineData("manifest.json", @"Users\Priyanshu\AppData\Local\App\manifest.json")]
    [InlineData("glyph.svg", @"Users\Priyanshu\AppData\Roaming\App\glyph.svg")]
    [InlineData("config.xml", @"Windows\Temp\Installer\config.xml")]
    public void Application_assets_are_suppressed_under_an_application_root(string name, string path) =>
        Assert.True(MetadataNoiseRules.IsApplicationAsset(name, path), path);

    [Theory]
    // A user's own file, whatever the extension — the plan's hard requirement.
    [InlineData("evidence.png", @"Users\Priyanshu\Pictures\evidence.png")]
    [InlineData("screenshot.png", @"Users\Priyanshu\Desktop\screenshot.png")]
    [InlineData("export.json", @"Users\Priyanshu\Downloads\export.json")]
    [InlineData("accounts.xml", @"Users\Priyanshu\Documents\accounts.xml")]
    [InlineData("stealer.js", @"Users\Priyanshu\Desktop\stealer.js")]
    [InlineData("map.svg", @"Users\Priyanshu\my project\map.svg")]   // a folder the user made
    [InlineData("notes.json", @"Work\notes.json")]                   // evidence at the volume root
    // An executable is never an "asset", wherever it sits.
    [InlineData("evil.exe", @"Program Files\Vendor\evil.exe")]
    public void User_files_and_non_asset_types_survive(string name, string path) =>
        Assert.False(MetadataNoiseRules.IsApplicationAsset(name, path), path);

    [Theory]
    // Every one of these is a real name from the 2026-09-05 real-host deleted-record walk.
    [InlineData("Square150x150Logo.scale-200.png")]                     // MRT resource qualifier
    [InlineData("AppList.targetsize-96_altform-lightunplated.png")]
    [InlineData("LargeTile.scale-125_altform-colorful_theme-light.png")]
    [InlineData("zh-TW")]                                               // BCP-47 resource folder
    [InlineData("ml-IN")]
    [InlineData("ar-SA")]
    [InlineData("51574BC0")]                                            // hex cache-shard identity
    [InlineData("00010000000219494BF12371")]
    [InlineData("24.js")]                                               // numbered bundler chunk
    [InlineData("6.css")]
    [InlineData("DesktopTargetCompDB_sk-SK.xml.cab")]                   // Windows Update component DB
    [InlineData("DesktopBaselessCompDB_FOD_el-GR.CompDB.xml.cab")]
    public void Machine_generated_names_are_suppressed(string name) =>
        Assert.True(MetadataNoiseRules.IsMachineGeneratedName(name), name);

    [Theory]
    [InlineData("deadbeef")]            // hex-only but no digit — a word a person could choose
    [InlineData("facade")]
    [InlineData("notes")]
    [InlineData("go")]                  // too short to be a language tag, and has no hyphen
    [InlineData("statement.pdf")]
    [InlineData("update.cab")]          // a .cab a person downloaded — only CompDB cabs are noise
    [InlineData("invoice-2024.png")]    // hyphen, but not a resource qualifier
    [InlineData("2024.js")]             // 4 digits IS a numbered chunk shape — documented below
    public void Human_chosen_names_survive_the_machine_name_rules(string name)
    {
        // 2024.js is the one deliberate false positive: a name that is only a number carries no human
        // meaning whichever number it is, and thousands of them ship in every bundled application.
        var expected = name == "2024.js";
        Assert.Equal(expected, MetadataNoiseRules.IsMachineGeneratedName(name));
    }

    [Fact]
    public void The_dotted_cross_architecture_sxs_prefix_is_recognised()
    {
        // The hole this closes: the single-arch anchor missed 'arm64.x86_...', and those names reached
        // the deleted-record walk as recovered "evidence" on the 2026-09-05 host.
        Assert.True(ServicingArtifactFilter.IsServicingArtifact(
            "arm64.x86_microsoft-windows-onecore-ras-base-vpn_31bf3856ad364e35_10.0.26100.9168_none_5dd9fd8e12628837"));
        Assert.True(ServicingArtifactFilter.IsServicingArtifact(
            "arm64.x86_microsoft-windows-directui.resources_31bf3856ad364e35_10.0.26100.8972_is-is_3b983154e4c9bca5"));
        Assert.True(ServicingArtifactFilter.IsServicingArtifact(
            "amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.26100.1_none_abc"));
        Assert.False(ServicingArtifactFilter.IsServicingArtifact("holiday_photos_2024_from_dad_none_x"));
    }

    [Theory]
    // 8,232 identical f/r/n triples on the measured host — zero-byte directories, nothing to recover.
    [InlineData("f", true, 0L, true)]
    [InlineData("r", true, null, true)]
    [InlineData("n", true, 0L, true)]
    // A folder a person named survives, however empty it is.
    [InlineData("tax_2024", true, 0L, false)]
    [InlineData("photos", true, 0L, false)]
    // A short FILE is not a directory and is never touched by this rule — its content is recoverable.
    [InlineData("f", false, 0L, false)]
    [InlineData("a", false, 1024L, false)]
    // A directory with a real size is not the empty-scratch shape.
    [InlineData("f", true, 4096L, false)]
    public void Empty_machine_made_directories_are_suppressed(string name, bool isDir, long? size, bool expected) =>
        Assert.Equal(expected, MetadataNoiseRules.IsEmptyScratchDirectory(name, isDir, size));

    [Fact]
    public void An_unlocated_record_is_always_kept()
    {
        // §2 of the plan: 52% of the deleted records resolve to no path, and they are the rm -rf
        // signature. Filtering on path availability would drop exactly those.
        Assert.False(MetadataNoiseRules.IsApplicationAsset("icon.png", null));
        Assert.False(MetadataNoiseRules.IsApplicationAsset("icon.png", string.Empty));
    }

    [Fact]
    public void The_opt_out_keeps_both_families_and_the_disclosure_counts_them_apart()
    {
        var off = new ServicingArtifactFilter.Tally();
        Assert.False(off.ShouldSuppress("msvcp140.dll", filterServicing: false));
        Assert.False(off.ShouldSuppressAsset("icon.png", @"Program Files\App\icon.png", filterServicing: false));
        Assert.Null(off.Describe("NTFS $MFT (Deleted)", kept: 1));

        var on = new ServicingArtifactFilter.Tally();
        Assert.True(on.ShouldSuppress("msvcp140.dll", filterServicing: true));
        Assert.True(on.ShouldSuppressAsset("icon.png", @"Program Files\App\icon.png", filterServicing: true));
        Assert.Equal(1, on.Framework);
        Assert.Equal(1, on.AppAsset);
        Assert.Equal(2, on.Suppressed);

        var disclosure = on.Describe("File Activity Timeline", kept: 42);
        Assert.NotNull(disclosure);
        Assert.Contains("1 framework/build artefact", disclosure);
        Assert.Contains("1 installed-application asset file", disclosure);
        Assert.Contains("--keep-servicing-artifacts", disclosure);
    }

    // ---- Step 16 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §7.7 ----

    [Theory]
    // The 9 vendor signature-database/config-blob/font/media shapes measured on the real host's
    // Program Files (x86) bucket (330 rows), minus the two declined below.
    [InlineData("update.data", @"Program Files (x86)\Vendor\update.data")]
    [InlineData("scan.sig", @"Program Files (x86)\Vendor\scan.sig")]
    [InlineData("policy.sccd", @"Program Files (x86)\Vendor\policy.sccd")]
    [InlineData("lookup.table", @"Program Files (x86)\Vendor\lookup.table")]
    [InlineData("model.pb", @"Program Files (x86)\Vendor\model.pb")]
    [InlineData("glyph.ttf", @"Program Files (x86)\Vendor\fonts\glyph.ttf")]
    [InlineData("chime.wav", @"Program Files (x86)\Vendor\sounds\chime.wav")]
    public void Step16_vendor_asset_extensions_are_suppressed_under_an_application_root(string name, string path) =>
        Assert.True(MetadataNoiseRules.IsApplicationAsset(name, path), path);

    /// <summary>DECLINED from the plan's own proposed nine: <c>.mof</c> is a MOF file mofcomp.exe
    /// compiles into WMI persistence — this file's own framework-extension comment already refuses
    /// this exact extension as noise, and <c>.dat</c> is the canonical extension of a cryptocurrency
    /// wallet file (<c>AppData\Roaming\Bitcoin\wallet.dat</c>). Both would otherwise be reachable
    /// through <see cref="MetadataNoiseRules.IsApplicationAsset"/>'s AppData branch.</summary>
    [Theory]
    [InlineData("persistence.mof", @"ProgramData\Vendor\persistence.mof")]
    [InlineData("wallet.dat", @"Users\Priyanshu\AppData\Roaming\Bitcoin\wallet.dat")]
    public void Step16_declined_extensions_are_never_suppressed_as_assets(string name, string path) =>
        Assert.False(MetadataNoiseRules.IsApplicationAsset(name, path), path);

    [Theory]
    [InlineData("DesktopTargetCompDB_ar-sa.xml")]                     // 360 of 375 unlocated $UsnJrnl .xml names
    [InlineData("DesktopBaselessCompDB_FOD_el-GR.CompDB.xml")]
    public void Step16_component_database_xml_is_suppressed_alongside_the_cab_form(string name) =>
        Assert.True(MetadataNoiseRules.IsMachineGeneratedName(name), name);

    [Theory]
    [InlineData("accounts.xml")]      // a person's own .xml is not a component-database file
    [InlineData("config.xml.bak")]
    public void A_users_own_xml_survives_the_component_database_rule(string name) =>
        Assert.False(MetadataNoiseRules.IsMachineGeneratedName(name), name);

    [Theory]
    // The exact 13 Windows Update per-language resource-folder codes measured on the real host,
    // each appearing exactly 25 times as an unlocated, extension-less $UsnJrnl name.
    [InlineData("cs")]
    [InlineData("da")]
    [InlineData("de")]
    [InlineData("es")]
    [InlineData("fr")]
    [InlineData("it")]
    [InlineData("ja")]
    [InlineData("ko")]
    [InlineData("nl")]
    [InlineData("pl")]
    [InlineData("pt")]
    [InlineData("ru")]
    [InlineData("tr")]
    [InlineData("DE")]   // case-insensitive, same as the hyphenated form
    public void Step16_the_measured_bare_language_codes_are_suppressed(string name) =>
        Assert.True(MetadataNoiseRules.IsMachineGeneratedName(name), name);

    /// <summary>The regression this set exists to prevent. An earlier draft used
    /// <c>^[a-z]{2,3}$</c> and matched 'SAM' and 'BBI' — real files under
    /// <c>Windows\System32\config</c> this codebase elsewhere keeps visible on purpose (registry hive
    /// writes are "exactly the persistence surface"). A narrower <c>^[a-z]{2}$</c> still matched 'go',
    /// which <see cref="Human_chosen_names_survive_the_machine_name_rules"/> already documents as a
    /// name a person could choose, and matches strings ('js') that are not even a real language code.
    /// The closed set catches none of these.</summary>
    [Theory]
    [InlineData("SAM")]        // Security Account Manager hive
    [InlineData("BBI")]
    [InlineData("SECURITY")]
    [InlineData("SOFTWARE")]
    [InlineData("SYSTEM")]
    [InlineData("DEFAULT")]
    [InlineData("go")]         // a real ISO 639-1 code (Konkani) but also an ordinary word
    [InlineData("js")]         // two letters, not a language code at all
    [InlineData("bin")]
    public void Registry_hives_and_ordinary_short_words_are_never_treated_as_a_bare_language_code(string name) =>
        Assert.False(MetadataNoiseRules.IsMachineGeneratedName(name), name);

    // ---- docs/ANALYSIS-WINDOWS-NOISE.md §2: W-SIDECAR, W-VSCODE, W-VENDORROOT ----

    [Theory]
    [InlineData("History-wal")]
    [InlineData("History-shm")]
    [InlineData("NTUSER.DAT-journal")]
    [InlineData("cookies.sqlite-WAL")] // case-insensitive
    public void W_sidecar_suffixes_are_suppressed_on_name_alone(string name) =>
        Assert.True(MetadataNoiseRules.IsSidecarFile(name), name);

    [Theory]
    [InlineData("History")]          // the main SQLite file itself is evidence, not the sidecar
    [InlineData("wal.txt")]          // -wal is not a SUFFIX here
    [InlineData("journal_entry.docx")]
    [InlineData("notes.md")]
    public void Files_that_merely_contain_the_sidecar_word_are_never_suppressed(string name) =>
        Assert.False(MetadataNoiseRules.IsSidecarFile(name), name);

    [Theory]
    [InlineData(@"Users\suspect\.vscode\extensions\ms-python.python-2024.1.0\extension.js")]
    [InlineData(@"Users\suspect\.VSCode\Extensions\publisher.id-1.0.0\readme.md")] // case-insensitive
    public void W_vscode_extension_paths_are_suppressed(string path) =>
        Assert.True(MetadataNoiseRules.IsVsCodeExtensionPath(path), path);

    [Theory]
    [InlineData(@"Users\suspect\.vscode\settings.json")] // user's own editor settings, not an extension
    [InlineData(@"Users\suspect\Documents\extensions\notes.txt")] // "extensions" alone proves nothing
    public void Paths_outside_the_vscode_extensions_tree_survive(string path) =>
        Assert.False(MetadataNoiseRules.IsVsCodeExtensionPath(path));

    [Fact]
    public void An_unresolved_vscode_path_is_never_suppressed() =>
        Assert.False(MetadataNoiseRules.IsVsCodeExtensionPath(null));

    [Theory]
    [InlineData(@"Program Files\Vendor\App\app.exe")]
    [InlineData(@"Program Files (x86)\Vendor\App\app.dll")]
    [InlineData(@"ProgramData\Vendor\config.ini")]
    public void W_vendorroot_paths_are_suppressed(string path) =>
        Assert.True(MetadataNoiseRules.IsUnderVendorPayloadRoot(path), path);

    [Theory]
    [InlineData(@"Users\suspect\Desktop\Program Files\note.txt")] // vendor root name, wrong POSITION
    [InlineData(@"Windows\Temp\Installer\config.xml")]            // \Windows is deliberately NOT here
    [InlineData(@"Users\suspect\Documents\ledger.xlsx")]
    public void Vendor_root_name_elsewhere_in_the_path_is_never_suppressed(string path) =>
        Assert.False(MetadataNoiseRules.IsUnderVendorPayloadRoot(path));

    [Fact]
    public void An_unresolved_vendor_root_path_is_never_suppressed() =>
        Assert.False(MetadataNoiseRules.IsUnderVendorPayloadRoot(null));

    [Theory]
    [InlineData("AppxBlockMap.xml")]
    [InlineData("AppxManifest.xml")]
    [InlineData("AppxSignature.p7x")]
    [InlineData("AppxBundleManifest.xml")]
    [InlineData("AppxMetadata")]
    [InlineData("Package.appx")]
    [InlineData("appxmanifest.XML")] // the format reserves the name, not its casing
    public void W_appxpkg_reserved_package_members_are_suppressed(string name) =>
        Assert.True(MetadataNoiseRules.IsAppxPackageMember(name), name);

    // The vocabulary is deliberately the fixed Microsoft spec set and nothing wider: these names were
    // measured in the same pathless block and REJECTED, because they are what a suspect's own files
    // look like. A widening is a policy change, not a tweak — this test is where it has to argue.
    [Theory]
    [InlineData("setup.exe")]
    [InlineData("index.js")]
    [InlineData("manifest.json")]
    [InlineData("Manifest.xml")]        // generic; NOT the Appx-reserved AppxManifest.xml
    [InlineData("urlmap.ini")]
    [InlineData("msedge_7z.data")]
    [InlineData("MyAppxManifest.xml")]  // substring, not the reserved name
    [InlineData("AppxManifest.xml.bak")]
    [InlineData("holiday.appx")]        // a package a person downloaded is not Package.appx
    public void W_appxpkg_never_reaches_a_name_outside_the_reserved_set(string name) =>
        Assert.False(MetadataNoiseRules.IsAppxPackageMember(name), name);

    [Fact]
    public void An_absent_file_name_is_never_an_appx_package_member() =>
        Assert.False(MetadataNoiseRules.IsAppxPackageMember(null));
}
