using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Round 4 — the File Activity Timeline rules, measured on the real Windows 11 host's W11 exhibit.
///
/// Rounds 1–3 cut OS churn: component store, servicing, Appx. What survived was a DIFFERENT class —
/// third-party application machinery and build-system output sitting inside user directories, where
/// a path rule reads "user content" and CLAUDE.md §1a's actual test ("does this record an act a
/// PERSON performed?") reads machinery. Measured composition of the 25,741 surviving rows:
///
///   9,076 (35.3%)  Nuitka/compiler build output
///   4,564 (17.7%)  Zoom application state
///   2,873 (11.2%)  OEM vendor preload
///   2,785 (10.8%)  unpacked driver-installer payload  — NOT ruled on; see the class note below
///
/// The keep-side assertions are the ones that matter. Every rule here fires inside a user's own
/// profile, which is exactly where a careless glob destroys evidence.
/// </summary>
public sealed class TimelineRound4NoiseTests
{
    private static readonly string Sidecar = Path.Combine(Path.GetTempPath(), "forensight-r4-no-sidecar");

    private static Fact Row(string path) => new(
        "windows.artifacts.lab", "File Activity Timeline", FactClassification.SystemContextMetric,
        new Dictionary<string, string?> { ["path"] = path });

    private static bool IsStamped(string path) =>
        NoiseClassifier.Classify(new[] { Row(path) }, HostOs.Windows, null, Sidecar, new FootprintLog())[0]
            .Fields.ContainsKey(NoiseClassifier.NoiseClassField);

    [Theory]
    // Build intermediates — the single biggest bucket. Real paths from the measured host.
    [InlineData(@"Users\M\Downloads\forensic_tool_FINAL\gui_launcher.build\module.pandas.core.groupby.grouper.obj")]
    [InlineData(@"Users\M\Downloads\WindowsForensicsCommands\gui_launcher.build\module.numpy.lib._iotools.c")]
    [InlineData(@"Users\M\Downloads\forensic_tool_FINAL\__pycache__\license_manager.cpython-310.pyc")]
    [InlineData(@"Users\M\AppData\Local\Nuitka\Nuitka\Cache\downloads\gcc\x86_64\14.2.0\mingw64\bin\gcc.exe")]
    // Embedded WebView2 profile internals — a Microsoft platform convention, not a vendor name.
    [InlineData(@"Users\M\AppData\Roaming\Zoom\data\EBWebView\WV2Profile_zoomdocs\Session Storage\LOG")]
    // Zoom's hashed avatar cache.
    [InlineData(@"Users\M\AppData\Roaming\Zoom\data\ConfAvatar\conf_avatar_74a0ed632619068d3522a67bcc795e55_2")]
    // Manufacturer preload and servicing rollback.
    [InlineData(@"OEM\CareCenter\DebugLog\ACC_20260913.log")]
    [InlineData(@"Recovery\OEM\RestoreOEMCustomize\HiddenFolderList.txt")]
    [InlineData(@"Users\Public\NortonLifeLock\SymSilent\Module9181.txt")]
    [InlineData(@"Windows\Panther\Rollback\FolderMoveLog.TXT")]
    public void Round4_machinery_is_classified(string path) => Assert.True(IsStamped(path), path);

    [Theory]
    // ---- THE KEEP SIDE ----------------------------------------------------------------------
    // The Zoom CHAT STORE. CLAUDE.md §1 names chat stores as KEEP, and it sits one level above the
    // avatar cache in the same 'Zoom\data' folder. A blanket Zoom rule would have taken it.
    [InlineData(@"Users\M\AppData\Roaming\Zoom\data\zoomus.enc.db")]
    [InlineData(@"Users\M\AppData\Roaming\Zoom\data\zoomus.zmdb.kvs.enc.db")]
    // Zoom account identities, in the same folder again.
    [InlineData(@"Users\M\AppData\Roaming\Zoom\data\gobnk7l4r_ssnoz5dfaqyg@xmpp.zoom.us")]
    // The '.dist' tree is the distributable the suspect actually PRODUCED — deliberately not matched,
    // though it sits beside the '.build' tree that is.
    [InlineData(@"Users\M\Downloads\forensic_tool_FINAL\gui_launcher.dist\gui_launcher.exe")]
    // The source the build was made FROM.
    [InlineData(@"Users\M\Downloads\forensic_tool_FINAL\forensics_tool.py")]
    // Ordinary user content, including the phone backup on the Desktop.
    [InlineData(@"Users\M\Desktop\vivo phone\IMG_20260812_143045.jpg")]
    [InlineData(@"Users\M\Pictures\manisha New folder\scan001.png")]
    [InlineData(@"Users\M\Documents\ledger.xlsx")]
    // The unpacked driver-installer payload: measured at 2,785 rows and left ALONE. W-BULKCREATE
    // records the operator's explicit call that under a user content root each file's own MACB
    // timestamps ARE the evidence, so these are not aggregated away either.
    [InlineData(@"Users\M\Downloads\Y20A_C2_UW_PP-inst-H1\Msi\brpri19a.msi")]
    [InlineData(@"Users\M\Downloads\Audio_Realtek_6.0.9536.1_W11x64_A\setup.exe")]
    public void Round4_rules_never_touch_user_evidence(string path) => Assert.False(IsStamped(path), path);
}
