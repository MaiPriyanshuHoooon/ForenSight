using System.Buffers.Binary;
using System.Text;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The user-deleted-only posture and the Recycle-Bin $I metadata reader (operator decision
/// 2026-09-05). The $I fixtures are built byte-for-byte to the on-disk layout rather than copied from
/// a real bin, so no case data is involved.
/// </summary>
public sealed class UserDeletionScopeTests
{
    [Theory]
    // What a person did — kept.
    [InlineData("statement.pdf", @"Users\Priyanshu\Desktop\statement.pdf", true)]
    [InlineData("$R7X2K9A.txt", @"$Recycle.Bin\S-1-5-21-1-2-3-1001\$R7X2K9A.txt", true)]
    [InlineData("notes.txt", @"Work\notes.txt", true)]          // a folder the user made at the volume root
    [InlineData("evidence.zip", "evidence.zip", true)]          // sitting directly at the volume root
    // The OS maintaining itself — dropped.
    [InlineData("msvcp140.dll", @"Windows\System32\msvcp140.dll", false)]
    [InlineData("setup.exe", @"Program Files\Vendor\setup.exe", false)]
    [InlineData("cache.dat", @"Program Files (x86)\Vendor\cache.dat", false)]
    [InlineData("state.db", @"ProgramData\Microsoft\state.db", false)]
    [InlineData("catalog.wim", @"System Volume Information\catalog.wim", false)]
    // Boundary: a folder whose name merely STARTS with a system tree name is not that tree.
    [InlineData("a.txt", @"Windows Backup\a.txt", true)]
    public void System_trees_are_dropped_and_user_locations_survive(string name, string path, bool kept) =>
        Assert.Equal(kept, UserDeletionScope.IsUserDeletion(name, path));

    [Theory]
    // The app-managed noise inside a profile that Gemini's review surfaced and the 2026-09-05 run
    // confirmed: UWP package state, WebView cache blobs, and chkdsk's boot log at the volume root.
    [InlineData("state.dat", @"Users\Priyanshu\AppData\Local\Packages\Microsoft.Copilot_8wekyb3d8bbwe\AC\state.dat", false)]
    [InlineData("blob", @"Users\Priyanshu\AppData\Local\Packages\Clipchamp\TempStatelob", false)]
    [InlineData("73e509458dfcdd5d_0", @"Users\Priyanshu\AppData\Local\Microsoft\Edge\Cache\73e509458dfcdd5d_0", false)]
    // The WebView2 runtime profile inside a package — 25 of the 38 records in the seeded run.
    [InlineData("index-dir", @"Users\Priyanshu\AppData\Local\Packages\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\LocalState\EBWebView\Default\Service Worker\CacheStorage\a\b\index-dir", false)]
    [InlineData("todelete_f68e4535061b67fe", @"Users\Priyanshu\AppData\Local\Packages\X\LocalState\EBWebView\Default\Code Cache\js\index-dir\todelete_f68e4535061b67fe", false)]
    // PowerShell's own start-up policy probe. It carries a .ps1 extension, so only the name stops it.
    [InlineData("__PSScriptPolicyTest_vp314qba.02j.ps1", @"Users\Priyanshu\AppData\Local\Temp\__PSScriptPolicyTest_vp314qba.02j.ps1", false)]
    // NOT a cache blob: 'z' is not a hex digit, so this is a name a person could have chosen.
    [InlineData("notesarchive_2", @"Users\Priyanshu\Documents\notesarchive_2", true)]
    [InlineData("bootex.log", "bootex.log", false)]
    // LocalState is EXEMPT — a packaged messenger keeps the user's own messages there.
    [InlineData("messages.db", @"Users\Priyanshu\AppData\Local\Packages\WhatsAppDesktop_cv1g1gvanyjgm\LocalState\messages.db", true)]
    // A person's own file whose name merely contains hex is not a cache blob.
    [InlineData("bootex.log.txt", @"Users\Priyanshu\Desktopootex.log.txt", true)]
    [InlineData("report_2024.pdf", @"Users\Priyanshu\Documents
eport_2024.pdf", true)]
    public void App_managed_noise_inside_a_profile_is_dropped(string name, string path, bool kept) =>
        Assert.Equal(kept, UserDeletionScope.IsUserDeletion(name, path));

    [Theory]
    // Unlocated: judged on the name alone, because there is nothing else.
    [InlineData("contract.docx", true)]
    [InlineData("photo.jpg", false)]      // now HIDE — an unlocated image is app art far more often than a photo
    [InlineData("backup.zip", true)]
    [InlineData("Invoke-Thing.ps1", false)]   // now HIDE, see An_unlocated_executable_is_hidden_never_dropped
    // An executable is no longer KEPT in the human view — it is HIDDEN, never dropped. See
    // An_unlocated_executable_is_hidden_never_dropped for the verdict that actually governs it.
    [InlineData("payload.exe", false)]
    [InlineData("USBSTOR.SYS", false)]
    [InlineData("imageres.dll.mun", false)]
    [InlineData("cmbatt.inf", false)]
    [InlineData("24.js", false)]          // .js stays off the list — measured as bundler chunks
    [InlineData("noextension", false)]
    public void An_unlocated_record_survives_only_on_a_user_document_name(string name, bool kept) =>
        Assert.Equal(kept, UserDeletionScope.IsUserDeletion(name, path: null));

    [Theory]
    // Every one of these is a real name from the 2026-09-06 real-host run.
    [InlineData("prnmngr.vbs")]              // System32\Printing_Admin_Scripts
    [InlineData("prnport.vbs")]
    [InlineData("pubprn.vbs")]
    [InlineData("It.Tests.ps1")]             // Pester -- 137 of 774 visible rows
    [InlineData("ContainExactly.Tests.ps1")]
    [InlineData("Pester.psm1")]
    [InlineData("express.psf.cix.xml")]      // Windows Update payload -- 91 rows
    [InlineData("DesktopBaselessCompDB_ar-SA.CompDB.xml")]
    [InlineData("StoreLogo.png")]            // AppX tile art
    [InlineData("DefaultIcon.png")]
    public void Stock_framework_payload_is_dropped_from_the_human_view(string name) =>
        Assert.Equal(UserDeletionScope.Verdict.Drop, UserDeletionScope.Classify(name, path: null));

    [Theory]
    // The near-misses. Each would be lost by a looser version of the rules above.
    [InlineData("MicrophonePage.png")]       // *Page.png was proposed and REJECTED as too broad
    [InlineData("FrontPage.png")]            // a screenshot a person saved
    [InlineData("Invoke-Mimikatz.ps1")]      // a script, not a .Tests.ps1
    public void The_near_misses_are_not_swept_up(string name) =>
        Assert.NotEqual(UserDeletionScope.Verdict.Drop, UserDeletionScope.Classify(name, path: null));

    [Fact]
    public void A_plain_xml_in_a_user_folder_is_not_taken_for_an_update_manifest()
    {
        // The CompDB/cix rule keys on those tokens, never on the .xml extension itself. (An UNLOCATED
        // .xml is dropped regardless, because .xml is not a user-document extension -- that is the
        // pre-existing unlocated rule, not this one.)
        Assert.Equal(UserDeletionScope.Verdict.Keep,
            UserDeletionScope.Classify("inventory.xml", @"Users\Priyanshu\Documents\inventory.xml"));
        Assert.Equal(UserDeletionScope.Verdict.Drop,
            UserDeletionScope.Classify("express.psf.cix.xml", @"Users\Priyanshu\Documents\express.psf.cix.xml"));
    }

    [Fact]
    public void A_vendor_text_file_survives_in_a_folder_the_user_keeps_their_work_in()
    {
        // Boilerplate an app shipped, dropped wherever the app put it...
        Assert.Equal(UserDeletionScope.Verdict.Drop,
            UserDeletionScope.Classify("ThirdPartyNotice.txt", @"Users\Priyanshu\AppData\Local\App\ThirdPartyNotice.txt"));
        // ...but kept in a folder the person keeps their own work in.
        Assert.Equal(UserDeletionScope.Verdict.Keep,
            UserDeletionScope.Classify("NOTICE.txt", @"Users\Priyanshu\Documents\NOTICE.txt"));
    }

    [Theory]
    // Operator judgement 2026-09-06: LICENSE.txt and credits.txt are names a PERSON genuinely uses,
    // so they survive everywhere -- a licence a suspect saved is evidence. Keeping a handful of rows
    // costs nothing next to losing a real deleted user file.
    [InlineData(@"Users\Priyanshu\AppData\Local\App\LICENSE.txt")]
    // NOTE: 'Program Files\Vendor\LICENSE.txt' is deliberately NOT here. It is dropped, but by the
    // system-tree rule rather than by any name rule -- nothing under Program Files is a user deletion.
    [InlineData(@"Work\LICENSE.txt")]
    [InlineData(@"Users\Priyanshu\Desktop\LICENSE.txt")]
    [InlineData(@"Users\Priyanshu\AppData\Local\App\credits.txt")]
    public void A_licence_or_credits_file_is_never_dropped(string path)
    {
        var name = path[(path.LastIndexOf('\\') + 1)..];
        Assert.NotEqual(UserDeletionScope.Verdict.Drop, UserDeletionScope.Classify(name, path));
    }

    [Theory]
    // Route, don't drop: an unallocated executable is HIDDEN, never discarded. It is either a stock
    // binary an update replaced or an intruder's payload, and the name cannot tell them apart.
    [InlineData("reg.exe", UserDeletionScope.Verdict.Hide)]
    [InlineData("USBSTOR.SYS", UserDeletionScope.Verdict.Hide)]
    [InlineData("msvcp140.dll", UserDeletionScope.Verdict.Hide)]
    [InlineData("evil.scr", UserDeletionScope.Verdict.Hide)]
    // A person's document with no resolved path is still reported.
    [InlineData("contract.docx", UserDeletionScope.Verdict.Keep)]
    // A script with no resolved path joins them: measured 2026-09-06, all 99 unlocated .ps1/.psm1 on
    // a stock machine were Pester assertions and shipped Windows modules. Hidden, never dropped.
    [InlineData("Invoke-Thing.ps1", UserDeletionScope.Verdict.Hide)]
    [InlineData("holiday.png", UserDeletionScope.Verdict.Hide)]
    // Neither: OS payload with no evidentiary name. The COLLECTOR still rescues it if bytes survive.
    [InlineData("imageres.dll.mun", UserDeletionScope.Verdict.Drop)]
    [InlineData("noextension", UserDeletionScope.Verdict.Drop)]
    public void An_unlocated_executable_is_hidden_never_dropped(string name, UserDeletionScope.Verdict expected) =>
        Assert.Equal(expected, UserDeletionScope.Classify(name, path: null));

    [Fact]
    public void A_located_system_tree_record_is_dropped_and_a_user_one_kept()
    {
        Assert.Equal(UserDeletionScope.Verdict.Drop,
            UserDeletionScope.Classify("msvcp140.dll", @"Windows\System32\msvcp140.dll"));
        Assert.Equal(UserDeletionScope.Verdict.Keep,
            UserDeletionScope.Classify("statement.pdf", @"Users\Priyanshu\Desktop\statement.pdf"));
    }

    [Theory]
    [InlineData(@"Users\Priyanshu\Desktop\a.txt", "Priyanshu")]
    [InlineData(@"$Recycle.Bin\S-1-5-21-1-2-3-1001\$R7X2K9A.txt", "S-1-5-21-1-2-3-1001")]
    [InlineData(@"Work\notes.txt", null)]
    [InlineData("root.txt", null)]
    public void The_account_comes_from_the_path_windows_lays_out(string path, string? expected) =>
        Assert.Equal(expected, UserDeletionScope.AccountFromPath(path));

    [Fact]
    public void A_version_2_recycle_stub_yields_the_original_path_size_and_deletion_time()
    {
        const string original = @"C:\Users\Priyanshu\Desktop\hello.txt";
        var deleted = new DateTime(2026, 9, 5, 10, 45, 0, DateTimeKind.Utc);
        var body = BuildV2(original, size: 4242, deleted);

        var meta = UserDeletionScope.ParseRecycleMetadata(body);

        Assert.NotNull(meta);
        Assert.Equal(original, meta!.OriginalPath);
        Assert.Equal(4242, meta.OriginalSize);
        Assert.Equal(deleted, meta.DeletedUtc);
    }

    [Fact]
    public void A_version_1_recycle_stub_reads_its_fixed_260_character_path()
    {
        const string original = @"C:\Users\Priyanshu\Documents\case.docx";
        var body = new byte[24 + 520];
        BinaryPrimitives.WriteInt64LittleEndian(body, 1);
        BinaryPrimitives.WriteInt64LittleEndian(body.AsSpan(8), 999);
        BinaryPrimitives.WriteInt64LittleEndian(body.AsSpan(16),
            new DateTime(2026, 9, 5, 8, 0, 0, DateTimeKind.Utc).ToFileTimeUtc());
        Encoding.Unicode.GetBytes(original).CopyTo(body.AsSpan(24));

        var meta = UserDeletionScope.ParseRecycleMetadata(body);
        Assert.Equal(original, meta!.OriginalPath);
        Assert.Equal(999, meta.OriginalSize);
    }

    [Theory]
    // Every one of these comes off a seized volume and is attacker-controllable: degrade, never throw.
    [InlineData(0)]     // empty
    [InlineData(10)]    // shorter than the header
    [InlineData(26)]    // v2 header truncated before the length field
    public void A_malformed_stub_returns_null_rather_than_throwing(int length) =>
        Assert.Null(UserDeletionScope.ParseRecycleMetadata(new byte[length]));

    [Fact]
    public void A_lying_length_field_cannot_read_past_the_buffer()
    {
        var body = BuildV2(@"C:\a.txt", 1, DateTime.UtcNow);
        BinaryPrimitives.WriteInt32LittleEndian(body.AsSpan(24), int.MaxValue); // claim a huge path
        Assert.Null(UserDeletionScope.ParseRecycleMetadata(body));
    }

    [Fact]
    public void An_unknown_version_is_not_guessed_at() =>
        Assert.Null(UserDeletionScope.ParseRecycleMetadata(BuildV2Version(@"C:\a.txt", version: 7)));

    [Theory]
    [InlineData("$I7X2K9A.txt", "7X2K9A.txt")]
    [InlineData("$R7X2K9A.txt", "7X2K9A.txt")]   // the pair shares a tag, which is how they are matched
    [InlineData("statement.pdf", null)]
    [InlineData("$Extend", null)]
    public void The_recycle_pair_tag_matches_the_stub_to_its_payload(string name, string? tag) =>
        Assert.Equal(tag, UserDeletionScope.RecycleTag(name));

    private static byte[] BuildV2(string path, long size, DateTime deletedUtc) =>
        BuildV2Core(path, size, deletedUtc, version: 2);

    private static byte[] BuildV2Version(string path, long version) =>
        BuildV2Core(path, 1, DateTime.UtcNow, version);

    private static byte[] BuildV2Core(string path, long size, DateTime deletedUtc, long version)
    {
        var chars = path.Length + 1; // the count includes the terminating NUL
        var body = new byte[28 + chars * 2];
        BinaryPrimitives.WriteInt64LittleEndian(body, version);
        BinaryPrimitives.WriteInt64LittleEndian(body.AsSpan(8), size);
        BinaryPrimitives.WriteInt64LittleEndian(body.AsSpan(16), deletedUtc.ToFileTimeUtc());
        BinaryPrimitives.WriteInt32LittleEndian(body.AsSpan(24), chars);
        Encoding.Unicode.GetBytes(path).CopyTo(body.AsSpan(28));
        return body;
    }
}
