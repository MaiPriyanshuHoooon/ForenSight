using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The Gateway #24 §7 collection scope applied by the three NTFS record walks. Every "collected" path is
/// one an investigation reads; every "outside" path is \Windows vendor payload, which records what
/// Microsoft shipped rather than what a person did. §7.2's condition — the roots are ENUMERATED, not
/// summarised — is asserted here too, because a scope that stops listing its roots is indistinguishable
/// from the hidden denylist Gateway #19 §1 rejected.
/// </summary>
public sealed class NtfsCollectionScopeTests : IDisposable
{
    private readonly List<string> _roots = new();

    private static CollectionContext Context(bool allFilesystemRecords = false) => new()
    {
        TargetPath = "C:\\",
        OutputDirectory = Path.GetTempPath(),
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        HostOs = HostOs.Windows,
        AllFilesystemRecordsOptIn = allFilesystemRecords,
    };

    /// <summary>A synthetic volume root laid out like a Windows one. For() probes for
    /// \Windows\System32 and lists the top-level directories — nothing drive-letter specific — so the
    /// OS-volume branch is exercisable on any host, which is the only way this runs on the macOS dev
    /// machine at all.</summary>
    private string NewVolume(params string[] topLevel)
    {
        var root = Path.Combine(Path.GetTempPath(), "forensight-scope-" + Guid.NewGuid().ToString("n"));
        Directory.CreateDirectory(Path.Combine(root, "Windows", "System32"));
        foreach (var d in topLevel)
            Directory.CreateDirectory(Path.Combine(root, d));
        _roots.Add(root);
        return root;
    }

    private NtfsCollectionScope OsVolume(bool allFilesystemRecords = false) =>
        NtfsCollectionScope.For(Context(allFilesystemRecords), NewVolume("Users", "ProgramData", "Work"));

    public void Dispose()
    {
        foreach (var root in _roots)
            try { Directory.Delete(root, recursive: true); } catch (IOException) { }
    }

    [Theory]
    [InlineData("Users\\Priyanshu\\Downloads\\statement.pdf")]
    [InlineData("Users")]
    [InlineData("evil.exe")]                                   // dropped straight at the volume root
    [InlineData("Work\\case-notes.docx")]                      // a top-level folder with no blessed name
    [InlineData("Whatever\\Was\\Here.zip")]                    // including one not present at walk time
    [InlineData("$Recycle.Bin\\S-1-5-21-1\\$RABC123.docx")]
    [InlineData("ProgramData\\Foo\\persist.dll")]
    [InlineData("Program Files\\App\\app.exe")]
    [InlineData("Windows\\Prefetch\\CMD.EXE-12345678.pf")]
    [InlineData("Windows\\System32\\config\\SYSTEM")]
    [InlineData("Windows\\System32\\Tasks\\EvilTask")]
    [InlineData("Windows\\System32\\drivers\\etc\\hosts")]
    [InlineData("Windows\\INF\\setupapi.dev.log")]
    // Step 8 narrowed the two service accounts' AppData, NOT the \ServiceProfiles NTUSER hives above
    // it — those are a real persistence surface.
    [InlineData("Windows\\ServiceProfiles\\LocalService\\NTUSER.DAT")]
    public void In_scope_paths_are_collected(string path) =>
        Assert.True(OsVolume().Contains(path), path);

    [Theory]
    [InlineData("Windows\\WinSxS\\amd64_something\\comctl32.dll")]
    [InlineData("Windows\\SoftwareDistribution\\Download\\abc\\payload.cab")]
    [InlineData("Windows\\System32\\DriverStore\\FileRepository\\x.sys")]
    [InlineData("Windows\\assembly\\GAC_MSIL\\x.dll")]
    [InlineData("Windows\\servicing\\Packages\\x.txt")]
    [InlineData("Windows")]                                    // the \Windows directory record itself
    // Step 8 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §6. The event-log and SRUM files themselves are
    // read properly by the modules that own them; a metadata row about the OS rewriting its own log
    // is the machine talking to itself. \ServiceProfiles keeps its NTUSER hives (below), but the two
    // service accounts' AppData is state no person can reach.
    [InlineData("Windows\\System32\\winevt\\Logs\\Security.evtx")]
    [InlineData("Windows\\System32\\sru\\SRUDB.dat")]
    [InlineData("Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\x.dat")]
    [InlineData("Windows\\ServiceProfiles\\NetworkService\\AppData\\Roaming\\y.dat")]
    [InlineData("ProgramData\\USOPrivate\\UpdateStore\\store.db")]
    // Step 18 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §7.7: two more top-level trees, ACL-restricted to
    // SYSTEM, that measured leaking into the File Activity Timeline.
    [InlineData("$WinREAgent\\Logs\\setup.log")]
    [InlineData("System Volume Information\\_restore{ABC}\\RP1\\change.log")]
    public void Vendor_payload_is_outside_the_scope(string path) =>
        Assert.False(OsVolume().Contains(path), path);

    [Fact]
    public void A_subtree_prefix_only_matches_at_a_path_boundary() =>
        Assert.False(OsVolume().Contains("Windows\\System32\\configuration\\x.txt"));

    [Fact]
    public void An_unlocated_record_is_kept_and_counted_apart()
    {
        var scope = OsVolume();
        Assert.True(scope.Contains(null));
        Assert.Equal(1, scope.Unlocated);
        Assert.Equal(0, scope.OutOfScope);
    }

    [Fact]
    public void A_data_volume_is_walked_in_full()
    {
        var root = Path.Combine(Path.GetTempPath(), "forensight-data-" + Guid.NewGuid().ToString("n"));
        Directory.CreateDirectory(root);
        _roots.Add(root);

        var scope = NtfsCollectionScope.For(Context(), root);
        Assert.True(scope.WholeVolume);
        Assert.True(scope.Contains("Some\\Arbitrary\\Data\\file.raw"));
        Assert.Equal(0, scope.OutOfScope);
    }

    [Fact]
    public void An_unknown_volume_is_walked_in_full_rather_than_guessed_narrow()
    {
        var scope = NtfsCollectionScope.For(Context(), volumeRoot: null);
        Assert.True(scope.WholeVolume);
        Assert.True(scope.Contains("Windows\\WinSxS\\x\\y.dll"));
    }

    [Fact]
    public void The_opt_out_disables_the_scope_entirely()
    {
        var scope = OsVolume(allFilesystemRecords: true);
        Assert.True(scope.WholeVolume);
        Assert.True(scope.Contains("Windows\\WinSxS\\x\\y.dll"));
    }

    /// <summary>§7.2, binding: "the scope must be enumerated in the report, as the actual list of roots
    /// walked, not merely described as 'high-value locations'."</summary>
    [Fact]
    public void The_disclosure_lists_every_root_verbatim()
    {
        var scope = OsVolume();
        Assert.False(scope.Contains("Windows\\WinSxS\\x\\y.dll"));
        var text = scope.Describe("NTFS $MFT (Deleted)", kept: 691);

        foreach (var subtree in NtfsCollectionScope.WindowsSubtrees)
            Assert.Contains("\\" + subtree, text);
        foreach (var top in new[] { "\\Users", "\\ProgramData", "\\Work" })
            Assert.Contains(top, text);
        Assert.Contains("files sitting directly at the volume root", text);
        Assert.Contains("--all-filesystem-records", text);
        Assert.Contains("1 record(s) resolved to a path inside one of those narrowed", text);
    }

    /// <summary>The Store package payload is the second narrowed tree — 63% of the File Activity
    /// Timeline on the measured Windows 11 host, and every row of it vendor-shipped app assets.
    /// Its PARENT stays in scope: narrowing \Program Files\WindowsApps must not take \Program Files
    /// with it, or a program a suspect installed would vanish.</summary>
    [Fact]
    public void The_store_package_payload_is_narrowed_but_its_parent_is_not()
    {
        var scope = OsVolume();
        Assert.False(scope.Contains("Program Files\\WindowsApps\\MSTeams_1.0_arm64__8wekyb3d8bbwe\\app.js"));
        Assert.False(scope.Contains("Program Files\\WindowsApps"));
        Assert.True(scope.Contains("Program Files\\Suspicious Tool\\tool.exe"));
        // Segment boundary: a sibling directory that merely starts with the same text is NOT narrowed.
        Assert.True(scope.Contains("Program Files\\WindowsAppsBackup\\evidence.exe"));
        Assert.Contains("Store package payload", scope.Describe("NTFS $UsnJrnl", kept: 1));
    }

    [Fact]
    public void A_whole_volume_scope_still_discloses_that_it_narrowed_nothing() =>
        Assert.Contains("THE ENTIRE VOLUME",
            NtfsCollectionScope.For(Context(), volumeRoot: null).Describe("NTFS $UsnJrnl", kept: 0));
}
