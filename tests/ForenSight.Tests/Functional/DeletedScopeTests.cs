using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using ForenSight.Tests.ForensicIntegrity;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>--deleted-scope: a reporting filter on a deleted file's ORIGINAL location, across every tier's field names.</summary>
public sealed class DeletedScopeTests
{
    private static Fact With(string field, string? value) =>
        new("crossplatform.deletedfiles", "t", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?> { [field] = value });

    [Theory]
    [InlineData("original_path", @"C:\Users\alice\Desktop\plan.docx", @"C:\Users\alice\Desktop", true)]
    [InlineData("original_path", @"C:\Users\alice\Documents\plan.docx", @"C:\Users\alice\Desktop", false)]
    [InlineData("full_path", "/home/alice/Downloads/x.zip", "/home/alice/Downloads", true)]
    [InlineData("path", "/System/Volumes/Data/Users/alice/Desktop/a.png", "/Users/alice/Desktop", true)]
    [InlineData("path", "/Users/alice/Desktopper/a.png", "/Users/alice/Desktop", false)]
    public void Matches_the_original_location_under_a_chosen_folder(string field, string path, string root, bool expected) =>
        Assert.Equal(expected, DeletedFileRecoveryModule.InDeletedScope(With(field, path), new[] { root }));

    [Fact]
    public void A_file_with_no_recorded_location_is_unknown_not_outside() =>
        Assert.Null(DeletedFileRecoveryModule.InDeletedScope(With("original_path", null), new[] { "/Users/alice/Desktop" }));

    [Fact]
    public async Task A_refused_Trash_is_reported_even_when_a_folder_filter_is_set()
    {
        if (OperatingSystem.IsWindows() || Environment.IsPrivilegedProcess) return; // needs Unix modes that bind the caller
        using var home = new TempDirectory();
        using var output = new TempDirectory();
        var trash = Path.Combine(home.Path, OperatingSystem.IsMacOS() ? ".Trash" : ".local/share/Trash/files");
        Directory.CreateDirectory(trash);
        File.SetUnixFileMode(trash, UnixFileMode.None);
        try
        {
            var facts = await new DeletedFileRecoveryModule().CollectAsync(new CollectionContext
            {
                TargetPath = home.Path,
                OutputDirectory = output.Path,
                Progress = new ProgressBroadcaster(),
                Footprint = new FootprintLog(),
                HostOs = OperatingSystem.IsMacOS() ? HostOs.MacOS : HostOs.Linux,
                HomeDirectoryOverride = home.Path,
                DeletedScopeRoots = new[] { "/Users/alice/Desktop" },
            }, CancellationToken.None);

            Assert.Contains(facts, f => f.SubArtifact == "Collection Blocked" && f.Fields["path"] == trash);
            Assert.Contains(facts, f => f.SubArtifact == "Recoverability Disclosure");
        }
        finally { File.SetUnixFileMode(trash, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute); }
    }
}
