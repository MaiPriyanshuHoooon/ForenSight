using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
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
}
