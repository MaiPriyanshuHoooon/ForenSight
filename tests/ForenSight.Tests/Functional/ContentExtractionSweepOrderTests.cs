using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The order Content Extraction walks its roots in, which is what decides WHICH files the
/// candidate cap cuts.
///
/// Measured on a real macOS `--target /` sweep: the 20,000-candidate budget was spent on
/// ~/Library/Application Support (3,345), a vendor's shared image resources (1,410) and
/// ~/Library/Logs (1,246) — plug-in artwork and application logs — and the operator's own Downloads
/// and Desktop pictures fell off the end. Nothing was excluded and nothing errored; the evidence
/// simply was not in the report.
/// </summary>
public sealed class ContentExtractionSweepOrderTests : IDisposable
{
    private readonly string _root = Directory.CreateDirectory(Path.Combine(TempDirectory.SandboxRoot, "forensight-sweep-order-" + Guid.NewGuid().ToString("N"))).FullName;

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private CollectionContext ContextFor(string home, string target) => new()
    {
        TargetPath = target,
        OutputDirectory = _root,
        HomeDirectoryOverride = home,
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
    };

    [Fact]
    public void User_document_roots_are_walked_before_the_rest_of_the_target()
    {
        var home = Path.Combine(_root, "volume", "Users", "suspect");
        var downloads = Path.Combine(home, "Downloads");
        Directory.CreateDirectory(downloads);
        Directory.CreateDirectory(Path.Combine(home, "Desktop"));
        var target = Path.Combine(_root, "volume");

        var roots = ContentExtractionModule.ResolveSweepRoots(ContextFor(home, target)).ToList();

        Assert.Contains(downloads, roots);
        Assert.Equal(target, roots[^1]);
        Assert.True(roots.IndexOf(downloads) < roots.IndexOf(target),
            "the user's Downloads must be enumerated before the whole-volume walk, or the candidate cap eats it");
    }

    /// <summary>Pictures leads, then the two folders a saved or received image lands in. The order
    /// is not cosmetic: DocumentRoots.LabelFor files a fact under the FIRST root that contains it, so
    /// a photo sitting in both Pictures and a synced Dropbox folder must read as Pictures.</summary>
    [Fact]
    public void The_picture_folders_are_searched_before_anything_else()
    {
        var home = Path.Combine(_root, "volume", "Users", "suspect");
        foreach (var name in new[] { "Pictures", "Downloads", "Desktop", "Documents", "Dropbox" })
            Directory.CreateDirectory(Path.Combine(home, name));
        var target = Path.Combine(_root, "volume");

        var roots = ContentExtractionModule.ResolveSweepRoots(ContextFor(home, target)).ToList();
        var order = roots.Select(Path.GetFileName).ToList();

        Assert.Equal(new[] { "Pictures", "Downloads", "Desktop", "Documents", "Dropbox" },
            order.Where(n => n is "Pictures" or "Downloads" or "Desktop" or "Documents" or "Dropbox").ToArray());
    }

    [Fact]
    public void A_root_outside_the_target_is_never_prepended()
    {
        // DocumentRoots asks the platform for Documents/Desktop/Pictures, which answers for the
        // CURRENT user whatever home it is handed — so the examiner's own folders must not be
        // dragged into a scan of a mounted evidence volume.
        var home = Path.Combine(_root, "volume", "Users", "suspect");
        Directory.CreateDirectory(Path.Combine(home, "Downloads"));
        var target = Path.Combine(_root, "volume");

        var roots = ContentExtractionModule.ResolveSweepRoots(ContextFor(home, target));

        Assert.All(roots, r => Assert.StartsWith(target, r, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void A_home_that_is_not_the_process_users_yields_only_roots_under_it()
    {
        var home = Path.Combine(_root, "other-user");
        Directory.CreateDirectory(Path.Combine(home, "Documents"));
        Directory.CreateDirectory(Path.Combine(home, "Desktop"));

        var roots = ForenSight.Modules.Common.DocumentRoots.Resolve(home);

        Assert.NotEmpty(roots);
        Assert.All(roots, r => Assert.StartsWith(home, r, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void A_target_that_holds_no_home_is_walked_exactly_as_given()
    {
        var target = Path.Combine(_root, "evidence");
        Directory.CreateDirectory(target);

        var roots = ContentExtractionModule.ResolveSweepRoots(ContextFor(Path.Combine(_root, "elsewhere"), target));

        Assert.Equal(new[] { target }, roots);
    }
}
