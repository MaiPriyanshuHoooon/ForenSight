using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// Shares the non-parallel "CliIntegrity" collection because it creates a directory in the system
/// temp dir: the CLI-integrity fixtures assert that a scan leaves NO new top-level entry there, and
/// any test creating one concurrently fails them at random.
[Collection("CliIntegrity")]
public sealed class SidecarBaseTests
{
    /// <summary>An explicit --sidecar is never second-guessed, even when it holds nothing: the
    /// operator must be told their directory is empty, not silently handed a different one.</summary>
    [Fact]
    public void An_explicit_path_is_returned_unchanged()
    {
        var empty = Directory.CreateTempSubdirectory("forensight-sidecar-").FullName;
        try { Assert.Equal(empty, SidecarBase.Resolve(empty)); }
        finally { Directory.Delete(empty, recursive: true); }
    }

    /// <summary>The bug this exists for: a binary in bin/&lt;config&gt;/&lt;tfm&gt;/ with the
    /// reference data in a `sidecar/` tree further up. Resolving to the binary's own directory made
    /// every OCR run report "tesseract not provisioned", which reads exactly like an image with no
    /// text in it.</summary>
    [Fact]
    public void A_sidecar_tree_is_recognised_by_its_reference_folders()
    {
        var root = Directory.CreateTempSubdirectory("forensight-sidecar-").FullName;
        try
        {
            Assert.False(SidecarBase.HasAnyDataset(root));
            Directory.CreateDirectory(Path.Combine(root, "ocr", "tessdata"));
            Assert.True(SidecarBase.HasAnyDataset(root));
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    /// <summary>Real-host tripwire (CLAUDE.md): this repo HAS a sidecar tree, and the tests run out
    /// of a bin/ directory that does not, so resolution must actually find it. If it stops finding
    /// it, every sidecar-backed capability silently degrades to "not provisioned" again.</summary>
    [Fact]
    public void Resolution_finds_this_repo_sidecar_tree_when_one_exists()
    {
        var resolved = SidecarBase.Resolve();
        Assert.True(SidecarBase.HasAnyDataset(resolved) || !RepoSidecarExists(),
            $"resolved '{resolved}' holds no reference-data folders even though a sidecar tree exists above it");
    }

    private static bool RepoSidecarExists()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (SidecarBase.HasAnyDataset(Path.Combine(dir.FullName, "sidecar")))
                return true;
        return false;
    }
}
