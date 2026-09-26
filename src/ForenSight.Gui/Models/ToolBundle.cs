namespace ForenSight.Gui.Models;

/// <summary>
/// The folder the CUSTOMER sees — ForenSight/, which holds the per-RID folders plus
/// license.forensight, sidecar/ and cases/ — as distinct from the folder the BINARY sits in.
///
/// THE BUG THIS EXISTS FOR. AppContext.BaseDirectory is always a CHILD of the bundle root, and on
/// macOS it is four levels down: ForenSight/osx-arm64/ForenSight.app/Contents/MacOS. The Licensing
/// tab defaulted to "license.forensight beside the binary", so on a real stick it looked inside
/// osx-arm64/ and reported Unlicensed while the licence sat in the parent folder exactly where the
/// activation README tells the operator to put it. Importing then COPIED the licence down into the
/// child folder, which is why the wrong-looking path went on reporting Valid across restarts: the
/// licence really was there, in a second copy nobody asked for.
///
/// One licence, in the folder the operator was told to put it in, found from any of the four RID
/// layouts. Reports default here too, for the same reason: the exhibit belongs on the tool medium,
/// never on the machine under investigation.
/// </summary>
public static class ToolBundle
{
    // Walking up cannot be counted in levels: the CLI sits at <rid>/cli/, the Windows and Linux GUIs
    // at <rid>/, and the macOS GUI four deep inside the .app. So look for what the bundle CONTAINS.
    private const int MaxAncestorsSearched = 6;

    // Every RID folder a release ships. Keep in step with the release.yml matrix.
    private static readonly string[] ShippedRids =
        { "osx-arm64", "osx-x64", "win-x64", "win-arm64", "linux-x64", "linux-arm64" };

    /// <summary>The ForenSight folder, or the binary's own directory when there is no bundle around
    /// it (a dev build, a loose copy) — in which case behaviour is exactly what it was before.</summary>
    public static string Root { get; } = ResolveRoot(AppContext.BaseDirectory);

    /// <summary>True when a real bundle was found, so the interface can say where things will land
    /// rather than implying a layout that is not there.</summary>
    public static bool Found { get; } = !string.Equals(Root, AppContext.BaseDirectory, StringComparison.Ordinal);

    /// <summary>Takes the starting directory as an argument so it is testable without depending on
    /// wherever the test binary happens to sit.</summary>
    public static string ResolveRoot(string baseDirectory)
    {
        try
        {
            var dir = new DirectoryInfo(baseDirectory);
            for (var i = 0; i < MaxAncestorsSearched && dir is not null; i++, dir = dir.Parent)
                if (LooksLikeBundleRoot(dir.FullName))
                    return dir.FullName;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            // An unwalkable path is not a crash: fall through to the binary's own directory.
        }
        return baseDirectory;
    }

    // A per-RID sibling folder is the strongest signal and needs nothing to have been provisioned
    // yet; the rest cover a single-RID copy the operator made by hand. README-LICENSE-ACTIVATION.txt
    // rather than README.txt, because a bare README.txt on a stick root would match anything.
    private static bool LooksLikeBundleRoot(string dir) =>
        ShippedRids.Any(rid => Directory.Exists(Path.Combine(dir, rid)))
        || Directory.Exists(Path.Combine(dir, "cases"))
        || Directory.Exists(Path.Combine(dir, "sidecar"))
        || File.Exists(Path.Combine(dir, "README-LICENSE-ACTIVATION.txt"))
        || File.Exists(Path.Combine(dir, "license.forensight"));

    /// <summary>Where a finished report should land: cases/ when the bundle ships it, otherwise the
    /// bundle root itself. Never the machine under investigation.</summary>
    public static string DefaultOutputDirectory()
    {
        var cases = Path.Combine(Root, "cases");
        return Directory.Exists(cases) ? cases : Root;
    }
}
