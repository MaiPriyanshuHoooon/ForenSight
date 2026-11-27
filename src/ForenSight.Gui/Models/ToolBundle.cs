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

    // Lazy: static fields initialise in declaration order, and Resolve needs MarkerTiers, declared below.
    private static readonly Lazy<(string Root, bool Found)> Resolved = new(() => Resolve(AppContext.BaseDirectory));

    /// <summary>The ForenSight folder. With no bundle around the binary (a dev build, a loose copy, an
    /// Applications install) it is the binary's directory — or, for a macOS app, the folder holding
    /// the .app, never a folder inside it.</summary>
    public static string Root => Resolved.Value.Root;

    /// <summary>True when a real bundle was found, so the interface can say where things will land
    /// rather than implying a layout that is not there.</summary>
    public static bool Found => Resolved.Value.Found;

    /// <summary>Takes the starting directory as an argument so it is testable without depending on
    /// wherever the test binary happens to sit.</summary>
    public static string ResolveRoot(string baseDirectory) => Resolve(baseDirectory).Root;

    internal static (string Root, bool Found) Resolve(string baseDirectory)
    {
        try
        {
            var start = OutsideAppBundle(new DirectoryInfo(baseDirectory));
            var ancestors = new List<DirectoryInfo>();
            for (var d = start; d is not null && ancestors.Count < MaxAncestorsSearched; d = d.Parent)
                ancestors.Add(d);

            // Most specific signal first, across EVERY ancestor. Measured on a real stick: an old build
            // had copied the licence into the OS folder's app, and a single-tier search took that
            // nearer, weaker match for the root — so reports and the licence pointed inside osx-arm64.
            foreach (var tier in MarkerTiers)
                foreach (var d in ancestors)
                    if (tier(d.FullName))
                        return (d.FullName, true);
            return (start.FullName, false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            // An unwalkable path is not a crash: fall through to the binary's own directory.
            return (baseDirectory, false);
        }
    }

    // Never search, or fall back to, a folder inside a .app. Writing any file there breaks the bundle's
    // signature (macOS then calls it "damaged"), and a licence an old build copied into Contents/MacOS
    // is exactly what made the bundle's innards look like the root.
    private static DirectoryInfo OutsideAppBundle(DirectoryInfo dir)
    {
        for (var d = dir; d is not null; d = d.Parent)
            if (d.Name.EndsWith(".app", StringComparison.OrdinalIgnoreCase) && d.Parent is not null)
                return d.Parent;
        return dir;
    }

    // Tier 1: sibling OS folders — the shipped layout itself. Tier 2: a file only ForenSight ships.
    // Tier 3: generic names ("cases", "sidecar") a home folder might also have, and a licence that may
    // be a stray copy — so they only decide when nothing more specific exists anywhere above.
    private static readonly Func<string, bool>[] MarkerTiers =
    {
        dir => ShippedRids.Any(rid => Directory.Exists(Path.Combine(dir, rid))),
        // The Installation Guide ships at the root; the old activation README still marks drives set up before it.
        dir => File.Exists(Path.Combine(dir, "ForenSight-Installation-Guide.pdf"))
               || File.Exists(Path.Combine(dir, "README-LICENSE-ACTIVATION.txt")),
        dir => Directory.Exists(Path.Combine(dir, "cases"))
               || Directory.Exists(Path.Combine(dir, "sidecar"))
               || File.Exists(Path.Combine(dir, "license.forensight")),
    };

    /// <summary>Where a finished report should land: cases/ when the bundle ships it, otherwise the
    /// bundle root itself. Never the machine under investigation.</summary>
    public static string DefaultOutputDirectory()
    {
        var cases = Path.Combine(Root, "cases");
        return Directory.Exists(cases) ? cases : Root;
    }
}
