using ForenSight.Modules.Common;
using ForenSight.Modules.MacOS;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// M2-1. <see cref="SystemPathExclusions.IsOwnReportOutput"/> had been written, and
/// <see cref="FsEventsCollector"/> even named it in a comment, but never called it — the sixth
/// "built and never ran" defect this noise programme has found. Measured on the whole-disk macOS
/// sweep of 2026-09-22 it was worth <b>5,312 rows, 34.6% of the entire FSEvents artifact</b>: the
/// tool reading its own previous report output back as evidence about the target.
///
/// The reason it could not simply be called is the point of these tests. An FSEvents path is stored
/// VOLUME-RELATIVE — <c>Users/x/…</c>, no leading slash, a property of the on-disk format — while the
/// shared helper takes an ABSOLUTE path and asks the filesystem. Handed the raw path it resolves
/// against the process working directory and silently never fires, which is indistinguishable from
/// "there is no output folder here".
///
/// FALSE-POSITIVE CHECK, measured on the real host rather than assumed: every directory on this Mac
/// holding BOTH marker files — 37 of them — is a ForenSight output folder. Zero false positives.
/// </summary>
public sealed class FsEventsOwnOutputTests : IDisposable
{
    private readonly string _volume = Path.Combine(Path.GetTempPath(), "fsev-own-" + Guid.NewGuid().ToString("N"));

    private string MakeDir(string relative, bool facts, bool report)
    {
        var dir = Path.Combine(_volume, relative);
        Directory.CreateDirectory(dir);
        if (facts) File.WriteAllText(Path.Combine(dir, "facts.json"), "[]");
        if (report) File.WriteAllText(Path.Combine(dir, "report.html"), "<html></html>");
        return dir;
    }

    [Fact]
    public void A_row_inside_a_previous_runs_output_folder_is_excluded()
    {
        MakeDir("Users/x/Desktop/out", facts: true, report: true);
        Assert.True(FsEventsCollector.IsOwnReportOutputRow(_volume, "Users/x/Desktop/out/facts.json"));
    }

    // THE BUG ITSELF, pinned. The same row handed over as the raw volume-relative path — which is
    // what a naive reuse of the shared helper would do — does NOT fire. If this ever starts
    // returning true, the composition has been removed and the exclusion is resolving against the
    // working directory instead of the volume.
    [Fact]
    public void The_raw_volume_relative_path_alone_does_not_resolve()
    {
        MakeDir("Users/x/Desktop/out", facts: true, report: true);
        Assert.False(SystemPathExclusions.IsOwnReportOutput("Users/x/Desktop/out/facts.json"));
    }

    // BOTH markers are required. A user's own folder that happens to hold one of them is evidence
    // and must survive — this is the half that keeps the rule from eating a suspect's work.
    [Theory]
    [InlineData(true, false)]   // a data file called facts.json
    [InlineData(false, true)]   // a web page called report.html
    [InlineData(false, false)]
    public void A_folder_with_only_one_marker_is_kept(bool facts, bool report)
    {
        MakeDir("Users/x/Documents/work", facts, report);
        Assert.False(FsEventsCollector.IsOwnReportOutputRow(_volume, "Users/x/Documents/work/notes.txt"));
    }

    // An ordinary user directory beside the output folder is untouched — the walk is up the ancestor
    // chain from the row, not a prefix match on a sibling.
    [Fact]
    public void A_sibling_user_directory_is_not_swept_up()
    {
        MakeDir("Users/x/Desktop/out", facts: true, report: true);
        MakeDir("Users/x/Desktop/thesis", facts: false, report: false);
        Assert.False(FsEventsCollector.IsOwnReportOutputRow(_volume, "Users/x/Desktop/thesis/chapter1.docx"));
    }

    // Carved output and other children sit a level or two below the folder carrying the markers.
    [Fact]
    public void A_file_nested_below_the_output_folder_is_still_excluded()
    {
        MakeDir("Users/x/Desktop/out/carved", facts: false, report: false);
        MakeDir("Users/x/Desktop/out", facts: true, report: true);
        Assert.True(FsEventsCollector.IsOwnReportOutputRow(_volume, "Users/x/Desktop/out/carved/1a0000_JPEG_image.jpg"));
    }

    // Degrade to KEEP, never throw — the codebase's rule for an unusable input.
    [Theory]
    [InlineData("")]
    [InlineData("\0bad")]
    public void An_unusable_path_is_kept_rather_than_dropped(string path)
    {
        Assert.False(FsEventsCollector.IsOwnReportOutputRow(_volume, path));
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_volume)) Directory.Delete(_volume, recursive: true); }
        catch (IOException) { /* best effort */ }
    }
}
