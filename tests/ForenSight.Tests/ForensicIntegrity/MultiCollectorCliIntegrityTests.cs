using System.Text.Json;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Planning.md §19 forensic-integrity assertions plus wiring-correctness assertions for the new
/// multi-collector `--module` surface (comma-list and `all`), run out-of-process against a
/// synthetic target + synthetic HOME tree (<see cref="MultiCollectorCliIntegrityFixture"/>) —
/// never real case data. Skips cleanly (not fail) on Windows, where this fixture's HOME-env
/// injection seam doesn't apply.
/// </summary>
[Collection("CliIntegrity")]
// Needs a licence bound to THIS host's storage-controller serial (§15). A VM publishes none,
// so these are excluded on CI and run on real hardware before a tag. See release.yml "Test".
[Trait("RequiresBoundMedia", "true")]
public sealed class MultiCollectorCliIntegrityTests : IClassFixture<MultiCollectorCliIntegrityFixture>
{
    private readonly MultiCollectorCliIntegrityFixture _f;

    public MultiCollectorCliIntegrityTests(MultiCollectorCliIntegrityFixture fixture) => _f = fixture;

    // ---- `--module all` resolves to every registered crossplatform collector, in registry order ----

    [Fact]
    public void All_run_completes_successfully()
    {
        if (_f.Skipped) return;

        Assert.True(_f.ExitCodeAll == 0, $"`--module all` exited {_f.ExitCodeAll}.\nstdout:\n{_f.StdOutAll}\nstderr:\n{_f.StdErrAll}");
    }

    [Fact]
    public void All_run_resolves_every_crossplatform_collector_the_registry_exposes_in_registry_order()
    {
        if (_f.Skipped) return;

        // ModuleRegistration.RegisterDefaults registers exactly these four, all cross-platform,
        // in this order — `--module all` must credit every one of them as a ModuleRun (rendered
        // into the report by DisplayName), in that same order, not merely "some subset ran".
        // "FDE Detection" not "Encryption & FDE Detection" — the JSON data blob is embedded via
        // System.Text.Json's default (HTML-safe) encoder, which escapes '&' as \u0026, so a
        // literal '&' never appears in report.html; every other display name is ASCII-plain.
        var expectedOrder = new[] { "OS Artifacts", "Browser Data", "File Types", "Encryption" };

        // The payload is gzip+base64 in report.html, so the search runs over the decoded island.
        var island = ReportIsland.Json(_f.ReportHtmlAll);
        var indices = new List<int>();
        foreach (var name in expectedOrder)
        {
            var i = island.IndexOf(name, StringComparison.Ordinal);
            Assert.True(i >= 0, $"report.html is missing a ModuleRun entry for '{name}'.");
            indices.Add(i);
        }
        Assert.True(indices.SequenceEqual(indices.OrderBy(i => i)),
            $"ModuleRun entries in report.html are not in registry order: {string.Join(", ", expectedOrder)} at indices {string.Join(",", indices)}.");
    }

    // ---- forensic integrity: the multi-collector path introduces no new writes outside --output ----

    [Fact]
    public void All_run_writes_nothing_inside_the_synthetic_target_directory()
    {
        if (_f.Skipped) return;

        Assert.Equal(_f.TargetBefore.Keys.OrderBy(k => k), _f.TargetAfter.Keys.OrderBy(k => k));
        foreach (var path in _f.TargetBefore.Keys)
        {
            var before = _f.TargetBefore[path];
            var after = _f.TargetAfter[path];
            Assert.True(before.SizeBytes == after.SizeBytes, $"{path}: size changed (a write occurred).");
            Assert.True(before.MtimeEpoch == after.MtimeEpoch, $"{path}: mtime changed.");
            Assert.True(before.CtimeEpoch == after.CtimeEpoch, $"{path}: ctime changed.");
            Assert.True(before.AtimeEpoch == after.AtimeEpoch, $"{path}: atime changed — none of the four registered collectors read --target.");
        }
    }

    [Fact]
    public void All_run_emits_no_files_outside_the_declared_output_directory()
    {
        if (_f.Skipped) return;

        var newTempEntries = _f.OuterTempAfter.Except(_f.OuterTempBefore).ToList();
        Assert.True(newTempEntries.Count == 0, $"Unexpected new entries in {_f.CliTempDir}: {string.Join(", ", newTempEntries)}");

        var newWorkingDirEntries = _f.WorkingDirAfter.Except(_f.WorkingDirBefore).ToList();
        Assert.True(newWorkingDirEntries.Count == 0, $"Unexpected new entries in {_f.WorkingDir}: {string.Join(", ", newWorkingDirEntries)}");

        var outputEntries = Directory.GetFiles(_f.OutputDirAll).Select(Path.GetFileName).ToHashSet();
        Assert.Equal(new HashSet<string?> { "facts.json", "footprint.json", "report.html" }, outputEntries);
    }

    // ---- comma-list with one unknown id fails the SAME way a single unknown id always did --------

    [Fact]
    public void Unknown_id_runs_both_fail_fast_with_no_output_directory_created()
    {
        if (_f.Skipped) return;

        Assert.Equal(1, _f.ExitCodeUnknownSingle);
        Assert.Equal(1, _f.ExitCodeUnknownCommaList);

        // Both fail during argument resolution, before ScanRunner (and its Directory.CreateDirectory
        // on --output) is ever reached — proof neither path does a partial run first.
        Assert.False(Directory.Exists(_f.OutputDirUnknownSingle));
        Assert.False(Directory.Exists(_f.OutputDirUnknownCommaList));
    }

    [Fact]
    public void Comma_list_with_one_unknown_id_produces_the_identical_error_message_as_a_single_unknown_id()
    {
        if (_f.Skipped) return;

        Assert.Contains("Unknown module 'doesnotexist'", _f.StdErrUnknownSingle);
        Assert.Contains("Unknown module 'doesnotexist'", _f.StdErrUnknownCommaList);

        // Identical message: the comma-list branch reuses the exact same per-id resolution/error
        // path as the pre-existing single-id path, not a diverged copy that could drift.
        Assert.Equal(_f.StdErrUnknownSingle.Trim(), _f.StdErrUnknownCommaList.Trim());
    }

    // ---- M1: a duplicate id in the comma-list is deduped — the collector runs ONCE ---------------

    [Fact]
    public void Duplicate_module_id_is_deduped_and_does_not_double_facts()
    {
        if (_f.Skipped) return;

        // The seeded VirtualBox VMs/real.vmdk yields exactly ONE *catalog walk* fact. Running
        // 'crossplatform.filecategory,crossplatform.filecategory' must dedupe to a single run, so
        // that fact appears exactly once — a doubled (un-deduped) run would emit it twice.
        // Scoped to the walk's own sub-artifact deliberately: the post-walk intelligence stage
        // also emits a "Virtual Machine Disk Files" header fact for this same path, which is a DIFFERENT
        // fact about one file, not the duplication this test exists to catch.
        using var doc = FactsJsonl.Parse(_f.FactsJsonDupFileCategory);
        var seededVmdkFacts = doc.RootElement.EnumerateArray().Count(f =>
            f.GetProperty("ModuleId").GetString() == "crossplatform.filecategory" &&
            f.GetProperty("SubArtifact").GetString() == "Virtual Machine Disk Files" &&
            // After the sub-artifact merge the disk-header fact shares this category, so scope to
            // the walk's own rows: a header fact about the same file is not a duplicated run. The
            // walk's rows are labelled "installed item" where the intelligence stage mixed into
            // their sub-artifact — an explicit discriminator, where this used to key off the mere
            // ABSENCE of record_type and so silently changed meaning when that label was added.
            f.GetProperty("Fields").TryGetProperty("record_type", out var rt) &&
            rt.GetString() == "installed item" &&
            f.GetProperty("Fields").TryGetProperty("path", out var p) &&
            p.GetString() == _f.SeededVmdk);

        Assert.Equal(1, seededVmdkFacts);
    }

    // ---- M2: a separator-only spec resolves to zero ids and fails loudly ------------------------

    [Fact]
    public void Separator_only_module_spec_exits_nonzero_with_no_output_directory_created()
    {
        if (_f.Skipped) return;

        Assert.Equal(1, _f.ExitCodeSeparatorOnly);
        Assert.False(Directory.Exists(_f.OutputDirSeparatorOnly));
    }
}
