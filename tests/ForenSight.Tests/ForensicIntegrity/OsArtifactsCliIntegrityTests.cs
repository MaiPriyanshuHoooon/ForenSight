using System.Text.Json;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Planning.md §19 / gateway §4.1–§4.4 forensic-integrity assertions for the six Gateway #15 OS-
/// Artifacts modules PLUS the two Gateway #20 Event Log modules (added 2026-08-21 — same read-only/
/// no-child-process contract, same synthetic-fixture harness), run out-of-process through the real CLI
/// against a synthetic macOS-shaped home tree (<see cref="OsArtifactsCliIntegrityFixture"/>) — never
/// real case data. Skips cleanly on Windows, where the HOME-injection seam does not apply.
/// </summary>
[Collection("CliIntegrity")]
// Needs a licence bound to THIS host's storage-controller serial (§15). A VM publishes none,
// so these are excluded on CI and run on real hardware before a tag. See release.yml "Test".
[Trait("RequiresBoundMedia", "true")]
public sealed class OsArtifactsCliIntegrityTests : IClassFixture<OsArtifactsCliIntegrityFixture>
{
    private readonly OsArtifactsCliIntegrityFixture _f;

    public OsArtifactsCliIntegrityTests(OsArtifactsCliIntegrityFixture fixture) => _f = fixture;

    // Renamed from "AllSixModuleIds" (Gateway #20 added windows.eventlogs/.lab, eight now).
    private static readonly string[] AllModuleIds =
    {
        "windows.artifacts", "windows.artifacts.lab",
        "windows.eventlogs", "windows.eventlogs.lab",
        "macos.artifacts", "macos.artifacts.lab",
        "linux.artifacts", "linux.artifacts.lab",
        "linux.containers", "linux.containers.lab",
    };

    // ---- the run itself --------------------------------------------------------------------------

    [Fact]
    public void All_six_gateway15_modules_run_to_completion()
    {
        if (_f.Skipped) return;

        Assert.True(_f.ExitCode == 0,
            $"scan exited {_f.ExitCode}.\nstdout:\n{_f.StdOut}\nstderr:\n{_f.StdErr}");
    }

    /// <summary>
    /// Guards the whole suite from passing vacuously: if every collector runtime-gated to empty, the
    /// "nothing was written" assertions below would be trivially true. This proves macos.artifacts
    /// genuinely opened, read and parsed the seeded synthetic plist / shell history / *.sfl2 / SQLite
    /// artifacts — i.e. the file-read paths under test really executed.
    /// </summary>
    [Fact]
    public void Macos_artifacts_actually_read_and_parsed_the_seeded_synthetic_artifacts()
    {
        if (_f.Skipped) return;
        if (!OperatingSystem.IsMacOS()) return; // macos.artifacts is macOS-gated by design

        using var doc = FactsJsonl.Parse(_f.FactsJson);
        var macFields = doc.RootElement.EnumerateArray()
            .Where(f => f.GetProperty("ModuleId").GetString() == "macos.artifacts")
            .Select(f => f.GetProperty("Fields").GetRawText())
            .ToList();

        Assert.True(macFields.Count > 0, "macos.artifacts produced zero facts — the synthetic HOME seam did not take, so every integrity assertion below would pass vacuously.");

        void AssertSeeded(string needle, string what) =>
            Assert.True(macFields.Any(t => t.Contains(needle, StringComparison.Ordinal)),
                $"No macos.artifacts fact referenced {what} ('{needle}') — that collector's read path did not run.");

        AssertSeeded("com.forensight.synthetic", "the seeded LaunchAgent plist");
        AssertSeeded("synthetic-zsh-command", "the seeded .zsh_history");
        AssertSeeded("synthetic-recent.txt", "the seeded *.sfl2 recent-items entry");
        AssertSeeded("kTCCServiceCamera", "the seeded TCC.db access row");
        AssertSeeded("synthetic.dmg", "the seeded QuarantineEventsV2 row");
    }

    // ---- §19: writes nothing to the target/evidence tree -----------------------------------------

    [Fact]
    public void No_file_is_created_or_deleted_anywhere_in_the_synthetic_home_tree()
    {
        if (_f.Skipped) return;

        var added = _f.HomeAfter.Keys.Except(_f.HomeBefore.Keys, StringComparer.Ordinal).ToList();
        var removed = _f.HomeBefore.Keys.Except(_f.HomeAfter.Keys, StringComparer.Ordinal).ToList();

        // A SQLite -wal/-shm/-journal sibling left next to a seeded DB, a recovered-hive copy, a
        // crash dump or a log file would all surface here.
        Assert.True(added.Count == 0, $"Files APPEARED in the synthetic home tree: {string.Join(", ", added)}");
        Assert.True(removed.Count == 0, $"Files DISAPPEARED from the synthetic home tree: {string.Join(", ", removed)}");
    }

    [Fact]
    public void No_synthetic_home_file_is_modified_in_content_mtime_or_ctime()
    {
        if (_f.Skipped) return;

        foreach (var (path, before) in _f.HomeBefore)
        {
            if (!_f.HomeAfter.TryGetValue(path, out var after)) continue; // covered by the add/remove test
            Assert.True(before.SizeBytes == after.SizeBytes, $"{path}: size changed — a write occurred on an artifact file.");
            Assert.True(before.MtimeEpoch == after.MtimeEpoch, $"{path}: mtime changed — the collector wrote to an artifact file.");
            Assert.True(before.CtimeEpoch == after.CtimeEpoch, $"{path}: ctime changed — file metadata (perms/ownership/size/links) was mutated.");
        }
    }

    /// <summary>
    /// §4.2: macOS has no raw-volume-bypass route in this codebase, so these collectors read via
    /// standard file APIs and MAY bump atime. The forensic contract is therefore not "atime never
    /// changes" but "an atime touch is honestly disclosed in the footprint log" (CLAUDE.md, honest
    /// footprint disclosure). This asserts exactly that: either no atime moved, or the footprint
    /// says so.
    /// </summary>
    [Fact]
    public void Any_atime_touch_on_a_read_artifact_is_disclosed_in_the_footprint_log()
    {
        if (_f.Skipped) return;

        var touched = _f.HomeBefore
            .Where(kv => _f.HomeAfter.TryGetValue(kv.Key, out var a) && a.AtimeEpoch != kv.Value.AtimeEpoch)
            .Select(kv => kv.Key)
            .ToList();

        if (touched.Count == 0)
            return; // strongest outcome: nothing to disclose

        Assert.True(_f.FootprintJson.Contains("atime", StringComparison.OrdinalIgnoreCase),
            "atime was bumped on " + touched.Count + " synthetic artifact file(s) (" +
            string.Join(", ", touched.Take(5)) + ") but footprint.json contains no atime disclosure — " +
            "an UNDISCLOSED timestamp footprint on evidence files.");
    }

    [Fact]
    public void The_target_directory_is_left_completely_untouched()
    {
        if (_f.Skipped) return;

        Assert.Equal(_f.TargetBefore.Keys.OrderBy(k => k, StringComparer.Ordinal),
                     _f.TargetAfter.Keys.OrderBy(k => k, StringComparer.Ordinal));
        foreach (var (path, before) in _f.TargetBefore)
        {
            var after = _f.TargetAfter[path];
            Assert.True(before.SizeBytes == after.SizeBytes, $"{path}: size changed.");
            Assert.True(before.MtimeEpoch == after.MtimeEpoch, $"{path}: mtime changed.");
            Assert.True(before.CtimeEpoch == after.CtimeEpoch, $"{path}: ctime changed.");
            // None of the six modules reads --target (they are all artifact-path-rooted), so even
            // atime must be untouched here.
            Assert.True(before.AtimeEpoch == after.AtimeEpoch,
                $"{path}: atime changed — no Gateway #15 module should read --target at all.");
        }
    }

    // ---- §19: no stray files, no logs, nothing outside --output ----------------------------------

    [Fact]
    public void Nothing_is_emitted_outside_the_declared_output_directory()
    {
        if (_f.Skipped) return;

        var newTempEntries = _f.OuterTempAfter.Except(_f.OuterTempBefore).ToList();
        // The suite's own SQLite scratch dirs (forensight-macartifacts-scratch-*) are created under
        // temp and MUST be cleaned up in the module's finally block — a leak shows up right here.
        Assert.True(newTempEntries.Count == 0,
            $"Unexpected new entries in {_f.CliTempDir} (leaked scratch dir / log / crash dump?): {string.Join(", ", newTempEntries)}");

        var newWorkingDirEntries = _f.WorkingDirAfter.Except(_f.WorkingDirBefore).ToList();
        Assert.True(newWorkingDirEntries.Count == 0,
            $"Unexpected new entries in {_f.WorkingDir}: {string.Join(", ", newWorkingDirEntries)}");

        Assert.False(Directory.EnumerateFileSystemEntries(_f.SidecarDir).Any(),
            "The sidecar directory was written to.");

        var outputEntries = Directory.GetFiles(_f.OutputDir).Select(Path.GetFileName).ToHashSet();
        Assert.Equal(new HashSet<string?> { "facts.json", "footprint.json", "report.html", "case.sqlite", "SHA256SUMS.txt" }, outputEntries);
    }

    // ---- §4.4: runtime OS gating — the wrong-OS modules return empty, and still write nothing ----

    [Fact]
    public void Wrong_os_modules_are_gated_to_zero_facts_rather_than_throwing()
    {
        if (_f.Skipped) return;

        using var doc = FactsJsonl.Parse(_f.FactsJson);
        var byModule = doc.RootElement.EnumerateArray()
            .Select(f => f.GetProperty("ModuleId").GetString())
            .Where(id => id is not null)
            .GroupBy(id => id!, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);

        var foreignPrefix = OperatingSystem.IsMacOS() ? new[] { "windows.", "linux." }
                          : OperatingSystem.IsLinux() ? new[] { "windows.", "macos." }
                          : new[] { "macos.", "linux." };

        foreach (var id in AllModuleIds.Where(i => foreignPrefix.Any(p => i.StartsWith(p, StringComparison.Ordinal))))
            Assert.True(!byModule.ContainsKey(id),
                $"{id} emitted {byModule.GetValueOrDefault(id)} fact(s) on a host it does not support — runtime OS gating failed.");

        // Exit code 0 (asserted separately) already proves none of them threw.
    }

    // ---- §4: process-spawn discipline ------------------------------------------------------------

    /// <summary>
    /// All six modules are on-disk readers; the only allowlisted spawn is the Gateway #25 `/usr/bin/log show` (macOS Unified Logs), with no `mdls`, `rpm -qa` or `journalctl` shell-out. A spawn is disclosed as
    /// a <c>FootprintKind.CliChild</c> entry, so this is the tripwire: the day a collector here
    /// starts shelling out, this fails and the argument-array discipline
    /// (<c>ProcessRunnerArgvTests</c>) has to be re-verified for it.
    /// </summary>
    [Fact]
    public void No_gateway15_module_spawns_a_child_process()
    {
        if (_f.Skipped) return;

        using var doc = JsonDocument.Parse(_f.FootprintJson);
        var details = doc.RootElement.EnumerateArray()
            .Where(e => e.GetProperty("Kind").GetString() == "CliChild")
            .Where(e => AllModuleIds.Contains(e.GetProperty("ModuleId").GetString(), StringComparer.Ordinal))
            .Select(e => e.GetProperty("Detail").GetString()!)
            .ToList();
        var ulSpawn = new System.Text.RegularExpressions.Regex(@"^Unified Logs(?: \(Lab\))?: spawned '/usr/bin/log show --style ndjson --predicate .*' \(pid (?<pid>\d+)\)$");
        var ulKill = new System.Text.RegularExpressions.Regex(@"^Unified Logs \(Lab\): forcibly killed pid (?<pid>\d+) \(entire process tree\) — timed out after 00:03:00\.$");
        // Gateway #25: argv-array `log show` spawns are allowed; a kill is allowed only for the Lab USB pass (180 s limit), paired by pid to its own spawn.
        var usbPids = details.Select(d => ulSpawn.Match(d)).Where(m => m.Success && m.Value.Contains("USBMSC", StringComparison.Ordinal) && m.Value.StartsWith("Unified Logs (Lab)", StringComparison.Ordinal))
            .Select(m => m.Groups["pid"].Value).ToHashSet();
        var spawns = details.Where(d => !ulSpawn.IsMatch(d) && !(ulKill.Match(d) is { Success: true } k && usbPids.Contains(k.Groups["pid"].Value))).ToList();

        Assert.True(spawns.Count == 0,
            "A Gateway #15 module spawned a child process: " + string.Join(" | ", spawns));
    }
}
