using System.Reflection;
using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// ForenSight.Modules.Common.ProcessRunner is the ONE place every CLI shell-out (macOS
/// system_profiler/scutil/dscl/networksetup/security, and later Windows/Linux equivalents)
/// goes through. Planning.md §0.2/§3 forbids shell-string concatenation for process spawns
/// specifically to eliminate injection: an argument must arrive at the child process as one
/// intact argv entry, never re-tokenized or interpreted by a shell.
///
/// ProcessRunner is `internal` (ForenSight.Modules), so it is invoked here via reflection —
/// BindingFlags bypass C#-level accessibility without needing InternalsVisibleTo in product
/// code (see the note reported alongside this suite).
/// </summary>
public sealed class ProcessRunnerArgvTests
{
    [Fact]
    public async Task Argument_with_spaces_quotes_and_semicolons_arrives_intact_as_a_single_argv_entry()
    {
        if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux())
            return; // ProcessRunner is exercised via a bash script; skip cleanly on Windows
                    // (no xunit.skippablefact dependency — plain early-return, matching the
                    // ponytail "no test frameworks beyond xUnit" constraint).

        using var tempDir = new TempDirectory();
        var scriptPath = Path.Combine(tempDir.Path, "dump-argv.sh");
        // Prints each argv on its own line, delimited so we can tell exactly where one
        // argument starts/ends. If ProcessRunner ever concatenated args into a shell string,
        // the embedded `;` below would terminate the command early and/or the spaces would
        // word-split into multiple argv entries — either way this assertion would fail.
        await File.WriteAllTextAsync(scriptPath,
            "#!/bin/bash\nfor a in \"$@\"; do printf 'ARGV:[%s]\\n' \"$a\"; done\n");
        File.SetUnixFileMode(scriptPath,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

        const string dangerousArg = "hello world; echo injected 'quoted' \"double\" $(echo cmdsub)";
        var footprint = new FootprintLog();

        var (exitCode, stdOut, stdErr) = await InvokeRunAsync(
            scriptPath,
            new[] { dangerousArg },
            "test.module",
            "argv-integrity",
            footprint,
            CancellationToken.None);

        Assert.Equal(0, exitCode);
        Assert.Empty(stdErr);
        // Exactly one ARGV line — proves the whole string was one argv entry, not split by
        // a shell, and none of the shell metacharacters (`;`, `'`, `"`, `$()`) were
        // interpreted (no "injected"/"cmdsub" leaked into a second command's output).
        var lines = stdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        var expected = $"ARGV:[{dangerousArg}]";
        Assert.Single(lines);
        Assert.Equal(expected, lines[0]);

        // Also assert the footprint log recorded the spawn (§4 disclosure), independent of
        // the argv-integrity result above.
        var entry = Assert.Single(footprint.Snapshot());
        Assert.Equal(FootprintKind.CliChild, entry.Kind);
    }

    [Fact]
    public async Task Caller_cancellation_kills_the_child_and_records_a_kill_footprint_line()
    {
        if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux())
            return; // gated like the argv test above; a `sleep 30` child needs a real shell

        var footprint = new FootprintLog();
        using var cts = new CancellationTokenSource();
        // 120 s, not 30: on a starved CI pool this test's own continuation once ran after a 30 s child had exited.
        var runTask = InvokeRunAsync("/bin/sleep", new[] { "120" }, "test.module", "cancel-kill", footprint, cts.Token);

        await Task.Delay(200); // let the child actually start before we cancel it
        var pid = Assert.Single(footprint.Snapshot().Where(e => e.Detail.Contains("spawned")));
        var pidText = System.Text.RegularExpressions.Regex.Match(pid.Detail, @"pid (\d+)").Groups[1].Value;
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await runTask);

        var killEntry = Assert.Single(footprint.Snapshot().Where(e => e.Detail.Contains("forcibly killed")));
        Assert.Contains($"killed pid {pidText}", killEntry.Detail);
        Assert.Contains("caller's cancellation token fired", killEntry.Detail);

        // The process must actually be gone, not merely orphaned — `kill -0` fails once it has exited.
        await Task.Delay(200);
        Assert.False(IsProcessAlive(int.Parse(pidText)));
    }

    [Fact]
    public async Task Timeout_still_kills_the_child_and_throws_TimeoutException()
    {
        if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux())
            return;

        var footprint = new FootprintLog();
        await Assert.ThrowsAsync<TimeoutException>(() => InvokeRunAsyncWithTimeout(
            "/bin/sleep", new[] { "30" }, "test.module", "timeout-kill", footprint, CancellationToken.None, TimeSpan.FromMilliseconds(300)));

        var killEntry = Assert.Single(footprint.Snapshot().Where(e => e.Detail.Contains("forcibly killed")));
        Assert.Contains("timed out after", killEntry.Detail);
    }

    private static bool IsProcessAlive(int pid)
    {
        try { System.Diagnostics.Process.GetProcessById(pid); return true; }
        catch (ArgumentException) { return false; }
    }

    private static async Task<(int ExitCode, string StdOut, string StdErr)> InvokeRunAsyncWithTimeout(
        string fileName,
        IReadOnlyList<string> args,
        string moduleId,
        string subArtifact,
        FootprintLog footprint,
        CancellationToken ct,
        TimeSpan timeout)
    {
        var assembly = typeof(OsMetricsModule).Assembly;
        var type = assembly.GetType("ForenSight.Modules.Common.ProcessRunner", throwOnError: true)!;
        var method = type.GetMethod("RunAsync", BindingFlags.Public | BindingFlags.Static)!;

        dynamic task = method.Invoke(null, new object?[]
        {
            fileName, args, moduleId, subArtifact, footprint, ct, timeout, null, null, default(ReadOnlyMemory<byte>), null, null, null, null,
        })!;
        return await task;
    }

    private static async Task<(int ExitCode, string StdOut, string StdErr)> InvokeRunAsync(
        string fileName,
        IReadOnlyList<string> args,
        string moduleId,
        string subArtifact,
        FootprintLog footprint,
        CancellationToken ct)
    {
        var assembly = typeof(OsMetricsModule).Assembly;
        var type = assembly.GetType("ForenSight.Modules.Common.ProcessRunner", throwOnError: true)!;
        var method = type.GetMethod("RunAsync", BindingFlags.Public | BindingFlags.Static)!;

        dynamic task = method.Invoke(null, new object?[]
        {
            fileName, args, moduleId, subArtifact, footprint, ct, null, null, null, default(ReadOnlyMemory<byte>), null, null, null, null, // timeout, workingDirectory, environment, stdinBytes, tempDirectory, stdoutLineSink, cancelReason, secretArgIndexes
        })!;
        return await task;
    }
}
