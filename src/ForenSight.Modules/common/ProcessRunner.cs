using System.Diagnostics;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Shared argument-array process launcher for every CLI-shell-out sub-collector
/// (macOS `system_profiler`/`scutil`/`dscl`/`networksetup`/`security`, Linux
/// `nmcli`/`dpkg` later, Windows `netsh` later). Never builds a command string —
/// every invocation goes through <see cref="ProcessStartInfo.ArgumentList"/> so
/// untrusted values (SSIDs, usernames) can never break out of their argument slot
/// (§0.2 injection-safety rule). Every spawn is recorded to the footprint log.
/// </summary>
internal static class ProcessRunner
{
    /// <summary>
    /// Run <paramref name="fileName"/> with <paramref name="args"/>, capture stdout/stderr,
    /// and record the spawn to <paramref name="footprint"/>. Honors <paramref name="timeout"/>
    /// by killing the child (and its tree) rather than hanging — needed for tools like
    /// `security find-generic-password` that can otherwise block on a GUI Keychain prompt.
    /// </summary>
    public static async Task<(int ExitCode, string StdOut, string StdErr)> RunAsync(
        string fileName,
        IReadOnlyList<string> args,
        string moduleId,
        string subArtifact,
        FootprintLog footprint,
        CancellationToken ct,
        TimeSpan? timeout = null)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in args)
            psi.ArgumentList.Add(a);

        using var proc = new Process { StartInfo = psi };
        proc.Start();

        footprint.Record(
            FootprintKind.CliChild,
            moduleId,
            $"{subArtifact}: spawned '{fileName} {string.Join(' ', args)}' (pid {proc.Id})");

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (timeout is { } t)
            timeoutCts.CancelAfter(t);

        var stdOutTask = proc.StandardOutput.ReadToEndAsync(ct);
        var stdErrTask = proc.StandardError.ReadToEndAsync(ct);

        try
        {
            await proc.WaitForExitAsync(timeoutCts.Token);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            // Timed out (not caller-cancelled) — kill rather than leave a hung child,
            // e.g. a Keychain GUI prompt that will never be answered headlessly.
            TryKill(proc);
            throw new TimeoutException($"'{fileName}' timed out after {timeout}.");
        }

        var stdOut = await stdOutTask;
        var stdErr = await stdErrTask;
        return (proc.ExitCode, stdOut, stdErr);
    }

    private static void TryKill(Process proc)
    {
        try { proc.Kill(entireProcessTree: true); }
        catch { /* best-effort cleanup; process may have already exited */ }
    }
}
