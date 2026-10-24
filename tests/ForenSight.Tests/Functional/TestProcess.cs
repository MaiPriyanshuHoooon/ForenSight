namespace ForenSight.Tests.Functional;

/// <summary>Runs a host tool (hdiutil, diskutil, sync) for a test fixture: both pipes drained concurrently and a hard
/// timeout, so a stalled tool on a CI VM fails its test by name instead of hanging the whole run.</summary>
internal static class TestProcess
{
    private static readonly TimeSpan Timeout = TimeSpan.FromMinutes(2);

    internal static async Task<string> RunAsync(string exe, params string[] args)
    {
        var psi = new System.Diagnostics.ProcessStartInfo(exe) { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = System.Diagnostics.Process.Start(psi)!;
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEndAsync();
        using var cts = new CancellationTokenSource(Timeout);
        try { await p.WaitForExitAsync(cts.Token); }
        catch (OperationCanceledException)
        {
            try { p.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            throw new TimeoutException($"{exe} {string.Join(' ', args)} did not finish within {Timeout.TotalMinutes:0} min and was killed.");
        }
        if (p.ExitCode != 0)
            throw new InvalidOperationException($"{exe} {string.Join(' ', args)} failed (exit {p.ExitCode}): {await stderr}");
        return await stdout;
    }
}
