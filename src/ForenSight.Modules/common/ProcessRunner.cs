using System.Diagnostics;
using System.Text;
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
    // Hard cap on captured stdout+stderr per child. An adversarial artifact (e.g. a crafted
    // Info.plist inflating system_profiler JSON) could otherwise balloon the buffer and OOM the
    // whole scan; exceeding the cap kills that one child and throws a contained exception so
    // only its sub-artifact degrades. Measured in chars (~1 byte each for the ASCII/JSON output
    // these tools emit).
    private const int MaxCaptureChars = 64 * 1024 * 1024;

    // How long the pipes may keep draining after the child exited once a timeout/cancel fires (a grandchild holding the pipe cannot hang the caller).
    private static readonly TimeSpan DrainGrace = TimeSpan.FromSeconds(5);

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
        TimeSpan? timeout = null,
        string? workingDirectory = null,
        IReadOnlyDictionary<string, string>? environment = null,
        ReadOnlyMemory<byte> stdinBytes = default,
        string? tempDirectory = null,
        Action<string>? stdoutLineSink = null,
        Func<string?>? cancelReason = null,
        IReadOnlySet<int>? secretArgIndexes = null)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = !stdinBytes.IsEmpty,
            // UTF-8, explicitly, because the DEFAULT here is the console's active code page and on
            // Windows that is an OEM one (437/850). Every sidecar this runs emits UTF-8 — tesseract's
            // transcription, yara-x's NDJSON — so the default silently reinterpreted their bytes.
            // MEASURED on the W11 real-host sweep: OCR was configured 'eng+hin' and every non-ASCII
            // character came back mojibake — a real row read "5ΓÇ£ αÑ»αÑ¼" where ΓÇÿ is U+2018 and the
            // αÑ.. runs are Devanagari. The Hindi transcription we shipped could not survive being
            // read. This corrupts evidence silently, which is why it is pinned by a test.
            StandardOutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            StandardErrorEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            UseShellExecute = false,
            CreateNoWindow = true,
            // Pin CWD when the caller needs the child's relative-path writes confined off-target
            // (RAM acquisition §6.1). Null → inherit ForenSight's CWD, the prior behaviour.
            WorkingDirectory = workingDirectory ?? "",
        };
        foreach (var a in args)
            psi.ArgumentList.Add(a);
        foreach (var (name, value) in environment ?? new Dictionary<string, string>())
            psi.Environment[name] = value;
        // Sidecar tools get the run's scratch root as their temp dir, so their own temp files stay off the target.
        if (tempDirectory is not null)
        {
            Directory.CreateDirectory(tempDirectory);
            foreach (var name in new[] { "TMP", "TEMP", "TMPDIR" })
                psi.Environment[name] = tempDirectory;
        }

        using var proc = new Process { StartInfo = psi };
        proc.Start();

        footprint.Record(
            FootprintKind.CliChild,
            moduleId,
            $"{subArtifact}: spawned '{fileName} {string.Join(' ', args.Select((a, i) => secretArgIndexes?.Contains(i) == true ? "<redacted>" : a))}' (pid {proc.Id})");

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (timeout is { } t)
            timeoutCts.CancelAfter(t);

        // Reads observe timeoutCts.Token (not the caller ct) so the timeout actually covers
        // them; a read that hits the capture cap flips capExceeded and cancels the same source
        // to unblock WaitForExit, so an over-producing child is killed at once, not after the
        // full timeout.
        var capExceeded = false;
        // Reads get their own source: a timeout/cancel that lands after the child already exited only bounds the pipe drain (DrainGrace), so a finished run is never reported as killed.
        using var readsCts = new CancellationTokenSource();
        void OnCap() { capExceeded = true; readsCts.Cancel(); timeoutCts.Cancel(); }
        // Sampled when the cancel fires, not when its continuation runs: a starved pool can delay that past a natural exit.
        var exitedWhenCancelled = false;
        using var stopReads = timeoutCts.Token.Register(() =>
        {
            try { if (proc.HasExited) { exitedWhenCancelled = true; readsCts.CancelAfter(DrainGrace); return; } }
            catch (InvalidOperationException) { /* not started or disposed: stop the reads */ }
            readsCts.Cancel();
        });
        // stdoutLineSink: stdout is fed line by line to the sink (single reader thread) and NOT buffered, so no capture cap applies and a timeout still leaves the caller every line read so far.
        var stdOutTask = stdoutLineSink is null
            ? ReadCappedAsync(proc.StandardOutput, OnCap, readsCts.Token)
            : StreamLinesAsync(proc.StandardOutput, stdoutLineSink, readsCts.Token);
        var stdErrTask = ReadCappedAsync(proc.StandardError, OnCap, readsCts.Token);
        // Fed concurrently with the reads so a child that answers before it has consumed all input cannot deadlock the pipe.
        var stdinTask = stdinBytes.IsEmpty ? Task.CompletedTask : WriteStdinAsync(proc, stdinBytes, readsCts.Token);

        try
        {
            try { await proc.WaitForExitAsync(timeoutCts.Token); }
            catch (OperationCanceledException) when (!capExceeded && exitedWhenCancelled) { /* exited as the timer fired: a finished run, its pipes drain under DrainGrace */ }
            var stdOut = await stdOutTask;
            var stdErr = await stdErrTask;
            await stdinTask;
            return (proc.ExitCode, stdOut, stdErr);
        }
        catch (OperationCanceledException)
        {
            // Any cancellation path (caller token, timeout, or a read hitting the capture cap)
            // must kill the child tree — an orphaned elevated child (e.g. a RAM acquirer) is a
            // forensic-integrity bug, not just a leaked handle. Record BEFORE the kill since the
            // kill is the real action on the host.
            var reason = ct.IsCancellationRequested
                ? cancelReason?.Invoke() ?? "the caller's cancellation token fired (an operator cancel/skip, or an internal cancellation linked to it — this log cannot tell which)"
                : capExceeded
                    ? $"stdout/stderr exceeded the {MaxCaptureChars / (1024 * 1024)} MB capture cap"
                    : $"timed out after {timeout}";
            footprint.Record(
                FootprintKind.CliChild,
                moduleId,
                $"{subArtifact}: forcibly killed pid {proc.Id} (entire process tree) — {reason}.");
            TryKill(proc);
            await TryWaitForExitAsync(proc);
            // Observe the read tasks after the kill so their cancellation/cap faults aren't
            // left unobserved.
            await ObserveAsync(stdOutTask);
            await ObserveAsync(stdErrTask);
            await ObserveAsync(stdinTask);

            if (ct.IsCancellationRequested)
                throw new OperationCanceledException(ct);
            if (capExceeded)
                throw new InvalidOperationException(
                    $"'{fileName}' output exceeded the {MaxCaptureChars / (1024 * 1024)} MB capture cap.");
            throw new TimeoutException($"'{fileName}' timed out after {timeout}.");
        }
    }

    /// <summary>Writes the bytes then closes stdin; a child that exits early (broken pipe) is not an error here, its exit code and stdout say what happened.</summary>
    private static async Task WriteStdinAsync(Process proc, ReadOnlyMemory<byte> bytes, CancellationToken ct)
    {
        try { await proc.StandardInput.BaseStream.WriteAsync(bytes, ct); await proc.StandardInput.BaseStream.FlushAsync(ct); }
        catch (IOException) { }
        finally { try { proc.StandardInput.Close(); } catch (IOException) { } }
    }

    /// <summary>Reads a stream to end, aborting (via <paramref name="onCapExceeded"/>) once the
    /// capture cap would be crossed rather than buffering unbounded adversarial output.</summary>
    private static async Task<string> StreamLinesAsync(StreamReader reader, Action<string> sink, CancellationToken ct)
    {
        string? line;
        while ((line = await reader.ReadLineAsync(ct)) is not null)
            sink(line);
        return "";
    }

    private static async Task<string> ReadCappedAsync(StreamReader reader, Action onCapExceeded, CancellationToken ct)
    {
        var sb = new StringBuilder();
        var buffer = new char[16 * 1024];
        int n;
        while ((n = await reader.ReadAsync(buffer, ct)) > 0)
        {
            if (sb.Length + n > MaxCaptureChars)
            {
                onCapExceeded();
                throw new OperationCanceledException(ct);
            }
            sb.Append(buffer, 0, n);
        }
        return sb.ToString();
    }

    private static async Task ObserveAsync(Task task)
    {
        try { await task; }
        catch { /* fault/cancellation already handled by the kill path; just observe it */ }
    }

    private static void TryKill(Process proc)
    {
        try { proc.Kill(entireProcessTree: true); }
        catch { /* best-effort cleanup; process may have already exited */ }
    }

    /// <summary>Waits briefly for the killed tree to actually exit, so a caller that deletes a
    /// partial output file or stops a driver right after does not race a still-exiting child.</summary>
    private static async Task TryWaitForExitAsync(Process proc)
    {
        try
        {
            using var waitCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await proc.WaitForExitAsync(waitCts.Token);
        }
        catch { /* best-effort; caller proceeds regardless */ }
    }
}
