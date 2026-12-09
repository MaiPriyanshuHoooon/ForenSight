using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using ForenSight.Core;

namespace ForenSight.Modules.Mobile.Android;

/// <summary>
/// The Collector app's lifecycle on the phone (Gateway #26 §5, android-collector/PROTOCOL.md):
/// verify the pinned APK → <c>pm path</c> (refuse if already present) → <c>install -g</c> → app-ops grant for usage stats → <c>forward</c> →
/// <c>am start</c> with a nonce → read the NDJSON stream → ALWAYS remove the forward, force-stop and
/// uninstall in a <c>finally</c>. The raw stream is saved into the case folder with its SHA-256, so every
/// fact is traceable to the bytes the phone sent.
///
/// The only connection opened is to 127.0.0.1 — adb's own USB forward — never a network interface; it is
/// disclosed in the footprint log like every adb command.
/// </summary>
internal sealed class CollectorSession
{
    public const string Package = "app.forensight.collector";
    public const string Activity = Package + "/.CollectorActivity";
    public const string ApkFileName = "forensight-collector.apk";

    /// <summary>SHA-256 of the released, lab-signed forensight-collector.apk (android-collector/README.md). An empty
    /// pin refuses the agent; a medium APK that does not match is a hard refusal. Change it only with a rebuilt APK.</summary>
    public const string PinnedApkSha256 = "49c206216b04d1ba31b6f4cca367c8330c714a535a0ed5f91fc529c2b22ab386";

    /// <summary>Test seam: a fake APK's hash. Never set by a shipped entry point.</summary>
    internal static string? PinnedApkSha256Override { get; set; }

    private static readonly TimeSpan ConnectWindow = TimeSpan.FromSeconds(20);

    /// <summary>Longest NDJSON line read from the phone. A hostile or broken stream cannot make the host buffer
    /// more than this per line; a longer line is counted as malformed (its bytes stay in the saved raw stream).</summary>
    internal const int MaxLineBytes = 16 * 1024 * 1024;
    internal static TimeSpan StreamTimeout { get; set; } = TimeSpan.FromMinutes(30); // settable only as a test seam

    private readonly AdbClient _adb;
    private readonly CollectionContext _context;
    private readonly string _moduleId;

    public CollectorSession(AdbClient adb, CollectionContext context, string moduleId)
    {
        _adb = adb;
        _context = context;
        _moduleId = moduleId;
    }

    /// <summary>Set by the module when the OS Artifacts category is selected: while the app is installed, its privileged Wi-Fi helper is run once as the shell user (<see cref="AndroidWifiKeys"/>).</summary>
    public bool WantWifiKeys { get; set; }

    /// <summary>The phone's Android SDK level (getprop), for the helper's version gate.</summary>
    public int? PhoneSdk { get; set; }

    /// <summary>The helper's raw stdout (null when it did not run) and why it did not.</summary>
    public string? WifiKeysOutput { get; private set; }

    public string? WifiKeysWhyNot { get; private set; }

    /// <summary>True once the helper process was spawned on the phone (set before the spawn); a timeout also says the phone-side process may have outlived the host kill.</summary>
    public bool WifiHelperStarted { get; internal set; }

    public bool WifiHelperTimedOut { get; internal set; }

    /// <summary>Why the agent did not run, or null when it ran. Disclosed by the module.</summary>
    public string? Refusal { get; private set; }

    /// <summary>Path of the saved raw stream inside the case folder.</summary>
    public string? StreamPath { get; private set; }

    public string? StreamSha256 { get; private set; }

    public long StreamBytes { get; private set; }

    /// <summary>SHA-256 and size of the APK that was installed (ForenSight's own tool, not phone data).</summary>
    public string? ApkSha256 { get; private set; }

    public long ApkBytes { get; private set; }

    /// <summary>True only once 'adb install' reported Success; false for every refusal before or at the install.</summary>
    public bool ApkInstalled { get; private set; }

    /// <summary>Runs the agent. Returns the parser holding its facts, or null (see <see cref="Refusal"/>).</summary>
    public async Task<AgentStreamParser?> RunAsync(string phoneFolder, CancellationToken ct)
    {
        var apk = Path.Combine(_context.SidecarBaseDirectory, "mobile", ApkFileName);
        if (!File.Exists(apk))
        {
            Refusal = $"the Collector app ({ApkFileName}) is not on the tool medium (sidecar/mobile/)";
            return null;
        }
        var pinned = PinnedApkSha256Override ?? PinnedApkSha256;
        var apkBytes = await File.ReadAllBytesAsync(apk, ct);
        var actual = Convert.ToHexString(SHA256.HashData(apkBytes)).ToLowerInvariant();
        (ApkSha256, ApkBytes) = (actual, apkBytes.Length);
        if (pinned.Length == 0)
        {
            Refusal = $"this build has no pinned SHA-256 for {ApkFileName} (found {actual}); an unpinned agent is never installed on evidence";
            return null;
        }
        if (!string.Equals(actual, pinned, StringComparison.OrdinalIgnoreCase))
        {
            Refusal = $"{ApkFileName} on the tool medium has SHA-256 {actual}, not the pinned {pinned} — refused (hard refusal: a modified agent is never installed)";
            return null;
        }

        // Never touch a copy this run did not put there: if the package is already present (an earlier
        // run's uninstall failed, or someone else installed it), it is not ours to replace or remove.
        var before = await ProbeInstalledAsync(ct);
        if (before != false)
        {
            Refusal = before == true
                ? $"{Package} is already installed on the phone (not by this run) — ForenSight never replaces or removes a package it did not install. " +
                  $"If it is left over from an earlier ForenSight run, remove it with 'adb uninstall {Package}' and scan again"
                : $"whether {Package} is already installed could not be checked ('pm path' failed), so the app was not installed";
            return null;
        }

        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        var socketName = "forensight-" + nonce;
        // The secret authenticates THIS host to the app (PROTOCOL.md §Transport): it travels only inside the
        // forwarded connection, while 'am start' — whose arguments other processes may see — carries its hash.
        var secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var auth = Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(secret))).ToLowerInvariant();
        int? port = null;
        // installAttempted is set BEFORE 'adb install' runs: a timeout or cancel mid-install can still leave
        // the package on the phone, and only a probe afterwards can tell. installed = the install reported Success.
        var installAttempted = false;
        var installed = false;
        try
        {
            Footprint($"Installing the ForenSight Collector app ({Package}, SHA-256 {actual}) with runtime permissions granted (-g). " +
                      "The phone's package manager records this install and the uninstall that follows.");
            installAttempted = true;
            _context.Progress.SetActivity("Android: installing the Collector app");
            // No -r: if a copy appeared since the probe above, the install fails rather than replacing it.
            var (exit, stdout, stderr) = await _adb.RunAsync("Collector app", new[] { "install", "-g", apk }, ct, TimeSpan.FromMinutes(3));
            if (exit != 0 || !stdout.Contains("Success", StringComparison.Ordinal))
            {
                Refusal = $"'adb install' failed (exit {exit}): {MobileTools.Trim(stderr.Length > 0 ? stderr : stdout)} — Play Protect or an OEM policy may have blocked it";
                return null;
            }
            installed = ApkInstalled = true;

            if (await _adb.ShellAsync("Collector app", ct, "appops", "set", Package, "GET_USAGE_STATS", "allow") is null)
                Footprint("The usage-stats app-op could not be granted to the Collector app ('appops set' failed), so App Usage will be " +
                          "reported by the app as an error or as empty. An empty App Usage from this run is not evidence of no app use.");

            (exit, stdout, stderr) = await _adb.RunAsync("Collector app", new[] { "forward", "tcp:0", "localabstract:" + socketName }, ct);
            if (exit != 0 || !int.TryParse(stdout.Trim(), out var p) || p is <= 0 or > 65535)
            {
                Refusal = $"'adb forward' failed (exit {exit}): {MobileTools.Trim(stderr.Length > 0 ? stderr : stdout)}";
                return null;
            }
            port = p;
            Footprint($"adb forwarded 127.0.0.1:{p} (this computer, loopback only) to the app's abstract socket '{socketName}' on the phone over USB. " +
                      "No network interface is used; the app has no internet permission.");

            if (await _adb.ShellAsync("Collector app", ct, "am", "start", "-W", "-n", Activity, "--es", "nonce", nonce, "--es", "auth", auth) is null)
            {
                Refusal = "the Collector app could not be started ('am start' failed)";
                return null;
            }

            var parser = new AgentStreamParser(_moduleId, nonce);
            Directory.CreateDirectory(phoneFolder);
            StreamPath = Path.Combine(phoneFolder, "collector-stream.ndjson");
            await ReadStreamAsync(p, parser, StreamPath, secret, ct);
            if (WantWifiKeys)
            {
                try { (WifiKeysOutput, WifiKeysWhyNot) = await AndroidWifiKeys.RunAsync(_adb, PhoneSdk, ct, this); }
                catch (Exception ex) when (!ct.IsCancellationRequested) { WifiKeysWhyNot = $"the helper failed to start ({ex.GetType().Name}: {ex.Message})"; }
            }
            if (!parser.HelloOk)
            {
                Refusal = "the Collector app's stream was refused: " + (parser.HelloProblem ?? "no data arrived");
                return null;
            }
            return parser;
        }
        finally
        {
            // Always, even on cancel: the phone must not keep the agent or the forward.
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            if (port is { } fp)
                await TryAsync(() => _adb.RunAsync("Collector app cleanup", new[] { "forward", "--remove", "tcp:" + fp }, cleanup.Token));
            if (installAttempted)
                await RemoveAsync(installed, cleanup.Token);
        }
    }

    /// <summary>Uninstalls the copy this run installed. When the install did not report Success (failed, timed
    /// out, cancelled) the phone is probed first: a half-finished install is removed, an absent one is left alone.</summary>
    private async Task RemoveAsync(bool installed, CancellationToken ct)
    {
        var present = installed ? true : await ProbeInstalledAsync(ct);
        if (present == false)
        {
            Footprint($"The Collector app install did not complete; 'pm path' confirms {Package} is not on the phone, so there was nothing to remove.");
            return;
        }
        if (present is null)
        {
            Footprint($"uninstall not confirmed: the Collector app install was interrupted and whether {Package} reached the phone could not be checked. " +
                      $"Check with 'adb shell pm path {Package}' and remove it with 'adb uninstall {Package}' or from Settings → Apps.");
            return;
        }
        await TryAsync(() => _adb.ShellAsync("Collector app cleanup", ct, "am", "force-stop", Package));
        var removed = await TryAsync(() => _adb.RunAsync("Collector app cleanup", new[] { "uninstall", Package }, ct));
        Footprint(removed is { ExitCode: 0 } r && r.StdOut.Contains("Success", StringComparison.Ordinal)
            ? $"Uninstalled the Collector app ({Package}) from the phone."
            : $"uninstall not confirmed: the Collector app ({Package}) may still be installed on the phone. Remove it with 'adb uninstall {Package}' or from Settings → Apps.");
    }

    private async Task ReadStreamAsync(int port, AgentStreamParser parser, string streamPath, string secret, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(StreamTimeout);
        await using var raw = new FileStream(streamPath, FileMode.CreateNew, FileAccess.Write, FileShare.Read);
        // The RAW bytes the phone sent are what is saved and hashed (a tee), never lines re-encoded by this host.
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        long lines = 0, bytes = 0, lastShown = 0;
        string? interrupted = null;
        var deadline = DateTime.UtcNow + ConnectWindow;
        var hello = Encoding.ASCII.GetBytes(secret + "\n");
        // adb accepts the forward at once but closes it while the app's server socket does not exist yet,
        // so an immediately-empty connection is retried until the app is listening.
        try
        {
        while (true)
        {
            using var client = new TcpClient(AddressFamily.InterNetwork);
            try { await client.ConnectAsync(IPAddress.Loopback, port, timeout.Token); }
            catch (SocketException) when (DateTime.UtcNow < deadline)
            {
                await Task.Delay(500, timeout.Token);
                continue;
            }
            var stream = client.GetStream();
            var any = false;
            try
            {
                await stream.WriteAsync(hello, timeout.Token);
                var buffer = new byte[64 * 1024];
                var line = new MemoryStream();
                var oversized = false;
                var stop = false;
                int n;
                while (!stop && (n = await stream.ReadAsync(buffer, timeout.Token)) > 0)
                {
                    any = true;
                    sha.AppendData(buffer, 0, n);
                    await raw.WriteAsync(buffer.AsMemory(0, n), timeout.Token);
                    bytes += n;
                    if (Environment.TickCount64 - lastShown >= 1000)
                    {
                        lastShown = Environment.TickCount64;
                        _context.Progress.SetActivity($"Android Collector app: {MobileTools.Size(bytes)} received");
                    }
                    var start = 0;
                    for (var i = 0; i < n && !stop; i++)
                    {
                        if (buffer[i] != (byte)'\n')
                            continue;
                        Append(line, buffer, start, i - start, ref oversized);
                        start = i + 1;
                        stop = !Feed(line, ref oversized);
                        lines++;
                    }
                    if (!stop)
                        Append(line, buffer, start, n - start, ref oversized);
                }
                if (!stop && (line.Length > 0 || oversized))
                {
                    Feed(line, ref oversized); // a last line with no newline is still a line
                    lines++;
                }
            }
            catch (IOException) when (!any && DateTime.UtcNow < deadline) { /* closed before the app listened: retry */ }
            // Once data has arrived, a timeout or a dropped socket is the END of the stream, not a loss: every artifact the
            // app finished before it is kept (an unfinished one takes the ADB fallback). The unfinished last line is not parsed.
            catch (Exception ex) when (any && !ct.IsCancellationRequested && ex is IOException or SocketException or OperationCanceledException)
            {
                interrupted = ex is OperationCanceledException ? $"the stream timeout ({StreamTimeout})" : $"{ex.GetType().Name}: {ex.Message}";
            }
            if (any || DateTime.UtcNow > deadline)
                break;
            await Task.Delay(500, timeout.Token);
        }
        }
        finally
        {
            // Always: whatever arrived is on disk, hashed and disclosed, even when the read threw.
            try { await raw.FlushAsync(CancellationToken.None); }
            catch (IOException) { /* the size and hash below still describe what was written */ }
            StreamSha256 = Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant();
            StreamBytes = bytes;
            Footprint($"Collector app stream saved to '{streamPath}' exactly as received ({bytes:N0} byte{(bytes == 1 ? "" : "s")}, {lines:N0} line{(lines == 1 ? "" : "s")}, SHA-256 {StreamSha256}). " +
                      (parser.Ended ? "The stream ended normally." : "The stream ended without the app's end record — the collection may be partial.") +
                      (interrupted is null ? "" : $" It was cut off by {interrupted}; artifacts the app had finished are kept, the rest take the ADB fallback.") +
                      (parser.OversizedLines > 0 ? $" {parser.OversizedLines:N0} line{(parser.OversizedLines == 1 ? "" : "s")} longer than {MaxLineBytes / (1024 * 1024)} MiB were not parsed." : ""));
        }

        bool Feed(MemoryStream pending, ref bool tooLong)
        {
            var ok = tooLong
                ? parser.AcceptOversized()
                : parser.Accept(Encoding.UTF8.GetString(pending.GetBuffer(), 0, (int)pending.Length));
            pending.SetLength(0);
            tooLong = false;
            return ok && !parser.Ended;
        }
    }

    /// <summary>Adds bytes to the pending line unless that would cross <see cref="MaxLineBytes"/>; past it the line
    /// is only marked oversized and its bytes are dropped (they are already in the raw file).</summary>
    private static void Append(MemoryStream line, byte[] buffer, int offset, int count, ref bool oversized)
    {
        if (count <= 0 || oversized)
            return;
        if (line.Length + count > MaxLineBytes)
        {
            oversized = true;
            line.SetLength(0);
            return;
        }
        line.Write(buffer, offset, count);
    }

    /// <summary><c>pm path</c>: true = installed, false = not installed (exit 1, nothing printed), null = could not tell
    /// (adb error, timeout, a refused shell).</summary>
    private async Task<bool?> ProbeInstalledAsync(CancellationToken ct)
    {
        var probe = await TryAsync(() => _adb.RunAsync("Collector app", new[] { "shell", "pm", "path", Package }, ct, TimeSpan.FromSeconds(30)));
        if (probe is not { } r)
            return null;
        if (r.StdOut.Contains("package:", StringComparison.Ordinal))
            return true;
        return r.ExitCode is 0 or 1 && r.StdOut.Trim().Length == 0 && r.StdErr.Trim().Length == 0 ? false : null;
    }

    /// <summary>Null on any failure — cleanup must never throw past the finally that runs it.</summary>
    private static async Task<T?> TryAsync<T>(Func<Task<T>> f) where T : struct
    {
        try { return await f(); }
        catch (Exception) { return null; }
    }

    private static async Task TryAsync(Func<Task> f)
    {
        try { await f(); }
        catch (Exception) { /* the uninstall result below is what gets disclosed */ }
    }

    private void Footprint(string detail) => _context.Footprint.Record(FootprintKind.Other, _moduleId, detail);
}
