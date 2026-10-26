using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using ForenSight.Core;

namespace ForenSight.Modules.Mobile.Android;

/// <summary>
/// The Collector app's lifecycle on the phone (Gateway #26 §5, android-collector/PROTOCOL.md):
/// verify the pinned APK → <c>install -r -g</c> → app-ops grant for usage stats → <c>forward</c> →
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

    /// <summary>SHA-256 of the released forensight-collector.apk. EMPTY until the APK is built and signed
    /// (it cannot be built in the cloud sandbox) — while empty, the agent is refused and every artifact
    /// takes the ADB fallback, disclosed. Set this in the same commit that ships the APK.</summary>
    public const string PinnedApkSha256 = "";

    /// <summary>Test seam: a fake APK's hash. Never set by a shipped entry point.</summary>
    internal static string? PinnedApkSha256Override { get; set; }

    private static readonly TimeSpan ConnectWindow = TimeSpan.FromSeconds(20);
    private static readonly TimeSpan StreamTimeout = TimeSpan.FromMinutes(30);

    private readonly AdbClient _adb;
    private readonly CollectionContext _context;
    private readonly string _moduleId;

    public CollectorSession(AdbClient adb, CollectionContext context, string moduleId)
    {
        _adb = adb;
        _context = context;
        _moduleId = moduleId;
    }

    /// <summary>Why the agent did not run, or null when it ran. Disclosed by the module.</summary>
    public string? Refusal { get; private set; }

    /// <summary>Path of the saved raw stream inside the case folder.</summary>
    public string? StreamPath { get; private set; }

    public string? StreamSha256 { get; private set; }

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
        var actual = Convert.ToHexString(SHA256.HashData(await File.ReadAllBytesAsync(apk, ct))).ToLowerInvariant();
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

        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        var socketName = "forensight-" + nonce;
        int? port = null;
        var installed = false;
        try
        {
            Footprint($"Installing the ForenSight Collector app ({Package}, SHA-256 {actual}) with runtime permissions granted (-g). " +
                      "The phone's package manager records this install and the uninstall that follows.");
            var (exit, stdout, stderr) = await _adb.RunAsync("Collector app", new[] { "install", "-r", "-g", apk }, ct, TimeSpan.FromMinutes(3));
            if (exit != 0 || !stdout.Contains("Success", StringComparison.Ordinal))
            {
                Refusal = $"'adb install' failed (exit {exit}): {AdbClient.Trim(stderr.Length > 0 ? stderr : stdout)} — Play Protect or an OEM policy may have blocked it";
                installed = await IsInstalledAsync(ct); // a half-finished install still gets removed below
                return null;
            }
            installed = true;

            await _adb.ShellAsync("Collector app", ct, "appops", "set", Package, "GET_USAGE_STATS", "allow");

            (exit, stdout, stderr) = await _adb.RunAsync("Collector app", new[] { "forward", "tcp:0", "localabstract:" + socketName }, ct);
            if (exit != 0 || !int.TryParse(stdout.Trim(), out var p) || p is <= 0 or > 65535)
            {
                Refusal = $"'adb forward' failed (exit {exit}): {AdbClient.Trim(stderr.Length > 0 ? stderr : stdout)}";
                return null;
            }
            port = p;
            Footprint($"adb forwarded 127.0.0.1:{p} (this computer, loopback only) to the app's abstract socket '{socketName}' on the phone over USB. " +
                      "No network interface is used; the app has no INTERNET permission.");

            if (await _adb.ShellAsync("Collector app", ct, "am", "start", "-W", "-n", Activity, "--es", "nonce", nonce) is null)
            {
                Refusal = "the Collector app could not be started ('am start' failed)";
                return null;
            }

            var parser = new AgentStreamParser(_moduleId, nonce);
            Directory.CreateDirectory(phoneFolder);
            StreamPath = Path.Combine(phoneFolder, "collector-stream.ndjson");
            await ReadStreamAsync(p, parser, StreamPath, ct);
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
            if (installed)
            {
                await TryAsync(() => _adb.ShellAsync("Collector app cleanup", cleanup.Token, "am", "force-stop", Package));
                var removed = await TryAsync(() => _adb.RunAsync("Collector app cleanup", new[] { "uninstall", Package }, cleanup.Token));
                Footprint(removed is { ExitCode: 0 } r && r.StdOut.Contains("Success", StringComparison.Ordinal)
                    ? $"Uninstalled the Collector app ({Package}) from the phone."
                    : $"UNINSTALL NOT CONFIRMED: the Collector app ({Package}) may still be installed on the phone. Remove it with 'adb uninstall {Package}' or from Settings → Apps.");
            }
        }
    }

    private async Task ReadStreamAsync(int port, AgentStreamParser parser, string streamPath, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(StreamTimeout);
        await using var raw = new FileStream(streamPath, FileMode.CreateNew, FileAccess.Write, FileShare.Read);
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        long lines = 0;
        var deadline = DateTime.UtcNow + ConnectWindow;
        // adb accepts the forward at once but closes it while the app's server socket does not exist yet,
        // so an immediately-empty connection is retried until the app is listening.
        while (true)
        {
            using var client = new TcpClient(AddressFamily.InterNetwork);
            try { await client.ConnectAsync(IPAddress.Loopback, port, timeout.Token); }
            catch (SocketException) when (DateTime.UtcNow < deadline)
            {
                await Task.Delay(500, timeout.Token);
                continue;
            }
            using var reader = new StreamReader(client.GetStream(), new UTF8Encoding(false));
            string? line;
            var any = false;
            while ((line = await reader.ReadLineAsync(timeout.Token)) is not null)
            {
                any = true;
                var bytes = Encoding.UTF8.GetBytes(line + "\n");
                sha.AppendData(bytes);
                await raw.WriteAsync(bytes, timeout.Token);
                lines++;
                if (!parser.Accept(line) || parser.Ended)
                    break;
            }
            if (any || DateTime.UtcNow > deadline)
                break;
            await Task.Delay(500, timeout.Token);
        }
        await raw.FlushAsync(timeout.Token);
        StreamSha256 = Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant();
        Footprint($"Collector app stream saved to '{streamPath}' ({lines:N0} line(s), SHA-256 {StreamSha256}). " +
                  (parser.Ended ? "The stream ended normally." : "The stream ended WITHOUT the app's end record — the collection may be partial."));
    }

    private async Task<bool> IsInstalledAsync(CancellationToken ct) =>
        await _adb.ShellAsync("Collector app", ct, "pm", "path", Package) is { } o && o.Contains("package:", StringComparison.Ordinal);

    private static async Task<T?> TryAsync<T>(Func<Task<T>> f)
    {
        try { return await f(); }
        catch (Exception) { return default; }
    }

    private void Footprint(string detail) => _context.Footprint.Record(FootprintKind.Other, _moduleId, detail);
}
