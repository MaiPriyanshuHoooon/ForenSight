using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Mobile.Android;

/// <summary>
/// Every <c>adb</c> invocation ForenSight makes (Gateway #26 §5). Goes through <see cref="ProcessRunner"/>:
/// argument arrays, timeouts, kill-on-cancel, and one footprint entry per spawn naming the full command —
/// the phone-side changes a scan makes are exactly the adb commands in that log.
///
/// <c>adb shell</c> joins its arguments into ONE command line for the phone's <c>sh</c>, so an argv array
/// on this side does not protect the phone side. Every value ForenSight places in a shell command is
/// therefore either a constant or checked by <see cref="IsSafeShellToken"/> first (package names come
/// FROM the phone, which is evidence, and evidence is untrusted).
/// </summary>
internal sealed partial class AdbClient
{
    public const string Folder = MobileTools.AdbFolder;
    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(60);

    /// <summary>Every adb spawn runs with mDNS discovery off, so a scan never multicasts on the examiner's network
    /// or auto-connects to a phone that is not on the cable. (A server the operator started earlier keeps its own settings.)</summary>
    internal static readonly IReadOnlyDictionary<string, string> QuietEnvironment = new Dictionary<string, string>
    {
        ["ADB_MDNS"] = "0",
        ["ADB_MDNS_AUTO_CONNECT"] = "0",
    };

    private readonly FootprintLog _footprint;
    private readonly string _moduleId;

    public string AdbPath { get; }
    public string Origin { get; }
    public string? Serial { get; }

    private AdbClient(string adbPath, string origin, string? serial, FootprintLog footprint, string moduleId)
    {
        AdbPath = adbPath;
        Origin = origin;
        Serial = serial;
        _footprint = footprint;
        _moduleId = moduleId;
    }

    /// <summary>Null when no adb is available (the caller discloses <see cref="MobileTools.Missing"/>).</summary>
    public static AdbClient? Create(string sidecarBase, string? serial, FootprintLog footprint, string moduleId)
    {
        if (serial is not null && !DeviceTarget.IsSafeIdentifier(serial))
            throw new ArgumentException($"Unsafe device serial '{serial}'.", nameof(serial));
        return MobileTools.Resolve(sidecarBase, Folder, "adb") is { } tool
            ? new AdbClient(tool.Path, tool.Origin, serial, footprint, moduleId)
            : null;
    }

    /// <summary>Runs <c>adb [-s serial] args…</c>.</summary>
    public Task<(int ExitCode, string StdOut, string StdErr)> RunAsync(
        string subArtifact, IReadOnlyList<string> args, CancellationToken ct,
        TimeSpan? timeout = null, Action<string>? stdoutLineSink = null)
    {
        var argv = new List<string>(args.Count + 2);
        if (Serial is not null)
        {
            argv.Add("-s");
            argv.Add(Serial);
        }
        argv.AddRange(args);
        NoteKeyBeforeFirstSpawn();
        return ProcessRunner.RunAsync(AdbPath, argv, _moduleId, subArtifact, _footprint, ct,
            timeout ?? DefaultTimeout, environment: QuietEnvironment, stdoutLineSink: stdoutLineSink);
    }

    /// <summary><c>adb get-state</c>, retried once after a short wait when it is not "device": the first spawn after a <c>kill-server</c> (the discovery step's cleanup)
    /// starts the server, and the phone can take a moment to re-enumerate, so an empty answer then is not yet "not ready".</summary>
    public async Task<(int ExitCode, string StdOut, string StdErr)> GetStateAsync(CancellationToken ct, TimeSpan? retryDelay = null)
    {
        var first = await RunAsync("Device", new[] { "get-state" }, ct, TimeSpan.FromSeconds(30));
        if (first.ExitCode == 0 && first.StdOut.Trim() == "device")
            return first;
        await Task.Delay(retryDelay ?? TimeSpan.FromSeconds(3), ct);
        return await RunAsync("Device", new[] { "get-state" }, ct, TimeSpan.FromSeconds(30));
    }

    /// <summary><c>adb kill-server</c>: stops the host-side server adb started, so nothing keeps listening on
    /// 127.0.0.1:5037 after ForenSight is done. Never throws (it runs from cleanup paths).</summary>
    public async Task StopServerAsync()
    {
        using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            NoteKeyBeforeFirstSpawn();
            var (exit, _, stderr) = await ProcessRunner.RunAsync(AdbPath, new[] { "kill-server" }, _moduleId, "adb server", _footprint, cleanup.Token,
                TimeSpan.FromSeconds(30), environment: QuietEnvironment);
            _footprint.Record(FootprintKind.Other, _moduleId, exit == 0
                ? "Stopped the adb server on this computer (127.0.0.1:5037) with 'adb kill-server'."
                : $"The adb server may still be running on 127.0.0.1:5037. 'adb kill-server' exited {exit}: {MobileTools.Trim(stderr)}.");
        }
        catch (Exception ex)
        {
            _footprint.Record(FootprintKind.Other, _moduleId,
                $"The adb server may still be running on 127.0.0.1:5037. 'adb kill-server' failed ({ex.GetType().Name}).");
        }
    }

    private static readonly object KeyLock = new();
    private static bool? _keyExistedBeforeFirstSpawn;

    /// <summary>Records once per process, before the first adb spawn, whether the key pair already existed — adb creates it on first use.</summary>
    private static void NoteKeyBeforeFirstSpawn()
    {
        lock (KeyLock)
            _keyExistedBeforeFirstSpawn ??= File.Exists(KeyPath());
    }

    internal static string KeyPath()
    {
        var home = Environment.GetEnvironmentVariable("ANDROID_USER_HOME") is { Length: > 0 } androidHome
            ? androidHome
            // DoNotVerify: without it a home folder that does not exist yet comes back as "" and the disclosure would
            // name a RELATIVE path. Never empty: an unresolvable profile is named as '~'.
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile, Environment.SpecialFolderOption.DoNotVerify) is { Length: > 0 } profile
                ? profile : "~", ".android");
        return Path.Combine(home, "adbkey");
    }

    /// <summary>The key's state as observed BEFORE the first adb spawn; "now" only when no adb has run yet.</summary>
    internal static string DescribeKey(bool? existedBeforeFirstSpawn, bool existsNow) =>
        existedBeforeFirstSpawn ?? existsNow ? "already present before ForenSight first started adb" : "created when ForenSight first started adb";

    /// <summary>What running adb leaves on the EXAMINER's computer (not the phone), worded for the footprint log.</summary>
    public static string HostFootprint()
    {
        var key = KeyPath();
        bool? existed;
        lock (KeyLock)
            existed = _keyExistedBeforeFirstSpawn;
        var keyState = DescribeKey(existed, File.Exists(key));
        var log = OperatingSystem.IsWindows()
            ? Path.Combine(Path.GetTempPath(), "adb.log")
            : Path.Combine(Path.GetTempPath(), "adb.<uid>.log");
        return "The adb tool leaves traces on this computer. It runs a server bound to 127.0.0.1:5037 (loopback only) while " +
               "ForenSight uses it, stopped with 'adb kill-server' at the end; it keeps this computer's ADB key pair at " +
               $"'{key}' and '{key}.pub' ({keyState}) — the public half is what the phone " +
               $"stores when USB debugging is allowed; and it writes its own log to '{log}'. mDNS discovery is turned off (ADB_MDNS=0) for every " +
               "adb ForenSight starts, so nothing is multicast on the network. While that server runs, any program or user signed in to this " +
               "computer can connect to 127.0.0.1:5037 and drive the connected phone (adb has no per-user check on the computer's side); " +
               "use a single-user examiner account and run nothing else during a phone scan.";
    }

    /// <summary>Runs <c>adb shell</c> with constant / pre-checked tokens; returns stdout, or null on a
    /// non-zero exit (stderr goes to the footprint so the failure is never silent).</summary>
    public async Task<string?> ShellAsync(string subArtifact, CancellationToken ct, params string[] tokens)
    {
        foreach (var t in tokens)
            if (!IsSafeShellToken(t))
                throw new ArgumentException($"Refusing to pass '{t}' to the phone's shell.", nameof(tokens));
        var (exit, stdout, stderr) = await RunAsync(subArtifact, new[] { "shell" }.Concat(tokens).ToArray(), ct);
        if (exit == 0)
            return stdout;
        // the notification dump's stdout can hold message text (or, unredacted, anything else the phone printed): only stderr is quoted for it
        var said = subArtifact == AndroidNotifications.SubArtifact && stderr.Length == 0 ? "(output not quoted: it can hold message text)" : MobileTools.Trim(stderr.Length > 0 ? stderr : stdout);
        _footprint.Record(FootprintKind.Other, _moduleId,
            $"{subArtifact}: the phone command failed. 'adb shell {string.Join(' ', tokens)}' exited {exit}: {(subArtifact == AndroidWifi.SubArtifact ? AndroidWifi.Redact(said) : said)}");
        return null;
    }

    /// <summary>Like <see cref="ShellAsync"/> but streams stdout line by line to <paramref name="sink"/> (no capture,
    /// so no capture cap) for outputs that grow with the phone — a provider with years of messages. Returns the
    /// exit code; a non-zero exit is disclosed like <see cref="ShellAsync"/>.</summary>
    public async Task<int> ShellStreamAsync(string subArtifact, Action<string> sink, TimeSpan timeout, CancellationToken ct, params string[] tokens)
    {
        foreach (var t in tokens)
            if (!IsSafeShellToken(t))
                throw new ArgumentException($"Refusing to pass '{t}' to the phone's shell.", nameof(tokens));
        var (exit, _, stderr) = await RunAsync(subArtifact, new[] { "shell" }.Concat(tokens).ToArray(), ct, timeout, stdoutLineSink: sink);
        if (exit != 0)
            _footprint.Record(FootprintKind.Other, _moduleId,
                $"{subArtifact}: the phone command failed. 'adb shell {string.Join(' ', tokens)}' exited {exit}: {MobileTools.Trim(stderr)}");
        return exit;
    }

    /// <summary>Letters, digits and <c>._:/=,+%-</c> only — no spaces, quotes, globs, <c>;</c>, <c>|</c>, <c>$</c> or
    /// backticks, so a token cannot become a second command on the phone.</summary>
    public static bool IsSafeShellToken(string token) => SafeToken().IsMatch(token);

    /// <summary>A real Android package name (<c>com.whatsapp</c>), the only device-supplied value ForenSight
    /// ever puts back into a shell command.</summary>
    public static bool IsPackageName(string? name) => name is not null && PackageName().IsMatch(name);


    [GeneratedRegex(@"^[A-Za-z0-9._:/=,+%\-]{1,256}$")]
    private static partial Regex SafeToken();

    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")]
    private static partial Regex PackageName();
}
