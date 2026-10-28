using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Fake phone tools for the sandbox (no phone, no Android SDK, no libimobiledevice). Each fake is a
/// POSIX shell script placed where <c>MobileTools.Resolve</c> looks for the real one
/// (<c>&lt;sidecar&gt;/mobile/adb/&lt;rid&gt;/adb</c>), replaying recorded output per command and logging
/// every argv it was given to <c>calls.log</c>, so a test can assert exactly what touched the "phone".
/// Unix-only (the real tools are native binaries; a .cmd stand-in would not be found as adb.exe).
/// </summary>
internal sealed class FakeAdb : IDisposable
{
    public string Sidecar { get; }
    public string Dir { get; }
    public string CallsLog => Path.Combine(Dir, "calls.log");
    public string EnvLog => Path.Combine(Dir, "env.log");
    public string NonceFile => Path.Combine(Dir, "nonce");
    public string AuthFile => Path.Combine(Dir, "auth");

    /// <summary>What the host sent as the first line of the connection (the secret), and whether it matched.</summary>
    public string? ReceivedSecret { get; private set; }
    public bool? SecretMatched { get; private set; }
    private readonly TcpListener? _listener;
    private readonly Task? _server;

    public int Port { get; }

    /// <param name="responses">argv substring → stdout to print (first match wins, checked in order).</param>
    /// <param name="agentLines">Lines the fake Collector app streams after its hello; null = no agent (forward fails).</param>
    /// <param name="preinstalled">The Collector package is already on the "phone" before the run starts.</param>
    /// <param name="failing">argv substrings that exit 1 (checked before everything else).</param>
    /// <param name="installHangs">'adb install' puts the package on the phone and then never returns.</param>
    /// <param name="streamEnd">After the lines: null closes normally, "reset" drops the socket (RST), "stall" keeps it open, silent.</param>
    public FakeAdb(string root, IReadOnlyList<(string Match, string Output)> responses, IReadOnlyList<string>? agentLines, bool withApk = true,
        bool preinstalled = false, bool installHangs = false, IReadOnlyList<string>? failing = null, string? streamEnd = null, string serial = "R58N91XYZAB", string devicesProps = "usb:1-1 product:a54xnsxx model:SM_A546E device:a54x transport_id:1")
    {
        Sidecar = Path.Combine(root, "sidecar");
        var toolDir = Path.Combine(Sidecar, "mobile", "adb", ForenSight.Modules.Mobile.MobileTools.Rid);
        Directory.CreateDirectory(toolDir);
        Dir = Path.Combine(root, "fake-adb");
        Directory.CreateDirectory(Dir);

        if (withApk)
        {
            var apk = Path.Combine(Sidecar, "mobile", "forensight-collector.apk");
            File.WriteAllBytes(apk, Encoding.ASCII.GetBytes("fake apk for tests"));
            ApkSha256 = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(apk))).ToLowerInvariant();
        }

        if (agentLines is not null)
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _server = Task.Run(() => ServeAsync(agentLines, streamEnd));
        }

        var sb = new StringBuilder("#!/bin/sh\n");
        sb.Append($"printf '%s\\n' \"$*\" >> '{CallsLog}'\n");
        sb.Append($"printf 'ADB_MDNS=%s ADB_MDNS_AUTO_CONNECT=%s\\n' \"$ADB_MDNS\" \"$ADB_MDNS_AUTO_CONNECT\" >> '{EnvLog}'\n");
        sb.Append("case \"$*\" in\n");
        // Commands that fail on this "phone" (argv substring → exit 1, message on stderr).
        foreach (var match in failing ?? Array.Empty<string>())
            sb.Append($"  *\"{match}\"*) echo 'error: refused by the fake phone' >&2; exit 1;;\n");
        // The Collector app lifecycle, answered generically.
        // The package's presence is a marker file, so install / pm path / uninstall agree with each other.
        if (preinstalled)
            File.WriteAllText(InstalledMarker, "");
        sb.Append($"  *\"pm path app.forensight.collector\"*) [ -f '{InstalledMarker}' ] || exit 1; echo package:/data/app/~~x/app.forensight.collector/base.apk; exit 0;;\n");
        sb.Append(installHangs
            ? $"  *\" install -g\"*) touch '{InstalledMarker}'; sleep 60; exit 0;;\n"
            : $"  *\" install -g\"*) touch '{InstalledMarker}'; echo 'Performing Streamed Install'; echo Success; exit 0;;\n");
        sb.Append($"  *\"uninstall app.forensight.collector\"*) rm -f '{InstalledMarker}'; echo Success; exit 0;;\n");
        sb.Append(agentLines is null
            ? "  *\"forward tcp:0\"*) echo 'error: cannot bind' >&2; exit 1;;\n"
            : $"  *\"forward tcp:0\"*) echo {Port}; exit 0;;\n");
        sb.Append($"  *\"am start\"*) printf '%s' \"$(echo \"$*\" | sed 's/.*--es nonce \\([0-9a-f]*\\).*/\\1/')\" > '{NonceFile}.tmp'; " +
                  $"printf '%s' \"$(echo \"$*\" | sed 's/.*--es auth \\([0-9a-f]*\\).*/\\1/')\" > '{AuthFile}'; mv '{NonceFile}.tmp' '{NonceFile}'; echo 'Status: ok'; exit 0;;\n");
        foreach (var (match, output) in responses)
        {
            var file = Path.Combine(Dir, "out-" + Guid.NewGuid().ToString("N"));
            File.WriteAllText(file, output);
            sb.Append($"  *\"{match}\"*) cat '{file}'; exit 0;;\n");
        }
        sb.Append($"  *\"devices -l\"*) printf 'List of devices attached\\n%s device %s\\n\\n' '{serial}' '{devicesProps}'; exit 0;;\n");
        sb.Append("  *) exit 0;;\n");
        sb.Append("esac\n");
        var script = Path.Combine(toolDir, "adb");
        File.WriteAllText(script, sb.ToString());
        File.SetUnixFileMode(script, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    public string? ApkSha256 { get; }

    public string InstalledMarker => Path.Combine(Dir, "installed");

    /// <summary>Whether the Collector package is on the fake phone right now.</summary>
    public bool CollectorInstalled => File.Exists(InstalledMarker);

    /// <summary>The mDNS environment each adb spawn saw, one line per spawn.</summary>
    public string[] Environments => File.Exists(EnvLog) ? File.ReadAllLines(EnvLog) : Array.Empty<string>();

    public string[] Calls => File.Exists(CallsLog) ? File.ReadAllLines(CallsLog) : Array.Empty<string>();

    private async Task ServeAsync(IReadOnlyList<string> lines, string? streamEnd)
    {
        try
        {
            using var client = await _listener!.AcceptTcpClientAsync();
            for (var i = 0; i < 200 && !File.Exists(NonceFile); i++)
                await Task.Delay(50);
            var nonce = File.Exists(NonceFile) ? File.ReadAllText(NonceFile).Trim() : "";
            var auth = File.Exists(AuthFile) ? File.ReadAllText(AuthFile).Trim() : "";
            // Like the real app (PROTOCOL.md): the first line from the host is the secret whose SHA-256 'am start' carried.
            var stream = client.GetStream();
            var first = new List<byte>();
            int b;
            while (first.Count < 256 && (b = stream.ReadByte()) is >= 0 and not '\n')
                first.Add((byte)b);
            ReceivedSecret = Encoding.ASCII.GetString(first.ToArray());
            SecretMatched = Convert.ToHexString(SHA256.HashData(first.ToArray())).Equals(auth, StringComparison.OrdinalIgnoreCase);
            if (SecretMatched != true)
                return; // closes without a word, as the app does
            await using var w = new StreamWriter(stream, new UTF8Encoding(false)) { NewLine = "\n" };
            await w.WriteLineAsync($"{{\"t\":\"hello\",\"nonce\":\"{nonce}\",\"protocol\":{ForenSight.Modules.Mobile.Android.AgentStreamParser.Protocol},\"agent_version\":\"1.0\",\"sdk\":34}}");
            foreach (var l in lines)
                await w.WriteLineAsync(l);
            await w.FlushAsync();
            if (streamEnd == "reset")
            {
                await w.WriteAsync("{\"t\":\"sms\",\"id\":9"); // a half-written record, then the connection drops
                await w.FlushAsync();
                client.Client.LingerState = new LingerOption(true, 0); // close = RST, a socket error on the host's read
                client.Client.Close();
            }
            else if (streamEnd == "stall")
                await Task.Delay(TimeSpan.FromSeconds(20)); // the app hangs: the host's stream timeout must end it
        }
        catch (Exception) { /* the test asserts on what the host saw */ }
    }

    public void Dispose()
    {
        _listener?.Stop();
        try { _server?.Wait(TimeSpan.FromSeconds(5)); } catch (AggregateException) { }
    }
}

/// <summary>Tests that set process-wide phone test seams (<c>CollectorSession.PinnedApkSha256Override</c>,
/// <c>IosPhoneModule.BackupTimeout</c>) run one at a time.</summary>
[Xunit.CollectionDefinition(Name, DisableParallelization = true)]
public sealed class CollectorApkPin
{
    public const string Name = "Collector APK pin";
}
