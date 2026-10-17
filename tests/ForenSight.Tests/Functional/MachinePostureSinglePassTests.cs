using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Pins Machine Posture's output (verdict, evidence text and order, footprint) to the original multi-pass analyzer,
/// kept verbatim as <see cref="LegacyMachinePostureAnalyzer"/>; every indicator fires, several exceed the 3-sample
/// cap, and matches are interleaved with noise so per-indicator fact order is exercised.
/// </summary>
public sealed class MachinePostureSinglePassTests
{
    private static Fact F(string sub, params (string Key, string? Value)[] fields) =>
        new("crossplatform.filecategory", sub, FactClassification.SystemContextMetric, fields.ToDictionary(f => f.Key, f => f.Value));

    private static Fact Noise(int i) => F("macOS FSEvents", ("path", $"/tmp/{i}"), ("record_type", i % 2 == 0 ? "fsevent" : null));

    internal static List<Fact> EveryIndicator()
    {
        var facts = new List<Fact>();
        void Add(Fact f) { facts.Add(f); facts.Add(Noise(facts.Count)); }
        Add(F("Dark-Web Apps", ("record_type", "tor configuration"), ("uses_bridges", "True"), ("bridge_transports", "obfs4, snowflake"), ("tor_last_written_utc", "2026-08-20T14:32:11Z"), ("data_directory", "/Users/a/tor")));
        Add(F("Dark-Web Apps", ("record_type", "tor configuration"), ("uses_bridges", "False"), ("data_directory", "/Users/b/tor")));
        Add(F("Dark-Web Apps", ("record_type", "tor configuration"), ("uses_bridges", "True"), ("bridge_transports", "meek"), ("tor_last_written_raw", "0x1234")));
        Add(F("AF", ("record_type", "anti-forensic tool config"), ("tool", "BleachBit"), ("free_space_overwrite_enabled", "True"), ("config_last_written_utc", "2026-08-01")));
        for (var i = 0; i < 4; i++) Add(F("AF", ("record_type", "anti-forensic tool config"), ("tool", i == 2 ? null : $"Eraser{i}")));
        Add(F("AF", ("record_type", "container history"), ("tool", "VeraCrypt"), ("volume_path", @"\\server\share\c.hc"), ("remote_path", "True")));
        Add(F("AF", ("record_type", "container history"), ("tool", "VeraCrypt"), ("volume_path", "/Volumes/USB/a.hc"), ("currently_present", "False")));
        for (var i = 0; i < 3; i++) Add(F("AF", ("record_type", "container history"), ("tool", "TrueCrypt"), ("volume_path", i == 1 ? null : $"/v/{i}.tc"), ("currently_present", "True")));
        Add(F("P2P", ("record_type", "torrent activity"), ("torrent_name", "a"), ("share_ratio", "5.333"), ("client", "qBittorrent")));
        Add(F("P2P", ("record_type", "torrent activity"), ("torrent_name", "b"), ("share_ratio", MachinePostureAnalyzer.UploadedWithNoDownload), ("client", "Transmission")));
        Add(F("P2P", ("record_type", "torrent activity"), ("torrent_name", "c"), ("share_ratio", "0.074"), ("client", "qBittorrent")));
        Add(F("P2P", ("record_type", "torrent activity"), ("torrent_name", "d"), ("share_ratio", "1.0"), ("client", "uTorrent")));
        Add(F("P2P", ("record_type", "torrent activity"), ("torrent_name", "e"), ("share_ratio", "12e0"), ("client", "Deluge")));
        Add(F("P2P", ("record_type", "torrent activity"), ("torrent_name", "f"), ("share_ratio", "2.5"), ("client", "Deluge")));
        for (var i = 0; i < 4; i++) Add(F("VPN", ("record_type", "vpn profile"), ("vpn_type", "WireGuard"), ("provider_hint", i == 1 ? null : $"Mullvad{i}"), ("endpoints", $"10.0.0.{i}:51820")));
        Add(F("Wallets", ("category", "Crypto Wallet Files"), ("app", "Electrum"), ("address", "bc1qwatched; 1NotListed ;0xAbCdEf0000000000000000000000000000000001")));
        Add(F("Wallets", ("category", "Crypto Wallet Apps")));
        Add(F("Wallets", ("category", "Crypto Wallet Files"), ("eth_addresses", "0xabcdef0000000000000000000000000000000001"), ("sol_addresses", "SoLWatched111")));
        Add(F("Browser", ("address", "")));
        Add(F("Browser", ("sol_addresses", "SoLWatched111;;bc1qwatched")));
        Add(F("VM", ("record_type", "vm inventory"), ("vm_name", "Ubuntu"), ("config_path", "/Volumes/EXT/u.vmx"), ("config_present", "False")));
        Add(F("VM", ("record_type", "vm inventory"), ("vm_name", "Kali"), ("config_path", "/Users/a/k.vmx"), ("config_present", "True")));
        Add(F("VM", ("record_type", "virtual disk header"), ("disk_format", "VMDK"), ("path", "/Users/a/d.vmdk")));
        Add(F("Cloud", ("record_type", "cloud-only file census"), ("cloud_root", "~/iCloud"), ("cloud_only_files", "0"), ("files_sampled", "10")));
        Add(F("Cloud", ("record_type", "cloud-only file census"), ("cloud_root", "~/Dropbox"), ("cloud_only_files", "1220"), ("files_sampled", "1266")));
        return facts;
    }

    private static List<Fact> WeakOnly() =>
    [
        F("Dark-Web Apps", ("record_type", "tor configuration"), ("uses_bridges", "False"), ("data_directory", "/tor")),
        F("AF", ("record_type", "anti-forensic tool config"), ("tool", "Eraser")),
        F("AF", ("record_type", "container history"), ("tool", "VeraCrypt"), ("volume_path", "/v.hc"), ("currently_present", "True")),
        F("P2P", ("record_type", "torrent activity"), ("torrent_name", "x"), ("share_ratio", "0.5"), ("client", "qBittorrent")),
        F("VPN", ("record_type", "vpn profile"), ("endpoints", "1.2.3.4")),
    ];

    private static string Canonical(IEnumerable<Fact> facts, string? sidecar, IAnalyzerModule? analyzer = null)
    {
        var footprint = new FootprintLog();
        var context = new AnalysisContext
        {
            Facts = facts.ToList(), Footprint = footprint, Progress = new ProgressBroadcaster(),
            SidecarBaseDirectory = sidecar ?? Path.Combine(Path.GetTempPath(), "no-such-sidecar-" + Guid.NewGuid()),
        };
        var findings = (analyzer ?? new MachinePostureAnalyzer()).AnalyzeAsync(context, CancellationToken.None).GetAwaiter().GetResult();
        var sb = new StringBuilder();
        foreach (var f in findings)
        {
            sb.Append(f.ModuleId).Append('|').Append(f.SubArtifact).Append('|').Append(f.Classification).Append('|').Append(f.Severity).Append('\n');
            foreach (var (k, v) in f.Fields) sb.Append(k).Append('=').Append(v ?? "<null>").Append('\n');
        }
        foreach (var e in footprint.Snapshot())
            sb.Append(e.Kind).Append('|').Append(e.ModuleId).Append('|').Append(sidecar is null ? e.Detail : e.Detail.Replace(sidecar, "<sidecar>")).Append('\n');
        return sb.ToString();
    }

    // New single pass and old multi-pass must render identically; the output must also be non-trivial.
    private static void AssertSameAsLegacy(List<Fact> facts, string? sidecar, string mustContain)
    {
        var actual = Canonical(facts, sidecar);
        Assert.Equal(Canonical(facts, sidecar, new LegacyMachinePostureAnalyzer()), actual);
        Assert.Contains(mustContain, actual);
    }

    private static string WithWatchlist(Func<string, string> run)
    {
        var dir = Directory.CreateTempSubdirectory("posture-");
        try
        {
            Directory.CreateDirectory(Path.Combine(dir.FullName, "crypto-addresses"));
            File.WriteAllLines(Path.Combine(dir.FullName, "crypto-addresses", "seized.high.txt"),
                ["bc1qwatched", "0xABCDEF0000000000000000000000000000000001,exchange", "SoLWatched111"]);
            return run(dir.FullName);
        }
        finally { dir.Delete(recursive: true); }
    }

    [Fact]
    public void Every_indicator_with_a_watchlist_matches_the_multi_pass_output() =>
        WithWatchlist(dir => { AssertSameAsLegacy(EveryIndicator(), dir, "Wallet address on a loaded watchlist — "); return ""; });

    [Fact]
    public void Every_indicator_without_a_watchlist_matches_the_multi_pass_output() =>
        AssertSameAsLegacy(EveryIndicator(), null, "DELIBERATE ANTI-FORENSIC");

    [Fact]
    public void Weak_only_and_empty_inputs_match_the_multi_pass_output()
    {
        AssertSameAsLegacy(WeakOnly(), null, "verdict=");
        AssertSameAsLegacy([Noise(0), Noise(1)], null, "no posture indicator was present");
        AssertSameAsLegacy([], null, "no posture indicator was present");
    }

    [Theory]
    [InlineData(1)] [InlineData(2)] [InlineData(3)] [InlineData(4)] [InlineData(5)]
    public void Shuffled_subsets_match_the_multi_pass_output(int seed) =>
        WithWatchlist(dir =>
        {
            var rnd = new Random(seed);
            var subset = EveryIndicator().Where(_ => rnd.Next(3) > 0).OrderBy(_ => rnd.Next()).ToList();
            AssertSameAsLegacy(subset, dir, "|analyzers.posture|");
            return "";
        });
}
