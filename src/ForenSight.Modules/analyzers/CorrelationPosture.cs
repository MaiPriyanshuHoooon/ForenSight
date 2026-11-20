using System.Text;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Analyzers;

// docs/gateways/correlation-engine.md §4c: COR-POSTURE-01 (machine-wide concealment count) and the unscored Off-host Evidence facts.

/// <summary>One scored concealment signal: its label, weight, the record count and the first records that name it.</summary>
internal sealed record PostureSignal(string Key, string Label, int Weight, int Count, string Sample, int[] Cited, bool HasHigh);

internal sealed record PostureResult(Fact? Finding, int[] Cited, string Status, IReadOnlyList<Fact> OffHost, IReadOnlyList<PostureSignal>? Signals = null);   // Signals: every signal found, before supersession (the verdict applies its own table)

internal static class CorrelationPosture
{
    public const string RuleId = "COR-POSTURE-01", RuleName = "Machine-Wide Privacy and Data-Removal Signals", FindingId = RuleId + "#1";
    public const int HighScore = 9;
    private const int SampleCap = 3;

    /// <summary>Modules whose absence leaves a signal family unexamined; a run without them cannot show those signals.</summary>
    public static readonly string[] SourceModules = { "crossplatform.filecategory", "crossplatform.encryption" };

    private sealed record Spec(string Key, string Label, int Weight, Func<Fact, string?, string?, bool> Match, Func<Fact, string> Evidence, int MinimumCount = 1);

    private static string? V(Fact f, string k) => f.Fields.GetValueOrDefault(k);

    private static double Ratio(Fact f) =>
        double.TryParse(V(f, "share_ratio"), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var v) ? v : 0;

    private static readonly string[] AddressFields = { "address", "eth_addresses", "sol_addresses" };

    private static IEnumerable<string> WatchlistedAddresses(Fact fact, CryptoWatchlist watchlist)
    {
        foreach (var field in AddressFields)
        {
            if (!fact.Fields.TryGetValue(field, out var value) || string.IsNullOrEmpty(value)) continue;
            foreach (var address in value.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                if (watchlist.Match(address) is { } hit) yield return $"{address} on list '{hit.ListName}'";
        }
    }

    /// <summary>The same indicators and weights the retired Machine Posture analyzer scored (concealment only).</summary>
    private static Spec[] Specs(CryptoWatchlist watchlist)
    {
        var specs = new List<Spec>
        {
            new("tor", "Tor set up with bridges", 3,
                (f, rt, _) => rt == "tor configuration" && V(f, "uses_bridges") == "True",
                f => $"bridge transports: {V(f, "bridge_transports")}; Tor state last written {V(f, "tor_last_written_utc") ?? V(f, "tor_last_written_raw")}"),
            new("tor-present", "Tor installed", 2, (_, rt, _) => rt == "tor configuration", f => $"data directory {V(f, "data_directory")}"),
            new("wiper-freespace", "Wiper set to overwrite free space", 3,
                (f, rt, _) => rt == "anti-forensic tool config" && V(f, "free_space_overwrite_enabled") == "True",
                f => $"{V(f, "tool")}, config last written {V(f, "config_last_written_utc")}"),
            new("wiper", "Data-wiping program present", 2, (_, rt, _) => rt == "anti-forensic tool config", f => V(f, "tool") ?? "unknown tool"),
            new("container-offhost", "Encrypted container on media not attached to this device", 3,
                (f, rt, _) => rt == "container history" && (V(f, "currently_present") == "False" || V(f, "remote_path") == "True"),
                f => $"{V(f, "tool")} recorded {V(f, "volume_path")}"),
            new("container", "Encrypted container history found", 2, (_, rt, _) => rt == "container history", f => V(f, "volume_path") ?? "recorded volume"),
            new("torrent-seeding", "Torrent uploaded more than it downloaded", 3,
                (f, rt, _) => rt == "torrent activity" && (Ratio(f) > 1.0 || V(f, "share_ratio") == TorrentResumeCollector.UploadedWithNoDownload),
                f => $"'{V(f, "torrent_name")}' share ratio {V(f, "share_ratio")}"),
            new("torrent", "Torrent client activity recorded", 2, (_, rt, _) => rt == "torrent activity", f => $"{V(f, "client")}, '{V(f, "torrent_name")}'"),
            new("vpn-multi", "Several VPN profiles set up", 2, (_, rt, _) => rt == "vpn profile",
                f => $"{V(f, "vpn_type")} → {V(f, "provider_hint") ?? V(f, "endpoints")}", MinimumCount: 2),
            new("vpn", "VPN set up", 1, (_, rt, _) => rt == "vpn profile", f => V(f, "provider_hint") ?? "configured endpoint"),
            new("wallet", "Cryptocurrency wallet found", 2, (_, _, cat) => cat is "Crypto Wallet Files" or "Crypto Wallet Apps", f => V(f, "app") ?? "wallet"),
        };
        if (watchlist.HasAnyList)
            specs.Add(new("watchlist", "Wallet address on a loaded watchlist", 3,
                (f, _, _) => WatchlistedAddresses(f, watchlist).Any(), f => string.Join(", ", WatchlistedAddresses(f, watchlist).Take(3))));
        return specs.ToArray();
    }

    /// <summary>The weaker of a pair describing one artifact is dropped, so one artifact never scores twice.</summary>
    private static readonly Dictionary<string, string> SupersededBy = new(StringComparer.Ordinal)
    {
        ["tor-present"] = "tor", ["wiper"] = "wiper-freespace", ["container"] = "container-offhost", ["torrent"] = "torrent-seeding", ["vpn"] = "vpn-multi",
    };

    /// <summary>Scores the concealment signals over the facts and lists the off-host evidence; moduleRows is the per-module fact count of this run.</summary>
    public static PostureResult Evaluate(IReadOnlyList<Fact> facts, CryptoWatchlist watchlist, IReadOnlyDictionary<string, int> moduleRows, bool ruleOn)
    {
        var missing = SourceModules.Where(m => !moduleRows.ContainsKey(m)).ToArray();
        var offHost = OffHostFacts(facts);
        if (!ruleOn) return new PostureResult(null, Array.Empty<int>(), "", offHost);
        var specs = Specs(watchlist);
        var hits = new List<int>?[specs.Length];
        for (var i = 0; i < facts.Count; i++)
        {
            var f = facts[i];
            if (f.ModuleId == CorrelationTable.ModuleId) continue;
            var rt = V(f, "record_type");
            var cat = V(f, "category");
            for (var s = 0; s < specs.Length; s++)
                if (specs[s].Match(f, rt, cat)) (hits[s] ??= new List<int>()).Add(i);
        }
        var found = new List<PostureSignal>();
        for (var s = 0; s < specs.Length; s++)
        {
            var h = hits[s];
            if (h is null || h.Count < specs[s].MinimumCount) continue;
            var ordered = h.Select(i => (Text: CorrelationEngine.Esc(specs[s].Evidence(facts[i])), Index: i)).OrderBy(x => x.Text, StringComparer.Ordinal).ThenBy(x => x.Index).Take(SampleCap).ToArray();   // text order, so a shuffled input lists the same samples
            var cited = ordered.Select(x => x.Index).ToArray();
            var sample = string.Join("; ", ordered.Select(x => x.Text));
            if (h.Count > SampleCap) sample += $" (+{h.Count - SampleCap} more)";
            found.Add(new PostureSignal(specs[s].Key, specs[s].Label, specs[s].Weight, h.Count, sample, cited, h.Any(i => facts[i].Severity is { } sv && sv >= Severity.High)));
        }
        var present = found.Select(x => x.Key).ToHashSet(StringComparer.Ordinal);
        var counted = found.Where(x => !(SupersededBy.TryGetValue(x.Key, out var stronger) && present.Contains(stronger))).ToList();
        if (counted.Count == 0)
        {
            var status = missing.Length > 0 ? $"not evaluable: {string.Join(", ", missing)} did not run" : "evaluated, no match";
            return new PostureResult(null, Array.Empty<int>(), status, offHost);
        }
        var score = counted.Sum(x => x.Weight);
        var constituentHigh = counted.Any(x => x.HasHigh);
        var severity = score >= HighScore && constituentHigh ? Severity.High : Severity.Medium;
        var citedAll = counted.SelectMany(x => x.Cited).Distinct().OrderBy(i => i).ToArray();
        var steps = Steps(counted, facts);
        var finding = new Fact(CorrelationTable.ModuleId, CorrelationTable.FindingSub, FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["title"] = $"Privacy and data-removal signals on this machine ({counted.Count})",
                ["rule_id"] = RuleId,
                ["finding_id"] = FindingId,
                ["triage_group"] = Triage.Hiding.ToString(),
                ["triage_group_label"] = CorrelationTable.GroupLabel(Triage.Hiding),
                ["completeness"] = $"{counted.Count} {(counted.Count == 1 ? "signal" : "signals")}, weighted count {score}",
                ["sources"] = citedAll.Select(i => facts[i].SubArtifact).Distinct().Count().ToString(),
                ["steps"] = steps,
                ["evidence"] = string.Join("\n", counted.Select(x => $"{x.Label} (weight {x.Weight}) - {x.Sample}")),
                ["other_explanations"] = "Each signal is common on its own (a privacy browser, a VPN, a torrent client, a wallet app). The weighted count only summarises them together.\n" +
                                         "A module that did not run could not contribute signals; see the not examined list.",
                ["label"] = CorrelationTable.Label,
                ["posture_score"] = score.ToString(),
                ["posture_signals"] = counted.Count.ToString(),
                ["not_examined"] = string.Join(",", missing),
            }, severity);
        return new PostureResult(finding, citedAll, $"evaluated, 1 found" + (missing.Length > 0 ? $"; not examined: {string.Join(", ", missing)}" : ""), offHost, found);
    }

    private static string Steps(List<PostureSignal> signals, IReadOnlyList<Fact> facts)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartArray();
            foreach (var s in signals)
            {
                var src = facts[s.Cited[0]];
                w.WriteStartObject();
                w.WriteString("step", s.Label);
                w.WriteString("module", src.ModuleId);
                w.WriteString("sub_artifact", src.SubArtifact);
                w.WriteNull("act_utc");
                w.WriteString("time_kind", "undated");
                w.WriteString("item", s.Sample);
                w.WriteNull("link_type");
                w.WriteNumber("record_count", s.Count);
                w.WriteString("signal", $"weight {s.Weight}");
                w.WriteEndObject();
            }
            w.WriteEndArray();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    // ---- Off-host evidence ----------------------------------------------------------------------

    private static readonly (string Needle, string Name)[] CloudProviders =
    {
        ("com~apple~clouddocs", "iCloud Drive"), ("mobile documents", "iCloud Drive"), ("icloud", "iCloud Drive"), ("onedrive", "OneDrive"),
        ("dropbox", "Dropbox"), ("google drive", "Google Drive"), ("googledrive", "Google Drive"), ("nextcloud", "Nextcloud"), ("pcloud", "pCloud"), ("mega", "MEGA"), ("megasync", "MEGA"),
    };

    /// <summary>The provider whose name starts a whole folder name on the path; "megan" is not MEGA.</summary>
    private static string? ProviderOf(string root)
    {
        foreach (var seg in root.Split(new[] { '/', '\\' }, StringSplitOptions.RemoveEmptyEntries))
            foreach (var (n, name) in CloudProviders)
                if (seg.StartsWith(n, StringComparison.OrdinalIgnoreCase) && (seg.Length == n.Length || !char.IsLetter(seg[n.Length]))) return name;
        return null;
    }

    private static string Leaf(string? p)
    {
        if (string.IsNullOrWhiteSpace(p)) return "(not recorded)";
        var t = p.TrimEnd('/', '\\');
        var cut = t.LastIndexOfAny(new[] { '/', '\\' });
        return cut >= 0 && cut < t.Length - 1 ? t[(cut + 1)..] : t;
    }

    /// <summary>The volume or share a path sits on: /Volumes/X, X:, \\host\share, else the whole path.</summary>
    private static string VolumeOf(string path)
    {
        var parts = path.Split(new[] { '/', '\\' }, StringSplitOptions.RemoveEmptyEntries);
        if (path.StartsWith("//") || path.StartsWith(@"\\")) return parts.Length >= 2 ? $@"\\{parts[0]}\{parts[1]}" : path;
        if (path.Length >= 2 && path[1] == ':') return path[..2];
        if (path.StartsWith('/') && parts.Length >= 3 && parts[0] == "media") return "/media/" + parts[1] + "/" + parts[2];   // /media/<user>/<LABEL>
        if (path.StartsWith('/') && parts.Length >= 4 && parts[0] == "run" && parts[1] == "media") return "/run/media/" + parts[2] + "/" + parts[3];
        if (parts.Length >= 2 && parts[0] is "Volumes" or "media" or "mnt" && path.StartsWith('/')) return "/" + parts[0] + "/" + parts[1];
        return path;
    }

    private static Fact OffHost(string kind, string item, string location, string reason, Fact src, string? sourcePath) =>
        new(CorrelationTable.ModuleId, CorrelationTable.OffHostSub, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["item_kind"] = kind,
                ["item"] = CorrelationEngine.Esc(item),
                ["location"] = CorrelationEngine.Esc(location),
                ["reason"] = CorrelationEngine.Esc(reason),
                ["source_module"] = src.ModuleId,
                ["source_sub_artifact"] = src.SubArtifact,
                ["source_path"] = sourcePath is null ? null : CorrelationEngine.Esc(sourcePath),
            }, null);

    /// <summary>One fact per VM, container or cloud root whose files this host does not hold; never scored, never cited.</summary>
    private static IReadOnlyList<Fact> OffHostFacts(IReadOnlyList<Fact> facts)
    {
        var best = new Dictionary<string, (Fact Fact, string Tie)>(StringComparer.Ordinal);
        void Keep(string key, Fact src, Fact o)   // the ordinal-minimum source wins, so input order never changes the row
        {
            var tie = src.ModuleId + "\0" + src.SubArtifact + "\0" + (o.Fields["source_path"] ?? "");
            if (!best.TryGetValue(key, out var cur) || string.CompareOrdinal(tie, cur.Tie) < 0) best[key] = (o, tie);
        }
        foreach (var f in facts)
        {
            if (f.ModuleId == CorrelationTable.ModuleId) continue;
            switch (V(f, "record_type"))
            {
                case "vm inventory" when V(f, "config_present") == "False" || V(f, "remote_path") == "True":
                {
                    var path = V(f, "config_path") ?? "";
                    var remote = V(f, "remote_path") == "True";
                    var name = V(f, "vm_name") ?? Leaf(path);
                    var loc = remote ? path : VolumeOf(path);
                    var key = "vm|" + name + "|" + path;
                    Keep(key, f, OffHost("vm", name, loc,
                        $"{V(f, "hypervisor") ?? "The hypervisor"} lists this virtual machine at {path}, {(remote ? "a network path" : "on a volume that is not attached to this device")}. Its disks and snapshots were not examined.",
                        f, V(f, "registry_source")));
                    break;
                }
                case "container history" when V(f, "currently_present") == "False" || V(f, "remote_path") == "True":
                {
                    var path = V(f, "volume_path") ?? "";
                    var remote = V(f, "remote_path") == "True";
                    var key = "container|" + path;
                    Keep(key, f, OffHost("container", Leaf(path), remote ? path : VolumeOf(path),
                        $"{V(f, "tool") ?? "The container program"} recorded this encrypted container at {path}, {(remote ? "a network path" : "on media that is not attached to this device")}. Its contents were not examined.",
                        f, V(f, "config_source")));
                    break;
                }
                case "cloud-only file census" when long.TryParse(V(f, "cloud_only_files"), out var n) && n > 0:
                {
                    var root = V(f, "cloud_root") ?? "";
                    var provider = ProviderOf(root);
                    var key = "cloud|" + root;
                    Keep(key, f, OffHost("cloud", provider ?? Leaf(root), provider is null ? root : $"{provider} ({root})",
                        $"{n} of {V(f, "files_sampled")} sampled files under {root} exist only in the cloud, with no copy on this disk.",
                        f, root));
                    break;
                }
            }
        }
        return best.OrderBy(x => x.Key, StringComparer.Ordinal).Select(x => x.Value.Fact).ToList();
    }
}
