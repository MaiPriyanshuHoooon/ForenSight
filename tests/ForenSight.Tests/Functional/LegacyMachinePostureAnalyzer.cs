using ForenSight.Core;

using ForenSight.Modules.Analyzers;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Machine Posture — the one-line answer to "what kind of machine is this?".
///
/// Every File Category sub-module answers a narrow question, and any single answer is innocuous:
/// Tor is installed, a VPN config exists, a wiper is present, a torrent client has seeded. Read
/// one at a time they are unremarkable, which is exactly how a report full of true individual
/// facts can still fail to say the thing that matters. Six of them together is a finding.
///
/// This correlates the indicators the other sub-modules already produced into a single graded
/// verdict, and — as importantly — states what it did NOT see, so a low score cannot be read as a
/// clean bill of health when the real reason is that a module never ran.
///
/// Pure correlation over the fact store. Zero target access, no new collection.
/// </summary>
// Verbatim pre-single-pass analyzer (main 305a673), kept only as the oracle for MachinePostureSinglePassTests.
internal sealed class LegacyMachinePostureAnalyzer : IAnalyzerModule
{
    public string Id => "analyzers.posture";
    public string DisplayName => "Machine Posture";

    /// <summary>One posture indicator: what was seen, and the phrase used to describe it.</summary>
    /// <summary>What an indicator actually means, which is not the same as how alarming it is.</summary>
    private enum Kind
    {
        /// <summary>Behaviour that resists examination — this is what the verdict scores.</summary>
        Concealment,

        /// <summary>Evidence that exists but is not on this disk. Operationally urgent (go and get
        /// it) but NOT suspicious on its own: an ordinary user with a cloud drive and a VM on an
        /// external disk trips these, and scoring them as concealment would label routine machines
        /// as elevated. Reported separately, never folded into the posture score.</summary>
        OffHostEvidence,
    }

    private sealed record Indicator(string Key, string Label, int Weight, string Evidence, Kind Kind);

    public Task<IReadOnlyList<Fact>> AnalyzeAsync(AnalysisContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        var indicators = new List<Indicator>();
        var facts = context.Facts;

        // ---- anti-forensic / concealment posture -------------------------------------------
        Add(indicators, facts, "tor", "Tor with bridges configured", 3,
            f => f.Fields.GetValueOrDefault("record_type") == "tor configuration" && f.Fields.GetValueOrDefault("uses_bridges") == "True",
            f => $"bridge transports: {f.Fields.GetValueOrDefault("bridge_transports")}, Tor last wrote its state at {f.Fields.GetValueOrDefault("tor_last_written_utc") ?? f.Fields.GetValueOrDefault("tor_last_written_raw")}");

        Add(indicators, facts, "tor-present", "Tor installed", 2,
            f => f.Fields.GetValueOrDefault("record_type") == "tor configuration",
            f => $"data directory {f.Fields.GetValueOrDefault("data_directory")}");

        Add(indicators, facts, "wiper-freespace", "Wiper configured to overwrite free space", 3,
            f => f.Fields.GetValueOrDefault("record_type") == "anti-forensic tool config" && f.Fields.GetValueOrDefault("free_space_overwrite_enabled") == "True",
            f => $"{f.Fields.GetValueOrDefault("tool")}, config last written {f.Fields.GetValueOrDefault("config_last_written_utc")}");

        Add(indicators, facts, "wiper", "Anti-forensic wiper present", 2,
            f => f.Fields.GetValueOrDefault("record_type") == "anti-forensic tool config",
            f => f.Fields.GetValueOrDefault("tool") ?? "unknown tool");

        Add(indicators, facts, "container-offhost", "Encrypted container on media not attached to this host", 3,
            // A path on a network share is deliberately never probed, so currently_present is
            // null rather than "False" — the most seizure-relevant case must still count.
            f => f.Fields.GetValueOrDefault("record_type") == "container history" &&
                 (f.Fields.GetValueOrDefault("currently_present") == "False" || f.Fields.GetValueOrDefault("remote_path") == "True"),
            f => $"{f.Fields.GetValueOrDefault("tool")} recorded {f.Fields.GetValueOrDefault("volume_path")}");

        Add(indicators, facts, "container", "Encrypted container history present", 2,
            f => f.Fields.GetValueOrDefault("record_type") == "container history",
            f => f.Fields.GetValueOrDefault("volume_path") ?? "recorded volume");

        // ---- distribution / network posture --------------------------------------------------
        Add(indicators, facts, "torrent-seeding", "Torrent content uploaded in excess of what was downloaded", 3,
            // Ratio is null when nothing was downloaded — content seeded from local files. That is
            // distribution with no possession-by-download at all, the strongest form of the signal,
            // and testing Ratio() > 1.0 alone discarded it.
            f => f.Fields.GetValueOrDefault("record_type") == "torrent activity" &&
                 (Ratio(f) > 1.0 || f.Fields.GetValueOrDefault("share_ratio") == UploadedWithNoDownload),
            f => $"'{f.Fields.GetValueOrDefault("torrent_name")}' share ratio {f.Fields.GetValueOrDefault("share_ratio")}");

        Add(indicators, facts, "torrent", "Torrent client with recorded activity", 2,
            f => f.Fields.GetValueOrDefault("record_type") == "torrent activity",
            f => $"{f.Fields.GetValueOrDefault("client")}, '{f.Fields.GetValueOrDefault("torrent_name")}'");

        Add(indicators, facts, "vpn-multi", "Multiple VPN profiles configured", 2,
            f => f.Fields.GetValueOrDefault("record_type") == "vpn profile",
            f => $"{f.Fields.GetValueOrDefault("vpn_type")} → {f.Fields.GetValueOrDefault("provider_hint") ?? f.Fields.GetValueOrDefault("endpoints")}",
            minimumCount: 2);

        Add(indicators, facts, "vpn", "VPN configured", 1,
            f => f.Fields.GetValueOrDefault("record_type") == "vpn profile",
            f => f.Fields.GetValueOrDefault("provider_hint") ?? "configured endpoint");

        // ---- value / off-host storage --------------------------------------------------------
        Add(indicators, facts, "wallet", "Cryptocurrency wallet present", 2,
            f => f.Fields.GetValueOrDefault("category") is "Crypto Wallet Files" or "Crypto Wallet Apps",
            f => f.Fields.GetValueOrDefault("app") ?? "wallet");

        // Recomputed here rather than read from KeywordHashAnalyzer's findings: ScanRunner gives
        // every analyzer the same snapshot of COLLECTOR facts and never each other's output, so
        // matching on that analyzer's "Crypto Address Watchlist Hit" scored zero on every run.
        var watchlist = CryptoWatchlist.Load(context, Id);
        if (watchlist.HasAnyList)
        {
            Add(indicators, facts, "watchlist", "Wallet address on a loaded watchlist", 3,
                f => WatchlistedAddresses(f, watchlist).Any(),
                f => string.Join(", ", WatchlistedAddresses(f, watchlist).Take(3)));
        }

        Add(indicators, facts, "vm-offhost", "Virtual machine whose files are not on this host", 3,
            f => f.Fields.GetValueOrDefault("record_type") == "vm inventory" &&
                 (f.Fields.GetValueOrDefault("config_present") == "False" || f.Fields.GetValueOrDefault("remote_path") == "True"),
            f => $"'{f.Fields.GetValueOrDefault("vm_name")}' at {f.Fields.GetValueOrDefault("config_path")}",
            Kind.OffHostEvidence);

        Add(indicators, facts, "vm-disk", "Virtual disk present but not examined", 2,
            f => f.Fields.GetValueOrDefault("record_type") == "virtual disk header",
            f => $"{f.Fields.GetValueOrDefault("disk_format")} at {f.Fields.GetValueOrDefault("path")}",
            Kind.OffHostEvidence);

        Add(indicators, facts, "cloud-offhost", "Substantial cloud-only content not present on this disk", 2,
            f => f.Fields.GetValueOrDefault("record_type") == "cloud-only file census" && long.TryParse(f.Fields.GetValueOrDefault("cloud_only_files"), out var n) && n > 0,
            f => $"{f.Fields.GetValueOrDefault("cloud_only_files")} of {f.Fields.GetValueOrDefault("files_sampled")} sampled under {f.Fields.GetValueOrDefault("cloud_root")}",
            Kind.OffHostEvidence);

        if (indicators.Count == 0)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                "Machine Posture: no posture indicator was present in this run's facts. That is NOT a finding that the " +
                "machine is clean — it means none of the contributing sub-modules produced a qualifying fact, which " +
                "happens equally when a module was not selected, was not entitled, or found nothing. Read this " +
                "alongside the module list and the per-sub-module scope disclosures, never on its own.");
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
        }

        // Where a strong and a weak indicator describe the same thing (bridges vs Tor present),
        // only the strong one should count — otherwise one artifact inflates the score twice.
        var counted = Deduplicate(indicators);
        var concealment = counted.Where(i => i.Kind == Kind.Concealment).ToList();
        var offHost = counted.Where(i => i.Kind == Kind.OffHostEvidence).ToList();

        // ONLY concealment indicators score. Off-host evidence is reported in full but never
        // inflates the verdict: a user with a cloud drive and a VM on an external disk is not
        // thereby concealing anything, and a report that says otherwise would be wrong in the
        // most damaging possible direction.
        var score = concealment.Sum(i => i.Weight);
        var severity = score >= 9 ? Severity.High : score >= 5 ? Severity.Medium : Severity.Low;

        var verdict = severity switch
        {
            Severity.High =>
                $"DELIBERATE ANTI-FORENSIC / CONCEALMENT POSTURE — {concealment.Count} corroborating indicators. Any one " +
                "of these is unremarkable on its own; together they describe a machine configured to resist examination.",
            Severity.Medium =>
                $"ELEVATED POSTURE — {concealment.Count} corroborating concealment indicator(s). Individually " +
                "explainable, but worth putting to the user in interview rather than accepting at face value.",
            _ when concealment.Count == 0 =>
                "ROUTINE POSTURE — no concealment indicator was found. This describes the configuration of this " +
                "machine only, and is not a finding about its contents or its user.",
            _ =>
                $"ROUTINE POSTURE — {concealment.Count} low-weight indicator(s), consistent with ordinary use.",
        };

        var finding = new Fact(Id, "Machine Posture", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["verdict"] = verdict,
                ["concealment_indicator_count"] = concealment.Count.ToString(),
                ["score"] = score.ToString(),
                ["indicators"] = concealment.Count > 0 ? string.Join("; ", concealment.Select(i => i.Label)) : null,
                ["evidence"] = concealment.Count > 0
                    ? string.Join("\n", concealment.Select(i => $"{i.Label} — {i.Evidence}"))
                    : null,
                // Kept deliberately out of the score. This is a "go and get it" list, not an
                // accusation, and it is frequently the most operationally useful part of the run.
                ["evidence_located_elsewhere"] = offHost.Count > 0
                    ? string.Join("\n", offHost.Select(i => $"{i.Label} — {i.Evidence}"))
                    : null,
                ["evidence_elsewhere_count"] = offHost.Count.ToString(),
                ["scoring_note"] = "Score is a weighted count of CONCEALMENT indicators only, NOT a probability and NOT " +
                                   "a measure of guilt. It exists to stop a set of individually unremarkable facts from " +
                                   "being read one at a time. Items under 'evidence located elsewhere' are deliberately " +
                                   "EXCLUDED from the score — cloud storage and a VM on an external disk are ordinary, " +
                                   "and scoring them would mark routine machines as suspicious. Every indicator is " +
                                   "listed so the verdict can be checked against the underlying facts, and a low score " +
                                   "is never evidence of innocence.",
            },
            severity);

        context.Progress.ReportHits(1);
        context.Footprint.Record(FootprintKind.Other, Id,
            $"Machine Posture: {concealment.Count} concealment indicator(s) scored {score} → {severity}; " +
            $"{offHost.Count} off-host evidence indicator(s) recorded separately and NOT scored. Pure correlation over " +
            "facts already collected — no target access and no new reads. A module that did not run contributes " +
            "nothing and cannot lower this score, so the verdict describes only what WAS examined.");

        return Task.FromResult<IReadOnlyList<Fact>>(new[] { finding });
    }

    private static void Add(
        List<Indicator> indicators, IReadOnlyList<Fact> facts, string key, string label, int weight,
        Func<Fact, bool> predicate, Func<Fact, string> evidence, Kind kind = Kind.Concealment, int minimumCount = 1)
    {
        var matches = facts.Where(predicate).ToList();

        if (matches.Count < minimumCount)
            return;

        var sample = string.Join("; ", matches.Take(3).Select(evidence));
        if (matches.Count > 3)
            sample += $" (+{matches.Count - 3} more)";
        indicators.Add(new Indicator(key, label, weight, sample, kind));
    }

    /// <summary>Drops the weaker of any pair describing the same underlying artifact.</summary>
    private static IReadOnlyList<Indicator> Deduplicate(List<Indicator> indicators)
    {
        var supersededBy = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["tor-present"] = "tor",
            ["wiper"] = "wiper-freespace",
            ["container"] = "container-offhost",
            ["torrent"] = "torrent-seeding",
            ["vpn"] = "vpn-multi",
        };

        var present = indicators.Select(i => i.Key).ToHashSet(StringComparer.Ordinal);
        return indicators
            .Where(i => !(supersededBy.TryGetValue(i.Key, out var stronger) && present.Contains(stronger)))
            .ToList();
    }

    /// <summary>Sentinel the torrent collector emits when bytes went out but none came in.</summary>
    private const string UploadedWithNoDownload = "uploaded with no recorded download";

    /// <summary>Addresses on this fact that appear on the loaded watchlist.</summary>
    private static IEnumerable<string> WatchlistedAddresses(Fact fact, CryptoWatchlist watchlist)
    {
        foreach (var field in new[] { "address", "eth_addresses", "sol_addresses" })
        {
            if (!fact.Fields.TryGetValue(field, out var value) || string.IsNullOrEmpty(value))
                continue;
            foreach (var address in value.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                if (watchlist.Match(address) is { } hit)
                    yield return $"{address} on list '{hit.ListName}'";
        }
    }

    private static double Ratio(Fact fact) =>
        double.TryParse(fact.Fields.GetValueOrDefault("share_ratio"),
            System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var value)
            ? value
            : 0;
}
