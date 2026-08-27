using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Machine Posture correlation. The calibration these lock down matters more than the mechanics:
/// an ordinary machine with cloud storage and a VM on an external disk must NOT be scored as
/// concealing anything, because a false "elevated posture" is wrong in the most damaging direction.
/// </summary>
public sealed class MachinePostureAnalyzerTests
{
    private static Fact F(string subArtifact, params (string Key, string Value)[] fields) =>
        new("crossplatform.filecategory", subArtifact, FactClassification.SystemContextMetric,
            fields.ToDictionary(f => f.Key, f => (string?)f.Value));

    private static (Fact? Finding, FootprintLog Footprint) Analyze(params Fact[] facts)
    {
        var footprint = new FootprintLog();
        var results = new MachinePostureAnalyzer().AnalyzeAsync(new AnalysisContext
        {
            Facts = facts,
            Footprint = footprint,
            Progress = new ProgressBroadcaster(),
        }, CancellationToken.None).GetAwaiter().GetResult();
        return (results.SingleOrDefault(), footprint);
    }

    [Fact]
    public void Cloud_storage_and_an_external_vm_alone_are_not_a_concealment_posture()
    {
        // The false-positive guard. This shape is an ordinary laptop.
        var (finding, _) = Analyze(
            F("Virtual Machine Apps", ("record_type", "vm inventory"), ("vm_name", "Ubuntu"), ("config_path", "/Volumes/EXT/u.vmx"), ("config_present", "False")),
            F("Cloud-Sync", ("record_type", "cloud-only file census"), ("cloud_root", "~/iCloud"), ("cloud_only_files", "1220"), ("files_sampled", "1266")));

        Assert.NotNull(finding);
        Assert.Equal(Severity.Low, finding!.Severity);
        Assert.Equal("0", finding.Fields["score"]);
        Assert.Equal("0", finding.Fields["concealment_indicator_count"]);
        Assert.Contains("ROUTINE POSTURE", finding.Fields["verdict"]!);
        // But the off-host evidence must still be reported — it is the actionable part.
        Assert.Equal("2", finding.Fields["evidence_elsewhere_count"]);
        Assert.Contains("Ubuntu", finding.Fields["evidence_located_elsewhere"]!);
    }

    [Fact]
    public void Multiple_concealment_indicators_together_reach_a_high_verdict()
    {
        var (finding, _) = Analyze(
            F("Dark-Web Apps", ("record_type", "tor configuration"), ("uses_bridges", "True"), ("bridge_transports", "obfs4"), ("tor_last_written", "2026-08-20 14:32:11")),
            F("Encryption & Anti-Forensics", ("record_type", "anti-forensic tool config"), ("tool", "BleachBit"), ("free_space_overwrite_enabled", "True")),
            F("Encryption & Anti-Forensics", ("record_type", "container history"), ("tool", "VeraCrypt"), ("volume_path", "/Volumes/USB/a.hc"), ("currently_present", "False")),
            F("P2P Apps", ("record_type", "torrent activity"), ("torrent_name", "x"), ("share_ratio", "5.333"), ("client", "qBittorrent")));

        Assert.NotNull(finding);
        Assert.Equal(Severity.High, finding!.Severity);
        Assert.Contains("DELIBERATE ANTI-FORENSIC", finding.Fields["verdict"]!);
        Assert.Equal("4", finding.Fields["concealment_indicator_count"]);
    }

    [Fact]
    public void A_torrent_that_uploaded_less_than_it_downloaded_is_not_a_seeding_indicator()
    {
        // Ratio below 1.0 is consumption, not distribution — the charge differs, so the
        // indicator must too.
        var (finding, _) = Analyze(F("P2P Apps", ("record_type", "torrent activity"), ("torrent_name", "x"), ("share_ratio", "0.074"), ("client", "qBittorrent")));
        Assert.NotNull(finding);
        Assert.DoesNotContain("in excess", finding!.Fields["indicators"] ?? "");
    }

    [Fact]
    public void One_artifact_cannot_score_twice_through_a_weak_and_a_strong_indicator()
    {
        // "Tor with bridges" supersedes "Tor installed"; counting both would inflate the score
        // off a single artifact.
        var (finding, _) = Analyze(
            F("Dark-Web Apps", ("record_type", "tor configuration"), ("uses_bridges", "True"), ("bridge_transports", "obfs4")));

        Assert.NotNull(finding);
        Assert.Equal("1", finding!.Fields["concealment_indicator_count"]);
        Assert.Equal("3", finding.Fields["score"]);
    }

    [Fact]
    public void No_indicators_emits_nothing_and_says_that_is_not_a_clean_bill_of_health()
    {
        var (finding, footprint) = Analyze(F("Cloud-Sync", ("record_type", "cloud account"), ("provider", "Dropbox")));

        Assert.Null(finding);
        var entry = Assert.Single(footprint.Snapshot());
        Assert.Contains("NOT a finding that the machine is clean", entry.Detail);
        Assert.Contains("was not selected", entry.Detail);
    }

    [Fact]
    public void The_scoring_note_refuses_to_let_the_number_be_read_as_guilt()
    {
        var (finding, _) = Analyze(
            F("Dark-Web Apps", ("record_type", "tor configuration"), ("uses_bridges", "True"), ("bridge_transports", "obfs4")));

        var note = finding!.Fields["scoring_note"]!;
        Assert.Contains("NOT a probability", note);
        Assert.Contains("NOT a measure of guilt", note);
        Assert.Contains("never evidence of innocence", note);
        Assert.Contains("EXCLUDED from the score", note);
    }

    [Fact]
    public void The_footprint_records_that_an_unrun_module_cannot_lower_the_score()
    {
        var (_, footprint) = Analyze(
            F("Dark-Web Apps", ("record_type", "tor configuration"), ("uses_bridges", "True"), ("bridge_transports", "obfs4")));

        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("cannot lower this score", StringComparison.Ordinal) &&
            e.Detail.Contains("only what WAS examined", StringComparison.Ordinal));
    }
}
