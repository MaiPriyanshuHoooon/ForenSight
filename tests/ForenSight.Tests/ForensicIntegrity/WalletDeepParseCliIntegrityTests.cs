using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Planning.md §19 forensic-integrity assertions for A3's crypto-wallet deep parse (Gateway #3,
/// already approved), run out-of-process against <see cref="WalletDeepParseCliIntegrityFixture"/>
/// — never real case data. Complements the dev agent's in-process WalletDeepParseTests: this is
/// the ONLY coverage that runs the real CLI, so it is the only place that can prove a planted
/// secret never survives all the way into report.html, that the hand-rolled LevelDB reader never
/// creates a LOCK/CURRENT/LOG/MANIFEST file, and that the Lab-Mode gate is a genuine zero-open
/// no-op for the MetaMask store when off. Skips cleanly (not fail) on Windows.
/// </summary>
[Collection("CliIntegrity")]
// Needs a licence bound to THIS host's storage-controller serial (§15). A VM publishes none,
// so these are excluded on CI and run on real hardware before a tag. See release.yml "Test".
[Trait("RequiresBoundMedia", "true")]
public sealed class WalletDeepParseCliIntegrityTests : IClassFixture<WalletDeepParseCliIntegrityFixture>
{
    private readonly WalletDeepParseCliIntegrityFixture _f;

    public WalletDeepParseCliIntegrityTests(WalletDeepParseCliIntegrityFixture fixture) => _f = fixture;

    [Fact]
    public void Both_cli_runs_complete_successfully()
    {
        if (_f.Skipped) return;

        Assert.True(_f.ExitCode1 == 0, $"run 1 (off) exited {_f.ExitCode1}.\nstdout:\n{_f.StdOut1}\nstderr:\n{_f.StdErr1}");
        Assert.True(_f.ExitCode2 == 0, $"run 2 (--lab) exited {_f.ExitCode2}.\nstdout:\n{_f.StdOut2}\nstderr:\n{_f.StdErr2}");
    }

    // ---- Live Triage (off --lab): the wallet deep parse runs HERE too now (amended 2026-12-08) --

    [Fact]
    public void Live_mode_also_emits_wallet_deep_parse_facts_the_stage_is_no_longer_Lab_only()
    {
        if (_f.Skipped) return;

        // Gateway #3 §5 amendment: the deep parse moved out of Lab-only into Live, so a run with
        // no --lab now surfaces wallet facts just like the --lab run.
        using var facts = FactsJsonl.Parse(_f.FactsJson1);
        Assert.Contains(facts.RootElement.EnumerateArray(),
            f => f.GetProperty("SubArtifact").GetString() is "Wallet Contents" or "Browser Wallet Extensions");
    }

    [Fact]
    public void Live_mode_reads_never_mutate_mtime_or_ctime_on_any_planted_wallet_file()
    {
        if (_f.Skipped) return;

        // The read-only invariant still holds now that Live opens these files: a read must never
        // change content (mtime) or metadata-change time (ctime). atime is not asserted (O_NOATIME
        // is best-effort across platforms), mirroring the --lab assertion below.
        foreach (var path in new[] { _f.BitcoinWalletFile, _f.ElectrumWalletFile, _f.MetaMaskLogFile })
        {
            var before = _f.HomeBefore[path];
            var after = _f.HomeAfterRun1[path];
            Assert.True(before.SizeBytes == after.SizeBytes, $"{path}: size changed — the deep-parse read must never write.");
            Assert.True(before.MtimeEpoch == after.MtimeEpoch, $"{path}: mtime changed.");
            Assert.True(before.CtimeEpoch == after.CtimeEpoch, $"{path}: ctime changed.");
        }
    }

    // ---- Lab Mode (on): real facts, and the show-vs-withhold invariant holds through the pipeline

    [Fact]
    public void Lab_mode_emits_Wallet_Contents_facts_for_both_Bitcoin_Core_and_Electrum()
    {
        if (_f.Skipped) return;

        using var facts = FactsJsonl.Parse(_f.FactsJson2);
        var walletContents = facts.RootElement.EnumerateArray()
            .Where(f => f.GetProperty("SubArtifact").GetString() == "Wallet Contents")
            .ToList();

        Assert.Contains(walletContents, f => f.GetProperty("Fields").GetProperty("wallet_format").GetString() == "bitcoin_core_sqlite");
        Assert.Contains(walletContents, f => f.GetProperty("Fields").GetProperty("wallet_format").GetString() == "electrum_json");
    }

    [Fact]
    public void Lab_mode_emits_a_Browser_Wallet_Extensions_fact_with_vault_present_true()
    {
        if (_f.Skipped) return;

        using var facts = FactsJsonl.Parse(_f.FactsJson2);
        var fact = Assert.Single(facts.RootElement.EnumerateArray(),
            f => f.GetProperty("SubArtifact").GetString() == "Browser Wallet Extensions");

        var fields = fact.GetProperty("Fields");
        Assert.Equal("MetaMask", fields.GetProperty("product_name").GetString());
        Assert.Equal("True", fields.GetProperty("vault_present").GetString());
    }

    [Fact]
    public void Plaintext_Electrum_seed_is_surfaced_while_unread_ciphertext_markers_never_leak_into_facts_json()
    {
        if (_f.Skipped) return;

        // Amended policy (2026-12-08): a CLEARTEXT seed IS extracted and shown — the Electrum
        // wallet has use_encryption=false, so its seed marker is expected in the output.
        Assert.Contains(WalletDeepParseCliIntegrityFixture.SeedMarker, _f.FactsJson2, StringComparison.OrdinalIgnoreCase);
        // Still never read: the Bitcoin Core mkey body (on-scene key extraction deferred) and the
        // MetaMask vault ciphertext (the planted data is not valid base64, so ReadVault rejects it —
        // no crack hash is formatted and the raw blob is never emitted).
        Assert.DoesNotContain(WalletDeepParseCliIntegrityFixture.MkeyMarker, _f.FactsJson2, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(WalletDeepParseCliIntegrityFixture.VaultCiphertextMarker, _f.FactsJson2, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Plaintext_Electrum_seed_is_surfaced_while_unread_ciphertext_markers_never_leak_into_report_html()
    {
        if (_f.Skipped) return;

        // The only test that runs the full collector -> report-generator -> static-HTML pipeline:
        // it proves the cleartext seed reaches the report AND that the unread ciphertext markers do not.
        Assert.False(string.IsNullOrEmpty(_f.ReportHtml2), "report.html was not generated for the --lab run.");
        // Against the DECODED island, never the raw file: the payload is gzip+base64.
        var island = ReportIsland.Json(_f.ReportHtml2);
        Assert.False(string.IsNullOrEmpty(island), "report.html carries no decodable data island.");
        Assert.Contains(WalletDeepParseCliIntegrityFixture.SeedMarker, island, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(WalletDeepParseCliIntegrityFixture.MkeyMarker, island, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(WalletDeepParseCliIntegrityFixture.VaultCiphertextMarker, island, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Lab_mode_reads_never_mutate_mtime_or_ctime_on_any_planted_wallet_file()
    {
        if (_f.Skipped) return;

        foreach (var path in new[] { _f.BitcoinWalletFile, _f.ElectrumWalletFile, _f.MetaMaskLogFile })
        {
            var before = _f.HomeBefore[path];
            var after = _f.HomeAfterRun2[path];
            Assert.True(before.SizeBytes == after.SizeBytes, $"{path}: size changed — the deep-parse read must never write.");
            Assert.True(before.MtimeEpoch == after.MtimeEpoch, $"{path}: mtime changed.");
            Assert.True(before.CtimeEpoch == after.CtimeEpoch, $"{path}: ctime changed.");
        }
    }

    [Fact]
    public void Lab_mode_never_creates_a_LevelDB_LOCK_CURRENT_LOG_or_MANIFEST_file_in_the_MetaMask_store()
    {
        if (_f.Skipped) return;

        // The hand-rolled reader must never open the store as a REAL LevelDB handle — a real
        // `leveldb::DB::Open` (even read-only in some bindings) creates/touches LOCK and can
        // write CURRENT/MANIFEST/LOG. None of those may exist after the run.
        var entries = Directory.GetFileSystemEntries(_f.MetaMaskStoreDir).Select(Path.GetFileName).ToHashSet();
        Assert.DoesNotContain("LOCK", entries);
        Assert.DoesNotContain("CURRENT", entries);
        Assert.DoesNotContain("LOG", entries);
        Assert.False(entries.Any(e => e!.StartsWith("MANIFEST-", StringComparison.Ordinal)),
            $"Unexpected MANIFEST file(s) in {_f.MetaMaskStoreDir}: {string.Join(", ", entries)}");

        // Exactly the one fixture-planted .log file — nothing added, nothing removed.
        Assert.Equal(new HashSet<string?> { "000003.log" }, entries);
    }

    [Fact]
    public void Neither_run_leaves_a_wallet_scratch_directory_behind_and_writes_nothing_outside_output()
    {
        if (_f.Skipped) return;

        var leaked = _f.OuterTempAfter.Where(n => n.StartsWith("forensight-wallet-scratch-", StringComparison.Ordinal)).ToList();
        Assert.True(leaked.Count == 0, $"Leaked wallet-deep-parse scratch dir(s) in {Path.GetTempPath()}: {string.Join(", ", leaked)}");

        var newTempEntries = _f.OuterTempAfter.Except(_f.OuterTempBefore).ToList();
        Assert.True(newTempEntries.Count == 0,
            $"Unexpected new entries in {_f.CliTempDir}: {string.Join(", ", newTempEntries)}");

        var expected = new HashSet<string?> { "facts.json", "footprint.json", "report.html", "case.sqlite", "SHA256SUMS.txt" };
        Assert.Equal(expected, Directory.GetFiles(_f.OutputDirOff).Select(Path.GetFileName).ToHashSet());
        Assert.Equal(expected, Directory.GetFiles(_f.OutputDirOn).Select(Path.GetFileName).ToHashSet());
    }
}
