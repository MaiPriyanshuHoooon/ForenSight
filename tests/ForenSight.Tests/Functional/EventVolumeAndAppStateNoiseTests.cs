using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Steps 8-11 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §6 — the four tables that carried ~70% of what
/// steps 1-7 left behind. Every count quoted here is measured on the real Windows 11 host,
/// vm-results/windows/verify/full-forensic-sweep-20260905T215708Z.
///
/// The assertions that matter are the ones proving what SURVIVES: a user's own document row, a
/// failed logon, an account's cadence, and every distinct script.
/// </summary>
public sealed class EventVolumeAndAppStateNoiseTests
{
    private const string Sidecar = "/nonexistent-sidecar";

    // ---- step 8: application-state path rules, the classify-and-hide half ----

    private static Fact TimelineRow(string path, bool isDirectory = false) => new(
        "windows.artifacts.lab", "File Activity Timeline", FactClassification.SystemContextMetric,
        new Dictionary<string, string?>
        {
            ["path"] = path,
            ["file_name"] = path.Split('\\')[^1],
            ["is_directory"] = isDirectory ? "true" : "false",
        });

    [Theory]
    [InlineData(@"Users\Priyanshu\AppData\Local\Packages\Microsoft.Windows.Photos_8wekyb3d8bbwe\LocalState\x.db")]
    [InlineData(@"Users\Priyanshu\AppData\Local\Microsoft\OneDrive\logs\a.txt")]
    [InlineData(@"Users\Priyanshu\AppData\Local\Google\Chrome\User Data\Default\Cache\f_00001")]
    public void User_app_state_is_hidden_in_the_metadata_walk(string path)
    {
        var result = NoiseClassifier.Classify(
            new[] { TimelineRow(path) }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.Equal(NoiseClassifier.ClassSystemChurn, result[0].Fields[NoiseClassifier.NoiseClassField]);
    }

    /// <summary>The reason the app-state rules are scoped to one sub-artifact at all: the same
    /// directories hold the Edge and Chrome profiles, PSReadLine's console history and the Recent/LNK
    /// store. An unscoped path rule over AppData\Local\{Microsoft,Google} would hide the browser and
    /// shell-history modules' own findings — the modules whose entire job is that data.</summary>
    [Theory]
    [InlineData("crossplatform.browsers", "Browsing History", @"Users\Priyanshu\AppData\Local\Google\Chrome\User Data\Default\History")]
    [InlineData("windows.artifacts", "Shell History", @"Users\Priyanshu\AppData\Local\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt")]
    [InlineData("windows.artifacts", "Recent Files", @"Users\Priyanshu\AppData\Local\Microsoft\Windows\Recent\case.lnk")]
    public void The_app_state_rules_never_reach_the_modules_that_own_that_data(string moduleId, string sub, string path)
    {
        var fact = new Fact(moduleId, sub, FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["path"] = path });
        var result = NoiseClassifier.Classify(new[] { fact }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    [Theory]
    [InlineData(@"Users\Priyanshu\Desktop\ransom_note.txt")]
    [InlineData(@"Users\Priyanshu\Documents\statement.pdf")]
    [InlineData(@"Users\Priyanshu\Downloads\tool.exe")]
    public void A_users_own_document_row_is_never_hidden(string path)
    {
        var result = NoiseClassifier.Classify(
            new[] { TimelineRow(path) }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    // ---- step 9: directory records in the timeline ----

    [Fact]
    public void A_folder_row_outside_a_user_profile_is_hidden_but_one_inside_it_is_not()
    {
        var appData = TimelineRow(@"Users\Priyanshu\AppData\Roaming\Acme\state", isDirectory: true);
        var programFiles = TimelineRow(@"Program Files\App\resources", isDirectory: true);
        var userFolder = TimelineRow(@"Users\Priyanshu\Documents\tax_2024", isDirectory: true);
        var profileRoot = TimelineRow(@"Users\Priyanshu", isDirectory: true);

        var result = NoiseClassifier.Classify(
            new[] { appData, programFiles, userFolder, profileRoot }, HostOs.Windows, null, Sidecar, new FootprintLog());

        Assert.Equal(NoiseClassifier.ClassDirectoryRecord, result[0].Fields[NoiseClassifier.NoiseClassField]);
        Assert.Equal(NoiseClassifier.ClassDirectoryRecord, result[1].Fields[NoiseClassifier.NoiseClassField]);
        // The carve-out: an emptied folder has no children left to speak for it, so its NAME is the
        // only evidence there is.
        Assert.False(result[2].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
        Assert.False(result[3].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    [Fact]
    public void A_file_row_is_never_classified_as_a_directory_record()
    {
        var result = NoiseClassifier.Classify(
            new[] { TimelineRow(@"Program Files\App\readme.txt") }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    // ---- step 10: repetition stacking for Logon Events ----

    private static Fact Logon(
        string ids, string account, string when, string? auditResult = "Audit Success", string? process = "sshd.exe") => new(
        "windows.eventlogs", "Logon Events", FactClassification.SystemContextMetric,
        new Dictionary<string, string?>
        {
            ["event_id"] = ids.Split(',')[0],
            ["session_events"] = ids,
            ["audit_result"] = auditResult,
            ["time_created_utc"] = when,
            ["data_TargetUserName"] = account,
            ["data_TargetUserSid"] = "S-1-5-21-1-1-1-1001",
            ["logon_type"] = "3 - Network",
            ["data_ProcessName"] = process,
            ["record_count"] = "1",
        });

    [Fact]
    public void The_same_logon_shape_repeated_becomes_one_row_that_keeps_every_timestamp()
    {
        var rows = new[]
        {
            Logon("4624,4634", "Priyanshu", "2026-09-05T10:00:00Z"),
            Logon("4624,4634", "Priyanshu", "2026-09-05T10:05:00Z"),
            Logon("4624,4634", "Priyanshu", "2026-09-05T09:55:00Z"),
        };

        var result = EventLogsCollector.StackRepeatedLogons("windows.eventlogs", new FootprintLog(), rows);

        var stacked = Assert.Single(result);
        Assert.Equal("3", stacked.Fields["occurrence_count"]);
        Assert.Equal("3", stacked.Fields["record_count"]);
        Assert.Equal("2026-09-05T09:55:00Z", stacked.Fields["first_event_utc"]);
        Assert.Equal("2026-09-05T10:05:00Z", stacked.Fields["last_event_utc"]);
        // 100% of the evidentiary record survives the merge (CLAUDE.md §2c) — the cadence is what
        // separates a nightly scheduled job from someone working at 03:00.
        foreach (var row in rows)
            Assert.Contains(row.Fields["time_created_utc"]!, stacked.Fields["occurrence_times_utc"]);
    }

    [Theory]
    [InlineData("evidence2", "Audit Success", "sshd.exe")]   // a different account
    [InlineData("Priyanshu", "Audit Success", "svchost.exe")] // a different source process
    public void A_different_shape_is_never_stacked_into_another(string account, string audit, string process)
    {
        var rows = new[]
        {
            Logon("4624", "Priyanshu", "2026-09-05T10:00:00Z"),
            Logon("4624", account, "2026-09-05T10:01:00Z", audit, process),
        };

        var result = EventLogsCollector.StackRepeatedLogons("windows.eventlogs", new FootprintLog(), rows);
        Assert.Equal(2, result.Count);
        Assert.DoesNotContain(result, f => f.Fields.ContainsKey("occurrence_count"));
    }

    /// <summary>The plan's hard constraint: ten failures then a success IS the brute-force signature,
    /// and stacking would erase exactly the cadence that proves it.</summary>
    [Fact]
    public void Failed_logons_are_never_stacked()
    {
        var rows = new[]
        {
            Logon("4625", "evidence2", "2026-09-05T10:00:00Z", "Audit Failure"),
            Logon("4625", "evidence2", "2026-09-05T10:00:01Z", "Audit Failure"),
            Logon("4625", "evidence2", "2026-09-05T10:00:02Z", "Audit Failure"),
        };

        var result = EventLogsCollector.StackRepeatedLogons("windows.eventlogs", new FootprintLog(), rows);
        Assert.Equal(3, result.Count);
    }

    [Fact]
    public void A_shape_that_happened_once_carries_no_stacking_columns()
    {
        var result = EventLogsCollector.StackRepeatedLogons(
            "windows.eventlogs", new FootprintLog(), new[] { Logon("4624", "Priyanshu", "2026-09-05T10:00:00Z") });

        Assert.False(result[0].Fields.ContainsKey("occurrence_count"));
        Assert.False(result[0].Fields.ContainsKey("occurrence_times_utc"));
    }

    // ---- step 11: PowerShell script-block reassembly ----

    private static Fact ScriptFragment(string id, int number, int total, string text) => new(
        "windows.eventlogs", "Process Execution", FactClassification.SystemContextMetric,
        new Dictionary<string, string?>
        {
            ["event_id"] = "4104",
            ["time_created_utc"] = $"2026-09-05T10:00:{number:00}Z",
            ["data_ScriptBlockId"] = id,
            ["data_MessageNumber"] = number.ToString(),
            ["data_MessageTotal"] = total.ToString(),
            ["data_ScriptBlockText"] = text,
        });

    [Fact]
    public void Script_fragments_are_reassembled_in_message_order_into_one_readable_script()
    {
        // Deliberately out of order: EVTX chunk order is not message order.
        var rows = new[]
        {
            ScriptFragment("A", 3, 3, "-Encoded"),
            ScriptFragment("A", 1, 3, "Invoke-"),
            ScriptFragment("B", 1, 1, "whoami"),
            ScriptFragment("A", 2, 3, "Expression "),
        };

        var result = EventLogsCollector.ConsolidateScriptBlocks("windows.eventlogs", new FootprintLog(), rows);

        Assert.Equal(2, result.Count);
        Assert.Equal("Invoke-Expression -Encoded", result[0].Fields["script_text"]);
        Assert.Equal("3", result[0].Fields["fragment_count"]);
        Assert.Equal("3", result[0].Fields["record_count"]);
        Assert.Equal("2026-09-05T10:00:01Z", result[0].Fields["first_event_utc"]);
        Assert.Equal("2026-09-05T10:00:03Z", result[0].Fields["last_event_utc"]);
        // The fragment's own position is meaningless on a merged row; the id stays as the join key.
        Assert.False(result[0].Fields.ContainsKey("data_MessageNumber"));
        Assert.Equal("A", result[0].Fields["data_ScriptBlockId"]);
        Assert.Equal("whoami", result[1].Fields["script_text"]);
    }

    /// <summary>A partial script is evidence; presenting it as whole would not be.</summary>
    [Fact]
    public void A_script_the_log_wrapped_away_is_still_reported_and_says_what_is_missing()
    {
        var result = EventLogsCollector.ConsolidateScriptBlocks("windows.eventlogs", new FootprintLog(),
            new[] { ScriptFragment("A", 2, 4, "tail") });

        Assert.Equal("tail", result[0].Fields["script_text"]);
        Assert.Equal("1, 3, 4", result[0].Fields["fragments_missing"]);
    }

    [Fact]
    public void A_4688_process_creation_row_is_left_alone()
    {
        var fact = new Fact("windows.eventlogs", "Process Execution", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["event_id"] = "4688", ["data_NewProcessName"] = @"C:\evil.exe" });

        var result = EventLogsCollector.ConsolidateScriptBlocks("windows.eventlogs", new FootprintLog(), new[] { fact });
        Assert.Same(fact, Assert.Single(result));
    }

    // ---- step 11, second half: the duplicate classic channel ----

    private static Fact ClassicPowerShell(string eventId) => new(
        "windows.eventlogs.lab", "Event Record", FactClassification.SystemContextMetric,
        new Dictionary<string, string?> { ["channel"] = "Windows PowerShell", ["event_id"] = eventId });

    [Theory]
    [InlineData("400")]
    [InlineData("403")]
    [InlineData("600")]
    public void Classic_powershell_engine_lifecycle_is_hidden(string eventId)
    {
        var result = NoiseClassifier.Classify(
            new[] { ClassicPowerShell(eventId) }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.Equal(NoiseClassifier.ClassEngineLifecycle, result[0].Fields[NoiseClassifier.NoiseClassField]);
    }

    /// <summary>800 is pipeline execution details — it carries what actually ran, so it is never
    /// classified, and neither is anything on the modern Operational channel.</summary>
    [Fact]
    public void What_ran_is_never_classified_as_lifecycle()
    {
        var pipeline = ClassicPowerShell("800");
        var scriptBlock = new Fact("windows.eventlogs", "Process Execution", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["channel"] = "Microsoft-Windows-PowerShell/Operational",
                ["event_id"] = "4104",
            });

        var result = NoiseClassifier.Classify(
            new[] { pipeline, scriptBlock }, HostOs.Windows, null, Sidecar, new FootprintLog());

        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
        Assert.False(result[1].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }
}
