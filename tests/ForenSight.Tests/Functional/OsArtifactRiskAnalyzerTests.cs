using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The severity layer over macOS OS artifacts: TCC privacy grants and hour-of-day activity.
/// Pure correlation over synthetic facts — no target access, no real case data.
/// </summary>
public sealed class OsArtifactRiskAnalyzerTests
{
    private static AnalysisContext Analysis(IReadOnlyList<Fact> facts) =>
        new() { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog() };

    private static Fact Grant(string client, string service, string authValue) =>
        new("macos.artifacts", "Privacy Grants (TCC)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["client"] = client, ["service"] = service, ["auth_value"] = authValue,
                ["scope"] = "user", ["last_modified_utc"] = "2026-08-01T00:00:00.0000000+00:00",
            });

    private static async Task<IReadOnlyList<Fact>> Run(IReadOnlyList<Fact> facts) =>
        await new OsArtifactRiskAnalyzer().AnalyzeAsync(Analysis(facts), CancellationToken.None);

    // ---- Privacy grants -------------------------------------------------------------------------

    [Fact]
    public async Task A_command_interpreter_holding_full_disk_access_scores_High()
    {
        var findings = await Run(new[] { Grant("com.apple.Terminal", "kTCCServiceSystemPolicyAllFiles", "Allowed") });

        var f = Assert.Single(findings);
        Assert.Equal(Severity.High, f.Severity);
        Assert.Contains("Full Disk Access", f.Fields["capability_granted"]);
    }

    [Fact]
    public async Task A_bare_executable_path_holding_accessibility_scores_High()
    {
        var findings = await Run(new[] { Grant("/tmp/helper", "kTCCServiceAccessibility", "Allowed") });

        Assert.Equal(Severity.High, Assert.Single(findings).Severity);
    }

    [Fact]
    public async Task A_data_or_device_grant_scores_one_tier_below_the_same_client_machine_wide()
    {
        // Broadening past the machine-wide set is what took this view from 16 scored grants to 234;
        // the tier separation is what stops that breadth from flattening everything into one colour.
        var findings = await Run(new[]
        {
            Grant("com.apple.Terminal", "kTCCServiceSystemPolicyAllFiles", "Allowed"), // machine-wide
            Grant("com.apple.Terminal", "kTCCServiceCamera", "Allowed"),               // device only
            Grant("com.zoom.xos", "kTCCServiceCamera", "Allowed"),                     // ordinary app
        });

        Assert.Equal(Severity.High, findings.Single(f => f.Fields["service"] == "kTCCServiceSystemPolicyAllFiles").Severity);
        var camera = findings.Where(f => f.Fields["service"] == "kTCCServiceCamera").ToList();
        Assert.Equal(Severity.Medium, camera.Single(f => f.Fields["client"] == "com.apple.Terminal").Severity);
        Assert.Equal(Severity.Low, camera.Single(f => f.Fields["client"] == "com.zoom.xos").Severity);
        // The tier is a plain column, readable without decoding a badge colour.
        Assert.All(findings, f => Assert.Equal(f.Severity.ToString(), f.Fields["risk"]));
    }

    [Fact]
    public async Task An_ordinary_third_party_app_scores_Medium_and_an_Apple_component_scores_Low()
    {
        var findings = await Run(new[]
        {
            Grant("com.philandro.anydesk", "kTCCServiceScreenCapture", "Allowed"),
            Grant("com.apple.finder", "kTCCServiceSystemPolicyAllFiles", "Allowed"),
        });

        Assert.Equal(Severity.Medium, findings.Single(f => f.Fields["client"] == "com.philandro.anydesk").Severity);
        Assert.Equal(Severity.Low, findings.Single(f => f.Fields["client"] == "com.apple.finder").Severity);
    }

    [Fact]
    public async Task A_denied_grant_is_never_scored_because_it_records_a_request_not_access()
    {
        var findings = await Run(new[]
        {
            Grant("com.apple.Terminal", "kTCCServiceSystemPolicyAllFiles", "Denied"),
            Grant("com.apple.Terminal", "kTCCServiceSystemPolicyAllFiles",
                  "Unrecognised value (4) — not in Apple's documented TCC enum"),
            Grant("com.apple.Terminal", "kTCCServiceNotAServiceWeScore", "Allowed"), // unknown service
        });

        Assert.Empty(findings);
    }

    // ---- Off-hours activity ---------------------------------------------------------------------

    private static Fact Session(int localHour, int seconds, string app) =>
        new("macos.artifacts", "App Usage", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["stream"] = "/app/usage", ["value"] = app, ["app"] = app,
                ["start_local_hour"] = localHour.ToString("00"),
                ["duration_seconds"] = seconds.ToString(),
                ["start_utc"] = $"2026-08-01T{localHour:00}:00:00.0000000+00:00",
            });

    /// <summary>A machine worked 09:00-17:00 for weeks, then someone used it at 03:00.</summary>
    private static List<Fact> NineToFiveBaseline()
    {
        var facts = new List<Fact>();
        for (var hour = 9; hour <= 17; hour++)
            for (var i = 0; i < 40; i++)
                facts.Add(Session(hour, 300, "Visual Studio Code"));
        return facts;
    }

    [Fact]
    public async Task Activity_in_an_hour_this_machine_never_uses_is_flagged_at_Medium()
    {
        var facts = NineToFiveBaseline();
        facts.Add(Session(3, 1800, "Terminal"));

        var findings = (await Run(facts)).Where(f => f.SubArtifact == "Unusual-Hours Activity").ToList();

        var f = Assert.Single(findings);
        Assert.Equal(Severity.Medium, f.Severity);          // a timing pattern never promotes past Medium
        Assert.Equal("03:00", f.Fields["local_hour"]);
        Assert.Equal("Terminal", f.Fields["app"]);
        Assert.Equal("1800", f.Fields["total_seconds"]);
    }

    [Fact]
    public async Task A_one_second_background_blip_at_3am_is_not_a_person_using_the_machine()
    {
        var facts = NineToFiveBaseline();
        facts.Add(Session(3, 1, "Claude"));

        Assert.Empty((await Run(facts)).Where(f => f.SubArtifact == "Unusual-Hours Activity"));
    }

    [Fact]
    public async Task A_machine_used_around_the_clock_produces_no_unusual_hours()
    {
        // The real verification host: every hour holds well over 5% of the peak, so hour-of-day
        // carries no signal. Emptiness here must be a measured result, not a broken rule.
        var facts = new List<Fact>();
        for (var hour = 0; hour < 24; hour++)
            for (var i = 0; i < 20; i++)
                facts.Add(Session(hour, 600, "Brave Browser"));

        Assert.Empty((await Run(facts)).Where(f => f.SubArtifact == "Unusual-Hours Activity"));
    }

    [Fact]
    public async Task Too_few_sessions_to_have_a_baseline_stays_silent_rather_than_guessing()
    {
        var facts = new List<Fact> { Session(3, 3600, "Terminal"), Session(9, 3600, "Visual Studio Code") };

        Assert.Empty((await Run(facts)).Where(f => f.SubArtifact == "Unusual-Hours Activity"));
    }
}
