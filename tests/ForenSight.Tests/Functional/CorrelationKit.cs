using System.Globalization;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;

namespace ForenSight.Tests.Functional;

/// <summary>Synthetic-fact builders and runners shared by the correlation test classes.</summary>
internal static class CorrelationKit
{
    public const string Dom = "S-1-5-21-111-222-333";
    public const string Corr = "analyzers.correlation";

    public static Dictionary<string, string?> Fields(params (string K, string V)[] f)
    {
        var d = new Dictionary<string, string?>();
        foreach (var (k, v) in f) d[k] = v;
        return d;
    }

    public static Fact Evt(string sub, string id, string time, params (string K, string V)[] f)
    {
        var d = Fields(f);
        d["event_id"] = id;
        d["time_created_utc"] = time;
        return new Fact("windows.eventlogs.lab", sub, FactClassification.SystemContextMetric, d);
    }

    public static Fact Art(string sub, params (string K, string V)[] f) =>
        new("windows.artifacts", sub, FactClassification.SystemContextMetric, Fields(f));

    public static Fact Mod(string module, string sub, params (string K, string V)[] f) =>
        new(module, sub, FactClassification.SystemContextMetric, Fields(f));

    public static Fact Finding(string module, string sub, Severity sev, params (string K, string V)[] f) =>
        new(module, sub, FactClassification.ThreatAnomaly, Fields(f), sev);

    public static Fact Stamp(Fact f, string cls = "system-noise", string reason = "stock OS tree") =>
        f with { Fields = new Dictionary<string, string?>(f.Fields) { ["noise_class"] = cls, ["noise_reason"] = reason } };

    public static Fact Bam(string sid, string time, string path) =>
        Art("BAM/DAM", ("user_sid", sid), ("last_execution_utc", time), ("image_path", path));

    public static Fact UserAccount(string sid, string name) =>
        Mod("crossplatform.osmetrics", "User Accounts", ("sid", sid), ("username", name));

    public static Fact TimeZone(string offset) =>
        Mod("crossplatform.osmetrics", "OS Install Info", ("time_zone_utc_offset", offset));

    /// <summary>The 4720 + 4732 + 4624 SID chain for one new account; the creator is a human SID unless overridden.</summary>
    public static List<Fact> AcctChain(string name, int rid, DateTime t0, string? creatorSid = null, int creatorRid = 1001)
    {
        var sid = $"{Dom}-{rid}";
        var by = creatorSid ?? $"{Dom}-{creatorRid}";
        string T(int min) => t0.AddMinutes(min).ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
        return new()
        {
            Evt("Account Changes", "4720", T(0), ("data_TargetSid", sid), ("data_TargetUserName", name), ("data_SubjectUserSid", by)),
            Evt("Account Changes", "4732", T(1), ("data_MemberSid", sid), ("data_TargetSid", "S-1-5-32-544"), ("data_SubjectUserSid", by)),
            Evt("Logon Events", "4624", T(5), ("data_TargetUserSid", sid), ("data_TargetUserName", name), ("data_LogonType", "10")),
        };
    }

    /// <summary>A download plus a Run key naming the same file: a generic (non-playbook) arrive-and-auto-start chain across two modules.</summary>
    public static List<Fact> DropChain(string file, string t = "2026-10-02T09:00:00Z", string user = "raj") => new()
    {
        Mod("crossplatform.browser", "Downloads", ("target_path", $@"C:\Users\{user}\Downloads\{file}"), ("start_utc", t), ("source_url", "https://example.test/f")),
        Art("Run Keys", ("name", "Updater"), ("hive", "HKCU"), ("executable", $@"C:\Users\{user}\Downloads\{file}"), ("command", $@"C:\Users\{user}\Downloads\{file}")),
    };

    public static IReadOnlyList<Fact> Run(IEnumerable<Fact> facts) =>
        CorrelationEngine.Apply(facts.ToList(), "/nonexistent-sidecar", new FootprintLog());

    public static IReadOnlyList<Fact> Run(IEnumerable<Fact> facts, FootprintLog fp) =>
        CorrelationEngine.Apply(facts.ToList(), "/nonexistent-sidecar", fp);

    public static IReadOnlyList<Fact> Run(IEnumerable<Fact> facts, FootprintLog fp, string sidecar, bool playbooksOff = false) =>
        CorrelationEngine.Apply(facts.ToList(), sidecar, fp, playbooksOff);

    public static List<System.Text.Json.JsonElement> Steps(Fact finding) =>
        System.Text.Json.JsonDocument.Parse(finding.Fields["steps"]).RootElement.EnumerateArray().Select(e => e.Clone()).ToList();

    public static List<Fact> Findings(IEnumerable<Fact> output) =>
        output.Where(f => f.ModuleId == Corr && f.SubArtifact == CorrelationTable.FindingSub).ToList();

    public static List<Fact> Findings(IEnumerable<Fact> output, string ruleId) =>
        Findings(output).Where(f => f.Fields["rule_id"] == ruleId).ToList();

    public static Fact Coverage(IEnumerable<Fact> output) =>
        output.Single(f => f.ModuleId == Corr && f.SubArtifact == CorrelationTable.CoverageSub);

    public static List<Fact> Activity(IEnumerable<Fact> output) =>
        output.Where(f => f.ModuleId == Corr && f.SubArtifact == CorrelationTable.ActivitySub).ToList();

    /// <summary>One line per emitted correlation fact, fields sorted, severity included: the byte-comparable form.</summary>
    public static string Dump(IEnumerable<Fact> output)
    {
        var sb = new StringBuilder();
        foreach (var f in output.Where(x => x.ModuleId == Corr))
        {
            sb.Append(f.SubArtifact).Append('|').Append(f.Severity?.ToString() ?? "-").Append('|').Append(f.Classification);
            foreach (var kv in f.Fields.OrderBy(k => k.Key, StringComparer.Ordinal)) sb.Append('|').Append(kv.Key).Append('=').Append(kv.Value);
            sb.Append('\n');
        }
        return sb.ToString();
    }

    /// <summary>Stable identity of a source fact (its position is not stable under shuffling), with its finding_refs.</summary>
    public static string RefsDump(IEnumerable<Fact> output)
    {
        var lines = new List<string>();
        foreach (var f in output.Where(x => x.ModuleId != Corr))
        {
            var refs = f.Fields.GetValueOrDefault("finding_refs");
            if (string.IsNullOrEmpty(refs)) continue;
            var body = string.Join("|", f.Fields.Where(k => k.Key != "finding_refs").OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => k.Key + "=" + k.Value));
            lines.Add($"{f.ModuleId}|{f.SubArtifact}|{body} => {refs}");
        }
        lines.Sort(StringComparer.Ordinal);
        return string.Join("\n", lines);
    }

    public static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln"))) dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("ForenSight.sln not found above " + AppContext.BaseDirectory);
    }

    /// <summary>A scenario touching every layer: named playbook with a burst, generic chain, several-signals, unlinked, bursts, activity, quiet hours, an unknown sub-artifact.
    /// Planted values are neutral words so engine wording can be scanned without data tripping the check.</summary>
    public static List<Fact> Scenario()
    {
        var f = new List<Fact> { TimeZone("UTC+05:30"), UserAccount($"{Dom}-1001", "raj"), UserAccount($"{Dom}-1002", "svc_backup") };
        // account abuse with a failed-logon burst, at 01:30 local (a quiet hour once the baseline exists)
        f.AddRange(AcctChain("svc_backup", 1002, new DateTime(2026, 10, 1, 20, 0, 0, DateTimeKind.Utc)));
        for (var i = 0; i < 6; i++)
            f.Add(Evt("Logon Events", "4625", new DateTime(2026, 10, 1, 19, 58, i * 5, DateTimeKind.Utc).ToString("yyyy-MM-ddTHH:mm:ssZ"), ("data_TargetUserName", "svc_backup"), ("data_IpAddress", "10.0.0.9")));
        // generic chain (download + run key) and a command-pattern run key
        f.AddRange(DropChain("updater_x.exe"));
        f.Add(Art("Run Keys", ("name", "Runner"), ("hive", "HKCU"), ("executable", @"C:\Users\raj\AppData\Roaming\upd\runner.exe"),
            ("command", @"C:\Users\raj\AppData\Roaming\upd\runner.exe powershell -enc AAAA")));
        // several signals on one item: user-writable run key plus an analyzer flag on the same file
        f.Add(Art("Run Keys", ("name", "Helper"), ("hive", "HKCU"), ("executable", @"C:\Users\raj\Desktop\helper_y.exe"), ("command", @"C:\Users\raj\Desktop\helper_y.exe")));
        f.Add(Finding("analyzers.osartifacts", "Persistence Path Evasion", Severity.Medium, ("path", @"C:\Users\raj\Desktop\helper_y.exe")));
        // unlinked signals
        f.Add(Finding("analyzers.keywordhash", "Keyword Hit", Severity.Medium, ("path", @"C:\Users\raj\Documents\alpha_notes.txt"), ("matchedValue", "alpha")));
        f.Add(Evt("Log Tampering", "1102", "2026-10-03T03:00:00Z", ("data_SubjectUserSid", $"{Dom}-1001"), ("data_Channel", "Security")));
        // failed-logon burst on its own hour, over a quiet background of one per hour
        for (var h = 0; h < 5; h++)
            f.Add(Evt("Logon Events", "4625", $"2026-10-04T{h:00}:10:00Z", ("data_TargetUserName", "ops_user"), ("data_IpAddress", "10.0.0.8")));
        for (var i = 0; i < 40; i++)
            f.Add(Evt("Logon Events", "4625", $"2026-10-04T12:{i % 60:00}:{i / 60:00}Z", ("data_TargetUserName", "ops_user"), ("data_IpAddress", "10.0.0.8")));
        // baseline of dated activity in local office hours so quiet hours are assessed
        for (var i = 0; i < 240; i++)
        {
            var local = new DateTime(2026, 10, 5, 10 + i % 8, i % 60, 0, DateTimeKind.Utc).AddMinutes(-330);
            f.Add(Bam($"{Dom}-1001", local.ToString("yyyy-MM-ddTHH:mm:ssZ"), $@"C:\Program Files\Neutral\tool_{i % 7}.exe"));
        }
        f.Add(Mod("windows.artifacts", "Zzz Invented Artifact", ("note", "neutral")));
        return f;
    }

    public static List<Fact> Shuffled(IEnumerable<Fact> facts, int seed)
    {
        var l = facts.ToList();
        var rng = new Random(seed);
        for (var i = l.Count - 1; i > 0; i--) { var j = rng.Next(i + 1); (l[i], l[j]) = (l[j], l[i]); }
        return l;
    }
}
