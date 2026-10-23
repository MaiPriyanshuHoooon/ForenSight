using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

// docs/gateways/correlation-engine.md §4b: HQ playbooks as data from sidecar/correlation/*.json. A pack only combines acts the engine
// already projects: no code, no severity, no new projections. A file with anything unexpected is rejected whole and disclosed.

/// <summary>The playbooks loaded from the pack folder, and where each came from (rule id to "hq-pack:file@sha8").</summary>
internal sealed record PackLoad(Playbook[] Playbooks, IReadOnlyDictionary<string, string> Sources)
{
    public static readonly PackLoad None = new(Array.Empty<Playbook>(), new Dictionary<string, string>());
}

internal static class CorrelationPack
{
    public const int MaxFiles = 64, MaxFileBytes = 256 * 1024, MaxPlaybooks = 50, MaxSteps = 8, MaxRegexChars = 256;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(1);

    private sealed class PackError(string reason) : Exception(reason);

    private static readonly string[] PlaybookProps = { "id", "name", "group", "other_explanations", "note", "shared_key", "episodic", "require_signal", "min_steps", "steps" };
    private static readonly string[] AnchorProps = { "name", "kinds", "where", "allow_undated" };
    private static readonly string[] StepProps =
    {
        "name", "kinds", "where", "on", "optional", "burst_min", "burst_window_minutes", "burst_ref", "allow_undated", "also", "within",
        "window_minutes", "distinct", "from_target", "unordered", "from", "other_volume", "path_rel", "no_prior",
    };
    private static readonly string[] CondProps = { "field", "op", "value", "values" };

    private static readonly Dictionary<string, Func<ActEvent, string?>> TextFields = new(StringComparer.Ordinal)
    {
        ["tag"] = e => e.Proj.Tag, ["family"] = e => e.Family == Family.None ? null : e.Family.ToString(), ["signal"] = e => e.Signal,
        ["path"] = e => e.Path, ["name"] = e => e.Name, ["account"] = e => e.Account, ["endpoint"] = e => e.Endpoint, ["sha1"] = e => e.Sha1,
        ["vol"] = e => e.Vol, ["pid"] = e => e.Pid, ["sid"] = e => e.Sid, ["group"] = e => e.Group, ["actor"] = e => e.Actor,
        ["parent"] = e => e.Parent, ["user"] = e => e.User, ["target"] = e => e.Target,
    };
    private static readonly Dictionary<string, Func<ActEvent, long>> NumFields = new(StringComparer.Ordinal)
    {
        ["ticks"] = e => e.Ticks,
        ["path_depth"] = e => e.Path is null ? 0 : e.Path.Count(c => c is '/' or '\\') + 1,
    };

    /// <summary>Reads every pack file; never throws. A rejected file is disclosed and contributes nothing.</summary>
    public static PackLoad Load(string sidecarBaseDirectory, FootprintLog footprint)
    {
        var files = SidecarPaths.ListFiles(Path.Combine(sidecarBaseDirectory, "correlation"))
            .Where(f => f.EndsWith(".json", StringComparison.OrdinalIgnoreCase)).ToArray();
        if (files.Length == 0) return PackLoad.None;
        var all = new List<Playbook>();
        var sources = new Dictionary<string, string>(StringComparer.Ordinal);
        var ids = new HashSet<string>(CorrelationTable.Playbooks.Select(p => p.Id), StringComparer.Ordinal);
        if (files.Length > MaxFiles)
            footprint.Record(FootprintKind.Other, CorrelationTable.ModuleId, $"Correlation: HQ rule pack folder holds {files.Length} files; only the first {MaxFiles} (by name) are read, the rest are NOT loaded.");
        foreach (var file in files.Take(MaxFiles))
        {
            var name = Clean(Path.GetFileName(file));   // a file name is untrusted text too
            try
            {
                var bytes = ReadBounded(file);
                var hash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
                var source = $"hq-pack:{name}@{hash[..8]}";
                var pbs = Parse(bytes, ids);
                foreach (var p in pbs) { all.Add(p); sources[p.Id] = source; }
                // Hash of the exact bytes parsed, so the disclosure cannot drift from what loaded.
                footprint.Record(FootprintKind.Other, CorrelationTable.ModuleId, $"Correlation: loaded HQ rule pack '{name}' — sha256={hash}, {pbs.Count} playbook{(pbs.Count == 1 ? "" : "s")}.");
            }
            catch (Exception ex)
            {
                footprint.Record(FootprintKind.Other, CorrelationTable.ModuleId, $"Correlation: HQ rule pack '{name}' REJECTED, nothing from it was loaded: {(ex is PackError or JsonException ? Clean(ex.Message) : ex.GetType().Name)}.");
            }
        }
        return all.Count == 0 ? PackLoad.None : new PackLoad(all.ToArray(), sources);
    }

    private const int OReadOnlyNonBlock = 0x4 | 0x1000000, LinuxOReadOnlyNonBlock = 0x800 | 0x80000;   // O_NONBLOCK|O_CLOEXEC: opening a FIFO must never wait for a writer

    [System.Runtime.InteropServices.DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int OpenFd([System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.LPUTF8Str)] string path, int flags, int mode);

    /// <summary>Reads one regular file once, at most MaxFileBytes: links, FIFOs and oversize files are rejected before any unbounded read.</summary>
    private static byte[] ReadBounded(string file)
    {
        if (new FileInfo(file).LinkTarget is not null) throw new PackError("is a symbolic link");
        using var h = OperatingSystem.IsWindows()
            ? File.OpenHandle(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)
            : OpenFd(file, OperatingSystem.IsLinux() ? LinuxOReadOnlyNonBlock : OReadOnlyNonBlock, 0) is var fd and >= 0
                ? new Microsoft.Win32.SafeHandles.SafeFileHandle((IntPtr)fd, true) : throw new IOException("open failed");
        try { _ = RandomAccess.GetLength(h); } catch (NotSupportedException) { throw new PackError("is not a regular file"); }   // a FIFO or pipe is unseekable
        var buf = new byte[MaxFileBytes + 1];
        var n = 0;
        for (int r; n < buf.Length && (r = RandomAccess.Read(h, buf.AsSpan(n), n)) > 0;) n += r;
        return n > MaxFileBytes ? throw new PackError($"larger than {MaxFileBytes / 1024} KB") : buf[..n];
    }

    /// <summary>Parses one file into playbooks; <paramref name="ids"/> gains the new ids only when the whole file is valid.</summary>
    internal static List<Playbook> Parse(byte[] json, HashSet<string> ids)
    {
        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 16 });
        var root = Props(doc.RootElement, "file", "playbooks");
        if (!root.TryGetValue("playbooks", out var arr) || arr.ValueKind != JsonValueKind.Array) throw new PackError("'playbooks' must be an array");
        if (arr.GetArrayLength() == 0) throw new PackError("no playbooks");
        if (arr.GetArrayLength() > MaxPlaybooks) throw new PackError($"more than {MaxPlaybooks} playbooks");
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var list = new List<Playbook>();
        foreach (var el in arr.EnumerateArray())
        {
            var pb = ParsePlaybook(el);
            if (ids.Contains(pb.Id) || !seen.Add(pb.Id)) throw new PackError($"duplicate id '{pb.Id}'");
            list.Add(pb);
        }
        ids.UnionWith(seen);
        return list;
    }

    private static Playbook ParsePlaybook(JsonElement el)
    {
        var d = Props(el, "playbook", PlaybookProps);
        var id = Str(d, "id", true, 64)!;
        if (!id.StartsWith("HQ-", StringComparison.Ordinal) || id.Length == 3 || !id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.'))
            throw new PackError($"id '{Clean(id)}' must start with HQ- and use letters, digits, - _ .");
        var others = d.TryGetValue("other_explanations", out var oe) && oe.ValueKind == JsonValueKind.Array
            ? oe.EnumerateArray().Select(x => x.ValueKind == JsonValueKind.String ? x.GetString()! : throw new PackError("other_explanations must be strings")).ToArray()
            : throw new PackError($"{id}: 'other_explanations' must be an array");
        if (others.Length is 0 or > 8 || others.Any(x => x.Length is 0 or > 300 || x.Any(CorrelationEngine.NeedsEsc))) throw new PackError($"{id}: 1 to 8 other explanations of at most 300 characters, without control or formatting characters");
        if (!d.TryGetValue("steps", out var st) || st.ValueKind != JsonValueKind.Array) throw new PackError($"{id}: 'steps' must be an array");
        var n = st.GetArrayLength();
        if (n < 2) throw new PackError($"{id}: a playbook needs at least 2 steps");
        if (n > MaxSteps) throw new PackError($"{id}: more than {MaxSteps} steps");
        var steps = st.EnumerateArray().Select((s, i) => ParseStep(id, s, i)).ToArray();
        var minSteps = Int(d, "min_steps", 0, n);
        return new Playbook(id, Str(d, "name", true, 120)!, Enm<Triage>(d, "group", true)!.Value, steps, others,
            SharedKey: Enm<JoinKind>(d, "shared_key", false), Episodic: Bool(d, "episodic"), RequireSignal: Bool(d, "require_signal"),
            Note: Str(d, "note", false, 1000), MinSteps: minSteps);
    }

    private static Step ParseStep(string pb, JsonElement el, int i)
    {
        var d = Props(el, $"{pb} step {i}", i == 0 ? AnchorProps : StepProps);
        var kinds = d.TryGetValue("kinds", out var k) && k.ValueKind == JsonValueKind.Array && k.GetArrayLength() is > 0 and <= 8
            ? k.EnumerateArray().Select(x => ParseEnum<ActKind>(x.ValueKind == JsonValueKind.String ? x.GetString() : null, "kinds")).Distinct().ToArray()
            : throw new PackError($"{pb} step {i}: 'kinds' must be 1 to 8 act kinds");
        var on = Enm<JoinKind>(d, "on", false);
        var rel = Enm<PathRel>(d, "path_rel", false) ?? PathRel.None;
        if (rel != PathRel.None && on != JoinKind.Path) throw new PackError($"{pb} step {i}: path_rel needs on = Path");
        var fromStep = d.ContainsKey("from") ? Int(d, "from", -1, i - 1) : -1;
        var burstRef = d.ContainsKey("burst_ref") ? Int(d, "burst_ref", -1, i - 1) : -1;
        return new Step(Str(d, "name", true, 120)!, kinds, ParseWhere(pb, i, d), on, Bool(d, "optional"),
            Int(d, "burst_min", 0, 1000), Int(d, "burst_window_minutes", 0, 100000), burstRef, Bool(d, "allow_undated"), Enm<JoinKind>(d, "also", false),
            Bool(d, "within"), Int(d, "window_minutes", 0, 100000), Bool(d, "distinct"), Bool(d, "from_target"), Bool(d, "unordered"),
            From: fromStep, OtherVolume: Bool(d, "other_volume"), PathRel: rel, NoPrior: Bool(d, "no_prior"));
    }

    private static Func<ActEvent, bool>? ParseWhere(string pb, int i, Dictionary<string, JsonElement> d)
    {
        if (!d.TryGetValue("where", out var w)) return null;
        if (w.ValueKind != JsonValueKind.Array || w.GetArrayLength() is 0 or > 16) throw new PackError($"{pb} step {i}: 'where' must be a list of 1 to 16 conditions");
        var tests = w.EnumerateArray().Select(c => ParseCondition(pb, i, c)).ToArray();
        return e => { foreach (var t in tests) if (!t(e)) return false; return true; };
    }

    private static Func<ActEvent, bool> ParseCondition(string pb, int i, JsonElement el)
    {
        var d = Props(el, $"{pb} step {i} condition", CondProps);
        var field = Str(d, "field", true, 32)!;
        var op = Str(d, "op", true, 16)!;
        string Value() => Str(d, "value", true, 512)!;
        if (field == "traits")
        {
            if (op != "contains") throw new PackError($"{pb} step {i}: traits supports only contains");
            var t = ParseEnum<Traits>(Value(), "traits");
            if (t == Traits.None) throw new PackError("traits: None is not a trait");
            return e => (e.Traits & t) == t;
        }
        if (NumFields.TryGetValue(field, out var num))
        {
            if (op is not ("gt" or "lt")) throw new PackError($"{pb} step {i}: {field} supports only gt and lt");
            if (!d.TryGetValue("value", out var v) || !v.TryGetInt64(out var n)) throw new PackError($"{pb} step {i}: {field} needs a whole-number value");
            return op == "gt" ? e => num(e) > n : e => num(e) < n;
        }
        if (!TextFields.TryGetValue(field, out var get)) throw new PackError($"unknown field '{Clean(field)}'");
        switch (op)
        {
            case "equals": { var v = Value(); return e => string.Equals(get(e), v, StringComparison.OrdinalIgnoreCase); }
            case "contains": { var v = Value(); return e => get(e)?.Contains(v, StringComparison.OrdinalIgnoreCase) == true; }
            case "in":
            {
                var vals = d.TryGetValue("values", out var a) && a.ValueKind == JsonValueKind.Array && a.GetArrayLength() is > 0 and <= 64
                    ? a.EnumerateArray().Select(x => x.ValueKind == JsonValueKind.String && x.GetString()!.Length <= 512 ? x.GetString()! : throw new PackError("values must be strings")).ToHashSet(StringComparer.OrdinalIgnoreCase)
                    : throw new PackError($"{pb} step {i}: 'in' needs 1 to 64 values");
                return e => get(e) is { } s && vals.Contains(s);
            }
            case "exists":
            {
                var want = !d.TryGetValue("value", out var b) || (b.ValueKind is JsonValueKind.True or JsonValueKind.False ? b.GetBoolean() : throw new PackError("exists value must be true or false"));
                return e => (get(e) is not null) == want;
            }
            case "regex":
            {
                var pat = Value();
                if (pat.Length > MaxRegexChars) throw new PackError($"regex longer than {MaxRegexChars} characters");
                Regex rx;
                try { rx = new Regex(pat, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant, RegexTimeout); }
                catch (Exception ex) when (ex is ArgumentException or NotSupportedException) { throw new PackError($"regex not accepted ({Clean(ex.GetType().Name)})"); }
                return e =>
                {
                    if (get(e) is not { } s) return false;
                    try { return rx.IsMatch(s); } catch (RegexMatchTimeoutException) { return false; }
                };
            }
            default: throw new PackError($"unknown operator '{Clean(op)}'");
        }
    }

    private static Dictionary<string, JsonElement> Props(JsonElement o, string what, params string[] allowed)
    {
        if (o.ValueKind != JsonValueKind.Object) throw new PackError($"{what} must be an object");
        var d = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var p in o.EnumerateObject())
        {
            if (Array.IndexOf(allowed, p.Name) < 0) throw new PackError($"unknown property '{Clean(p.Name)}' in {what}");
            if (!d.TryAdd(p.Name, p.Value)) throw new PackError($"repeated property '{Clean(p.Name)}' in {what}");
        }
        return d;
    }

    private static string? Str(Dictionary<string, JsonElement> d, string key, bool required, int max)
    {
        if (!d.TryGetValue(key, out var v)) return required ? throw new PackError($"missing '{key}'") : null;
        var s = v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        if (s is not null && s.Any(CorrelationEngine.NeedsEsc)) throw new PackError($"'{key}' holds control or formatting characters");
        return s is { Length: > 0 } && s.Length <= max ? s : throw new PackError($"'{key}' must be text of 1 to {max} characters");
    }

    private static bool Bool(Dictionary<string, JsonElement> d, string key) =>
        !d.TryGetValue(key, out var v) ? false : v.ValueKind is JsonValueKind.True or JsonValueKind.False ? v.GetBoolean() : throw new PackError($"'{key}' must be true or false");

    private static int Int(Dictionary<string, JsonElement> d, string key, int min, int max) =>
        !d.TryGetValue(key, out var v) ? Math.Max(min, 0) : v.TryGetInt32(out var n) && n >= min && n <= max ? n : throw new PackError($"'{key}' must be a whole number from {min} to {max}");

    private static T? Enm<T>(Dictionary<string, JsonElement> d, string key, bool required) where T : struct, Enum =>
        d.TryGetValue(key, out var v) ? ParseEnum<T>(v.ValueKind == JsonValueKind.String ? v.GetString() : null, key) : required ? throw new PackError($"missing '{key}'") : null;

    private static T ParseEnum<T>(string? s, string what) where T : struct, Enum =>
        s is { Length: > 0 } && char.IsLetter(s[0]) && !s.Contains(',') && Enum.TryParse<T>(s, true, out var e) && Enum.IsDefined(e) ? e : throw new PackError($"'{what}' has an unknown value '{Clean(s ?? "")}'");

    /// <summary>Untrusted text in a disclosure line: control characters out, length capped.</summary>
    private static string Clean(string s)
    {
        var t = new string(s.Where(c => !CorrelationEngine.NeedsEsc(c)).ToArray());
        return t.Length > 80 ? t[..80] + "…" : t;
    }
}
