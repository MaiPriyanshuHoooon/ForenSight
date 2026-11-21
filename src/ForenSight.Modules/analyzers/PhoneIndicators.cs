using System.Text.Json;
using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Mobile.Ios;

namespace ForenSight.Modules.Analyzers;

/// <summary>
/// Offline STIX 2.1 indicator matcher for phone scans (Phase 5): operator-supplied bundles in
/// <c>&lt;sidecar&gt;/mobile/indicators/*.stix2|*.json</c> (Amnesty mvt-indicators, Echap ioc.stix2), never fetched.
/// Reads indicator <c>pattern</c> strings made of <c>=</c> comparisons joined by OR; anything else is counted and disclosed.
/// </summary>
internal sealed class PhoneIndicators
{
    public const string Subdir = "mobile", DirName = "indicators", HitSubArtifact = "Phone Indicator Match", HeuristicSubArtifact = "Phone Indicator Heuristic";
    public const long MaxFileBytes = 64L << 20;
    private const int MaxPatternChars = 4096;
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(1);   // a busy machine must not drop a match (see PhoneKeys)
    private static readonly Regex CmpRx = new(@"\G\s*(?<o>[A-Za-z0-9\-]+):(?<p>[A-Za-z0-9_.'\-]+)\s*=\s*'(?<v>(?:[^'\\]|\\.)*)'", RegexOptions.Compiled, Timeout);
    private static readonly Regex OrRx = new(@"\G\s*OR\s*", RegexOptions.Compiled | RegexOptions.IgnoreCase, Timeout);
    private static readonly Regex EndRx = new(@"\G\s*\]\s*$", RegexOptions.Compiled, Timeout);
    private static readonly Regex UrlRx = new(@"https?://[^\s<>""'\)\]]{1,2048}", RegexOptions.Compiled | RegexOptions.IgnoreCase, Timeout);

    private enum Kind { Process, Domain, Url, FileName, FilePath, Hash, AppId, Email, Ip, Property, Profile }
    private sealed record Ind(string Type, string Value) { public List<(string Name, string File)> Labels { get; } = new(); public string Names => string.Join("; ", Labels.Select(l => l.Name).Distinct(StringComparer.Ordinal)); public string Files => string.Join("; ", Labels.Select(l => l.File).Distinct(StringComparer.Ordinal)); }
    private sealed record FileStat(string Name, int Indicators, Dictionary<string, int> ByType, int Rejected, int Unsupported, string? Skipped);

    private readonly Dictionary<(Kind, string), Ind> _map = new();
    private readonly List<FileStat> _files = new();
    public int FilesPresent { get; private set; }
    public int Count => _map.Count;
    public bool Runnable => Count > 0;

    // Field names the phone collectors really emit (docs: phase 5 iOS schema); list fields are "; "-joined.
    private static readonly HashSet<string> ProcessFields = new(StringComparer.Ordinal) { "process", "process_name", "image_path", "lingering_processes", "lingering_paths", "unusual_paths" };
    private static readonly HashSet<string> AppFields = new(StringComparer.Ordinal) { "package", "bundle_id" };
    private static readonly HashSet<string> ProfileFields = new(StringComparer.Ordinal) { "mdm_profile_ids" };
    private static readonly HashSet<string> HostFields = new(StringComparer.Ordinal) { "url" };
    private static readonly HashSet<string> TextFields = new(StringComparer.Ordinal) { "body", "event_message" };
    private static readonly HashSet<string> EmailFields = new(StringComparer.Ordinal) { "account_name", "emails", "counterpart" };
    private static readonly HashSet<string> HashFields = new(StringComparer.Ordinal) { "attachment_sha256" };

    public static PhoneIndicators Load(AnalysisContext context, string moduleId)
    {
        var p = new PhoneIndicators();
        var dir = Path.Combine(context.SidecarBaseDirectory, Subdir, DirName);
        foreach (var path in SidecarPaths.ListFiles(dir).Where(f => f.EndsWith(".stix2", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".json", StringComparison.OrdinalIgnoreCase)))
        {
            p.FilesPresent++;
            var name = Path.GetFileName(path);
            try
            {
                if (new FileInfo(path).Length > MaxFileBytes)
                {
                    p._files.Add(new(name, 0, new(), 0, 0, "over the size cap"));
                    context.Footprint.Record(FootprintKind.Other, moduleId, $"Phone indicators: '{name}' is over the {MaxFileBytes >> 20} MB limit and was not read.");
                    continue;
                }
                var bytes = File.ReadAllBytes(path);
                var stat = p.Parse(bytes, name);
                p._files.Add(stat);
                SidecarPaths.DisclosureLoad(context, moduleId, "phone indicator bundle", path, stat.Indicators);
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Phone indicators: '{name}' - {(stat.ByType.Count == 0 ? "no usable indicators" : string.Join(", ", stat.ByType.OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => $"{k.Key}={k.Value}")))}; {stat.Rejected} malformed objects rejected; {stat.Unsupported} unsupported patterns not matched.");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                p._files.Add(new(name, 0, new(), 0, 0, ex.GetType().Name));
                context.Footprint.Record(FootprintKind.Other, moduleId, $"Phone indicators: '{name}' could not be read - {ex.GetType().Name}. Its indicators were not checked.");
            }
        }
        return p;
    }

    private FileStat Parse(byte[] bytes, string file)
    {
        using var doc = JsonDocument.Parse(bytes.AsMemory(bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF ? 3 : 0), new JsonDocumentOptions { MaxDepth = 32 });
        var names = new Dictionary<string, string>(StringComparer.Ordinal); // id -> malware/campaign name
        var byIndicator = new Dictionary<string, string>(StringComparer.Ordinal); // indicator id -> name via relationship
        var indicators = new List<(string Id, string Pattern)>();
        int rejected = 0, unsupported = 0;
        var byType = new Dictionary<string, int>(StringComparer.Ordinal);
        if (!doc.RootElement.TryGetProperty("objects", out var objs) || objs.ValueKind != JsonValueKind.Array)
            return new(file, 0, byType, 1, 0, null);
        foreach (var o in objs.EnumerateArray())
        {
            if (o.ValueKind != JsonValueKind.Object || Str(o, "type") is not { } type || Str(o, "id") is not { } id) { rejected++; continue; }
            switch (type)
            {
                case "malware" or "campaign" or "intrusion-set" or "threat-actor" or "tool":
                    if (Str(o, "name") is { Length: > 0 } n) names[id] = n;
                    break;
                case "indicator":
                    if (Str(o, "pattern") is { Length: > 0 } pat && (Str(o, "pattern_type") ?? "stix") == "stix") indicators.Add((id, pat));
                    else rejected++;
                    break;
            }
        }
        foreach (var o in objs.EnumerateArray())
            if (o.ValueKind == JsonValueKind.Object && Str(o, "type") == "relationship" && Str(o, "source_ref") is { } s && Str(o, "target_ref") is { } t && names.TryGetValue(t, out var nm))
                byIndicator.TryAdd(s, nm);
        var bundleName = names.Values.Distinct(StringComparer.Ordinal).Take(2).ToList() is { Count: 1 } one ? one[0] : file;
        var total = 0;
        foreach (var (id, pattern) in indicators)
        {
            var label = byIndicator.GetValueOrDefault(id) ?? bundleName;
            var cmps = ParsePattern(pattern);
            if (cmps is null) { unsupported++; continue; }
            foreach (var (obj, prop, value) in cmps)
            {
                if (Classify(obj, prop) is not { } kind || value.Length == 0) { unsupported++; continue; }
                var shown = kind == Kind.FilePath ? IosParsers.CanonicalPath(value) : value;
                var key = kind is Kind.Process or Kind.FileName or Kind.FilePath or Kind.Property ? shown : shown.ToLowerInvariant();
                if (!_map.TryGetValue((kind, key), out var ind)) { _map[(kind, key)] = ind = new(obj + ":" + prop, value); total++; byType[obj + ":" + prop] = byType.GetValueOrDefault(obj + ":" + prop) + 1; }
                if (!ind.Labels.Contains((label, file))) ind.Labels.Add((label, file)); // every feed that names a value keeps its label
            }
        }
        return new(file, total, byType, rejected, unsupported, null);
    }

    // Whole pattern or nothing: one bracketed group of comparisons joined by OR; null for any other structure.
    private static List<(string Obj, string Prop, string Value)>? ParsePattern(string s)
    {
        s = s.Trim();
        if (s.Length > MaxPatternChars || !s.StartsWith('[')) return null;
        var list = new List<(string, string, string)>();
        try
        {
            var pos = 1;
            while (true)
            {
                var m = CmpRx.Match(s, pos);
                if (!m.Success) return null;
                list.Add((m.Groups["o"].Value.ToLowerInvariant(), m.Groups["p"].Value.Replace("'", "").ToLowerInvariant(), m.Groups["v"].Value.Replace("\\'", "'").Replace("\\\\", "\\")));
                pos = m.Index + m.Length;
                if (EndRx.Match(s, pos) is { Success: true }) return list;
                var or = OrRx.Match(s, pos);
                if (!or.Success) return null;
                pos += or.Length;
            }
        }
        catch (Exception ex) when (ex is RegexMatchTimeoutException or ArgumentException) { return null; }
    }

    private static Kind? Classify(string obj, string prop) => (obj, prop) switch
    {
        ("process", "name") => Kind.Process,
        ("domain-name", "value") => Kind.Domain,
        ("url", "value") => Kind.Url,
        ("file", "name") => Kind.FileName,
        ("file", "path") => Kind.FilePath,
        ("file", var h) when h is "hashes.sha256" or "hashes.sha-256" or "hashes.md5" or "hashes.sha1" or "hashes.sha-1" => Kind.Hash,
        ("app", "id") => Kind.AppId,
        ("email-addr", "value") => Kind.Email,
        ("ipv4-addr", "value") => Kind.Ip,
        ("android-property", "name") => Kind.Property,
        ("configuration-profile", "id") => Kind.Profile,
        _ => null,
    };

    private static string? Str(JsonElement o, string name) => o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private IEnumerable<(Ind Ind, string Field, string Value)> Find(Fact f)
    {
        var seen = new HashSet<(Kind, string)>();
        foreach (var (field, raw) in f.Fields)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            if (ProcessFields.Contains(field))
            {
                foreach (var item in raw.Split("; ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    var baseName = item.Split('/', '\\')[^1];
                    foreach (var h in Look(seen, Kind.Process, item, field).Concat(Look(seen, Kind.Process, baseName, field))
                        .Concat(Look(seen, Kind.FileName, baseName, field)).Concat(LookPath(seen, item, field))) yield return h;
                }
            }
            if (AppFields.Contains(field))
                foreach (var v in Split(raw)) foreach (var h in Look(seen, Kind.AppId, v.ToLowerInvariant(), field)) yield return h;
            if (ProfileFields.Contains(field))
                foreach (var item in raw.Split("; ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    foreach (var h in Look(seen, Kind.Profile, item.ToLowerInvariant(), field)) yield return h;
            if (HostFields.Contains(field))
                foreach (var h in LookHostOrUrl(seen, raw.Trim(), field)) yield return h;
            if (TextFields.Contains(field))
                foreach (var h in LookText(seen, raw, field)) yield return h;
            if (EmailFields.Contains(field))
                foreach (var v in Split(raw)) if (v.Contains('@')) foreach (var h in Look(seen, Kind.Email, v.ToLowerInvariant(), field)) yield return h;
            if (HashFields.Contains(field))
                foreach (var v in Split(raw)) foreach (var h in Look(seen, Kind.Hash, v.ToLowerInvariant(), field)) yield return h;
        }
    }

    private static IEnumerable<string> Split(string raw) => raw.Split(new[] { ';', ',', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private IEnumerable<(Ind, string, string)> Look(HashSet<(Kind, string)> seen, Kind kind, string key, string field)
    {
        if (key.Length > 0 && _map.TryGetValue((kind, key), out var ind) && seen.Add((kind, key))) yield return (ind, field, key);
    }

    // Both sides canonical (/var is /private/var); an indicator ending in "/" is a directory prefix of the fact path.
    private IEnumerable<(Ind, string, string)> LookPath(HashSet<(Kind, string)> seen, string raw, string field)
    {
        var path = IosParsers.CanonicalPath(raw);
        foreach (var h in Look(seen, Kind.FilePath, path, field)) yield return h;
        for (var i = path.LastIndexOf('/'); i > 0; i = path.LastIndexOf('/', i - 1))
            foreach (var h in Look(seen, Kind.FilePath, path[..(i + 1)], field)) yield return h;
    }

    private IEnumerable<(Ind, string, string)> LookHostOrUrl(HashSet<(Kind, string)> seen, string v, string field)
    {
        var host = v;
        if (v.Contains("://"))
        {
            foreach (var h in Look(seen, Kind.Url, v.ToLowerInvariant(), field)) yield return h;
            foreach (var h in Look(seen, Kind.Url, v.TrimEnd('/').ToLowerInvariant(), field)) yield return h;
            if (!Uri.TryCreate(v, UriKind.Absolute, out var u)) yield break;
            host = u.Host;
        }
        host = host.Trim().TrimEnd('.').ToLowerInvariant();
        foreach (var h in Look(seen, Kind.Ip, host, field)) yield return h;
        // Subdomain-of: evil.com also matches a.b.evil.com.
        for (var d = host; d.Length > 0; )
        {
            foreach (var h in Look(seen, Kind.Domain, d, field)) yield return h;
            var dot = d.IndexOf('.');
            if (dot < 0) break;
            d = d[(dot + 1)..];
        }
    }

    private IEnumerable<(Ind, string, string)> LookText(HashSet<(Kind, string)> seen, string text, string field)
    {
        List<string> urls;
        try { urls = UrlRx.Matches(text).Select(m => m.Value).ToList(); } // enumerated inside the try: the timeout fires while iterating
        catch (RegexMatchTimeoutException) { yield break; } // untrusted text: skipped, never thrown
        foreach (var u in urls)
            foreach (var h in LookHostOrUrl(seen, u.TrimEnd('.', ',', ';'), field)) yield return h;
    }

    public bool HasAppId(string? id) => !string.IsNullOrEmpty(id) && _map.ContainsKey((Kind.AppId, id.Trim().ToLowerInvariant()));

    public IEnumerable<Fact> Check(string analyzerId, Fact f)
    {
        if (!f.ModuleId.StartsWith("mobile.", StringComparison.Ordinal)) yield break;
        var running = f.SubArtifact == "Running Processes";
        foreach (var (ind, field, value) in Find(f))
            yield return new(analyzerId, HitSubArtifact, FactClassification.ThreatAnomaly,
                new Dictionary<string, string?>
                {
                    ["summary"] = $"{(running ? "Running at capture: " : "")}matches a known indicator for {ind.Names}",
                    ["sourceModuleId"] = f.ModuleId,
                    ["sourceSubArtifact"] = f.SubArtifact,
                    ["matchKind"] = "phone-indicator",
                    ["malwareName"] = ind.Names,
                    ["indicatorFile"] = ind.Files,
                    ["indicatorType"] = ind.Type,
                    ["matchedValue"] = value,
                    ["fieldName"] = field,
                    ["record_id"] = f.Fields.GetValueOrDefault("record_id"),
                    ["timestamp_utc"] = f.Fields.GetValueOrDefault("timestamp_utc"),
                    [ScanRunner.RescueKeyField] = f.Fields.GetValueOrDefault("process_name") is { Length: > 0 } pn ? $"{f.ModuleId}|{f.SubArtifact}|{pn}" : null,
                },
                running ? Severity.CriticalIoc : Severity.High);
    }

    /// <summary>Heuristic only: one Medium per distinct unusual shutdown-delay PATH (with how many reboots it delayed), never above Medium; a path an indicator names, and clients with no path, are left out.</summary>
    public IEnumerable<Fact> Heuristics(string analyzerId, IEnumerable<Fact> facts)
    {
        var byPath = new Dictionary<string, (int Reboots, string? First, string? Last, string? Record)>(StringComparer.Ordinal);
        foreach (var f in facts)
        {
            if (f.ModuleId != "mobile.ios.sysdiagnose" || f.SubArtifact != "Shutdown Delays" || f.Fields.GetValueOrDefault("unusual_paths") is not { Length: > 0 } up) continue;
            var matched = Runnable ? Find(f).Select(h => h.Value).ToHashSet(StringComparer.Ordinal) : new HashSet<string>();
            var at = f.Fields.GetValueOrDefault("timestamp_utc");
            foreach (var raw in up.Split("; ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (!raw.StartsWith('/') || matched.Contains(raw) || matched.Contains(raw.Split('/')[^1])) continue; // no-path clients are not a path finding
                var path = IosParsers.CanonicalPath(raw);
                var (n, first, last, rec) = byPath.GetValueOrDefault(path);
                byPath[path] = (n + 1, first is null || string.CompareOrdinal(at, first) < 0 ? at ?? first : first, last is null || string.CompareOrdinal(at, last) > 0 ? at ?? last : last, rec ?? f.Fields.GetValueOrDefault("record_id"));
            }
        }
        foreach (var (path, v) in byPath.OrderBy(k => k.Key, StringComparer.Ordinal))
            yield return new(analyzerId, HeuristicSubArtifact, FactClassification.ThreatAnomaly,
                new Dictionary<string, string?>
                {
                    ["summary"] = $"A program at an unusual path delayed shutdown on {v.Reboots} reboot{(v.Reboots == 1 ? "" : "s")} (pattern-based, no known indicator matched)",
                    ["sourceModuleId"] = "mobile.ios.sysdiagnose",
                    ["sourceSubArtifact"] = "Shutdown Delays",
                    ["matchKind"] = "phone-heuristic",
                    ["path"] = path,
                    ["delay_count"] = v.Reboots.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    ["first_seen_utc"] = v.First,
                    ["last_seen_utc"] = v.Last,
                    ["record_id"] = v.Record,
                },
                Severity.Medium);
    }

    private int NotRead => _files.Count(x => x.Skipped is not null);
    private string NotReadNote => NotRead > 0 ? $" {NotRead} indicator files were not read." : "";

    public string Summary(int hits, int factsChecked) =>
        FilesPresent == 0 ? "Phone indicators: No indicator files supplied. The compromise check did not run."
        : !Runnable ? $"Phone indicators: {FilesPresent} indicator files present but 0 usable indicators. The compromise check did not run.{NotReadNote}"
        : hits == 0 ? $"Phone indicators: No known indicators found ({Count:N0} indicators from {_files.Count(x => x.Indicators > 0)} files checked against {factsChecked:N0} artifacts). No match does not show the phone is free of compromise.{NotReadNote}"
        : $"Phone indicators: {hits:N0} known-indicator matches ({Count:N0} indicators from {_files.Count(x => x.Indicators > 0)} files checked against {factsChecked:N0} artifacts).{NotReadNote}";

    /// <summary>Per loaded indicator type: which collected field it is matched against, or that no collected field carries it.</summary>
    public string Coverage()
    {
        string Where(Kind k) => k switch
        {
            Kind.Process => "process names and image paths (running processes, power log, crash logs, shutdown delays, unified log; on Android also the bugreport's crash history, logged process starts and running processes)",
            Kind.Domain => "hosts of URLs in browsing history, message bodies and unified-log messages only (no DNS or network log is collected)",
            Kind.Url => "URLs in browsing history, message bodies and unified-log messages",
            Kind.FileName or Kind.FilePath => "process image paths and shutdown-delay paths only (no phone file listing is collected)",
            Kind.Hash => "message-attachment SHA-256 only (hashes of other files and app binaries are not collected)",
            Kind.AppId => "installed-application and install-history package ids, power-log bundle ids, and (Android) the bugreport's crash-history, permission-use, log-event and process-start package ids",
            Kind.Email => "account names, contact e-mails and message counterparts",
            Kind.Ip => "URL hosts that are IP addresses only (no connection log is collected)",
            Kind.Profile => "mdm_profile_ids on the iPhone device record",
            _ => "loaded, but no collected field carries it (no raw Android system properties are collected)",
        };
        var parts = _map.Keys.GroupBy(k => k.Item1).OrderBy(g => g.Key).Select(g => $"{g.Key} x{g.Count()} -> {Where(g.Key)}");
        return "Phone indicators coverage: " + string.Join("; ", parts) + ".";
    }
}
