using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Analyzers;

/// <summary>
/// One act, projected out of one fact. A readonly struct: only candidates, signals and facts that name an item are kept
/// (everything else only feeds the activity counts). All identifiers are already normalised by <see cref="JoinKeys"/>.
/// </summary>
internal readonly struct ActEvent
{
    public int Fact { get; init; }
    public long Ticks { get; init; }
    public long Last { get; init; }
    public long End { get; init; }   // record-defined end, used by containment only; never an act time
    public long Tie { get; init; }
    public Projection Proj { get; init; }
    public string? Account { get; init; }
    public string? Path { get; init; }
    public string? Sha1 { get; init; }
    public string? Vol { get; init; }
    public string? OwnerPath { get; init; }   // the owning program path a connection record names, when it names a folder
    public char? Drive { get; init; }   // the raw drive letter of the path key; the normalised key drops it
    public string? Endpoint { get; init; }
    public string? Pid { get; init; }
    public string? Sid { get; init; }
    public string? Name { get; init; }
    public string? Group { get; init; }
    public string? Actor { get; init; }
    public string? Parent { get; init; }
    public string? NameSize { get; init; }   // lower(file name)|size, only on the rows a copy-by-name-and-size playbook reads
    public string? Target { get; init; }   // the literal file a download command writes (Norm.CommandTarget); joins to a later Path
    public string? Signal { get; init; }
    public bool Noisy { get; init; }
    public bool ListOnly { get; init; }
    public bool HighPlus { get; init; }
    public bool PathFromMft { get; init; }
    public Traits Traits { get; init; }
    public Family Family { get; init; }

    public ActKind Kind => Proj.Kind;
    public bool Orderable => Proj.Time is TimeKind.Exact or TimeKind.List or TimeKind.Range && Ticks > 0;
    public string? Key(JoinKind k) => k switch
    {
        JoinKind.Path => Path, JoinKind.Sha1 => Sha1, JoinKind.Vol => Vol, JoinKind.Endpoint => Endpoint, JoinKind.Pid => Pid,
        JoinKind.Sid => Sid, JoinKind.Name => Name, JoinKind.Group => Group, JoinKind.Actor => Actor, JoinKind.Target => Target, JoinKind.NameSize => NameSize, _ => Parent,
    };
    public bool HasItem => Path is not null || Sha1 is not null || Vol is not null || Endpoint is not null || Pid is not null;
}

/// <summary>
/// The correlation stage (docs/gateways/correlation-engine.md). <see cref="Observe"/> is order-free and touches each fact once;
/// <see cref="Finish"/> runs once and sorts deterministically, so a shuffled input gives byte-identical findings.
/// Layers: L1 named playbooks, L2 generic chains, L3 several signals on one item, L4 machine-relative context, L5 nothing dropped.
/// Reads only facts already in memory: no target access, no network, no files.
/// </summary>
internal sealed class CorrelationEngine
{
    private sealed class StepRec
    {
        public ActEvent E; public string Name = ""; public LinkType? Link; public string? JoinKey; public string? JoinValue;
        public int Count = 1; public long Last; public bool Required = true; public string? Note;
    }
    private sealed class Finding
    {
        public bool Episodic = true, UsesTarget;
        public long MergeTicks, BurstFrom, BurstTo;
        public string? BurstScope;
        public string RuleId = "", Name = "", Kind = "", Title = "", AnchorKey = "", Completeness = "";
        public string? AnchorAcct, DedupAcct;   // AnchorAcct splits one item between people; DedupAcct is it with an account-less row folded into the one account that has the item
        public Triage Group; public Severity Severity = Severity.Medium;
        public string[] Others = Array.Empty<string>();
        public List<StepRec> Steps = new();
        public string Id = "";
        public long First, Tie; public int LeadFact;
        public List<Stage> Stages = new();
        public List<int> ExtraCited = new();   // file-system facts over the listing cap are still cited
    }

    private const int StepCap = 12, UnlinkedCap = 200, BurstCap = 20, CommandWindow = 2048;
    private readonly Dictionary<(string, string), Projection[]?> _resolved = new();
    private readonly Playbook[] _playbooks;
    private readonly List<ActEvent> _events = new();
    private readonly Dictionary<(string Acct, int Day), int[]> _heat = new();
    private readonly Dictionary<string, string> _sidNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["S-1-5-18"] = "SYSTEM", ["S-1-5-19"] = "LOCAL SERVICE", ["S-1-5-20"] = "NETWORK SERVICE",
    };
    private readonly Dictionary<string, SortedSet<string>> _samNames = new(StringComparer.OrdinalIgnoreCase)   // canonical names per SID: SAM-backed list, LogonUI list
    {
        ["S-1-5-18"] = new() { "system" }, ["S-1-5-19"] = new() { "local service" }, ["S-1-5-20"] = new() { "network service" },
    };
    private readonly Dictionary<string, SortedSet<string>> _logonNames = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _sidRank = new(StringComparer.OrdinalIgnoreCase);
    private int _volTruncated;
    private static readonly HashSet<string> BuiltInSids = new(StringComparer.OrdinalIgnoreCase) { "S-1-5-18", "S-1-5-19", "S-1-5-20" };
    private readonly Dictionary<string, int> _moduleRows = new(StringComparer.Ordinal);
    private readonly Dictionary<(string, string), int> _subRows = new();
    private readonly SortedSet<string> _unknown = new(StringComparer.Ordinal);
    private readonly Dictionary<(ActKind, long), int> _bursts = new();
    private readonly List<int>[][] _cand;
    private readonly Dictionary<ActKind, List<(int Pb, int Step)>> _kindIndex = new();
    private readonly Dictionary<string, Family> _catalogue;
    private int _targets, _occCapped;
    private readonly bool[] _burstPb;
    private readonly Dictionary<int, long[]> _occ = new();   // a repeated sign-in row's listed times, kept only for anchors of a burst playbook
    private const int OccCap = 1000;
    private int _tzMinutes;
    private bool _tzSeen;
    private int _cmdScanned, _cmdHeadTail, _cmdTimeouts, _hubSignalItems, _chainTrunc, _signalTrunc;
    private long _minTicks = long.MaxValue, _maxTicks;
    private int _actsCounted, _noiseSkipped, _excluded, _observed, _listOnly;
    private readonly List<int> _deferred = new();
    private int _corrProjected, _corrResolved, _corrUnresolved, _corrConflicts, _corrNoSeq;
    private const int CorrCap = 6;
    internal int EventCount => _events.Count;

    internal CorrelationEngine(IEnumerable<string>? extraCatalogueNames = null, Playbook[]? playbooks = null, IEnumerable<string>? extraRemoteNames = null)
    {
        _catalogue = CorrelationTable.CatalogueFamilies(extraCatalogueNames, extraRemoteNames);
        var pbs = _playbooks = playbooks ?? CorrelationTable.Playbooks;
        _burstPb = pbs.Select(pb => pb.Steps.Any(x => x.BurstRef >= 0)).ToArray();
        _cand = new List<int>[pbs.Length][];
        for (var p = 0; p < pbs.Length; p++)
        {
            _cand[p] = new List<int>[pbs[p].Steps.Length];
            for (var s = 0; s < pbs[p].Steps.Length; s++)
            {
                _cand[p][s] = new List<int>();
                foreach (var k in pbs[p].Steps[s].Kinds)
                {
                    if (!_kindIndex.TryGetValue(k, out var l)) _kindIndex[k] = l = new();
                    l.Add((p, s));
                }
            }
        }
    }

    // ===== Observe =====================================================================================

    public void Observe(Fact fact, int index)
    {
        if (fact.ModuleId == CorrelationTable.ModuleId) return;
        _observed++;
        _moduleRows[fact.ModuleId] = _moduleRows.GetValueOrDefault(fact.ModuleId) + 1;
        var rk = (fact.ModuleId, fact.SubArtifact);
        _subRows[rk] = _subRows.GetValueOrDefault(rk) + 1;
        if (!_resolved.TryGetValue(rk, out var projections))
        {
            CorrelationTable.Projections.TryGetValue(rk, out var p);
            _resolved[rk] = projections = p ?? FallbackBySub(fact.SubArtifact);
            if (projections is null && CorrelationTable.StatusOf(fact.SubArtifact) == CorrelationTable.Coverage.Unknown)
                _unknown.Add(fact.SubArtifact);
        }
        var f = fact.Fields;
        if (fact.SubArtifact is "User Accounts" or "Recently Logged-On Users") RegisterSid(f, fact.SubArtifact == "User Accounts");
        else if (fact.SubArtifact == "OS Install Info" && f.TryGetValue("time_zone_utc_offset", out var tz))
        {
            var minutes = ParseOffsetMinutes(tz);
            if (!_tzSeen || minutes < _tzMinutes) { _tzMinutes = minutes; _tzSeen = true; }   // smallest offset wins: order-free
        }
        if (projections is null) return;

        var noisy = false;
        if (f.TryGetValue("noise_class", out var nc) && !string.IsNullOrEmpty(nc))
        {
            if (nc is "stale" or "merged-into-carve" || (f.TryGetValue("noise_reason", out var nr) && nr is not null && nr.Contains("vendor-pay", StringComparison.OrdinalIgnoreCase)))
            {
                _excluded++;
                return;
            }
            noisy = true;
        }

        if (projections[0].Corroborating) { _deferred.Add(index); return; }   // file-system rows are only indexed here; Finish projects the few that name another record

        foreach (var proj in projections)
        {
            if (proj.EventIds is { } ids && !(f.TryGetValue("event_id", out var eid) && eid is not null && Array.IndexOf(ids, eid) >= 0) && !InSession(f, ids)) continue;
            if (proj.When is { } when && !when(fact)) continue;
            ObserveProjection(fact, index, proj, noisy);
        }
    }

    private static bool InSession(IReadOnlyDictionary<string, string?> f, string[] ids) =>   // a merged logon row is headed by 4672 but its session_events still name the 4624
        f.TryGetValue("session_events", out var se) && se is not null && se.Split(',').Any(x => Array.IndexOf(ids, x) >= 0);

    private static Projection[]? FallbackBySub(string sub)
    {
        foreach (var kv in CorrelationTable.Projections) if (kv.Key.Sub == sub) return kv.Value;
        return null;
    }

    private void ObserveProjection(Fact fact, int index, Projection proj, bool noisy, string? pathOverride = null)
    {
        var f = fact.Fields;
        var corr = proj.Corroborating;
        var counts = !noisy && !corr;   // file-system and noise-stamped rows feed no count, reference time or signal
        // time
        long ticks = 0, last = 0, end = 0;
        var timeKind = proj.Time;
        if (timeKind != TimeKind.Undated && proj.TimeFields is { } tfs)
        {
            foreach (var tf in tfs)
            {
                if (!f.TryGetValue(tf, out var tv) || string.IsNullOrWhiteSpace(tv)) continue;
                if (timeKind == TimeKind.List)
                {
                    foreach (var part in tv.Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    {
                        if (!TryTicks(part.Contains(" (") ? part[..part.IndexOf(" (", StringComparison.Ordinal)] : part, out var t)) continue;   // USB connect_times ends "... (latest N of M)"
                        if (ticks == 0 || t < ticks) ticks = t;
                        if (t > last) last = t;
                        if (counts) Count(proj.Kind, TimeKind.List, AccountOf(f, proj), t);
                    }
                }
                else if (TryTicks(tv, out var t))
                {
                    ticks = last = t;
                    if (counts && timeKind != TimeKind.Bound) Count(proj.Kind, timeKind, AccountOf(f, proj), t);
                }
                if (ticks > 0) break;
            }
            if (ticks == 0) timeKind = TimeKind.Undated;
        }
        var traits = Traits.None;
        if (proj.EndFields is { } efs && ticks > 0 && timeKind is TimeKind.Exact or TimeKind.Range)   // a record-defined end, never inferred from other records
            foreach (var ef in efs)
                if (f.TryGetValue(ef, out var ev0) && TryTicks(ev0 ?? "", out var endTicks) && endTicks > ticks) { end = endTicks; traits |= Traits.HasEnd; break; }
        if (f.TryGetValue("drive_type", out var dtv) && dtv is not null && dtv.Contains("Removable", StringComparison.OrdinalIgnoreCase)) traits |= Traits.Removable;
        if (f.TryGetValue("risk_indicator", out var riv) && !string.IsNullOrWhiteSpace(riv)) traits |= Traits.Risk;
        if (f.TryGetValue("signature_status", out var ssv) && ssv is "Unsigned" or "Untrusted") traits |= Traits.NotTrusted;   // NotApplicable and Unreadable mean the question was not answered
        if (timeKind is TimeKind.Exact or TimeKind.List or TimeKind.Range && ticks > 0 && counts)
        {
            if (ticks < _minTicks) _minTicks = ticks;
            if (last > _maxTicks) _maxTicks = last;
        }

        // keys (cheap, normalised once)
        string? path = null, sha1 = null, vol = null, endpoint = null, pid = null, sid = null, name = null, group = null, actor = null, parent = null, target = null, nameSize = null; char? drive = null;
        if (proj.Keys is { } keys)
        {
            foreach (var k in keys)
            {
                var v = ReadKey(f, k);
                if (v is null) continue;
                switch (k.Kind)
                {
                    case JoinKind.Path: path = v; drive = JoinKeys.DriveLetter(RawOf(f, k)); break;
                    case JoinKind.Sha1: sha1 = v; break;
                    case JoinKind.Vol: vol = v; break;
                    case JoinKind.Endpoint: endpoint = v; break;
                    case JoinKind.Pid: pid = v; break;
                    case JoinKind.Sid: sid = v; break;
                    case JoinKind.Name: name = v; break;
                    case JoinKind.Group: group = v; break;
                    case JoinKind.Actor: actor = v; break;
                    case JoinKind.Target: target = v; _targets++; break;
                    case JoinKind.NameSize: nameSize = v; break;
                    default: parent = v; break;
                }
            }
        }
        if (vol is not null) { var n = vol.Count(c => c == ';') + 1; if (n > JoinKeys.MaxVolParts) _volTruncated += n - JoinKeys.MaxVolParts; }
        var fromMft = false;
        if (path is null && pathOverride is not null) { path = pathOverride; fromMft = true; }
        // a path-like parent is a path key; a pid reference stays "pid:N" until Finish resolves it
        var acct = AccountOf(f, proj);
        var highPlus = fact.Severity is { } sv && sv >= Severity.High;
        var listOnly = !noisy && fact.SubArtifact == "PII Hit" && f.TryGetValue("sourceSubArtifact", out var pss) && CorrelationTable.ProgramMetadataSources.Contains(pss ?? "")
            && !(f.TryGetValue("fieldName", out var pfn) && CorrelationTable.ObjectOrCommandFields.Contains(pfn ?? ""));   // the object itself or a command line inside metadata stays a full signal
        if (endpoint is not null)   // NormEndpoint already drops "-", LOCAL, loopback and link-local; the host's own addresses are not known to the engine
        {
            if (f.TryGetValue("data_LogonType", out var lt) && lt is "3" or "8" or "10") traits |= Traits.NetLogon;   // 8 is network cleartext
        }
        var ev = new ActEvent
        {
            ListOnly = listOnly, Fact = index, Ticks = ticks, Last = last, End = end, Proj = proj, Account = acct, Path = path, Drive = drive, OwnerPath = proj.Tag == "c2" && f.TryGetValue("owner_command", out var oc) && JoinKeys.CommandPathKey(oc) is { } ocp && ocp.Contains('/') ? ocp : null, Sha1 = sha1, Vol = vol, Endpoint = endpoint,
            Pid = pid, Sid = sid, Name = name, Group = group, Actor = actor, Parent = parent, Target = target, NameSize = nameSize, Noisy = noisy, HighPlus = highPlus, PathFromMft = fromMft, Traits = traits,
        };
        if ((proj.Sig & (Sig.Catalogue | Sig.Family)) != 0) ev = ev with { Family = FamilyOf(ev) };   // the family is kept even when a higher-precedence signal masks the catalogue one
        if (counts) ev = ev with { Signal = SignalFor(proj, fact, ev) };
        if (listOnly && ev.Signal is not null) _listOnly++;
        if (noisy) _noiseSkipped++;

        List<(int Pb, int St)>? hits = null;
        if (!listOnly && _kindIndex.TryGetValue(proj.Kind, out var targets))
        {
            foreach (var (pb, st) in targets)
            {
                var step = _playbooks[pb].Steps[st];
                if (step.Where is { } w && !w(ev)) continue;
                if ((noisy || corr) && st == 0) continue;
                var lk = CorrelationTable.LinkOfStep(step);
                if (noisy && lk is LinkType.Value or LinkType.SideBySide) continue;
                if (corr && (lk == LinkType.SideBySide || (lk == LinkType.Value && step.On != JoinKind.NameSize))) continue;   // a file-system row may fill a name-and-size step: the file itself is the evidence
                (hits ??= new()).Add((pb, st));
            }
        }
        if (hits is null && ev.Signal is null && !ev.HasItem && ev.Parent is null) return;
        ev = ev with { Tie = StableTie(fact, ticks) };
        if (hits is not null && hits.Exists(h => h.St == 0 && _burstPb[h.Pb]) && f.TryGetValue("occurrence_times_utc", out var ot) && !string.IsNullOrEmpty(ot)) KeepOccurrences(index, ot);
        _events.Add(ev);
        if (hits is not null) foreach (var (pb, st) in hits) _cand[pb][st].Add(_events.Count - 1);
    }

    /// <summary>The distinct listed times of a repeated sign-in row, earliest first, at most <see cref="OccCap"/>.</summary>
    private void KeepOccurrences(int fact, string list)
    {
        var times = new SortedSet<long>();
        foreach (var part in list.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            if (TryTicks(part, out var t)) times.Add(t);
        if (times.Count > OccCap) _occCapped++;
        if (times.Count > 0) _occ[fact] = times.Take(OccCap).ToArray();
    }

    private void RegisterSid(IReadOnlyDictionary<string, string?> f, bool sam)
    {
        var sid = JoinKeys.Sid(f.GetValueOrDefault("sid"));
        var name = f.GetValueOrDefault("username") ?? f.GetValueOrDefault("user");
        if (sid is null || string.IsNullOrWhiteSpace(name)) return;
        var canon = JoinKeys.AccountName(name);
        name = name.Trim();
        name = Esc(name[(name.LastIndexOf('\\') + 1)..]);   // ".\\raj" and "raj" are one name
        if (name.Length == 0 || BuiltInSids.Contains(sid)) return;
        if (canon is not null)
        {
            var sets = sam ? _samNames : _logonNames;
            if (!sets.TryGetValue(sid, out var set)) sets[sid] = set = new(StringComparer.Ordinal);
            set.Add(canon);
        }
        var rank = sam ? 2 : 1;   // the SAM-backed list outranks LogonUI for display; the smallest name wins within a rank: order-free
        if (!_sidRank.TryGetValue(sid, out var have) || rank > have) { _sidRank[sid] = rank; _sidNames[sid] = name; }
        else if (rank == have && string.CompareOrdinal(name, _sidNames[sid]) < 0) _sidNames[sid] = name;
    }

    private static int ParseOffsetMinutes(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return 0;
        var t = s.Replace("UTC", "", StringComparison.OrdinalIgnoreCase).Trim();
        var neg = t.StartsWith('-');
        t = t.TrimStart('+', '-');
        return TimeSpan.TryParse(t, CultureInfo.InvariantCulture, out var ts) ? (int)(neg ? -ts.TotalMinutes : ts.TotalMinutes) : 0;
    }

    private static bool TryTicks(string s, out long ticks)
    {
        ticks = 0;
        if (!DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var d)) return false;
        var t = d.UtcTicks;
        if (t < MinPlausible || t > MaxPlausible) return false;
        ticks = t;
        return true;
    }

    private static readonly long MinPlausible = new DateTime(1990, 1, 1, 0, 0, 0, DateTimeKind.Utc).Ticks;
    private static readonly long MaxPlausible = new DateTime(2100, 1, 1, 0, 0, 0, DateTimeKind.Utc).Ticks;

    private static string? ReadKey(IReadOnlyDictionary<string, string?> f, Key k)
    {
        if (k.Norm == Norm.CommandTarget)   // the tool may sit in one field and its flags in the next
        {
            string? joined = null;
            foreach (var field in k.Fields)
                if (f.TryGetValue(field, out var part) && !string.IsNullOrWhiteSpace(part)) joined = joined is null ? part : joined + " " + part;
            return joined is null ? null : JoinKeys.CommandTarget(joined);
        }
        if (k.Norm == Norm.NameSize)   // Fields = path field, size field
            return f.TryGetValue(k.Fields[0], out var np) && f.TryGetValue(k.Fields[1], out var sz) ? JoinKeys.NameSize(np, sz) : null;
        foreach (var field in k.Fields)
        {
            if (!f.TryGetValue(field, out var raw) || string.IsNullOrWhiteSpace(raw)) continue;
            var v = k.Norm switch
            {
                Norm.Path => JoinKeys.PathKey(raw),
                Norm.VolPath => raw.StartsWith("Path unknown (", StringComparison.Ordinal) ? null : JoinKeys.VolPath(raw),   // an orphan placeholder names no path
                Norm.CommandPath => JoinKeys.CommandPathKey(raw),
                Norm.Sha1 => NormSha1(raw),
                Norm.Vol => JoinKeys.VolSerial(raw),
                Norm.Sid => JoinKeys.Sid(raw),
                Norm.Name => JoinKeys.AccountName(raw),
                Norm.Endpoint => NormEndpoint(raw),
                Norm.FileName => JoinKeys.FileName(raw),
                Norm.ToolName => JoinKeys.ToolName(raw),
                Norm.PidRef => long.TryParse(raw, out var n) && n > 0 ? "pid:" + raw.Trim() : null,
                _ => raw.Trim(),
            };
            if (v is not null) return v;
        }
        return null;
    }

    private static string? RawOf(IReadOnlyDictionary<string, string?> f, Key k)
    {
        foreach (var field in k.Fields) if (f.TryGetValue(field, out var raw) && !string.IsNullOrWhiteSpace(raw)) return k.Norm == Norm.CommandPath ? raw.TrimStart().TrimStart('"') : raw;
        return null;
    }

    private static string? NormSha1(string raw)
    {
        var s = raw.Trim().ToLowerInvariant();
        if (s.Length != 40) return null;
        var allZero = true;
        foreach (var c in s) { if (!Uri.IsHexDigit(c)) return null; if (c != '0') allZero = false; }
        return allZero ? null : s;
    }

    /// <summary>The address without its port; null for unspecified, loopback and link-local addresses, which name nobody.</summary>
    private static string? NormEndpoint(string raw)
    {
        var s = raw.Trim();
        if (s.StartsWith('['))
        {
            var close = s.IndexOf(']');
            s = close > 0 ? s[1..close] : s;
        }
        else if (s.Count(c => c == ':') == 1) s = s[..s.IndexOf(':')];
        else if (s.Contains('.') && s.LastIndexOf(':') > 0 && !s.Contains("::")) s = s[..s.LastIndexOf(':')];
        var zone = s.IndexOf('%');
        if (zone > 0) s = s[..zone];
        s = s.ToLowerInvariant();
        if (s.StartsWith("::ffff:", StringComparison.Ordinal) && s.Contains('.')) s = s[7..];   // an IPv4-mapped address is the IPv4 address
        if (s.Length == 0 || s is "-" or "*" or "local" || s.StartsWith("127.", StringComparison.Ordinal) || s.StartsWith("fe8", StringComparison.Ordinal) || s.StartsWith("fe9", StringComparison.Ordinal)
            || s.StartsWith("fea", StringComparison.Ordinal) || s.StartsWith("feb", StringComparison.Ordinal)) return null;   // fe80::/10 is link-local
        var zeros = true;
        foreach (var c in s) if (c != '0' && c != ':' && c != '.') { zeros = false; break; }
        if (zeros) return null;   // unspecified (0.0.0.0, ::, 0:0:0:0:0:0:0:0)
        var loop = s.Length > 1 && s[^1] == '1' && s.Length <= 39;
        if (loop) foreach (var c in s[..^1]) if (c != '0' && c != ':') { loop = false; break; }
        return loop ? null : s;   // ::1 in any spelling is loopback
    }

    private static string? AccountOf(IReadOnlyDictionary<string, string?> f, Projection proj)
    {
        if (proj.Account is null) return null;
        foreach (var a in proj.Account)
        {
            var colon = a.IndexOf(':');
            var form = a[..colon];
            if (!f.TryGetValue(a[(colon + 1)..], out var raw) || string.IsNullOrWhiteSpace(raw)) continue;
            var v = form switch
            {
                "sid" => JoinKeys.Sid(raw) is { } s ? "sid:" + s : null,
                "profile" => JoinKeys.ProfileOf(raw) is { } p ? "name:" + p : null,
                "vprofile" => JoinKeys.ProfileOf(JoinKeys.VolPath(raw)) is { } vp ? "name:" + vp : null,   // a volume-relative path (Users\raj\a.txt)
                _ => JoinKeys.AccountName(raw) is { } n ? (proj.Kind == ActKind.LogonFailed ? "claimed:" : "name:") + n : null,   // a failed-logon name is the remote party's claim and never folds into a real account
            };
            if (v is not null) return v;
        }
        return null;
    }

    private static long StableTie(Fact fact, long ticks)
    {
        unchecked
        {
            ulong h = 14695981039346656037UL;
            void Mix(string? s) { if (s is null) return; foreach (var c in s) { h ^= c; h *= 1099511628211UL; } h ^= 0xFF; h *= 1099511628211UL; }
            Mix(fact.ModuleId); Mix(fact.SubArtifact); h ^= (ulong)ticks; h *= 1099511628211UL;
            foreach (var kv in fact.Fields.OrderBy(k => k.Key, StringComparer.Ordinal))
            {
                if (kv.Key is "raw_xml" or "text_content" or "finding_refs") continue;
                Mix(kv.Key); Mix(kv.Value is { Length: > 512 } big ? big[..512] : kv.Value);
            }
            return (long)h;
        }
    }

    private void Count(ActKind kind, TimeKind tk, string? acct, long ticks)
    {
        if (kind != ActKind.LogonFailed)   // a remote party can spray failed logons at any hour: they feed bursts only, never the heatmap or quiet hours
        {
            var day = (int)(ticks / TimeSpan.TicksPerDay);
            var key = (acct ?? "", day);
            if (!_heat.TryGetValue(key, out var arr)) _heat[key] = arr = new int[96];
            arr[(int)(ticks % TimeSpan.TicksPerDay / (TimeSpan.TicksPerMinute * 15))]++;
            _actsCounted++;
        }
        if (kind is ActKind.LogonFailed or ActKind.Deleted or ActKind.Downloaded or ActKind.AccountChanged)
        {
            var slot = ticks / TimeSpan.TicksPerHour;
            var bk = (kind, slot);
            _bursts[bk] = _bursts.GetValueOrDefault(bk) + 1;
        }
    }

    private readonly Dictionary<(long, long), string?> _commandMemo = new();

    private string? CommandReason(string text)
    {
        var h = SHA256.HashData(Encoding.UTF8.GetBytes(text));
        var key = (BitConverter.ToInt64(h, 0), BitConverter.ToInt64(h, 8));
        if (_commandMemo.TryGetValue(key, out var hit)) return hit;
        var hits = BehaviourRules.Match(text, out var timeouts);
        _cmdTimeouts += timeouts;
        var reason = hits.Count > 0 ? $"Command pattern: {hits[0].Category}" : timeouts > 0 ? "Command pattern: scan timed out (counted as a hit)" : null;
        if (_commandMemo.Count < 20000) _commandMemo[key] = reason;
        return reason;
    }

    /// <summary>A long command keeps its head and its tail, so a payload placed after padding is still scanned.</summary>
    private string Window(string v)
    {
        if (v.Length <= 2 * CommandWindow) return v;
        _cmdHeadTail++;
        return string.Concat(v.AsSpan(0, CommandWindow), "\n", v.AsSpan(v.Length - CommandWindow));
    }

    // ---- signals -------------------------------------------------------------------------------------

    private static string? BareName(ActEvent e)
    {
        var nm = e.Path is not null ? JoinKeys.FileName(e.Path) : e.Name;
        return nm is null ? null : nm.EndsWith(".exe", StringComparison.Ordinal) ? nm[..^4] : nm;
    }

    private Family FamilyOf(ActEvent e)
    {
        if (BareName(e) is not { } bare) return Family.None;
        if (_catalogue.TryGetValue(bare, out var fam)) return fam;
        var best = Family.None;
        string? bestT = null;
        foreach (var (t, fm) in _catalogue)   // "crypt" flags crypt_x, never cryptsvc; the longest then smallest name wins: order-free
            if (t.Length >= 5 && bare.Length > t.Length && bare.StartsWith(t, StringComparison.Ordinal) && !char.IsLetter(bare[t.Length])
                && (bestT is null || t.Length > bestT.Length || (t.Length == bestT.Length && string.CompareOrdinal(t, bestT) < 0))) { best = fm; bestT = t; }
        return best;
    }

    private string? SignalFor(Projection p, Fact fact, ActEvent e)
    {
        var s = p.Sig;
        if (s == Sig.None) return null;
        var f = fact.Fields;
        if ((s & Sig.Analyzer) != 0 && fact.Severity is { } sev && sev >= Severity.Medium) return $"{fact.SubArtifact} ({sev})";
        if ((s & Sig.Always) != 0 && p.AlwaysReason is { } why && (p.SignalWhen is null || p.SignalWhen(e))) return why;
        if ((s & Sig.Catalogue) != 0 && e.Family is not (Family.None or Family.RemoteAccess))   // a remote-access program is a playbook anchor, never a signal on its own
            return $"Program from an anonymity, encryption or anti-forensic family: {BareName(e)}";
        if ((s & Sig.Command) != 0 && p.CommandFields is { } cf)
        {
            var sb = new StringBuilder();
            foreach (var c in cf) if (f.TryGetValue(c, out var v) && !string.IsNullOrEmpty(v)) sb.Append(Window(v)).Append(' ');
            if (sb.Length > 0)
            {
                _cmdScanned++;
                if (CommandReason(sb.ToString()) is { } cr) return cr;
            }
        }
        if ((s & Sig.Unsigned) != 0 && f.TryGetValue("risk_indicator", out var risk) && !string.IsNullOrWhiteSpace(risk)
            && !(f.TryGetValue("signature_status", out var sgn) && sgn == "Trusted"))
            return "Binary check: " + (risk.Length > 120 ? risk[..120] + "\u2026" : risk);
        if ((s & Sig.UserWritable) != 0 && CorrelationTable.IsStagingPath(e.Path)
            && !(f.TryGetValue("signature_status", out var sg) && sg == "Trusted"))
            return CorrelationTable.UserWritableSignal;
        return null;
    }

    // ===== Finish ======================================================================================

    /// <summary>Runs the whole stage over a fact list: observe each fact, finish, stamp finding_refs on cited facts, append the new facts.</summary>
    public static IReadOnlyList<Fact> Apply(IReadOnlyList<Fact> facts, string sidecarBaseDirectory, FootprintLog footprint, bool playbooksOff = false)
    {
        if (facts.Count == 0) return facts;   // nothing was collected, so there is nothing to correlate or cover
        facts = StripRefs(facts);
        var load = EncryptorProcessScan.LoadMergedDictionary(sidecarBaseDirectory);
        if (load.ExceededCap)
            footprint.Record(FootprintKind.Other, CorrelationTable.ModuleId,
                $"Correlation: encryptor-process dictionary '{Path.GetFileName(load.FilePath)}' exceeded the 1MB sidecar cap - NOT loaded; built-in names only.");
        else if (load.FilePath is not null)
            EncryptionSidecar.DiscloseFile(CorrelationTable.ModuleId, footprint,
                load.Truncated ? "encryptor-process dictionary (partial/truncated at cap)" : "encryptor-process dictionary", load.FilePath, load.AddedFromFile);
        else
            footprint.Record(FootprintKind.Other, CorrelationTable.ModuleId, "Correlation: no encryptor-process dictionary in sidecar; built-in names only.");
        var remote = LoadRemoteNames(sidecarBaseDirectory, footprint);
        var engine = new CorrelationEngine(load.Names, playbooksOff ? Array.Empty<Playbook>() : null, remote);
        for (var i = 0; i < facts.Count; i++) engine.Observe(facts[i], i);
        var r = engine.Finish(facts);
        var output = new List<Fact>(facts.Count + r.Findings.Count + r.Activity.Count + 1);
        for (var i = 0; i < facts.Count; i++)
        {
            var fact = facts[i];
            if (fact.ModuleId == CorrelationTable.ModuleId) continue;
            if (r.Refs.TryGetValue(i, out var refs))
                fact = fact with { Fields = new Dictionary<string, string?>(fact.Fields, StringComparer.Ordinal) { [ReportBudget.FindingRefsField] = refs } };
            output.Add(fact);
        }
        output.AddRange(r.Findings);
        output.AddRange(r.Activity);
        output.Add(r.Coverage);
        foreach (var line in r.Footprint) footprint.Record(FootprintKind.Other, CorrelationTable.ModuleId, line);
        return output;
    }

    /// <summary>Extra remote-access program names from encryption/remote-access-programs.txt (same 1MB cap and disclosure as the encryptor list); built-in names only when absent.</summary>
    private static List<string>? LoadRemoteNames(string sidecarBaseDirectory, FootprintLog footprint)
    {
        var file = Path.Combine(sidecarBaseDirectory, "encryption", "remote-access-programs.txt");
        if (!File.Exists(file)) { footprint.Record(FootprintKind.Other, CorrelationTable.ModuleId, "Correlation: no remote-access program dictionary in sidecar; built-in names only."); return null; }
        if (EncryptionSidecar.ReadNameList(file) is not { } read) { footprint.Record(FootprintKind.Other, CorrelationTable.ModuleId, $"Correlation: remote-access program dictionary '{Path.GetFileName(file)}' exceeded the 1MB sidecar cap - NOT loaded; built-in names only."); return null; }
        var names = read.Names;
        EncryptionSidecar.DiscloseFile(CorrelationTable.ModuleId, footprint, read.Truncated ? "remote-access program dictionary (partial/truncated at cap)" : "remote-access program dictionary", file, names.Count, "Correlation");
        return names;
    }

    /// <summary>Only the engine may say a fact is cited: a finding_refs field arriving on any input fact is removed.</summary>
    internal static IReadOnlyList<Fact> StripRefs(IReadOnlyList<Fact> facts)
    {
        List<Fact>? copy = null;
        for (var i = 0; i < facts.Count; i++)
        {
            if (!facts[i].Fields.ContainsKey(ReportBudget.FindingRefsField)) continue;
            copy ??= new List<Fact>(facts);
            var d = new Dictionary<string, string?>(facts[i].Fields, StringComparer.Ordinal);
            d.Remove(ReportBudget.FindingRefsField);
            copy[i] = facts[i] with { Fields = d };
        }
        return copy ?? facts;
    }

    public sealed class Result
    {
        public List<Fact> Findings { get; } = new();
        public List<Fact> Activity { get; } = new();
        public Fact Coverage { get; set; } = null!;
        public Dictionary<int, string> Refs { get; } = new();
        public List<string> Footprint { get; } = new();
    }

    public Result Finish(IReadOnlyList<Fact> facts)
    {
        var res = new Result();
        ResolvePids();
        ProjectCorroborating(facts);
        CanonAccounts();
        ClampEnds();
        var quiet = QuietHours(out var quietNote);
        var pbs = _playbooks;
        var all = new List<Finding>();
        var cited = new HashSet<int>();
        var capNotes = new List<string>();
        var ruleStatus = new List<(string Id, string Name, string Status, int Found)>();

        // L1: playbooks
        for (var p = 0; p < pbs.Length; p++)
        {
            var found = RunPlaybook(p, pbs[p]);
            found.Sort(CompareFindings);
            Dedup(found);
            var totalFound = found.Count;
            if (found.Count > CorrelationTable.FindingCapPerRule)
            {
                capNotes.Add($"{pbs[p].Id}: {found.Count} found, first {CorrelationTable.FindingCapPerRule} (by first act time) kept");
                KeepCap(found);
            }
            ruleStatus.Add((pbs[p].Id, pbs[p].Name, PlaybookStatus(pbs[p], totalFound) + (pbs[p].Note is { } pn ? "; " + pn : "") + CapText(totalFound), totalFound));
            all.AddRange(found);
        }
        foreach (var f in all) foreach (var s in f.Steps) cited.Add(s.E.Fact);

        // L2 / L3
        var chains = BuildChains(cited, facts);
        chains.Sort(CompareFindings);
        Dedup(chains);
        var chainsTotal = chains.Count;
        if (chains.Count > CorrelationTable.FindingCapPerRule)
        {
            capNotes.Add($"COR-CHAIN-01: {chains.Count} found, first {CorrelationTable.FindingCapPerRule} kept");
            KeepCap(chains);
        }
        foreach (var f in chains) { foreach (var s in f.Steps) cited.Add(s.E.Fact); foreach (var x in f.ExtraCited) cited.Add(x); }
        var multi = BuildSignalGroups(cited, facts);
        multi.Sort(CompareFindings);
        Dedup(multi);
        var multiTotal = multi.Count;
        if (multi.Count > CorrelationTable.FindingCapPerRule)
        {
            capNotes.Add($"COR-SIGNALS-01: {multi.Count} found, first {CorrelationTable.FindingCapPerRule} kept");
            KeepCap(multi);
        }
        foreach (var f in multi) foreach (var s in f.Steps) cited.Add(s.E.Fact);
        ruleStatus.Add(("COR-CHAIN-01", "Linked activity", "evaluated, " + chainsTotal + " found" + CapText(chainsTotal), chainsTotal));
        ruleStatus.Add(("COR-SIGNALS-01", "Several signals on one item", "evaluated, " + multiTotal + " found" + CapText(multiTotal), multiTotal));
        all.AddRange(chains);
        all.AddRange(multi);

        // ids come from (rule, first act, anchor), so an extra finding elsewhere never renumbers this one; only a hash collision gets a suffix
        all.Sort(CompareFindings);
        var usedIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var f in all)
        {
            var baseId = FindingId(f);
            var id = baseId;
            for (var n = 2; !usedIds.Add(id); n++) id = $"{baseId}.{n}";
            f.Id = id;
        }
        var refs = new SortedDictionary<int, SortedSet<string>>();
        foreach (var f in all)
            foreach (var fi in f.Steps.Select(s => s.E.Fact).Concat(f.ExtraCited))
            {
                if (!refs.TryGetValue(fi, out var set)) refs[fi] = set = new SortedSet<string>(StringComparer.Ordinal);
                set.Add(f.Id);
            }
        foreach (var (idx, set) in refs) res.Refs[idx] = string.Join(",", set);

        foreach (var f in all) res.Findings.Add(ToFact(f, facts, quiet));

        // L4 + L5
        var unlinked = new List<StepRec>();
        foreach (var e in _events)
            if (!e.Noisy && e.Signal is not null && !cited.Contains(e.Fact)) unlinked.Add(new StepRec { E = e, Name = e.Signal, Last = e.Last });
        unlinked.Sort((a, b) => a.E.HighPlus != b.E.HighPlus ? (a.E.HighPlus ? -1 : 1) : CompareEvents(a.E, b.E));
        var bursts = FindBursts();
        var cutNote = ListingNote(unlinked.Count, bursts.Count);
        if (unlinked.Count > 0 || bursts.Count > 0) res.Findings.Add(UnlinkedFact(unlinked, bursts, facts, cutNote));

        res.Activity.AddRange(ActivityFacts());
        res.Coverage = CoverageFact(ruleStatus, all.Count, unlinked.Count, bursts.Count, quietNote, cutNote);
        res.Footprint.Add($"Correlation: {_observed:N0} fact(s) observed; {_actsCounted:N0} dated act(s) counted into {res.Activity.Count:N0} Activity Day row(s); " +
            $"{res.Findings.Count:N0} Correlated Finding row(s) written ({all.Count:N0} linked findings, {unlinked.Count:N0} unlinked signal(s), {bursts.Count:N0} burst(s)). " +
            "Every link is an identifier both records name; time only orders records that are already linked. This is a lead, not an evaluative opinion.");
        res.Footprint.Add($"Correlation noise handling: {_excluded:N0} stale, vendor-payload or merged-into-carve fact(s) were left out entirely; {_noiseSkipped:N0} noise-stamped projected row(s) are never an anchor, a signal or an activity count, and join a finding only through a record or identifier link.");
        res.Footprint.Add($"Correlation projection coverage: {CorrelationTable.Projections.Keys.Select(k => k.Sub).Distinct().Count()} sub-artifact(s) projected, " +
            $"{CorrelationTable.NotAnAct.Count} listed as not an act, {CorrelationTable.Deferred.Count} {CorrelationTable.DeferredW2} (macOS and Linux act sources: " +
            "their facts are counted in the coverage fact but produce no act events yet).");
        var corrNamed = _events.Count(e => e.Proj.Corroborating && res.Refs.ContainsKey(e.Fact));
        res.Footprint.Add($"Correlation: {_deferred.Count:N0} file-system record(s) held as corroboration only; {corrNamed:N0} named a correlated item; never an anchor, a signal or an activity count. " +
            $"{_corrProjected:N0} shared a file or parent-image name with another record; {_corrResolved:N0} journal row(s) took their current path from an MFT record matched by record, sequence and file name (location at the time of the act not proven), {_corrUnresolved:N0} stayed without a path ({_corrNoSeq:N0} for a missing sequence), {_corrConflicts:N0} MFT record number(s) named two different files and resolved nothing; {chains.Sum(c => c.ExtraCited.Count):N0} attached row(s) not listed (at most {CorrCap} per chain).");
        res.Footprint.Add($"Correlation download targets: {_targets:N0} command text(s) named a literal download destination (PowerShell -OutFile/-OutputPath/DownloadFile, certutil -urlcache, bitsadmin /transfer, curl -o/--output); text inside comments or string literals is not excluded, paths built from variables or environment strings and other download forms are not followed.");
        res.Footprint.Add($"Correlation repeated sign-ins: a sign-in row that lists several times is tried at each listed time; {_occCapped:N0} row(s) listed more than {OccCap:N0} times and only the first {OccCap:N0} were tried.");
        res.Footprint.Add($"Correlation: {_listOnly:N0} PII hit(s) on program metadata listed only, never linked.");
        if (_unknown.Count > 0)
            res.Footprint.Add("Correlation: sub-artifact(s) the projection table does not know (neither projected, not-an-act nor deferred): " + string.Join("; ", _unknown) + ".");
        foreach (var c in capNotes) res.Footprint.Add("Correlation cap reached - " + c + ".");
        res.Footprint.Add($"Correlation listing caps: a linked chain lists at most {StepCap} step(s) ({_chainTrunc:N0} chain(s) had more), a several-signals finding lists at most {StepCap} signal(s) ({_signalTrunc:N0} had more), " +
            $"the unlinked finding lists at most {UnlinkedCap} signal(s) and {BurstCap} burst(s) ({cutNote.Length switch { 0 => "none cut", _ => cutNote }}). Counts everywhere else are complete. Volume serials: {_volTruncated:N0} listed serial(s) beyond the first {JoinKeys.MaxVolParts} per value were not joined.");
        res.Footprint.Add($"Correlation hub rule: {_hubSignalItems:N0} item(s) carrying a signal met the hub limit (linked to more than {CorrelationTable.HubDegree} items, or inside a stock system tree) and were kept as links instead of cut.");
        res.Footprint.Add($"Correlation command scan: {_cmdScanned:N0} command text(s) checked against the behaviour rules, {_cmdHeadTail:N0} over {2 * CommandWindow:N0} characters were scanned head and tail only, {_cmdTimeouts:N0} rule match(es) timed out and were counted as a hit.");
        res.Footprint.Add("Correlation reference time: " + (_maxTicks > 0 ? Iso(_maxTicks) : "none") + " (the latest dated record, not the acquisition clock); " + quietNote);
        return res;
    }

    /// <summary>Trims to the per-rule cap, keeping High before Medium and then the usual order.</summary>
    private static void KeepCap(List<Finding> l)
    {
        var keep = l.Where(x => x.Severity >= Severity.High).Concat(l.Where(x => x.Severity < Severity.High)).Take(CorrelationTable.FindingCapPerRule).ToList();
        keep.Sort(CompareFindings);
        l.Clear();
        l.AddRange(keep);
    }

    private static bool IsServiceAccount(string acct) => acct is "name:system" or "name:local service" or "name:network service";   // a built-in service account is no person: it folds like a missing account

    private static string BaseKey(Finding f) => f.AnchorAcct is null ? f.AnchorKey : f.AnchorKey[..^(f.AnchorAcct.Length + 1)];

    private static void Dedup(List<Finding> sorted)
    {
        var seen = new HashSet<(string, long, string)>();
        var lastKept = new Dictionary<(string, string), long>();
        var kept = new Dictionary<(string, string), List<(long From, long To)>>();
        var best = new Dictionary<(string, string, string), Finding>();   // one finding per item and person: the highest severity, then the most steps, then the earliest
        var accts = new Dictionary<(string, string), HashSet<string>>();
        foreach (var f in sorted)
            if (f.AnchorAcct is not null)
            {
                var ak = (f.RuleId, BaseKey(f));
                if (!accts.TryGetValue(ak, out var set)) accts[ak] = set = new();
                set.Add(f.AnchorAcct);
            }
        foreach (var f in sorted)   // a row with no account belongs to the one person who has that item; with several people it stays apart
            f.DedupAcct = f.AnchorAcct ?? (accts.TryGetValue((f.RuleId, BaseKey(f)), out var one) && one.Count == 1 ? one.First() : "");
        foreach (var f in sorted)
            if (f.BurstScope is null && f.MergeTicks == 0 && !f.Episodic)
            {
                var bk = (f.RuleId, BaseKey(f), f.DedupAcct!);
                if (!best.TryGetValue(bk, out var b) || f.Severity > b.Severity || (f.Severity == b.Severity && (f.Steps.Count > b.Steps.Count || (f.Steps.Count == b.Steps.Count && f.AnchorAcct is not null && b.AnchorAcct is null)))) best[bk] = f;   // a named person outranks an account-less twin
            }
        sorted.RemoveAll(f =>
        {
            if (f.BurstScope is { } scope)   // sign-ins that share a name and address and whose failure-to-success spans overlap are one episode
            {
                var bk = (f.RuleId, scope);
                if (!kept.TryGetValue(bk, out var spans)) kept[bk] = spans = new();
                if (spans.Exists(x => f.BurstFrom <= x.To && x.From <= f.BurstTo)) return true;
                spans.Add((f.BurstFrom, f.BurstTo));
                return false;
            }
            if (f.MergeTicks > 0)   // acts of one episode a few seconds apart (two logs cleared, two session records) are one finding, the earliest
            {
                var mk = (f.RuleId, f.AnchorKey);
                if (lastKept.TryGetValue(mk, out var at) && f.First - at <= f.MergeTicks) return true;
                lastKept[mk] = f.First;
                return false;
            }
            if (!f.Episodic) return !ReferenceEquals(best[(f.RuleId, BaseKey(f), f.DedupAcct!)], f);
            return !seen.Add((f.RuleId, f.First, f.AnchorKey));
        });   // a playbook with no shared key is one finding per item, the earliest
    }

    private static string FindingId(Finding f) =>
        $"{f.RuleId}#{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{f.RuleId}|{f.First}|{f.AnchorKey}")), 0, 4).ToLowerInvariant()}";

    private static string ListingNote(int unlinked, int bursts)
    {
        var parts = new List<string>();
        if (unlinked > UnlinkedCap) parts.Add($"first {UnlinkedCap} of {unlinked} signal(s)");
        if (bursts > BurstCap) parts.Add($"first {BurstCap} of {bursts} burst(s)");
        return parts.Count == 0 ? "" : string.Join(" and ", parts) + " listed";
    }

    private static string CapText(int total) => total > CorrelationTable.FindingCapPerRule ? $" (first {CorrelationTable.FindingCapPerRule} kept)" : "";

    private static int CompareFindings(Finding a, Finding b)
    {
        var c = string.CompareOrdinal(a.RuleId, b.RuleId);
        if (c != 0) return c;
        c = a.First.CompareTo(b.First);
        if (c != 0) return c;
        c = string.CompareOrdinal(a.AnchorKey, b.AnchorKey);
        return c != 0 ? c : a.Tie.CompareTo(b.Tie);
    }

    private static int CompareEvents(ActEvent a, ActEvent b)
    {
        var c = (a.Orderable ? 0 : 1).CompareTo(b.Orderable ? 0 : 1);
        if (c != 0) return c;
        c = a.Ticks.CompareTo(b.Ticks);
        if (c != 0) return c;
        c = a.Tie.CompareTo(b.Tie);
        return c != 0 ? c : a.Fact.CompareTo(b.Fact);   // exact duplicates still order totally
    }

    // ---- pid resolution -------------------------------------------------------------------------------

    private void ResolvePids()
    {
        var byPid = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var e in _events)
            if (e.Pid is not null && e.Path is not null && e.Proj.Kind == ActKind.Executed && (!byPid.TryGetValue(e.Pid, out var cur) || string.CompareOrdinal(e.Path, cur) < 0)) byPid[e.Pid] = e.Path;   // smallest image wins: order-free
        for (var i = 0; i < _events.Count; i++)
        {
            var e = _events[i];
            var path = e.Path;
            var parent = e.Parent;
            if (path is null && e.Pid is not null && byPid.TryGetValue(e.Pid, out var img)) path = img;
            if (parent is not null && parent.StartsWith("pid:", StringComparison.Ordinal)) parent = byPid.GetValueOrDefault(parent[4..]);
            if (!ReferenceEquals(path, e.Path) || !ReferenceEquals(parent, e.Parent)) _events[i] = e with { Path = path, Parent = parent };
        }
    }

    /// <summary>A SID becomes name:&lt;lower name&gt; only when it has exactly one name (SAM list first, else LogonUI) and that name has exactly one SID, so a local and a domain "raj" never merge.</summary>
    private void CanonAccounts()
    {
        var eff = new Dictionary<string, SortedSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (sid, set) in _logonNames) eff[sid] = set;
        foreach (var (sid, set) in _samNames) eff[sid] = set;
        var back = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var set in eff.Values) foreach (var n in set) back[n] = back.GetValueOrDefault(n) + 1;
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (sid, set) in eff) if (set.Count == 1 && back[set.Min!] == 1) map[sid] = "name:" + set.Min;
        for (var i = 0; i < _events.Count; i++)
            if (_events[i].Account is { } a && a.StartsWith("sid:", StringComparison.Ordinal) && map.TryGetValue(a[4..], out var canon))
                _events[i] = _events[i] with { Account = canon };
    }

    /// <summary>A record-defined session end never passes the latest dated act on this machine; a clamped end is marked so the evidence says so.</summary>
    private void ClampEnds()
    {
        for (var i = 0; i < _events.Count; i++)
        {
            var e = _events[i];
            if ((e.Traits & Traits.HasEnd) == 0 || e.End <= _maxTicks) continue;
            var t = e.Traits | Traits.EndClamped;
            if (_maxTicks <= e.Ticks) t &= ~Traits.HasEnd;
            _events[i] = e with { End = _maxTicks, Traits = t };
        }
    }

    // ---- corroborating file-system rows (gateway §3.1a, plan P2 B/D.2) ----------------------------------

    private static ReadOnlySpan<char> LeafSpan(string v)
    {
        var s = v.AsSpan();
        var cut = s.LastIndexOfAny('/', '\\');
        return cut >= 0 ? s[(cut + 1)..] : s;
    }

    /// <summary>Projects only the deferred file-system rows whose file name another record names, then gives null-path journal rows a path through their MFT record.</summary>
    private void ProjectCorroborating(IReadOnlyList<Fact> facts)
    {
        if (_deferred.Count == 0) return;
        var wanted = new HashSet<int>();
        var leaves = new HashSet<string>(StringComparer.OrdinalIgnoreCase);   // confirms a hash hit, so the per-process hash seed never changes the selection
        void Want(string v) { var l = LeafSpan(v); wanted.Add(string.GetHashCode(l, StringComparison.OrdinalIgnoreCase)); leaves.Add(l.ToString()); }
        foreach (var e in _events)
        {
            if (e.Path is { } p) Want(p);
            if (e.Parent is { } par && par.AsSpan().IndexOfAny('/', '\\') >= 0) Want(par);   // a parent image path, never a pid reference
        }
        bool Hit(string? v) => !string.IsNullOrEmpty(v) && wanted.Contains(string.GetHashCode(LeafSpan(v), StringComparison.OrdinalIgnoreCase)) && leaves.Contains(LeafSpan(v).ToString());
        var picked = new List<int>();
        foreach (var i in _deferred)
        {
            var f = facts[i].Fields;
            if (Hit(f.GetValueOrDefault("file_name")) || Hit(f.GetValueOrDefault("original_path")) || Hit(f.GetValueOrDefault("path"))) picked.Add(i);
        }

        // MFT record -> claimants; a journal row resolves only through a claimant with the same record AND a compatible sequence, and the same file name
        var claims = new Dictionary<string, List<(string Name, string? Path, int Seq, bool Del)>>(StringComparer.Ordinal);
        var bad = new HashSet<string>(StringComparer.Ordinal);
        var needed = new HashSet<string>(StringComparer.Ordinal);   // records a picked null-path journal row asks about
        foreach (var i in picked)
            if (facts[i].SubArtifact == "NTFS $UsnJrnl" && facts[i].Fields.GetValueOrDefault("mft_entry_number") is { Length: > 0 } need && string.IsNullOrEmpty(facts[i].Fields.GetValueOrDefault("path"))) needed.Add(need);
        foreach (var i in needed.Count == 0 ? (IReadOnlyList<int>)Array.Empty<int>() : _deferred)   // every claimant of a needed record counts, named or not
        {
            var fact = facts[i];
            if (fact.SubArtifact is not ("File Activity Timeline" or "NTFS $MFT (Deleted)")) continue;
            var f = fact.Fields;
            if (f.GetValueOrDefault("record_number") is not { Length: > 0 } rec || !needed.Contains(rec)) continue;
            var path = ReadKey(f, _resolved[(fact.ModuleId, fact.SubArtifact)]![0].Keys![0]);
            if (!claims.TryGetValue(rec, out var cl)) claims[rec] = cl = new();
            cl.Add((f.GetValueOrDefault("file_name") ?? "", path, Seq(f), fact.SubArtifact == "NTFS $MFT (Deleted)"));
        }

        foreach (var i in picked)
        {
            var fact = facts[i];
            var f = fact.Fields;
            var noisy = f.TryGetValue("noise_class", out var nc) && !string.IsNullOrEmpty(nc);
            string? via = null;
            var counted = false;
            if (fact.SubArtifact == "NTFS $UsnJrnl" && string.IsNullOrEmpty(f.GetValueOrDefault("path")))
            {
                var useq = Seq(f);
                var noSeq = useq < 0;   // fail closed: a missing sequence on either side resolves nothing
                if (useq >= 0 && f.GetValueOrDefault("mft_entry_number") is { } rec && claims.TryGetValue(rec, out var cl))
                {
                    // a file-system timeline claimant must match exactly; a freed record's sequence was bumped, so a deleted claimant may be one ahead
                    var m = cl.Where(c => c.Seq >= 0 && (c.Seq == useq || (c.Del && c.Seq - 1 == useq))).ToList();
                    noSeq |= m.Count == 0 && cl.Any(c => c.Seq < 0);
                    var names = m.Select(c => c.Name.ToLowerInvariant()).Distinct().Count();
                    var paths = m.Where(c => c.Path is not null).Select(c => c.Path!).Distinct().ToList();
                    if (names > 1 || paths.Count > 1) bad.Add(rec);
                    else if (paths.Count == 1 && string.Equals(m[0].Name, f.GetValueOrDefault("file_name"), StringComparison.OrdinalIgnoreCase)) via = paths[0];
                }
                if (via is not null) _corrResolved++;
                else { _corrUnresolved++; if (noSeq) _corrNoSeq++; }
            }
            foreach (var proj in _resolved[(fact.ModuleId, fact.SubArtifact)]!)
            {
                if (proj.When is { } when && !when(fact)) continue;
                var before = _events.Count;
                ObserveProjection(fact, i, proj, noisy, via);
                if (_events.Count > before && !counted) { counted = true; _corrProjected++; }
            }
        }
        _corrConflicts = bad.Count;
    }

    private static int Seq(IReadOnlyDictionary<string, string?> f) =>
        int.TryParse(f.GetValueOrDefault("mft_sequence_number"), out var q) && q >= 0 ? q : -1;

    // ---- L1: playbooks ---------------------------------------------------------------------------------

    private List<Finding> RunPlaybook(int p, Playbook pb)
    {
        var steps = pb.Steps;
        var index = new Dictionary<string, List<int>>?[steps.Length];
        for (var s = 1; s < steps.Length; s++)
        {
            var d = new Dictionary<string, List<int>>(StringComparer.OrdinalIgnoreCase);
            foreach (var ei in _cand[p][s])
            {
                var e = _events[ei];
                var key = steps[s].On is { } on ? e.Key(on) : e.Account;
                if (key is null) continue;
                foreach (var k in KeyParts(steps[s].On, key))   // a multi-serial volume is indexed under each serial
                {
                    if (!d.TryGetValue(k, out var l)) d[k] = l = new();
                    l.Add(ei);
                }
            }
            foreach (var l in d.Values) l.Sort((x, y) => CompareEvents(_events[x], _events[y]));
            index[s] = d;
        }

        var found = new List<Finding>();
        var anchors = _cand[p][0].Select(i => _events[i]).ToList();
        if (_burstPb[p] && _occ.Count > 0)   // stacked sign-ins: each listed time is tried as the success the failures came before
        {
            var more = new List<ActEvent>();
            foreach (var a in anchors)
                if (_occ.TryGetValue(a.Fact, out var ts))
                    foreach (var t in ts) if (t != a.Ticks) more.Add(a with { Ticks = t, Last = t, Tie = a.Tie ^ t });
            anchors.AddRange(more);
        }
        anchors.Sort(CompareEvents);
        foreach (var anchor in anchors)
        {
            var chosen = new StepRec?[steps.Length];
            chosen[0] = new StepRec { E = anchor, Name = steps[0].Name, Last = anchor.Last };
            var prev = anchor;
            var acctSrc = anchor;   // account joins read the last chosen step that is not a file-system row
            var order = anchor;   // the last orderable chosen step: Bound and Undated records join off prev but never move this
            var ok = true;
            for (var s = 1; s < steps.Length && ok; s++)
            {
                var st = steps[s];
                if (st.BurstRef >= 0) { chosen[s] = Burst(st, chosen[st.BurstRef], index[s], chosen); if (chosen[s] is null && !st.Optional) ok = false; continue; }
                var hasSrc = st.From < 0 || chosen[st.From] is not null;   // From names the step this one joins; a skipped one leaves nothing to join
                var src = st.From >= 0 && chosen[st.From] is { } sr ? sr.E : prev;
                var key = !hasSrc ? null : st.On is { } on ? (st.FromTarget ? src.Target : src.Key(on)) : acctSrc.Account;
                StepRec? pick = null;
                if (key is not null && Lookup(index[s]!, st.On, key) is { } list)
                {
                    foreach (var ci in list)
                    {
                        var e = _events[ci];
                        if (Picked(chosen, e.Fact) || (st.Distinct && string.Equals(e.Path, src.Path, StringComparison.OrdinalIgnoreCase)) || !Admissible(pb, st, anchor, src, acctSrc, order, e)) continue;   // a step never re-picks a fact already chosen
                        pick = new StepRec { E = e, Name = st.Name, Link = CorrelationTable.LinkOfStep(st), JoinKey = st.On?.ToString() ?? (st.Contain ? "Account inside session" : "Account"), JoinValue = key, Last = e.Last, Required = !st.Optional, Note = st.Contain && (acctSrc.Traits & Traits.EndClamped) != 0 ? "session end clamped to the latest dated record on this machine" : null };
                        break;
                    }
                }
                if (pick is null) { if (!st.Optional) ok = false; continue; }
                chosen[s] = pick;
                prev = pick.E;
                if (!pick.E.Proj.Corroborating) acctSrc = pick.E;
                if (pick.E.Orderable && !st.Windowed && !st.Unordered && !st.Optional) order = pick.E;   // an optional step never moves the order reference; a windowed step makes no order claim, so it never moves the reference
            }
            if (!ok) continue;
            var f = new Finding { RuleId = pb.Id, Name = pb.Name, Kind = "playbook", Group = pb.Group, Others = pb.OtherExplanations };
            f.Steps.AddRange(chosen.Where(c => c is not null)!);
            if (f.Steps.Count < pb.MinSteps) continue;   // a lone anchor stays a single signal
            if (pb.RequireSignal && !f.Steps.Any(x => x.E.Signal is not null)) continue;   // an everyday pattern is a lead only when an item carries a red flag
            var required = steps.Count(x => !x.Optional);
            var done = f.Steps.Count;
            f.Completeness = $"{done} of {steps.Length} steps" + (steps.Length > required ? $" ({steps.Length - required} optional)" : "");
            for (var s = 0; s < steps.Length; s++)   // what an optional step could not name is said in plain words
            {
                if (chosen[s] is not null || steps[s].SkipNote is not { } sn) continue;
                var srcStep = steps[s].From >= 0 ? chosen[steps[s].From] : chosen.Take(s).LastOrDefault(c => c is not null);   // the step it would have joined
                var volStep = srcStep is { E.Vol: not null } ? srcStep : null;
                if (!sn.Contains("{vol}") || volStep is not null)
                    f.Completeness += "; " + sn.Replace("{removable}", volStep is not null && (volStep.E.Traits & Traits.Removable) != 0 ? "removable " : "").Replace("{vol}", volStep?.E.Vol);
            }
            var links = f.Steps.Where(x => x.Link is not null && x.Required).ToList();
            var side = links.Any(x => x.Link == LinkType.SideBySide);
            f.Severity = !side && (f.Steps.Any(x => x.E.HighPlus) || (links.Count > 0 && links.All(x => x.Link == LinkType.Identity))) ? Severity.High : Severity.Medium;
            f.First = f.Steps.Where(x => x.E.Orderable).Select(x => x.E.Ticks).DefaultIfEmpty(anchor.Ticks).Min();
            var joinSlot = steps.Length > 1 ? steps[1] : null;   // the item every source of the anchor shares is the slot step 1 joins on
            f.AnchorKey = (pb.SharedKey is { } ask ? anchor.Key(ask) : pb.AnchorBy?.Invoke(anchor) ?? (joinSlot is { FromTarget: true } ? anchor.Target : joinSlot?.On is { } jo ? anchor.Key(jo) : null)) ?? anchor.Target ?? anchor.Path ?? anchor.Name ?? anchor.Actor ?? anchor.Account ?? "";
            if (pb.AnchorAccount && anchor.Account is not null && !anchor.Account.StartsWith("sid:", StringComparison.Ordinal) && !IsServiceAccount(anchor.Account))   // an unresolved SID names no one: it folds like a missing account
             { f.AnchorAcct = anchor.Account; f.AnchorKey += "|" + anchor.Account; }
            f.Episodic = pb.SharedKey is not null || pb.Episodic;
            if (pb.Episodic && pb.SharedKey is null && anchor.Orderable) { f.First = anchor.Ticks; f.MergeTicks = 60 * TimeSpan.TicksPerSecond; }
            if (steps.Select((x, i) => (x, i)).FirstOrDefault(t => t.x.BurstRef >= 0 && chosen[t.i] is not null) is { x: not null } bt)
            {
                f.BurstScope = (anchor.Name ?? "") + "|" + (anchor.Endpoint ?? "");
                f.BurstFrom = chosen[bt.i]!.E.Ticks;
                f.BurstTo = anchor.Ticks;
            }
            f.UsesTarget = steps.Any(x => x.FromTarget);
            f.Tie = anchor.Tie;
            found.Add(f);
        }
        return found;
    }

    private static IEnumerable<string> KeyParts(JoinKind? on, string key) => on == JoinKind.Vol ? JoinKeys.VolParts(key) : new[] { key };

    private List<int>? Lookup(Dictionary<string, List<int>> index, JoinKind? on, string key)
    {
        if (on != JoinKind.Vol || !key.Contains(';')) return index.GetValueOrDefault(key);
        var seen = new HashSet<int>();
        var all = new List<int>();
        foreach (var part in JoinKeys.VolParts(key))
            if (index.TryGetValue(part, out var l)) foreach (var ci in l) if (seen.Add(ci)) all.Add(ci);
        all.Sort((x, y) => CompareEvents(_events[x], _events[y]));
        return all;
    }

    /// <summary>Equal values; a volume key is equal when the two serial lists share any serial.</summary>
    private static bool SameKey(JoinKind k, string? a, string? b)
    {
        if (a is null || b is null) return a is null && b is null;
        if (k != JoinKind.Vol) return string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        return JoinKeys.VolParts(a).Intersect(JoinKeys.VolParts(b), StringComparer.Ordinal).Any();
    }

    private static bool Picked(StepRec?[] chosen, int fact)
    {
        foreach (var c in chosen) if (c is not null && c.E.Fact == fact) return true;
        return false;
    }

    private static bool Admissible(Playbook pb, Step st, ActEvent anchor, ActEvent prev, ActEvent acctSrc, ActEvent order, ActEvent e)
    {
        var link = CorrelationTable.LinkOfStep(st);
        if (e.Noisy && link is LinkType.Value or LinkType.SideBySide) return false;
        if (link == LinkType.Value && st.On is not null && prev.Account is { } pa && e.Account is { } ea && !string.Equals(pa, ea, StringComparison.OrdinalIgnoreCase)) return false;   // a name link never ties two different people
        if (link == LinkType.SideBySide && !CorrelationTable.AccountLinkAllowed(acctSrc, e)) return false;   // an account-only link judges the last non-file-system step, never a corroborating row
        if (st.Contain && !(acctSrc.Orderable && (acctSrc.Traits & Traits.HasEnd) != 0 && e.Orderable && e.Ticks >= acctSrc.Ticks && e.Ticks <= acctSrc.End)) return false;   // needs a record-defined end; time alone never links
        if (st.Windowed && !(acctSrc.Orderable && e.Orderable && Math.Abs(e.Ticks - acctSrc.Ticks) <= st.WindowMinutes * TimeSpan.TicksPerMinute)) return false;
        if (!e.Orderable) { if (!st.AllowUndated || link is LinkType.SideBySide) return false; }   // a Bound or Undated record needs an opted-in step and a link that names something (never account plus time), and skips the order check
        else if (!st.Windowed && !st.Unordered && order.Orderable && e.Last < order.Ticks) return false;   // a windowed side-by-side step makes no order claim
        if (st.On == JoinKind.Path && ((prev.Traits | e.Traits) & Traits.Removable) != 0 && prev.Drive is { } da && e.Drive is { } db && da != db) return false;   // a removable file on E: is not the same file as one on C:
        if (st.Pair is { } pair && !pair(prev, e)) return false;
        if (st.OtherVolume && e.Vol is not null && prev.Vol is not null && SameKey(JoinKind.Vol, e.Vol, prev.Vol)) return false;   // the copy must sit on a different volume
        if (pb.SharedKey is { } sk && !SameKey(sk, e.Key(sk), anchor.Key(sk))) return false;
        return true;
    }

    private StepRec? Burst(Step st, StepRec? refStep, Dictionary<string, List<int>>? index, StepRec?[] chosen)
    {
        if (refStep is null || !refStep.E.Orderable || st.On is not { } on || refStep.E.Key(on) is not { } key || index is null || Lookup(index, on, key) is not { } list) return null;
        var also = st.Also is { } al ? refStep.E.Key(al) : null;
        if (st.Also is not null && also is null) return null;   // the second slot must be named by the referenced step
        var from = refStep.E.Ticks - st.BurstWindowMinutes * TimeSpan.TicksPerMinute;
        var hits = list.Select(i => _events[i]).Where(e => e.Orderable && !e.Proj.Corroborating && e.Ticks >= from && e.Ticks <= refStep.E.Ticks
            && !Picked(chosen, e.Fact) && (also is null || SameKey(st.Also!.Value, e.Key(st.Also!.Value), also))).ToList();
        if (hits.Count < st.BurstMin) return null;
        return new StepRec { E = hits[0], Name = st.Name, Link = CorrelationTable.LinkOfStep(st), JoinKey = st.Also is { } a2 ? $"{on}+{a2}" : on.ToString(), JoinValue = key, Count = hits.Count, Last = hits[^1].Ticks, Required = !st.Optional };
    }

    private string PlaybookStatus(Playbook pb, int found)
    {
        var missing = new SortedSet<string>(StringComparer.Ordinal);
        var empty = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var st in pb.Steps.Where(x => !x.Optional))
        {
            var sources = CorrelationTable.Projections.Where(kv => kv.Value.Any(pr => st.Kinds.Contains(pr.Kind))).Select(kv => kv.Key).ToList();
            if (sources.Count == 0) { missing.Add(string.Join("/", st.Kinds)); continue; }
            if (!sources.Any(s => _moduleRows.ContainsKey(s.Module))) { missing.Add(sources[0].Module); continue; }
            if (!sources.Any(s => _subRows.ContainsKey(s))) empty.Add(sources[0].Sub);
        }
        if (missing.Count > 0) return $"not evaluable: {string.Join(", ", missing)} did not run";
        if (empty.Count > 0 && found == 0) return $"source present, 0 rows ({string.Join(", ", empty)}: none occurred, or auditing off)";
        return found > 0 ? $"evaluated, {found} found" : "evaluated, no match";
    }

    // ---- L2: generic chains ------------------------------------------------------------------------------

    private List<Finding> BuildChains(HashSet<int> citedByNamed, IReadOnlyList<Fact> facts)
    {
        var ids = new Dictionary<string, int>(StringComparer.Ordinal);
        var parent = new List<int>();
        var degree = new List<int>();
        int Id(string k)
        {
            if (!ids.TryGetValue(k, out var i)) { ids[k] = i = parent.Count; parent.Add(i); degree.Add(0); }
            return i;
        }
        int Find(int x) { while (parent[x] != x) { parent[x] = parent[parent[x]]; x = parent[x]; } return x; }

        var edges = new List<(int A, int B)>();
        var seen = new HashSet<long>();
        void Edge(int a, int b)
        {
            if (a == b) return;
            var lo = Math.Min(a, b); var hi = Math.Max(a, b);
            if (!seen.Add(((long)lo << 32) | (uint)hi)) return;
            degree[a]++; degree[b]++;
            edges.Add((lo, hi));
        }
        var evItems = new int[_events.Count][];
        var sigItem = new HashSet<int>();
        for (var i = 0; i < _events.Count; i++)
        {
            var e = _events[i];
            if (e.Noisy || e.ListOnly || e.Proj.Corroborating) { evItems[i] = Array.Empty<int>(); continue; }
            var list = new List<int>(4);
            if (e.Path is not null) list.Add(Id("p:" + e.Path));
            if (e.Sha1 is not null) list.Add(Id("h:" + e.Sha1));
            if (e.Vol is not null && e.Kind != ActKind.Executed) foreach (var part in JoinKeys.VolParts(e.Vol)) list.Add(Id("v:" + part));   // a program's volume is not a shared item: every file on that volume would join; each listed serial is an item
            if (e.Endpoint is not null && e.Kind is ActKind.Connected or ActKind.Listening or ActKind.Flagged) list.Add(Id("e:" + e.Endpoint));
            evItems[i] = list.ToArray();
            if (e.Signal is not null) foreach (var x in evItems[i]) sigItem.Add(x);
            for (var a = 0; a < list.Count; a++)
                for (var b = a + 1; b < list.Count; b++) Edge(list[a], list[b]);
            if (e.Parent is not null && e.Parent.Contains('/') && e.Path is not null) Edge(Id("p:" + e.Parent), Id("p:" + e.Path));
        }
        var hub = new bool[parent.Count];
        foreach (var (key, i) in ids)
        {
            var overHub = degree[i] > CorrelationTable.HubDegree || (key[0] == 'p' && CorrelationTable.IsSystemTree(key[2..]));
            if (overHub && sigItem.Contains(i)) _hubSignalItems++;   // an item that carries a signal is never cut
            else hub[i] = overHub;
        }
        foreach (var (a, b) in edges)
        {
            if (hub[a] || hub[b]) continue;
            var ra = Find(a); var rb = Find(b);
            if (ra != rb) parent[ra] = rb;
        }
        var corrByRoot = new Dictionary<int, List<int>>();   // file-system rows join a chain by path only after it is built; they add no edge
        for (var i = 0; i < _events.Count; i++)
        {
            var e = _events[i];
            if (!e.Proj.Corroborating || e.Path is null || !ids.TryGetValue("p:" + e.Path, out var cid) || hub[cid]) continue;
            var cr = Find(cid);
            if (!corrByRoot.TryGetValue(cr, out var cl)) corrByRoot[cr] = cl = new();
            cl.Add(i);
        }
        var comps = new Dictionary<int, List<int>>();
        for (var i = 0; i < _events.Count; i++)
        {
            var anchor = -1;
            foreach (var x in evItems[i]) if (!hub[x]) { anchor = x; break; }
            if (anchor < 0) continue;
            var r = Find(anchor);
            if (!comps.TryGetValue(r, out var l)) comps[r] = l = new();
            l.Add(i);
        }

        var result = new List<Finding>();
        foreach (var (root, members) in comps)
        {
            var evs = members.Select(i => _events[i]).ToList();
            var flags = evs.Where(e => e.Signal is not null).ToList();
            if (flags.Count == 0) continue;
            var stages = evs.Select(e => CorrelationTable.StageOf(e.Kind)).Where(s => s is not null).Select(s => s!.Value).Distinct().ToList();
            if (stages.Count < 2) continue;
            var modules = evs.Select(e => facts[e.Fact].ModuleId).Distinct().Count();
            if (modules < 2) continue;
            if (flags.All(e => citedByNamed.Contains(e.Fact))) continue;
            evs.Sort(CompareEvents);
            var lead = flags.OrderByDescending(e => e.HighPlus).ThenBy(e => e.Orderable ? 0 : 1).ThenBy(e => e.Ticks).ThenBy(e => e.Tie).First();
            var steps = PickChainSteps(evs, out var stepTotal);
            var f = new Finding
            {
                RuleId = "COR-CHAIN-01", Name = "Linked activity", Kind = "chain", Group = lead.Proj.Group, LeadFact = lead.Fact,
                First = evs.Where(e => e.Orderable).Select(e => e.Ticks).DefaultIfEmpty(0).Min(),
                AnchorKey = lead.Path ?? lead.Sha1 ?? lead.Vol ?? lead.Endpoint
                    ?? evs.Select(e => e.Path ?? e.Sha1 ?? e.Vol ?? e.Endpoint).Where(x => x is not null).OrderBy(x => x, StringComparer.Ordinal).FirstOrDefault() ?? "", Tie = lead.Tie,
                Completeness = $"{stages.Count} stages, {modules} sources" + (stepTotal > StepCap ? $"; {StepCap} of {stepTotal} records shown" : ""),
                Others = new[]
                {
                    "Software installers and updaters produce the same arrive, run and auto-start sequence.",
                    "Unrelated programs that share one file or hash (a bundled library, a copy of the same installer) are joined by that file alone.",
                },
                Severity = evs.Any(e => e.HighPlus) ? Severity.High : Severity.Medium,   // a generic chain carries no per-link identity claim, so only a High+ constituent raises it
            };
            if (stepTotal > StepCap) _chainTrunc++;
            f.Steps.AddRange(steps);
            if (corrByRoot.TryGetValue(root, out var attach)) AttachCorroborating(f, attach);
            // stage order = order of each stage's earliest orderable event, then enum order
            f.Stages.AddRange(evs.Select(e => CorrelationTable.StageOf(e.Kind)).Where(s => s is not null).Select(s => s!.Value).Distinct());
            result.Add(f);
        }
        return result;
    }

    private void AttachCorroborating(Finding f, List<int> idx)
    {
        idx.Sort((a, b) => CompareEvents(_events[a], _events[b]));
        foreach (var ei in idx.Skip(CorrCap)) f.ExtraCited.Add(_events[ei].Fact);
        foreach (var ei in idx.Take(CorrCap))
        {
            var e = _events[ei];
            f.Steps.Add(new StepRec { E = e, Name = e.Kind == ActKind.Deleted ? "File removed (file-system record)" : "File seen (file-system record)", Link = LinkType.Record, JoinKey = "Path", JoinValue = e.Path, Last = e.Last });
        }
    }

    /// <summary>Steps worth listing: every flagged record and the first of each stage and kind. Past the cap, High-or-above records are listed first.</summary>
    private static IEnumerable<StepRec> PickChainSteps(List<ActEvent> sorted, out int total)
    {
        var picked = new List<ActEvent>();
        var seenStage = new HashSet<(Stage?, ActKind)>();
        foreach (var e in sorted)
            if (e.Signal is not null || seenStage.Add((CorrelationTable.StageOf(e.Kind), e.Kind))) picked.Add(e);
        total = picked.Count;
        return Capped(picked).Select(e => new StepRec { E = e, Name = StepName(e), Last = e.Last, Link = LinkType.Record });
    }

    private static List<ActEvent> Capped(List<ActEvent> sorted)
    {
        if (sorted.Count <= StepCap) return sorted;
        var keep = sorted.OrderBy(e => e.HighPlus ? 0 : 1).Take(StepCap).ToList();
        keep.Sort(CompareEvents);
        return keep;
    }

    private static string StepName(ActEvent e)
    {
        if (CorrelationTable.StageOf(e.Kind) is not { } s) return "Flagged";
        var p = CorrelationTable.StagePhrase(s);
        return char.ToUpperInvariant(p[0]) + p[1..];
    }

    // ---- L3: several signals on one item -------------------------------------------------------------------

    private List<Finding> BuildSignalGroups(HashSet<int> cited, IReadOnlyList<Fact> facts)
    {
        var groups = new SortedDictionary<string, List<ActEvent>>(StringComparer.Ordinal);
        foreach (var e in _events)
        {
            if (e.Noisy || e.ListOnly || e.Signal is null || cited.Contains(e.Fact)) continue;
            var key = e.Path is not null ? "p:" + e.Path : e.Sha1 is not null ? "h:" + e.Sha1
                : e.Sid is not null && e.Kind is ActKind.AccountCreated or ActKind.AccountChanged or ActKind.GroupChanged ? "s:" + e.Sid : null;   // an account's own privilege signals
            if (key is null) continue;
            if (!groups.TryGetValue(key, out var l)) groups[key] = l = new();
            l.Add(e);
        }
        var result = new List<Finding>();
        foreach (var (key, evs) in groups)
        {
            var triage = evs.Select(e => e.Proj.Group).Distinct().Count();
            var modules = evs.Select(e => facts[e.Fact].ModuleId).Distinct().Count();
            if ((key[0] != 's' && triage < 2 && modules < 2) || evs.Select(e => e.Signal).Distinct().Count() < 2) continue;
            evs.Sort(CompareEvents);
            var f = new Finding
            {
                RuleId = "COR-SIGNALS-01", Name = "Several signals on one item", Kind = "signals", Group = evs[0].Proj.Group, AnchorKey = key,
                Tie = evs[0].Tie, LeadFact = evs[0].Fact, First = evs.Where(e => e.Orderable).Select(e => e.Ticks).DefaultIfEmpty(0).Min(),
                Severity = evs.Any(e => e.HighPlus) ? Severity.High : Severity.Medium,
                Completeness = $"{evs.Count} signals, {triage} triage group(s), {modules} source module(s)" + (evs.Count > StepCap ? $"; {StepCap} of {evs.Count} signals shown" : ""),
                Others = new[] { "Each signal can have its own ordinary explanation; they are listed together only when they name the same file or hash." },
            };
            if (evs.Count > StepCap) _signalTrunc++;
            f.Steps.AddRange(Capped(evs).Select(e => new StepRec { E = e, Name = e.Signal!, Last = e.Last }));
            result.Add(f);
        }
        return result;
    }

    // ---- L4 ---------------------------------------------------------------------------------------------------

    private bool[] QuietHours(out string note)
    {
        var perHour = new long[24];
        foreach (var ((_, _), arr) in _heat)
            for (var q = 0; q < 96; q++)
            {
                var localMin = (q * 15 + _tzMinutes) % 1440;
                if (localMin < 0) localMin += 1440;
                perHour[localMin / 60] += arr[q];
            }
        var total = perHour.Sum();
        var quiet = new bool[24];
        if (total < OsArtifactRiskAnalyzer.MinimumSessionsForBaseline)
        {
            note = $"quiet hours: not assessed ({total} dated act(s); at least {OsArtifactRiskAnalyzer.MinimumSessionsForBaseline} are needed).";
            return quiet;
        }
        var busiest = perHour.Max();
        var any = false;
        for (var h = 0; h < 24; h++) if (perHour[h] < busiest * OsArtifactRiskAnalyzer.QuietHourShare) { quiet[h] = true; any = true; }
        note = any
            ? $"quiet hours (local, UTC{(_tzMinutes >= 0 ? "+" : "-")}{Math.Abs(_tzMinutes) / 60:00}:{Math.Abs(_tzMinutes) % 60:00}): {string.Join(",", Enumerable.Range(0, 24).Where(h => quiet[h]))}; under {OsArtifactRiskAnalyzer.QuietHourShare:P0} of the busiest hour, same rule as App Usage."
            : "quiet hours: none (every hour holds at least 5% of the busiest hour).";
        return quiet;
    }

    private bool InQuietHour(ActEvent e, bool[] quiet)
    {
        if (!e.Orderable) return false;
        var min = (int)(e.Ticks % TimeSpan.TicksPerDay / TimeSpan.TicksPerMinute);
        var local = (min + _tzMinutes) % 1440;
        if (local < 0) local += 1440;
        return quiet[local / 60];
    }

    private List<(ActKind Kind, long Slot, int Count, double Threshold)> FindBursts()
    {
        var res = new List<(ActKind, long, int, double)>();
        foreach (var g in _bursts.GroupBy(b => b.Key.Item1))
        {
            var counts = g.Select(x => x.Value).OrderBy(x => x).ToList();
            var median = counts[counts.Count / 2];
            var mad = counts.Select(c => Math.Abs(c - median)).OrderBy(x => x).ElementAt(counts.Count / 2);
            var floor = g.Key switch { ActKind.LogonFailed => 10, ActKind.Deleted => 50, ActKind.Downloaded => 15, _ => 10 };
            var thr = Math.Max(floor, median + 5 * Math.Max(mad, 1));
            foreach (var kv in g.OrderBy(x => x.Key.Item2)) if (kv.Value > thr) res.Add((g.Key, kv.Key.Item2, kv.Value, thr));
        }
        return res.OrderBy(x => x.Item1).ThenBy(x => x.Item2).ToList();
    }

    // ---- Activity ----------------------------------------------------------------------------------------------

    private string Display(string raw)
    {
        if (raw.Length == 0) return "Unattributed";
        var v = raw[(raw.IndexOf(':') + 1)..];
        if (raw.StartsWith("sid:", StringComparison.Ordinal)) return _sidNames.TryGetValue(v, out var n) ? n : Esc(v);
        if (raw.StartsWith("claimed:", StringComparison.Ordinal)) return Esc(v);
        return _sidNames.Values.Where(n => string.Equals(n, v, StringComparison.OrdinalIgnoreCase)).OrderBy(n => n, StringComparer.Ordinal).FirstOrDefault() ?? Esc(v);
    }

    private IEnumerable<Fact> ActivityFacts()
    {
        var merged = new SortedDictionary<(string, int), int[]>(Comparer<(string, int)>.Create((a, b) =>
        {
            var c = string.CompareOrdinal(a.Item1.ToLowerInvariant(), b.Item1.ToLowerInvariant());
            return c != 0 ? c : a.Item2.CompareTo(b.Item2);
        }));
        foreach (var (key, arr) in _heat.OrderBy(k => k.Key.Acct, StringComparer.Ordinal).ThenBy(k => k.Key.Day))
        {
            var mk = (Display(key.Acct), key.Day);
            if (!merged.TryGetValue(mk, out var dst)) merged[mk] = dst = new int[96];
            for (var q = 0; q < 96; q++) dst[q] += arr[q];
        }
        foreach (var ((acct, day), arr) in merged)
            yield return new Fact(CorrelationTable.ModuleId, CorrelationTable.ActivitySub, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["account"] = acct,
                    ["day_utc"] = new DateTime(day * TimeSpan.TicksPerDay, DateTimeKind.Utc).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                    ["total_acts"] = arr.Sum().ToString(CultureInfo.InvariantCulture),
                    ["quarter_hour_counts"] = string.Join(",", arr),
                });
    }

    // ---- Output -----------------------------------------------------------------------------------------------

    private static string Iso(long ticks) => new DateTime(ticks, DateTimeKind.Utc).ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ", CultureInfo.InvariantCulture);
    private static string Human(long ticks) => new DateTime(ticks, DateTimeKind.Utc).ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);

    private static string? First(IReadOnlyDictionary<string, string?> f, string[]? fields)
    {
        if (fields is null) return null;
        foreach (var x in fields) if (f.TryGetValue(x, out var v) && !string.IsNullOrWhiteSpace(v)) return Esc(v.Length > 240 ? v[..240] + "\u2026" : v.Trim());
        return null;
    }

    /// <summary>Control characters in record text become visible caret escapes (^M^J, ^I, and U+XXXX in angle brackets for C1), so a value can never forge a line or a column of the lead.</summary>
    private static bool NeedsEsc(char c) => char.IsControl(c) || (c > '\u007f' && char.GetUnicodeCategory(c) is UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator);

    private static string Esc(string s)
    {
        var at = 0;
        while (at < s.Length && !NeedsEsc(s[at])) at++;
        if (at == s.Length) return s;
        var sb = new StringBuilder(s.Length + 8).Append(s, 0, at);
        for (var i = at; i < s.Length; i++)
        {
            var c = s[i];
            if (!NeedsEsc(c)) sb.Append(c);
            else if (c < ' ') sb.Append('^').Append((char)(c + 64));
            else if (c == '\u007f') sb.Append("^?");
            else sb.Append("<U+").Append(((int)c).ToString("X4", CultureInfo.InvariantCulture)).Append('>');
        }
        return sb.ToString();
    }

    private string AccountName(string? raw) => raw is null ? "account not recorded" : Display(raw);

    private string SidName(string? sid) => sid is null ? "" : _sidNames.TryGetValue(sid, out var n) ? n : sid;

    private string TimeText(ActEvent e)
    {
        if (e.Proj.Time == TimeKind.Undated || e.Ticks == 0) return "no time recorded";
        return e.Proj.Time switch
        {
            TimeKind.Exact => "at " + Human(e.Ticks),
            TimeKind.List => e.Last > e.Ticks ? $"runs from {Human(e.Ticks)} to {Human(e.Last)}" : "at " + Human(e.Ticks),
            TimeKind.Range => e.Last > e.Ticks ? "session from " + Human(e.Ticks) : "from " + Human(e.Ticks),
            _ => "no later than " + Human(e.Ticks),
        };
    }

    private string TimeKindName(ActEvent e) => e.Ticks == 0 ? "undated" : e.Proj.Time.ToString().ToLowerInvariant();

    private string ItemText(ActEvent e, IReadOnlyList<Fact> facts)
    {
        var f = facts[e.Fact].Fields;
        return NoDevice(First(f, e.Proj.Item)) ?? Esc(e.Path ?? e.Sha1 ?? e.Endpoint ?? e.Name ?? e.Sid ?? "(item not recorded)");
    }

    private static readonly Regex DevicePrefix = new(@"^\\Device\\HarddiskVolume\d+(?=\\)", RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromMilliseconds(50));

    private static string? NoDevice(string? p) => p is null ? null : DevicePrefix.Replace(p, "");   // the volume number names no drive, so the title shows the path from the root

    private string Detail(ActEvent e, IReadOnlyList<Fact> facts)
    {
        if (e.Proj.Detail is null) return "";
        var f = facts[e.Fact].Fields;
        var parts = new List<string>();
        foreach (var d in e.Proj.Detail)
        {
            var bar = d.IndexOf('|');
            if (bar < 0) continue;
            foreach (var fld in d[(bar + 1)..].Split('|'))   // alternatives: the first field with a value
                if (f.TryGetValue(fld, out var v) && !string.IsNullOrWhiteSpace(v) && v != "-") { parts.Add($"{d[..bar]}: {Esc(v.Length > 120 ? v[..120] + "\u2026" : v.Trim())}"); break; }
        }
        return parts.Count == 0 ? "" : " (" + string.Join("; ", parts) + ")";
    }

    private string Evidence(StepRec s, IReadOnlyList<Fact> facts, bool[] quiet)
    {
        var fact = facts[s.E.Fact];
        var eid = fact.Fields.TryGetValue("event_id", out var ev) && !string.IsNullOrEmpty(ev) ? $", event {ev}" : "";
        var count = s.Count > 1 ? $" x{s.Count}" : "";
        var q = InQuietHour(s.E, quiet) ? "; in an hour this machine is normally quiet" : "";
        var by = s.E.Actor is not null && s.E.Proj.Kind is ActKind.AccountCreated or ActKind.GroupChanged or ActKind.AccountChanged ? $" by {SidName(s.E.Actor)}" : "";
        var flag = s.E.Signal is not null && s.Name != s.E.Signal ? $"; flag: {s.E.Signal}" : "";
        var via = s.E.PathFromMft ? $"; current path of MFT record {fact.Fields.GetValueOrDefault("mft_entry_number")}, matched by MFT record, sequence and file name; location at the time of the act not proven" : "";
        var note = s.Note is null ? "" : "; " + s.Note;
        return Esc($"{s.Name}: {ItemText(s.E, facts)}{Detail(s.E, facts)}{by}{count} — {fact.SubArtifact}{eid}, {TimeText(s.E)}{flag}{q}{via}{note}");
    }

    private Fact ToFact(Finding f, IReadOnlyList<Fact> facts, bool[] quiet)
    {
        var steps = f.Steps;
        var anchor = steps[0].E;
        string title;
        if (f.Kind == "playbook")
            title = $"{f.Name}: {(f.UsesTarget && anchor.Target is not null ? Leaf(anchor.Target) : ItemText(anchor, facts))} ({AccountName(anchor.Account)})";
        else if (f.Kind == "chain")
        {
            var item = Leaf(ItemText(TitleEvent(f), facts));
            var shortName = CorrelationTable.ShortNames.FirstOrDefault(sn => sn.Set.Length == f.Stages.Count && sn.Set.All(f.Stages.Contains)).Name;
            title = shortName is not null ? $"{shortName}: {item}" : $"Linked activity: {item} \u2014 {string.Join(" \u2192 ", f.Stages.Select(CorrelationTable.StagePhrase))}";
        }
        else title = $"Several signals on {Leaf(ItemText(TitleEvent(f), facts))}";

        var basis = f.Kind == "chain" ? steps.Where(s => !s.E.Proj.Corroborating).ToList() : steps;   // a listed file-system row never changes a chain's accounts or time span
        var accounts = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var s in basis)
        {
            if (s.E.Account is not null) accounts.Add(AccountName(s.E.Account));
            if (s.E.Sid is not null && _sidNames.TryGetValue(s.E.Sid, out var n)) accounts.Add(n);
        }
        var firstAct = basis.Where(s => s.E.Orderable).Select(s => s.E.Ticks).DefaultIfEmpty(0).Min();
        var lastAct = basis.Where(s => s.E.Orderable).Select(s => Math.Max(s.E.Last, s.Last)).DefaultIfEmpty(0).Max();
        var fields = new Dictionary<string, string?>
        {
            ["title"] = Esc(title),
            ["rule_id"] = f.RuleId,
            ["finding_id"] = f.Id,
            ["triage_group"] = f.Group.ToString(),
            ["first_act_utc"] = firstAct > 0 ? Iso(firstAct) : null,
            ["last_act_utc"] = lastAct > 0 ? Iso(lastAct) : null,
            ["accounts"] = string.Join("; ", accounts),
            ["completeness"] = f.Completeness,
            ["sources"] = steps.Select(s => facts[s.E.Fact].SubArtifact).Distinct().Count().ToString(CultureInfo.InvariantCulture),
            ["steps"] = StepsJson(steps, facts),
            ["evidence"] = string.Join("\n", steps.Select(s => Evidence(s, facts, quiet))),
            ["other_explanations"] = string.Join("\n", f.Others),
            ["label"] = CorrelationTable.Label,
        };
        return new Fact(CorrelationTable.ModuleId, CorrelationTable.FindingSub, FactClassification.ThreatAnomaly, fields, f.Severity);
    }

    private ActEvent TitleEvent(Finding f)
    {
        ActEvent? lead = null;
        foreach (var e in f.Steps.Select(x => x.E).Where(x => !x.Proj.Corroborating).Prepend(_events.First(e => e.Fact == f.LeadFact)))
        {
            lead ??= e;
            if (e.Path is not null && e.Proj.Item is { Length: > 0 } fl && (fl[0] is "path" or "image" or "executable" or "target" or "image_path" or "target_path" or "data_NewProcessName" or "original_path"))
                return e;
        }
        return lead!.Value;
    }

    private static string Leaf(string item)
    {
        var t = item.TrimStart();
        if (t.StartsWith('"')) { var end = t.IndexOf('"', 1); t = end > 1 ? t[1..end] : t[1..]; }
        else
        {
            foreach (var ext in new[] { ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".dll", ".com", ".js" })
            {
                var at = t.IndexOf(ext, StringComparison.OrdinalIgnoreCase);
                if (at > 0) { t = t[..(at + ext.Length)]; break; }
            }
        }
        item = t;
        var s = item.Replace('\\', '/').TrimEnd('/');
        var cut = s.LastIndexOf('/');
        return cut >= 0 && cut < s.Length - 1 && !s.Contains("://") ? s[(cut + 1)..] : item;
    }

    private string StepsJson(IEnumerable<StepRec> steps, IReadOnlyList<Fact> facts)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartArray();
            foreach (var s in steps)
            {
                var fact = facts[s.E.Fact];
                var fl = fact.Fields;
                w.WriteStartObject();
                w.WriteString("step", s.Name);
                w.WriteString("module", fact.ModuleId);
                w.WriteString("sub_artifact", fact.SubArtifact);
                w.WriteString("act_utc", s.E.Ticks > 0 && s.E.Proj.Time != TimeKind.Undated ? Iso(s.E.Ticks) : null);
                if (s.Last > s.E.Ticks && s.E.Ticks > 0) w.WriteString("last_act_utc", Iso(s.Last));
                w.WriteString("time_kind", TimeKindName(s.E));
                w.WriteString("item", ItemText(s.E, facts));
                w.WriteString("process", NoDevice(First(fl, s.E.Proj.Process)));
                w.WriteString("parent", First(fl, s.E.Proj.Parent));
                w.WriteString("account", s.E.Account is null ? null : AccountName(s.E.Account));
                w.WriteString("link_type", s.Link?.ToString().ToLowerInvariant());
                w.WriteString("join_key", s.JoinKey);
                w.WriteString("join_value", s.JoinValue);
                w.WriteNumber("record_count", s.Count);
                w.WriteString("signal", s.E.Signal);
                w.WriteEndObject();
            }
            w.WriteEndArray();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private Fact UnlinkedFact(List<StepRec> unlinked, List<(ActKind Kind, long Slot, int Count, double Threshold)> bursts, IReadOnlyList<Fact> facts, string cutNote)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartArray();
            foreach (var s in unlinked.Take(UnlinkedCap))
            {
                var fact = facts[s.E.Fact];
                w.WriteStartObject();
                w.WriteString("step", s.Name);
                w.WriteString("module", fact.ModuleId);
                w.WriteString("sub_artifact", fact.SubArtifact);
                w.WriteString("act_utc", s.E.Ticks > 0 && s.E.Proj.Time != TimeKind.Undated ? Iso(s.E.Ticks) : null);
                w.WriteString("time_kind", TimeKindName(s.E));
                w.WriteString("item", ItemText(s.E, facts));
                w.WriteString("account", s.E.Account is null ? null : AccountName(s.E.Account));
                w.WriteEndObject();
            }
            foreach (var b in bursts.Take(BurstCap))
            {
                w.WriteStartObject();
                w.WriteString("step", $"Burst: {b.Count} {b.Kind} act(s) in one hour (this machine's usual ceiling for that hour is {b.Threshold:0})");
                w.WriteString("module", "derived");
                w.WriteString("sub_artifact", b.Kind.ToString());
                w.WriteString("act_utc", Iso(b.Slot * TimeSpan.TicksPerHour));
                w.WriteString("time_kind", "exact");
                w.WriteEndObject();
            }
            w.WriteEndArray();
        }
        var n = unlinked.Count + bursts.Count;
        return new Fact(CorrelationTable.ModuleId, CorrelationTable.FindingSub, FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["title"] = $"Unlinked signals ({n})" + (cutNote.Length > 0 ? " - " + cutNote : ""),
                ["rule_id"] = "COR-UNLINKED-01",
                ["finding_id"] = "COR-UNLINKED-01#1",
                ["triage_group"] = "Unlinked",
                ["completeness"] = $"{unlinked.Count} flagged record(s) linked to nothing, {bursts.Count} burst(s); " + (cutNote.Length > 0 ? cutNote : "all listed"),
                ["steps"] = Encoding.UTF8.GetString(ms.ToArray()),
                ["other_explanations"] = "A signal that links to nothing is listed here so that it is not lost; it may be fully explained on its own.",
                ["label"] = CorrelationTable.Label,
            }, Severity.Low);
    }

    private Fact CoverageFact(List<(string Id, string Name, string Status, int Found)> rules, int findings, int unlinked, int bursts, string quietNote, string cutNote)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartArray();
            foreach (var r in rules)
            {
                w.WriteStartObject();
                w.WriteString("rule_id", r.Id); w.WriteString("name", r.Name); w.WriteString("status", r.Status); w.WriteNumber("found", r.Found);
                w.WriteEndObject();
            }
            w.WriteEndArray();
        }
        var projSubs = CorrelationTable.Projections.Keys.Select(k => k.Sub).Distinct().Count();
        var deferredSeen = _subRows.Where(kv => CorrelationTable.Deferred.Contains(kv.Key.Item2)).Sum(kv => kv.Value);
        return new Fact(CorrelationTable.ModuleId, CorrelationTable.CoverageSub, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["rules"] = Encoding.UTF8.GetString(ms.ToArray()),
                ["facts_observed"] = _observed.ToString(CultureInfo.InvariantCulture),
                ["dated_acts_counted"] = _actsCounted.ToString(CultureInfo.InvariantCulture),
                ["linked_findings"] = findings.ToString(CultureInfo.InvariantCulture),
                ["unlinked_signals"] = unlinked.ToString(CultureInfo.InvariantCulture),
                ["bursts"] = bursts.ToString(CultureInfo.InvariantCulture),
                ["listing_note"] = cutNote,
                ["subartifacts_projected"] = projSubs.ToString(CultureInfo.InvariantCulture),
                ["subartifacts_not_an_act"] = CorrelationTable.NotAnAct.Count.ToString(CultureInfo.InvariantCulture),
                ["subartifacts_deferred_w2"] = CorrelationTable.Deferred.Count.ToString(CultureInfo.InvariantCulture),
                ["deferred_w2_facts_seen"] = deferredSeen.ToString(CultureInfo.InvariantCulture),
                ["unknown_subartifacts"] = string.Join("; ", _unknown),
                ["reference_time_utc"] = _maxTicks > 0 ? Iso(_maxTicks) : null,
                ["quiet_hours_note"] = quietNote,
            });
    }
}
