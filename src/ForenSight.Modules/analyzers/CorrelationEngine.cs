using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Mobile;
using ForenSight.Modules.Mobile.Android;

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
    public string? Fingerprint { get; init; }   // an SSH key fingerprint (SHA256:...)
    public string? User { get; init; }   // the account NAME a record names as its target (4648 target, 4688 subject)
    public string? Token { get; init; }   // a code, link or payee number a phone message or visit names (one per event; the playbook step says which)
    public string? NameSize { get; init; }   // lower(file name)|size, only on the rows a copy-by-name-and-size playbook reads
    public string? Target { get; init; }   // the literal file a download command writes (Norm.CommandTarget); joins to a later Path
    public string? Signal { get; init; }
    public string? PhoneItem { get; init; }   // a phone app package or counterpart: the item a phone chain joins on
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
        JoinKind.Sid => Sid, JoinKind.Name => Name, JoinKind.Group => Group, JoinKind.Actor => Actor, JoinKind.Target => Target, JoinKind.NameSize => NameSize, JoinKind.Fingerprint => Fingerprint, JoinKind.User => User, JoinKind.Code or JoinKind.Url or JoinKind.Payee => Token, _ => Parent,
    };
    public bool HasItem => Path is not null || Sha1 is not null || Vol is not null || Endpoint is not null || Pid is not null || PhoneItem is not null;
}

/// <summary>Append-only int list in 1024-int chunks: growth never leaves a doubled array behind.</summary>
internal sealed class IntList : IReadOnlyList<int>
{
    private const int Shift = 10, Size = 1 << Shift, Mask = Size - 1;
    private readonly List<int[]> _chunks = new();
    public int Count { get; private set; }
    public int this[int i] => _chunks[i >> Shift][i & Mask];
    public void Add(int v)
    {
        if ((Count & Mask) == 0) _chunks.Add(new int[Size]);
        _chunks[Count >> Shift][Count & Mask] = v;
        Count++;
    }
    public IEnumerator<int> GetEnumerator() { for (var i = 0; i < Count; i++) yield return this[i]; }
    System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
}

/// <summary>Append-only event list in small chunks: growth never copies or leaves a doubled array behind (each chunk stays under the large-object limit).</summary>
internal sealed class EventList : IEnumerable<ActEvent>
{
    private const int Shift = 8, Size = 1 << Shift, Mask = Size - 1;
    private readonly List<ActEvent[]> _chunks = new();
    public int Count { get; private set; }
    public ActEvent this[int i]
    {
        get => _chunks[i >> Shift][i & Mask];
        set => _chunks[i >> Shift][i & Mask] = value;
    }
    public void Add(ActEvent e)
    {
        if ((Count & Mask) == 0) _chunks.Add(new ActEvent[Size]);
        _chunks[Count >> Shift][Count & Mask] = e;
        Count++;
    }
    public IEnumerator<ActEvent> GetEnumerator() { for (var i = 0; i < Count; i++) yield return this[i]; }
    System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
}

/// <summary>
/// The correlation stage (docs/decisions/correlation-engine.md). <see cref="Observe"/> is order-free and touches each fact once;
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
        public string? Source;   // "hq-pack:<file>@<sha8>" for a rule loaded from sidecar/correlation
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
    private readonly EventList _events = new();
    private readonly List<(int Pb, int St)> _hitBuf = new();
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
    private readonly IntList[][] _cand;
    private readonly Dictionary<ActKind, List<(int Pb, int Step)>> _kindIndex = new();
    private readonly Dictionary<string, Family> _catalogue;
    private readonly HashSet<int> _catHashes = new();
    private readonly (string Name, Family Family)[] _prefixNames;
    private int _targets, _occCapped;
    private readonly bool[] _burstPb;
    private readonly Dictionary<int, long[]> _occ = new();   // a repeated sign-in row's listed times, kept only for anchors of a burst playbook
    private const int OccCap = 1000;
    private int _tzMinutes;
    private bool _tzSeen;
    private int _cmdScanned, _cmdHeadTail, _cmdTimeouts, _hubSignalItems, _chainTrunc, _signalTrunc;
    private long _minTicks = long.MaxValue, _maxTicks;
    private int _actsCounted, _noiseSkipped, _excluded, _observed, _listOnly;
    private readonly IntList _deferred = new();
    private int _corrProjected, _corrResolved, _corrUnresolved, _corrConflicts, _corrNoSeq;
    private const int CorrCap = 6;
    internal int EventCount => _events.Count;
    internal IReadOnlyDictionary<string, string>? PackSources;   // rule id to its HQ pack file, set by Apply
    internal CryptoWatchlist Watchlist = CryptoWatchlist.None;   // set by Apply; read only by COR-POSTURE-01
    internal string SidecarDir = "";   // set by Apply; read only by the triage verdict (list presence when no scan evidence exists)
    internal SelfIdentity Self = SelfIdentity.None;   // ForenSight's own binary and output folder, set by Apply
    internal VerdictEvidence? ScanEvidence;   // set by Apply when a scan supplied its module credits; read only by the triage verdict
    internal bool PostureOn = true;   // a named built-in rule, so the playbooks-off switch turns it off with the other playbooks
    internal bool MacScan;   // set by Apply from the facts' source modules, never from the host running the analysis

    internal CorrelationEngine(IEnumerable<string>? extraCatalogueNames = null, Playbook[]? playbooks = null, IEnumerable<string>? extraRemoteNames = null)
    {
        ThreadPool.UnsafeQueueUserWorkItem(_ => { try { _ = BehaviourRules.All.Length; } catch { } }, null);   // the one-time rule build overlaps observing; a failed build resurfaces on the main thread
        _catalogue = CorrelationTable.CatalogueFamilies(extraCatalogueNames, extraRemoteNames);
        foreach (var k in _catalogue.Keys) _catHashes.Add(string.GetHashCode(k.AsSpan(), StringComparison.OrdinalIgnoreCase));
        _prefixNames = _catalogue.Where(kv => kv.Key.Length >= 5).Select(kv => (kv.Key, kv.Value)).ToArray();
        var pbs = _playbooks = playbooks ?? CorrelationTable.Playbooks;
        _burstPb = pbs.Select(pb => pb.Steps.Any(x => x.BurstRef >= 0)).ToArray();
        _cand = new IntList[pbs.Length][];
        for (var p = 0; p < pbs.Length; p++)
        {
            _cand[p] = new IntList[pbs[p].Steps.Length];
            for (var s = 0; s < pbs[p].Steps.Length; s++)
            {
                _cand[p][s] = new IntList();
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
        if (Self.IsSelf(fact)) return;   // the tool never correlates itself
        if (!_resolved.TryGetValue(rk, out var projections))
        {
            CorrelationTable.Projections.TryGetValue(rk, out var p);
            _resolved[rk] = projections = p ?? FallbackBySub(fact.SubArtifact);
            if (projections is null && CorrelationTable.StatusOf(fact.SubArtifact) == CorrelationTable.Coverage.Unknown)
                _unknown.Add(fact.SubArtifact);
        }
        var f = fact.Fields;
        if (fact.ModuleId.StartsWith("mobile.", StringComparison.Ordinal)) RegisterPhone(fact);
        if (fact.SubArtifact is "User Accounts" or "Recently Logged-On Users") RegisterSid(f, fact.SubArtifact == "User Accounts");
        else if (fact.SubArtifact == "OS Install Info" && f.TryGetValue("time_zone_utc_offset", out var tz))
        {
            var minutes = ParseOffsetMinutes(tz);
            if (!_tzSeen || minutes < _tzMinutes) { _tzMinutes = minutes; _tzSeen = true; }   // smallest offset wins: order-free
        }
        else if (fact.SubArtifact == PhoneFacts.Device && fact.ModuleId.StartsWith("mobile.", StringComparison.Ordinal)
                 && AdbSystemCollectors.FindZone(f.GetValueOrDefault("timezone")) is { } zone)
        {
            var minutes = (int)zone.GetUtcOffset(DateTime.UtcNow).TotalMinutes;   // ponytail: today's offset; per-act DST offsets if a DST-zone phone needs it
            if (!_tzSeen || minutes < _tzMinutes) { _tzMinutes = minutes; _tzSeen = true; }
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
            // a value hit names every file it was seen in; each joins its own chains, as one hit per file did before
            if (fact.ModuleId == "analyzers.keywordhash" && f.GetValueOrDefault("alsoFoundAt") is { Length: > 0 } also)
            {
                var paths = ScanRunner.AlsoFoundAtPaths(also).ToArray();
                var sevs = f.GetValueOrDefault("alsoFoundSev") is { Length: > 0 } sv ? sv.Split(',') : Array.Empty<string>();   // absent (older facts): the headline's severity
                for (var k = 0; k < paths.Length; k++)   // each place carries its own severity, never the headline's
                {
                    var own = sevs.Length == paths.Length && Enum.TryParse<Severity>(sevs[k], out var ps) ? ps : (Severity?)null;
                    ObserveProjection(fact with { Fields = new Dictionary<string, string?>(f) { ["path"] = paths[k] }, Severity = sevs.Length == paths.Length ? own ?? Severity.Low : fact.Severity }, index, proj, noisy);
                }
            }
        }
    }

    private readonly HashSet<string> _installedPkgs = new(StringComparer.OrdinalIgnoreCase);
    private bool _installedSeen, _contactsSeen;
    private readonly HashSet<string> _contacts = new(StringComparer.OrdinalIgnoreCase), _ownNumbers = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Contacts and Device are not acts; they are only consulted (saved-contact and own-number guards).</summary>
    private void RegisterPhone(Fact fact)
    {
        var f = fact.Fields;
        static IEnumerable<string> Parts(string? v) => (v ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (fact.SubArtifact == PhoneFacts.InstalledApplications)
        {
            _installedSeen = true;
            if (f.GetValueOrDefault("package") is { Length: > 0 } pkg) _installedPkgs.Add(pkg.Trim());
        }
        else if (fact.SubArtifact == PhoneFacts.Contacts)
        {
            _contactsSeen = true;
            foreach (var n in Parts(f.GetValueOrDefault("phone_numbers")).Concat(Parts(f.GetValueOrDefault("emails"))))
                if (JoinKeys.Counterpart(n) is { } k) _contacts.Add(k);
        }
        else if (fact.SubArtifact == PhoneFacts.Device)
        {
            foreach (var n in Parts(f.GetValueOrDefault("phone_number")))
                if (JoinKeys.Counterpart(n) is { } k) _ownNumbers.Add(k);
        }
    }

    /// <summary>Stamps the guards a step cannot see at Observe time (the address book may come after the message).</summary>
    private void MarkPhone()
    {
        if (_contacts.Count == 0 && _ownNumbers.Count == 0 && !_installedSeen && _contactsSeen) return;
        for (var i = 0; i < _events.Count; i++)
        {
            var e = _events[i];
            var t = Traits.None;
            if (e.Kind == ActKind.Communicated && e.Name is { } n)
            {
                if (_contacts.Contains(n)) t |= Traits.Saved;
                if (_ownNumbers.Contains(n)) t |= Traits.OwnNumber;
                if (!_contactsSeen && (e.Traits & (Traits.Incoming | Traits.Outgoing)) != 0) t |= Traits.NoContacts;
            }
            if (_installedSeen && e.Kind == ActKind.Executed && e.Proj.Tag == "appuse" && e.Name is { } up && !_installedPkgs.Contains(up)) t |= Traits.NoInstallRecord;
            if (t != Traits.None) _events[i] = e with { Traits = e.Traits | t };
        }
    }

    private static readonly string[] SmsTakeover = { "read SMS", "receive SMS", "send SMS", "accessibility" }, OtherTakeover = { "read notifications", "device admin" };

    /// <summary>Facts about a phone record's object, read once: direction, a sender ID (letters, not a number), and the sideloaded / takeover-permission / no-launcher state of a package.</summary>
    private static Traits PhoneTraits(IReadOnlyDictionary<string, string?> f)
    {
        var t = Traits.None;
        if (f.TryGetValue("direction", out var d)) t |= d == "incoming" ? Traits.Incoming : d == "outgoing" ? Traits.Outgoing : Traits.None;
        if (f.TryGetValue("counterpart", out var c) && PhoneKeys.SenderId(c) is not null) t |= Traits.AlphaSender;
        if (f.TryGetValue("risk_indicator", out var r) && r is not null && r.StartsWith("Sideloaded", StringComparison.Ordinal)) t |= Traits.Sideloaded;
        if (f.TryGetValue("granted_permissions", out var g) && g is not null)
        {
            foreach (var p in SmsTakeover) if (g.Contains(p, StringComparison.Ordinal)) { t |= Traits.TakeoverSms; break; }
            foreach (var p in OtherTakeover) if (g.Contains(p, StringComparison.Ordinal)) { t |= Traits.TakeoverOther; break; }
        }
        return t;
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
        var counts = !noisy && !corr && !proj.NoCount;   // file-system and noise-stamped rows feed no count, reference time or signal
        // time
        long ticks = 0, last = 0, end = 0;
        var timeKind = proj.Time;
        var acct = AccountOf(f, proj);
        if (timeKind != TimeKind.Undated && proj.TimeFields is { } tfs)
        {
            foreach (var tf in tfs)
            {
                if (!f.TryGetValue(tf, out var tv) || string.IsNullOrWhiteSpace(tv)) continue;
                if (timeKind == TimeKind.List)
                {
                    var rest = tv.AsSpan();
                    while (!rest.IsEmpty)
                    {
                        var cut = rest.IndexOfAny(';', ',');
                        var part = (cut < 0 ? rest : rest[..cut]).Trim();
                        rest = cut < 0 ? default : rest[(cut + 1)..];
                        if (part.IsEmpty) continue;
                        var paren = part.IndexOf(" (", StringComparison.Ordinal);
                        if (!TryTicks(paren >= 0 ? part[..paren] : part, out var t)) continue;   // USB connect_times ends "... (latest N of M)"
                        if (ticks == 0 || t < ticks) ticks = t;
                        if (t > last) last = t;
                        if (counts) Count(proj.Kind, TimeKind.List, acct, t, fact.SubArtifact);
                    }
                }
                else if (TryTicks(tv, out var t))
                {
                    ticks = last = t;
                    if (counts && timeKind != TimeKind.Bound) Count(proj.Kind, timeKind, acct, t, fact.SubArtifact);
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
        if (fact.ModuleId.StartsWith("mobile.", StringComparison.Ordinal)) traits |= PhoneTraits(f);
        if (f.TryGetValue("risk_indicator", out var riv) && !string.IsNullOrWhiteSpace(riv)) traits |= Traits.Risk;
        if (f.TryGetValue("signature_status", out var ssv) && ssv is "Unsigned" or "Untrusted") traits |= Traits.NotTrusted;   // NotApplicable and Unreadable mean the question was not answered
        if (timeKind is TimeKind.Exact or TimeKind.List or TimeKind.Range && ticks > 0 && counts)
        {
            if (ticks < _minTicks) _minTicks = ticks;
            if (last > _maxTicks) _maxTicks = last;
        }

        // keys (cheap, normalised once)
        string? path = null, sha1 = null, vol = null, endpoint = null, pid = null, sid = null, name = null, group = null, actor = null, parent = null, target = null, nameSize = null, fingerprint = null, user = null, token = null; char? drive = null;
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
                    case JoinKind.Fingerprint: fingerprint = v; break;
                    case JoinKind.User: user = v; break;
                    case JoinKind.Code or JoinKind.Url or JoinKind.Payee: token = v; break;
                    default: parent = v; break;
                }
            }
        }
        if (endpoint == "loopback" && CorrelationTable.NotAPerson(acct, name, sid)) endpoint = null;   // a service retrying against itself is machine noise, not a guess
        if (vol is not null) { var n = 1; foreach (var ch in vol) if (ch == ';') n++; if (n > JoinKeys.MaxVolParts) _volTruncated += n - JoinKeys.MaxVolParts; }
        var fromMft = false;
        if (path is null && pathOverride is not null) { path = pathOverride; fromMft = true; }
        if (MacScan) { path = JoinKeys.MacAlias(path); parent = JoinKeys.MacAlias(parent); target = JoinKeys.MacAlias(target); }   // /private is an alias only when the scan came from a Mac
        // a path-like parent is a path key; a pid reference stays "pid:N" until Finish resolves it
        var highPlus = fact.Severity is { } sv && sv >= Severity.High;
        var listOnly = !noisy && fact.SubArtifact == "PII Hit" && f.TryGetValue("sourceSubArtifact", out var pss) && CorrelationTable.ProgramMetadataSources.Contains(pss ?? "")
            && !(f.TryGetValue("fieldName", out var pfn) && CorrelationTable.ObjectOrCommandFields.Contains(pfn ?? ""));   // the object itself or a command line inside metadata stays a full signal
        if (endpoint is not null)   // NormEndpoint already drops "-", LOCAL, loopback and link-local; the host's own addresses are not known to the engine
        {
            if (f.TryGetValue("data_LogonType", out var lt) && (lt is "3" or "8" or "10") || proj.Tag == "netlogin") traits |= Traits.NetLogon;   // 8 is network cleartext; a macOS or Linux login that names a remote address is a network login
        }
        var phoneItem = name is not null && fact.ModuleId.StartsWith("mobile.", StringComparison.Ordinal) && !corr && !noisy && !proj.NoCount && proj.Keys!.Any(k => k.Kind == JoinKind.Name && k.Fields.Contains("package")) ? name : null;   // ponytail: counterparts join no generic chain until a signal names one (none does yet); a NoCount body view of a message must not count it twice
        var ev = new ActEvent
        {
            PhoneItem = phoneItem, ListOnly = listOnly, Fact = index, Ticks = ticks, Last = last, End = end, Proj = proj, Account = acct, Path = path, Drive = drive, OwnerPath = proj.Tag == "c2" && f.TryGetValue("owner_command", out var oc) && JoinKeys.CommandPathKey(oc) is { } ocp && ocp.Contains('/') ? (MacScan ? JoinKeys.MacAlias(ocp) : ocp) : null, Sha1 = sha1, Vol = vol, Endpoint = endpoint,
            Pid = pid, Sid = sid, Name = name, Group = group, Actor = actor, Parent = parent, Target = target, NameSize = nameSize, Fingerprint = fingerprint, User = user, Token = token, Noisy = noisy, HighPlus = highPlus, PathFromMft = fromMft, Traits = traits,
        };
        if ((proj.Sig & (Sig.Catalogue | Sig.Family)) != 0) ev = ev with { Family = FamilyOf(ev) };   // the family is kept even when a higher-precedence signal masks the catalogue one
        if (counts) ev = ev with { Signal = SignalFor(proj, fact, ev) };
        if (listOnly && ev.Signal is not null) _listOnly++;
        if (noisy) _noiseSkipped++;

        var hits = _hitBuf;
        hits.Clear();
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
                hits.Add((pb, st));
            }
        }
        if (hits.Count == 0 && ev.Signal is null && !ev.HasItem && ev.Parent is null) return;
        ev = ev with { Tie = StableTie(fact, ticks) };
        if (hits.Count > 0 && f.TryGetValue("occurrence_times_utc", out var ot) && !string.IsNullOrEmpty(ot))
            foreach (var h in hits) if (h.St == 0 && _burstPb[h.Pb]) { KeepOccurrences(index, ot); break; }
        _events.Add(ev);
        foreach (var (pb, st) in hits) _cand[pb][st].Add(_events.Count - 1);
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
        return TimeSpan.TryParse(t, CultureInfo.InvariantCulture, out var ts) ? (int)Math.Clamp(neg ? -ts.TotalMinutes : ts.TotalMinutes, -840, 840) : 0;   // real offsets stay within ±14 h
    }

    private static bool TryTicks(ReadOnlySpan<char> s, out long ticks)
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

    private string? ReadKey(IReadOnlyDictionary<string, string?> f, Key k)
    {
        if (k.Norm == Norm.CommandTarget)   // the tool may sit in one field and its flags in the next
        {
            string? joined = null;
            foreach (var field in k.Fields)
                if (f.TryGetValue(field, out var part) && !string.IsNullOrWhiteSpace(part)) joined = joined is null ? part : joined + " " + part;
            return joined is null ? null : JoinKeys.CommandTarget(joined);
        }
        if (k.Norm == Norm.CronCommand)   // Fields = entry field, "has a user field" flag
            return f.TryGetValue(k.Fields[0], out var ce) ? JoinKeys.CronCommand(ce, f.TryGetValue(k.Fields[1], out var uf) && uf == "True") : null;
        if (k.Norm == Norm.SudoTarget)   // Fields = target field, raw line
            return JoinKeys.SudoTarget(f.GetValueOrDefault(k.Fields[0]), f.GetValueOrDefault(k.Fields[1]));
        if (k.Norm == Norm.CronUser)   // Fields = entry field, "has a user field" flag
            return f.TryGetValue(k.Fields[0], out var cu) ? JoinKeys.CronUser(cu, f.TryGetValue(k.Fields[1], out var cf) && cf == "True") : null;
        if (k.Norm == Norm.BrowserProfile)   // Fields = browser, profile folder name, home folder: one key per browser profile of one account
            return f.TryGetValue(k.Fields[0], out var br) && f.TryGetValue(k.Fields[1], out var pr) && !string.IsNullOrWhiteSpace(br) && !string.IsNullOrWhiteSpace(pr)
                ? br.Trim().ToLowerInvariant() + "|" + pr.Trim().ToLowerInvariant() + (f.TryGetValue(k.Fields[2], out var hm) && !string.IsNullOrWhiteSpace(hm) ? "|" + hm.Trim().ToLowerInvariant() : "") : null;
        if (k.Norm == Norm.TorrentContent)   // Fields = save path, torrent name: the torrent's own file or folder, never its whole save folder
            return f.TryGetValue(k.Fields[0], out var sp) && f.TryGetValue(k.Fields[1], out var tn) && !string.IsNullOrWhiteSpace(sp) && !string.IsNullOrWhiteSpace(tn) && tn.Trim() is var tt && tt != ".." && tt != "." && tt.IndexOfAny(new[] { '/', '\\' }) < 0
                ? JoinKeys.PathKey(sp.TrimEnd('/', '\\') + "/" + tt) : null;
        if (k.Norm == Norm.Code)   // Fields = body, direction
            return PhoneKeys.Code(f.GetValueOrDefault(k.Fields[0]), f.GetValueOrDefault(k.Fields[1]));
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
                Norm.Sha256 => JoinKeys.Sha256(raw),   // shares the content-hash slot with SHA-1; the two lengths never collide
                Norm.Vol => Memo(_memoVol, raw, 0),
                Norm.Sid => Memo(_memoSid, raw, 1),
                Norm.Name => Memo(_memoName, raw, 2),
                Norm.Endpoint => Memo(_memoEndpoint, raw, 3),
                Norm.LoginEndpoint => NormEndpoint(raw, true),
                Norm.FileName => Memo(_memoFile, raw, 4),
                Norm.Counterpart => JoinKeys.Counterpart(raw),
                Norm.Url => PhoneKeys.Url(raw),
                Norm.Payee => PhoneKeys.PayeeNumber(raw),
                Norm.PayeeSelf => PhoneKeys.MobileNumber(raw),
                Norm.PayId => PhoneKeys.PaymentId(raw),
                Norm.Sender => PhoneKeys.SenderId(raw),
                Norm.AttachHash => PhoneKeys.Sha256(raw),
                Norm.ToolName => Memo(_memoTool, raw, 5),
                Norm.Fingerprint => JoinKeys.Fingerprint(raw),
                Norm.FileUrl => JoinKeys.FileUrlPath(raw),
                Norm.ShellPath => JoinKeys.ShellPath(raw),
                Norm.ParentDir => JoinKeys.ParentDir(raw),
                Norm.QuarantineTarget => JoinKeys.QuarantineTarget(raw),
                Norm.AppStem => JoinKeys.AppStem(raw),
                Norm.AppName => JoinKeys.AppName(raw),
                Norm.BundleApp => JoinKeys.BundleApp(raw),
                Norm.SearchTool => CorrelationTable.SearchTool(raw),
                Norm.BundleStem => JoinKeys.BundleStem(raw),
                Norm.RootAlways => "root",
                Norm.FileOwner => JoinKeys.PathKey(raw) is { } fo ? (fo.StartsWith("/root/", StringComparison.Ordinal) ? "root" : JoinKeys.ProfileOf(fo)) : null,   // the account whose home holds the file
                Norm.SystemScopeRoot => raw == "system" ? "root" : null,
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
        var t = raw.AsSpan().Trim();
        if (t.Length != 40) return null;
        var allZero = true;
        var lower = true;
        foreach (var c in t) { if (!Uri.IsHexDigit(c)) return null; if (c != '0') allZero = false; if (c is >= 'A' and <= 'F') lower = false; }
        if (allZero) return null;
        return lower && t.Length == raw.Length ? raw : t.ToString().ToLowerInvariant();   // a clean lower-case hash is its own key
    }

    /// <summary>The address without its port; null for unspecified, loopback and link-local addresses, which name nobody.</summary>
    private static string? NormEndpoint(string raw, bool keepLoopback = false)
    {
        var s = raw.AsSpan().Trim();
        if (s.StartsWith("[", StringComparison.Ordinal))
        {
            var close = s.IndexOf(']');
            s = close > 0 ? s[1..close] : s;
        }
        else
        {
            var colons = 0;
            foreach (var c in s) if (c == ':') colons++;
            if (colons == 1) s = s[..s.IndexOf(':')];
            else if (s.Contains('.') && s.LastIndexOf(':') > 0 && s.IndexOf("::", StringComparison.Ordinal) < 0) s = s[..s.LastIndexOf(':')];
        }
        var zone = s.IndexOf('%');
        if (zone > 0) s = s[..zone];
        Span<char> buf = s.Length <= 128 ? stackalloc char[s.Length] : new char[s.Length];
        s.ToLowerInvariant(buf);
        ReadOnlySpan<char> t = buf;
        if (t.StartsWith("::ffff:", StringComparison.Ordinal) && t.Contains('.')) t = t[7..];   // an IPv4-mapped address is the IPv4 address
        if (keepLoopback && t.StartsWith("127.", StringComparison.Ordinal)) return "loopback";   // a login from this host is a real source for guessing, not noise
        if (t.Length == 0 || t is "-" or "*" or "local" || t.StartsWith("127.", StringComparison.Ordinal) || t.StartsWith("fe8", StringComparison.Ordinal) || t.StartsWith("fe9", StringComparison.Ordinal)
            || t.StartsWith("fea", StringComparison.Ordinal) || t.StartsWith("feb", StringComparison.Ordinal)) return null;   // fe80::/10 is link-local
        var zeros = true;
        foreach (var c in t) if (c != '0' && c != ':' && c != '.') { zeros = false; break; }
        if (zeros) return null;   // unspecified (0.0.0.0, ::, 0:0:0:0:0:0:0:0)
        var loop = t.Length > 1 && t[^1] == '1' && t.Length <= 39;
        if (loop) foreach (var c in t[..^1]) if (c != '0' && c != ':') { loop = false; break; }
        if (loop && keepLoopback) return "loopback";
        return loop ? null : new string(t);   // ::1 in any spelling is loopback
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, (string Form, string Field)> AccountSpecs = new(StringComparer.Ordinal);   // "form:field" split once

    private const int MemoCap = 4096;
    private readonly Dictionary<string, string?> _memoVol = new(StringComparer.Ordinal), _memoSid = new(StringComparer.Ordinal), _memoName = new(StringComparer.Ordinal), _memoEndpoint = new(StringComparer.Ordinal),
        _memoFile = new(StringComparer.Ordinal), _memoTool = new(StringComparer.Ordinal), _memoAcctSid = new(StringComparer.Ordinal), _memoAcctName = new(StringComparer.Ordinal), _memoAcctClaimed = new(StringComparer.Ordinal);

    /// <summary>A normalised value for a raw string that repeats a lot (a SID, a user, a serial, an address, a program name): the second sight costs a lookup and shares the first string. Capped, so unique values never grow it.</summary>
    private string? Memo(Dictionary<string, string?> d, string raw, int kind)
    {
        if (d.TryGetValue(raw, out var v)) return v;
        v = kind switch
        {
            0 => JoinKeys.VolSerial(raw), 1 => JoinKeys.Sid(raw), 2 => JoinKeys.AccountName(raw), 3 => NormEndpoint(raw), 4 => JoinKeys.FileName(raw), 5 => JoinKeys.ToolName(raw),
            6 => JoinKeys.Sid(raw, "sid:"), 7 => JoinKeys.AccountName(raw, "name:"), _ => JoinKeys.AccountName(raw, "claimed:"),
        };
        if (d.Count < MemoCap) d[raw] = v;
        return v;
    }

    private string? AccountOf(IReadOnlyDictionary<string, string?> f, Projection proj)
    {
        if (proj.Account is null) return null;
        foreach (var a in proj.Account)
        {
            if (!AccountSpecs.TryGetValue(a, out var spec)) { var colon = a.IndexOf(':'); spec = (a[..colon], a[(colon + 1)..]); AccountSpecs.TryAdd(a, spec); }
            var form = spec.Form;
            if (!f.TryGetValue(spec.Field, out var raw) || string.IsNullOrWhiteSpace(raw)) continue;
            var v = form switch
            {
                "sid" => Memo(_memoAcctSid, raw, 6),
                "profile" => JoinKeys.ProfileOf(raw, "name:"),
                "cron" => JoinKeys.CronUser(raw, f.TryGetValue("has_embedded_user_field", out var hu) && hu == "True") is { } cuser ? "name:" + cuser : null,   // the run-as user of a system crontab line
                "vprofile" => JoinKeys.VolProfile(raw, "name:"),   // a volume-relative path (Users\raj\a.txt)
                _ => proj.Kind == ActKind.LogonFailed ? Memo(_memoAcctClaimed, raw, 8) : Memo(_memoAcctName, raw, 7),   // a failed-logon name is the remote party's claim and never folds into a real account
            };
            if (v is not null) return v;
        }
        return null;
    }

    [ThreadStatic] private static KeyValuePair<string, string?>[]? _tieBuf;

    private static long StableTie(Fact fact, long ticks)
    {
        unchecked
        {
            ulong h = 14695981039346656037UL;
            void Mix(string? s) { if (s is null) return; foreach (var c in s) { h ^= c; h *= 1099511628211UL; } h ^= 0xFF; h *= 1099511628211UL; }
            Mix(fact.ModuleId); Mix(fact.SubArtifact); h ^= (ulong)ticks; h *= 1099511628211UL;
            var buf = _tieBuf ??= new KeyValuePair<string, string?>[64];
            var n = 0;
            void Take(KeyValuePair<string, string?> kv)
            {
                if (kv.Key is "raw_xml" or "text_content" or "finding_refs") return;
                if (n == buf.Length) { Array.Resize(ref buf, n * 2); _tieBuf = buf; }
                var j = n++;
                while (j > 0 && string.CompareOrdinal(buf[j - 1].Key, kv.Key) > 0) { buf[j] = buf[j - 1]; j--; }   // insertion sort by ordinal key: same order as OrderBy, no allocation
                buf[j] = kv;
            }
            if (fact.Fields is Dictionary<string, string?> d) foreach (var kv in d) Take(kv);
            else foreach (var kv in fact.Fields) Take(kv);
            for (var i = 0; i < n; i++)
            {
                var kv = buf[i];
                Mix(kv.Key); Mix(kv.Value is { Length: > 512 } big ? big[..512] : kv.Value);
            }
            return (long)h;
        }
    }

    private void Count(ActKind kind, TimeKind tk, string? acct, long ticks, string sub)
    {
        if (kind != ActKind.LogonFailed)   // a remote party can spray failed logons at any hour: they feed bursts only, never the heatmap or quiet hours
        {
            var day = (int)(ticks / TimeSpan.TicksPerDay);
            var key = (acct ?? "", day);
            if (!_heat.TryGetValue(key, out var arr)) _heat[key] = arr = new int[96];
            arr[(int)(ticks % TimeSpan.TicksPerDay / (TimeSpan.TicksPerMinute * 15))]++;
            _actsCounted++;
            _actSources[sub] = _actSources.GetValueOrDefault(sub) + 1;   // the same unit as dated_acts_counted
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
        Span<byte> h = stackalloc byte[32];
        var need = Encoding.UTF8.GetMaxByteCount(text.Length);
        var rented = need > 1024 ? System.Buffers.ArrayPool<byte>.Shared.Rent(need) : null;
        Span<byte> bytes = rented ?? stackalloc byte[1024];
        var n = Encoding.UTF8.GetBytes(text, bytes);
        SHA256.HashData(bytes[..n], h);
        if (rented is not null) System.Buffers.ArrayPool<byte>.Shared.Return(rented);
        var key = (BitConverter.ToInt64(h), BitConverter.ToInt64(h[8..]));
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
        var leaf = e.Path is not null ? JoinKeys.LeafOf(e.Path) : default;
        char[]? heap = leaf.Length > 256 ? new char[leaf.Length] : null;
        Span<char> buf = heap ?? stackalloc char[256];
        if (e.Path is not null) { if (leaf.Length == 0) return Family.None; leaf.ToLowerInvariant(buf); }
        else if (e.Name is null) return Family.None;
        ReadOnlySpan<char> bare = e.Path is not null ? buf[..leaf.Length] : e.Name;
        if (bare.EndsWith(".exe", StringComparison.Ordinal)) bare = bare[..^4];
        if (_catHashes.Contains(string.GetHashCode(bare, StringComparison.OrdinalIgnoreCase)) && _catalogue.TryGetValue(bare.ToString(), out var fam)) return fam;   // the hash only skips the string a miss would waste
        var best = Family.None;
        string? bestT = null;
        foreach (var (t, fm) in _prefixNames)   // "crypt" flags crypt_x, never cryptsvc; the longest then smallest name wins: order-free
            if (bare.Length > t.Length && bare.StartsWith(t, StringComparison.Ordinal) && !char.IsLetter(bare[t.Length])
                && (bestT is null || t.Length > bestT.Length || (t.Length == bestT.Length && string.CompareOrdinal(t, bestT) < 0))) { best = fm; bestT = t; }
        return best;
    }

    private readonly Dictionary<(string, Severity), string> _analyzerSignals = new();

    private string AnalyzerSignal(string sub, Severity sev)
    {
        if (!_analyzerSignals.TryGetValue((sub, sev), out var text)) _analyzerSignals[(sub, sev)] = text = $"{sub} ({sev})";
        return text;
    }

    private string? SignalFor(Projection p, Fact fact, ActEvent e)
    {
        var s = p.Sig;
        if (s == Sig.None) return null;
        var f = fact.Fields;
        if ((s & Sig.Analyzer) != 0 && fact.Severity is { } sev && sev >= Severity.Medium) return AnalyzerSignal(fact.SubArtifact, sev);
        if ((s & Sig.Always) != 0 && p.AlwaysReason is { } why && (p.SignalWhen is null || p.SignalWhen(e))) return why;
        if ((s & Sig.Package) != 0 && e.Family != Family.None && e.Name is not null) return $"App in the {CorrelationTable.FamilyLabel(e.Family)} list: {e.Name}";
        if ((s & Sig.Catalogue) != 0 && e.Family is not (Family.None or Family.RemoteAccess))   // a remote-access program is a playbook anchor, never a signal on its own
            return $"Program from an anonymity, encryption or anti-forensic family: {BareName(e)}";
        if ((s & Sig.Command) != 0 && p.CommandFields is { } cf)
        {
            string? text = null;
            foreach (var c in cf)
                if (f.TryGetValue(c, out var v) && !string.IsNullOrEmpty(v)) text = text is null ? Window(v) + " " : text + Window(v) + " ";   // every part is followed by a space
            if (text is not null)
            {
                _cmdScanned++;
                if (CommandReason(text) is { } cr) return cr;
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
    public static IReadOnlyList<Fact> Apply(IReadOnlyList<Fact> facts, string sidecarBaseDirectory, FootprintLog footprint, bool playbooksOff = false, IReadOnlyList<ModuleRun>? modulesRun = null, RunIdentity? self = null)
    {
        if (facts.Count == 0) return facts;   // nothing was collected, so there is nothing to correlate or cover
        facts = StripRefs(facts);
        var load = EncryptorProcessScan.LoadMergedDictionary(sidecarBaseDirectory);
        if (load.ExceededCap)
            footprint.Record(FootprintKind.Other, CorrelationTable.ModuleId,
                $"Correlation: the encryption-tool name list '{Path.GetFileName(load.FilePath)}' was not loaded. It exceeded the 1 MB sidecar limit; built-in names only.");
        else if (load.FilePath is not null)
            EncryptionSidecar.DiscloseFile(CorrelationTable.ModuleId, footprint,
                load.Truncated ? "encryptor-process dictionary (partial/truncated at cap)" : "encryptor-process dictionary", load.FilePath, load.AddedFromFile);
        else
            footprint.Record(FootprintKind.Other, CorrelationTable.ModuleId, "Correlation: no encryption-tool name list was supplied; built-in names only.");
        var remote = LoadRemoteNames(sidecarBaseDirectory, footprint);
        var pack = playbooksOff ? PackLoad.None : CorrelationPack.Load(sidecarBaseDirectory, footprint);
        var watchlist = playbooksOff ? CryptoWatchlist.None : CryptoWatchlist.Load(sidecarBaseDirectory, footprint.Snapshot().Any(x => x.Detail.Contains("crypto address watchlist", StringComparison.Ordinal)) ? new FootprintLog() : footprint, null, CorrelationTable.ModuleId);   // the keyword analyzer already disclosed it; one line only
        var engine = new CorrelationEngine(load.Names, playbooksOff ? Array.Empty<Playbook>() : pack.Playbooks.Length > 0 ? CorrelationTable.Playbooks.Concat(pack.Playbooks).ToArray() : null, remote) { PackSources = pack.Sources, Watchlist = watchlist, PostureOn = !playbooksOff, SidecarDir = sidecarBaseDirectory, ScanEvidence = modulesRun is null ? null : VerdictEvidence.From(modulesRun, footprint), MacScan = facts.Any(x => x.ModuleId.StartsWith("macos.", StringComparison.Ordinal)), Self = SelfIdentity.From(self) };
        for (var i = 0; i < facts.Count; i++) engine.Observe(facts[i], i);
        var r = engine.Finish(facts);
        if (self is not null) footprint.Record(FootprintKind.Other, CorrelationTable.ModuleId, $"Correlation: {facts.Count(engine.Self.IsSelf):N0} artifacts from the scan's own run (process {self.Pid}, its program file and output folder) were excluded from correlation and the Triage Assessment.");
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
        output.AddRange(r.OffHost);
        if (r.Verdict is not null) output.Add(r.Verdict);
        output.Add(r.Coverage);
        foreach (var line in r.Footprint) footprint.Record(FootprintKind.Other, CorrelationTable.ModuleId, line);
        return output;
    }

    /// <summary>Extra remote-access program names from encryption/remote-access-programs.txt (same 1MB cap and disclosure as the encryptor list); built-in names only when absent.</summary>
    private static List<string>? LoadRemoteNames(string sidecarBaseDirectory, FootprintLog footprint)
    {
        var file = Path.Combine(sidecarBaseDirectory, "encryption", "remote-access-programs.txt");
        if (!File.Exists(file)) { footprint.Record(FootprintKind.Other, CorrelationTable.ModuleId, "Correlation: no remote-access program dictionary was supplied; built-in names only."); return null; }
        if (EncryptionSidecar.ReadNameList(file) is not { } read) { footprint.Record(FootprintKind.Other, CorrelationTable.ModuleId, $"Correlation: remote-access program dictionary '{Path.GetFileName(file)}' exceeded the 1 MB sidecar limit and was not loaded; built-in names only."); return null; }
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
        public List<Fact> OffHost { get; } = new();
        public Fact Coverage { get; set; } = null!;
        public Fact? Verdict { get; set; }
        public Dictionary<int, string> Refs { get; } = new();
        public List<string> Footprint { get; } = new();
    }

    public Result Finish(IReadOnlyList<Fact> facts)
    {
        var res = new Result();
        ResolvePids();
        ProjectCorroborating(facts);
        CanonAccounts();
        MarkJustCreated();
        MarkPhone();
        ClampEnds();
        BuildRanks();
        var quiet = QuietHours(out var quietNote);
        var pbs = _playbooks;
        var all = new List<Finding>();
        var cited = new HashSet<int>();
        var capNotes = new List<string>();
        var ruleStatus = new List<(string Id, string Name, string Status, int Found, string? Checked)>();

        // L1: playbooks
        for (var p = 0; p < pbs.Length; p++)
        {
            var found = RunPlaybook(p, pbs[p]);
            found.Sort(CompareFindings);
            Dedup(found);
            var totalFound = found.Count;
            if (found.Count > CorrelationTable.FindingCapPerRule)
            {
                capNotes.Add($"{pbs[p].Id}: {found.Count} found, the first {CorrelationTable.FindingCapPerRule} by act time kept");
                KeepCap(found);
            }
            ruleStatus.Add((pbs[p].Id, pbs[p].Name, PlaybookStatus(pbs[p], totalFound) + (pbs[p].Note is { } pn ? "; " + pn : "") + CapText(totalFound) + (PackSources?.GetValueOrDefault(pbs[p].Id) is { } src ? "; rule source " + src : ""), totalFound, CheckedText(p, pbs[p], totalFound)));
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
            capNotes.Add($"COR-CHAIN-01: {chains.Count} found, the first {CorrelationTable.FindingCapPerRule} kept");
            KeepCap(chains);
        }
        foreach (var f in chains) { foreach (var s in f.Steps) cited.Add(s.E.Fact); foreach (var x in f.ExtraCited) cited.Add(x); }
        var multi = BuildSignalGroups(cited, facts);
        multi.Sort(CompareFindings);
        Dedup(multi);
        var multiTotal = multi.Count;
        if (multi.Count > CorrelationTable.FindingCapPerRule)
        {
            capNotes.Add($"COR-SIGNALS-01: {multi.Count} found, the first {CorrelationTable.FindingCapPerRule} kept");
            KeepCap(multi);
        }
        foreach (var f in multi) foreach (var s in f.Steps) cited.Add(s.E.Fact);
        ruleStatus.Add(("COR-CHAIN-01", "Linked Activity", "evaluated, " + chainsTotal + " found" + CapText(chainsTotal), chainsTotal, null));
        ruleStatus.Add(("COR-SIGNALS-01", "Several Signals on One Item", "evaluated, " + multiTotal + " found" + CapText(multiTotal), multiTotal, null));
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

        // COR-POSTURE-01 and the off-host list read the facts directly, not the act events
        var posture = CorrelationPosture.Evaluate(facts, Watchlist, _moduleRows, PostureOn);
        if (PostureOn) ruleStatus.Add((CorrelationPosture.RuleId, CorrelationPosture.RuleName, posture.Status, posture.Finding is null ? 0 : 1, null));
        if (posture.Finding is not null)
        {
            res.Findings.Add(posture.Finding);
            foreach (var i in posture.Cited)
                res.Refs[i] = string.Join(",", (res.Refs.TryGetValue(i, out var old) ? old.Split(',') : Array.Empty<string>()).Append(CorrelationPosture.FindingId).Distinct().OrderBy(x => x, StringComparer.Ordinal));
        }
        res.OffHost.AddRange(posture.OffHost);
        res.Footprint.Add($"Correlation off-host evidence: {posture.OffHost.Count:N0} virtual machine, container or cloud-only items whose files this host does not hold are listed as unscored Off-host Evidence rows. They do not affect finding severity.");

        // the triage verdict reads facts, findings and posture signals, so it runs after all of them; it never feeds a finding
        var verdict = CorrelationVerdict.Evaluate(facts, res.Findings, res.Refs, posture, _moduleRows, SidecarDir, PostureOn, PhoneOnlyScan(), ScanEvidence, Self);
        if (verdict is not null)
        {
            res.Verdict = verdict.Fact;
            ruleStatus.Add((CorrelationVerdict.RuleId, CorrelationVerdict.RuleName, verdict.Status, 1, null));
            foreach (var (i, ids) in verdict.Cited)
                res.Refs[i] = string.Join(",", (res.Refs.TryGetValue(i, out var old) ? old.Split(',') : Array.Empty<string>()).Concat(ids).Distinct().OrderBy(x => x, StringComparer.Ordinal));
            res.Footprint.Add(verdict.FootprintLine);
        }
        else ruleStatus.Add((CorrelationVerdict.RuleId, CorrelationVerdict.RuleName, "not evaluated: phone-only scan", 0, null));

        // L4 + L5
        var unlinked = ListUnlinked(cited, out var unlinkedTotal);
        var bursts = FindBursts();
        var cutNote = ListingNote(unlinkedTotal, bursts.Count);
        if (unlinkedTotal > 0 || bursts.Count > 0) res.Findings.Add(UnlinkedFact(unlinked, unlinkedTotal, bursts, facts, cutNote));

        res.Activity.AddRange(ActivityFacts());
        res.Coverage = CoverageFact(ruleStatus, all.Count, unlinkedTotal, bursts.Count, quietNote, cutNote);
        res.Footprint.Add($"Correlation: {_observed:N0} artifacts read; {_actsCounted:N0} dated acts counted into {res.Activity.Count:N0} Activity Day rows; " +
            $"{res.Findings.Count:N0} Correlated Finding rows written ({all.Count:N0} linked findings, {unlinkedTotal:N0} unlinked signals, {bursts.Count:N0} bursts). " +
            "Each link is a value that both artifacts record; time only orders artifacts that are already linked. Findings are leads, not conclusions.");
        res.Footprint.Add($"Correlation system-activity handling: {_excluded:N0} stale, vendor-payload or carve-merged artifacts were left out; {_noiseSkipped:N0} artifacts classed as system activity never start a finding, raise a signal or count as activity, and join a finding only through a shared record or identifier.");
        res.Footprint.Add($"Correlation coverage: {CorrelationTable.Projections.Keys.Select(k => k.Sub).Distinct().Count()} artifact types used as acts, " +
            $"{CorrelationTable.NotAnAct.Count} listed as not an act" + (CorrelationTable.Deferred.Count > 0 ? $", {CorrelationTable.Deferred.Count} {CorrelationTable.DeferredW2} (counted in Correlation Coverage but not yet used as acts)." : "; none are waiting."));
        var corrNamed = 0;
        for (var i = 0; i < _events.Count; i++) if (_events[i].Proj.Corroborating && res.Refs.ContainsKey(_events[i].Fact)) corrNamed++;
        res.Footprint.Add($"Correlation: {_deferred.Count:N0} file-system artifacts used as supporting evidence only; {corrNamed:N0} matched a correlated item. They never start a finding, raise a signal or count as activity. " +
            $"{_corrProjected:N0} shared a file or parent-program name with another artifact. {_corrResolved:N0} journal rows took their current path from a matching MFT entry (the location at the time of the act is not confirmed); {_corrUnresolved:N0} stayed without a path ({_corrNoSeq:N0} for a missing sequence number); {_corrConflicts:N0} MFT entry numbers named two different files and resolved nothing. {chains.Sum(c => c.ExtraCited.Count):N0} attached artifacts are not listed (at most {CorrCap} per chain).");
        res.Footprint.Add($"Correlation download targets: {_targets:N0} {(_targets == 1 ? "command" : "commands")} named a literal download destination (PowerShell -OutFile/-OutputPath/DownloadFile, certutil -urlcache, bitsadmin /transfer, curl -o/--output). Text inside comments or quoted strings is included. Paths built from variables or environment strings, and other download forms, are not followed.");
        res.Footprint.Add($"Correlation repeated sign-ins: a sign-in entry that lists several times is checked at each listed time. {_occCapped:N0} entries listed more than {OccCap:N0} times; only the first {OccCap:N0} were checked.");
        res.Footprint.Add($"Correlation: {_listOnly:N0} personal-data matches on program metadata were listed and not linked.");
        if (_unknown.Count > 0)
            res.Footprint.Add("Correlation: artifact types with no correlation entry (not used as acts, not listed as non-acts, not waiting): " + string.Join("; ", _unknown) + ".");
        foreach (var c in capNotes) res.Footprint.Add("Correlation limit reached: " + c + ".");
        res.Footprint.Add($"Correlation listing limits: a linked chain lists at most {StepCap} steps ({_chainTrunc:N0} had more); a several-signals finding lists at most {StepCap} signals ({_signalTrunc:N0} had more); " +
            $"the unlinked finding lists at most {UnlinkedCap} signals and {BurstCap} bursts ({cutNote.Length switch { 0 => "none cut", _ => cutNote }}). Other counts are complete. Volume serials: {_volTruncated:N0} serials beyond the first {JoinKeys.MaxVolParts} per value were not linked.");
        res.Footprint.Add($"Correlation shared-item limit: {_hubSignalItems:N0} items with a signal were linked to more than {CorrelationTable.HubDegree} items, or sit in a standard system folder, and were kept as links.");
        res.Footprint.Add($"Correlation command scan: {_cmdScanned:N0} commands checked against the behaviour rules; {_cmdHeadTail:N0} longer than {2 * CommandWindow:N0} characters had only the start and end checked; {_cmdTimeouts:N0} rule matches timed out and were counted as matches.");
        res.Footprint.Add("Correlation reference time: " + (_maxTicks > 0 ? Iso(_maxTicks) : "none") + " (the latest dated artifact, not the scan clock); " + quietNote);
        return res;
    }

    private List<StepRec> ListUnlinked(HashSet<int> cited, out int unlinkedTotal)
    {
        var order = new List<long>();   // (High+ first, then event order) packed with the rank; only the listed few become records
        for (var i = 0; i < _events.Count; i++)
        {
            var e = _events[i];
            if (!e.Noisy && e.Signal is not null && !cited.Contains(e.Fact)) order.Add(((e.HighPlus ? 0L : 1L) << 32) | (uint)_rank[i]);
        }
        order.Sort();
        unlinkedTotal = order.Count;
        var unlinked = new List<StepRec>(Math.Min(unlinkedTotal, UnlinkedCap));
        for (var i = 0; i < order.Count && i < UnlinkedCap; i++)
        {
            var e = _events[_byRank[Low(order[i])]];
            unlinked.Add(new StepRec { E = e, Name = e.Signal!, Last = e.Last });
        }
        return unlinked;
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
        if (unlinked > UnlinkedCap) parts.Add($"first {UnlinkedCap} of {unlinked} signals");
        if (bursts > BurstCap) parts.Add($"first {BurstCap} of {bursts} bursts");
        return parts.Count == 0 ? "" : string.Join(" and ", parts) + " listed";
    }

    private static string CapText(int total) => total > CorrelationTable.FindingCapPerRule ? $" (the first {CorrelationTable.FindingCapPerRule} kept)" : "";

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
        var seen = new Dictionary<string, string?>(StringComparer.Ordinal);   // each distinct account string is resolved once
        for (var i = 0; i < _events.Count; i++)
            if (_events[i].Account is { } a && a.StartsWith("sid:", StringComparison.Ordinal))
            {
                if (!seen.TryGetValue(a, out var canon)) seen[a] = canon = map.GetValueOrDefault(a[4..]);
                if (canon is not null) _events[i] = _events[i] with { Account = canon };
            }
    }

    /// <summary>An account-enabled record within ten minutes after the same SID's creation is the creation itself (Windows logs 4720 and then 4722 for every new account); order-free, so a shuffled log marks the same rows.</summary>
    private void MarkJustCreated()
    {
        var created = new Dictionary<string, List<long>>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < _events.Count; i++)
            if (_events[i] is { Kind: ActKind.AccountCreated, Sid: not null, Ticks: > 0 } c) { if (!created.TryGetValue(c.Sid, out var l)) created[c.Sid] = l = new(); l.Add(c.Ticks); }
        if (created.Count == 0) return;
        for (var i = 0; i < _events.Count; i++)
        {
            var e = _events[i];
            if (e.Kind == ActKind.AccountChanged && e.Proj.Tag == "enabled" && e.Sid is not null && e.Ticks > 0 && created.TryGetValue(e.Sid, out var l))
                foreach (var t in l)   // a loop, not Exists(lambda): the lambda allocated a closure per event (47 MB at 1M facts)
                    if (t <= e.Ticks && e.Ticks - t <= 10 * TimeSpan.TicksPerMinute) { _events[i] = e with { Traits = e.Traits | Traits.JustCreated }; break; }
        }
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
        var evCount = _events.Count;
        var srcCount = 0;
        for (var i = 0; i < evCount; i++)
        {
            var e = _events[i];
            if (e.Path is not null) srcCount++;
            if (e.Parent is { } par && par.AsSpan().IndexOfAny('/', '\\') >= 0) srcCount++;
        }
        // ponytail: hand-built hash chain over leaf spans; .NET 9's HashSet.GetAlternateLookup<ReadOnlySpan<char>> replaces it
        var srcs = new string[srcCount]; var ns = 0;   // every event path or parent image whose file name a file-system row may share: a hash chain, verified on a hit
        for (var i = 0; i < evCount; i++)
        {
            var e = _events[i];
            if (e.Path is { } p) srcs[ns++] = p;
            if (e.Parent is { } par && par.AsSpan().IndexOfAny('/', '\\') >= 0) srcs[ns++] = par;   // a parent image path, never a pid reference
        }
        var mask = (int)System.Numerics.BitOperations.RoundUpToPowerOf2((uint)Math.Max(16, srcs.Length)) - 1;
        var head = new int[mask + 1];
        var next = new int[srcs.Length];
        var hashes = new int[srcs.Length];
        for (var i = 0; i < srcs.Length; i++)
        {
            var h = string.GetHashCode(LeafSpan(srcs[i]), StringComparison.OrdinalIgnoreCase);
            hashes[i] = h;
            next[i] = head[h & mask];
            head[h & mask] = i + 1;
        }
        bool Hit(string? v)
        {
            if (string.IsNullOrEmpty(v)) return false;
            var leaf = LeafSpan(v);
            var h = string.GetHashCode(leaf, StringComparison.OrdinalIgnoreCase);
            for (var i = head[h & mask]; i != 0; i = next[i - 1])
                if (hashes[i - 1] == h && LeafSpan(srcs[i - 1]).Equals(leaf, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }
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
            if (!claims.TryGetValue(rec, out var cl)) claims[rec] = cl = new(2);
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
                    var matched = 0;
                    string? firstName = null, firstLower = null, firstPath = null;
                    bool nameDiff = false, pathDiff = false, anyNoSeq = false;
                    foreach (var c in cl)
                    {
                        if (c.Seq < 0) anyNoSeq = true;
                        if (!(c.Seq >= 0 && (c.Seq == useq || (c.Del && c.Seq - 1 == useq)))) continue;
                        if (matched++ == 0) { firstName = c.Name; firstLower = c.Name.ToLowerInvariant(); }
                        else if (!nameDiff && !string.Equals(c.Name.ToLowerInvariant(), firstLower, StringComparison.Ordinal)) nameDiff = true;
                        if (c.Path is not null)
                        {
                            if (firstPath is null) firstPath = c.Path;
                            else if (!pathDiff && !string.Equals(c.Path, firstPath, StringComparison.Ordinal)) pathDiff = true;
                        }
                    }
                    noSeq |= matched == 0 && anyNoSeq;
                    if (nameDiff || pathDiff) bad.Add(rec);
                    else if (firstPath is not null && string.Equals(firstName, f.GetValueOrDefault("file_name"), StringComparison.OrdinalIgnoreCase)) via = firstPath;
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

    // ---- event order and per-step key indexes ------------------------------------------------------------

    private int[] _rank = Array.Empty<int>();   // event index -> position in CompareEvents order (ties broken by event index)
    private int[] _byRank = Array.Empty<int>();   // position -> event index

    private sealed class TieOrder : IComparer<int>   // inside one (group, time) run: tie hash, then fact, then event index
    {
        private readonly EventList _ev;
        public TieOrder(EventList ev) => _ev = ev;
        public int Compare(int x, int y)
        {
            var a = _ev[x]; var b = _ev[y];
            var c = a.Tie.CompareTo(b.Tie);
            if (c != 0) return c;
            c = a.Fact.CompareTo(b.Fact);
            return c != 0 ? c : x.CompareTo(y);
        }
    }

    private void BuildRanks()
    {
        var n = _events.Count;
        var time = System.Buffers.ArrayPool<long>.Shared.Rent(Math.Max(1, n));   // group in bit 62 (orderable first), then ticks (always under 2^62)
        var items = new int[n];
        for (var i = 0; i < n; i++)
        {
            var e = _events[i];
            time[i] = ((e.Orderable ? 0L : 1L) << 62) | e.Ticks;
            items[i] = i;
        }
        Array.Sort(time, items, 0, n);
        var tie = new TieOrder(_events);
        for (var start = 0; start < n;)
        {
            var end = start + 1;
            while (end < n && time[end] == time[start]) end++;
            if (end - start > 16) Array.Sort(items, start, end - start, tie);
            else for (var a = start + 1; a < end; a++)   // short runs by insertion: no comparer wrapper per run
            {
                var v = items[a];
                var b = a - 1;
                while (b >= start && tie.Compare(items[b], v) > 0) { items[b + 1] = items[b]; b--; }
                items[b + 1] = v;
            }
            start = end;
        }
        System.Buffers.ArrayPool<long>.Shared.Return(time);
        _byRank = items;
        _rank = new int[n];
        for (var r = 0; r < n; r++) _rank[items[r]] = r;
    }

    /// <summary>One step's candidates as sorted (key hash, rank) pairs: no key list per value, and equal keys come out in event order.</summary>
    private sealed class StepIndex { public long[] Entries = Array.Empty<long>(); public int Count; }

    private static int HashOf(ReadOnlySpan<char> key) => string.GetHashCode(key, StringComparison.OrdinalIgnoreCase);

    /// <summary>The rank in the low 31 bits of a packed entry; the mask keeps the JIT from treating the cast as an index it can skip checking.</summary>
    private static int Low(long packed) => (int)(packed & 0x7FFFFFFF);

    private static long Pack(int hash, int rank) => ((long)hash << 32) | (uint)rank;

    /// <summary>The first <see cref="JoinKeys.MaxVolParts"/> serials of a volume key, each as a span.</summary>
    private static bool NextSerial(ref ReadOnlySpan<char> rest, ref int parts, out ReadOnlySpan<char> seg)
    {
        seg = default;
        if (parts < 0) return false;
        var cut = rest.IndexOf(';');
        seg = cut < 0 ? rest : rest[..cut];
        parts++;
        if (cut < 0 || parts == JoinKeys.MaxVolParts) parts = -1; else rest = rest[(cut + 1)..];
        return true;
    }

    private static bool HasPart(string? vol, ReadOnlySpan<char> part)
    {
        if (vol is null) return false;
        var rest = vol.AsSpan();
        var n = 0;
        while (NextSerial(ref rest, ref n, out var seg)) if (seg.Equals(part, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private static string? StepKey(Step st, in ActEvent e) => st.On is { } on ? e.Key(on) : e.Account;

    private StepIndex BuildIndex(int p, int s)
    {
        var st = _playbooks[p].Steps[s];
        var list = _cand[p][s];
        var buf = System.Buffers.ArrayPool<long>.Shared.Rent(Math.Max(16, list.Count * (st.PathRel == PathRel.InsidePrev ? 4 : 1)));   // a child is indexed under each folder, so size for ~4 entries to avoid regrowth; handed back when the playbook is done
        var n = 0;
        void Add(int hash, int rank)
        {
            if (n == buf.Length)
            {
                var bigger = System.Buffers.ArrayPool<long>.Shared.Rent(n * 2);
                Array.Copy(buf, bigger, n);
                System.Buffers.ArrayPool<long>.Shared.Return(buf);
                buf = bigger;
            }
            buf[n++] = Pack(hash, rank);
        }
        foreach (var ei in list)
        {
            var e = _events[ei];
            if (StepKey(st, e) is not { } key) continue;
            if (st.On == JoinKind.Vol)   // a multi-serial volume is indexed under each serial
            {
                var rest = key.AsSpan();
                var parts = 0;
                while (NextSerial(ref rest, ref parts, out var seg)) Add(HashOf(seg), _rank[ei]);
            }
            else if (st.PathRel == PathRel.InsidePrev) { var rk = _rank[ei]; var slashes = 0; for (var c = 0; c < key.Length; c++) { if (key[c] != '/') continue; if (slashes >= 2 && c >= 4) Add(HashOf(key.AsSpan(0, c)), rk); slashes++; } if (slashes >= 2 && key.Length >= 4) Add(HashOf(key), rk); }   // a child is indexed under each folder above it (inlined, no per-event delegate)
            else Add(HashOf(key), _rank[ei]);   // a folder step is indexed under its own path
        }
        Array.Sort(buf, 0, n);
        return new StepIndex { Entries = buf, Count = n };
    }

    private static void HashRange(StepIndex idx, int hash, out int lo, out int hi)
    {
        var low = Pack(hash, 0);
        int a = 0, b = idx.Count;
        while (a < b) { var m = (a + b) >> 1; if (idx.Entries[m] < low) a = m + 1; else b = m; }
        lo = a;
        while (a < idx.Count && (int)(idx.Entries[a] >> 32) == hash) a++;
        hi = a;
    }

    /// <summary>The candidates carrying <paramref name="key"/>, as ranks in event order; <paramref name="verified"/> says whether every entry already equals the key (a multi-serial union) or still needs the check.</summary>
    private bool GetRange(StepIndex idx, Step st, string key, out long[] arr, out int lo, out int hi, out bool verified)
    {
        arr = idx.Entries; verified = false;
        if (st.PathRel == PathRel.InsidePrev) { HashRange(idx, HashOf(key), out lo, out hi); verified = true; return hi > lo; }   // children are indexed under each folder; Admissible checks the relation
        if (st.PathRel == PathRel.FolderOfPrev)   // the candidate is the previous path or a folder above it: look up each, keep event order
        {
            var ranks = new List<int>();
            var slashes = 0;
            for (var c = 0; c <= key.Length; c++)   // each folder above the key, then the key itself (inlined, no delegate)
            {
                if (c < key.Length) { if (key[c] != '/') continue; if (slashes++ < 2 || c < 4) continue; }
                else if (slashes < 2 || key.Length < 4) break;
                HashRange(idx, HashOf(key.AsSpan(0, c)), out var l, out var hh);
                for (var k = l; k < hh; k++) ranks.Add(Low(idx.Entries[k]));
            }
            ranks.Sort();
            var union = new long[ranks.Count];
            var u = 0;
            for (var i = 0; i < ranks.Count; i++) if (i == 0 || ranks[i] != ranks[i - 1]) union[u++] = ranks[i];
            arr = union; lo = 0; hi = u; verified = true;
            return hi > 0;
        }
        if (st.On == JoinKind.Vol && key.Contains(';'))
        {
            var ranks = new List<int>();
            var rest = key.AsSpan();
            var parts = 0;
            while (NextSerial(ref rest, ref parts, out var seg))
            {
                HashRange(idx, HashOf(seg), out var l, out var h);
                for (var k = l; k < h; k++)
                {
                    var rank = Low(idx.Entries[k]);
                    if (HasPart(_events[_byRank[rank]].Vol, seg)) ranks.Add(rank);
                }
            }
            ranks.Sort();
            var union = new long[ranks.Count];
            var u = 0;
            for (var i = 0; i < ranks.Count; i++) if (i == 0 || ranks[i] != ranks[i - 1]) union[u++] = ranks[i];
            arr = union; lo = 0; hi = u; verified = true;
            return hi > 0;
        }
        HashRange(idx, HashOf(key), out lo, out hi);
        return hi > lo;
    }

    private static bool KeyMatches(Step st, in ActEvent e, string key)
    {
        var ek = StepKey(st, e);
        if (ek is null) return false;
        return st.On == JoinKind.Vol ? HasPart(ek, key) : string.Equals(ek, key, st.On == JoinKind.Url ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase);
    }

    // ---- L1: playbooks ---------------------------------------------------------------------------------

    private static StepRec Clone(StepRec r) => new() { E = r.E, Name = r.Name, Link = r.Link, JoinKey = r.JoinKey, JoinValue = r.JoinValue, Count = r.Count, Last = r.Last, Required = r.Required, Note = r.Note };

    private List<Finding> RunPlaybook(int p, Playbook pb)
    {
        var steps = pb.Steps;
        var index = new StepIndex?[steps.Length];   // built when a search first reaches the step
        var joinNames = new string[steps.Length];
        for (var s = 0; s < steps.Length; s++) joinNames[s] = steps[s].PathRel != PathRel.None ? "Folder" : steps[s].On?.ToString() ?? (steps[s].Contain ? "Account inside session" : "Account");
        var links = new LinkType[steps.Length];
        for (var s = 0; s < steps.Length; s++) links[s] = CorrelationTable.LinkOfStep(steps[s]);

        var found = new List<Finding>();
        var scratch = new StepRec[steps.Length];   // one reusable record per step while searching; a finding takes copies
        for (var s = 0; s < scratch.Length; s++) scratch[s] = new StepRec();
        var chosen = new StepRec?[steps.Length];

        void Try(ActEvent anchor)
        {
            if (pb.AnchorFinal is { } guard && !guard(anchor)) return;
            Array.Clear(chosen);
            var a0 = scratch[0];
            a0.E = anchor; a0.Name = steps[0].Name; a0.Link = null; a0.JoinKey = null; a0.JoinValue = null; a0.Count = 1; a0.Last = anchor.Last; a0.Required = true; a0.Note = null;
            chosen[0] = a0;
            var prev = anchor;
            var acctSrc = anchor;   // account joins read the last chosen step that is not a file-system row
            var order = anchor;   // the last orderable chosen step: Bound and Undated records join off prev but never move this
            var ok = true;
            for (var s = 1; s < steps.Length && ok; s++)
            {
                var st = steps[s];
                if (st.BurstRef >= 0) { chosen[s] = Burst(st, chosen[st.BurstRef], index[s] ??= BuildIndex(p, s), chosen); if (chosen[s] is null && !st.Optional) ok = false; continue; }
                var hasSrc = st.From < 0 || chosen[st.From] is not null;   // From names the step this one joins; a skipped one leaves nothing to join
                var src = st.From >= 0 && chosen[st.From] is { } sr ? sr.E : prev;
                var key = !hasSrc ? null : st.On is { } on ? (st.FromTarget ? src.Target : src.Key(on)) : acctSrc.Account;
                StepRec? pick = null;
                if (key is not null && GetRange(index[s] ??= BuildIndex(p, s), st, key, out var arr, out var lo, out var hi, out var verified))
                {
                    if (st.NoPrior)   // the same key already used before the anchor's time means the anchor did not create the access
                        for (var k = lo; k < hi; k++)
                        {
                            var e0 = _events[_byRank[Low(arr[k])]];
                            if (e0.Orderable && e0.Ticks < src.Ticks && (src.User is null || string.Equals(e0.Name, src.User, StringComparison.OrdinalIgnoreCase)) && (verified || KeyMatches(st, e0, key))) { hi = lo; break; }   // only an earlier sign-in to the file owner's account counts
                        }
                    for (var k = lo; k < hi; k++)
                    {
                        if (k > lo && arr[k] == arr[k - 1]) continue;   // the same event twice in one hash range: already judged
                        var e = _events[_byRank[Low(arr[k])]];
                        if (!verified && !KeyMatches(st, e, key)) continue;
                        if (Picked(chosen, e.Fact) || (st.Distinct && string.Equals(e.Path, src.Path, StringComparison.OrdinalIgnoreCase)) || !Admissible(pb, st, anchor, src, acctSrc, order, e)) continue;   // a step never re-picks a fact already chosen
                        pick = scratch[s];
                        pick.E = e; pick.Name = st.Name; pick.Link = links[s]; pick.JoinKey = joinNames[s]; pick.JoinValue = st.PathRel == PathRel.FolderOfPrev ? e.Path : key; pick.Count = 1; pick.Last = e.Last; pick.Required = !st.Optional;
                        pick.Note = st.Contain && (acctSrc.Traits & Traits.EndClamped) != 0 ? "session end set to the latest dated artifact on this machine" : null;
                        break;
                    }
                }
                if (pick is null) { if (!st.Optional) ok = false; continue; }
                chosen[s] = pick;
                prev = pick.E;
                if (!pick.E.Proj.Corroborating) acctSrc = pick.E;
                if (pick.E.Orderable && !st.Windowed && !st.Unordered && !st.Optional) order = pick.E;   // an optional step never moves the order reference; a windowed step makes no order claim, so it never moves the reference
            }
            if (!ok) return;
            var f = new Finding { RuleId = pb.Id, Name = pb.Name, Kind = "playbook", Group = pb.Group, Others = pb.OtherExplanations, Source = PackSources?.GetValueOrDefault(pb.Id) };
            foreach (var c in chosen) if (c is not null) f.Steps.Add(Clone(c));
            if (f.Steps.Count < pb.MinSteps) return;   // a lone anchor stays a single signal
            if (pb.RequireSignal && !f.Steps.Any(x => x.E.Signal is not null)) return;   // an everyday pattern is a lead only when an item carries a red flag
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
            var linked = f.Steps.Where(x => x.Link is not null && x.Required).ToList();
            var side = linked.Any(x => x.Link == LinkType.SideBySide);
            f.Severity = !side && (f.Steps.Any(x => x.E.HighPlus) || (linked.Count > 0 && linked.All(x => x.Link == LinkType.Identity))) ? Severity.High : Severity.Medium;
            if (pb.Rate is { } rate && !f.Steps.Any(x => x.E.HighPlus)) f.Severity = rate(chosen.Select(c => c is null ? (ActEvent?)null : c.E).ToArray());   // a High+ constituent keeps the finding High (§3.6)
            if (CorrelationTable.ContactJudged.Contains(pb.Id) && f.Steps.Any(x => (x.E.Traits & Traits.NoContacts) != 0)) f.Completeness += "; Contacts was not collected, so whether the number is saved could not be checked";
            f.First = f.Steps.Where(x => x.E.Orderable).Select(x => x.E.Ticks).DefaultIfEmpty(anchor.Ticks).Min();
            var joinSlot = steps.Length > 1 ? steps[1] : null;   // the item every source of the anchor shares is the slot step 1 joins on
            f.AnchorKey = (pb.SharedKey is { } ask ? anchor.Key(ask) : pb.AnchorBy?.Invoke(anchor) ?? (joinSlot is { FromTarget: true } ? anchor.Target : joinSlot?.On is { } jo ? anchor.Key(jo) : null)) ?? anchor.Target ?? anchor.Path ?? anchor.Name ?? anchor.Actor ?? anchor.Account ?? "";
            if (pb.AnchorAccount && anchor.Account is not null && !anchor.Account.StartsWith("sid:", StringComparison.Ordinal) && !IsServiceAccount(anchor.Account))   // an unresolved SID names no one: it folds like a missing account
             { f.AnchorAcct = anchor.Account; f.AnchorKey += "|" + anchor.Account; }
            f.Episodic = pb.SharedKey is not null || pb.Episodic;
            if (pb.Episodic && pb.SharedKey is null && anchor.Orderable) { f.First = anchor.Ticks; f.MergeTicks = 60 * TimeSpan.TicksPerSecond; }
            for (var i = 0; i < steps.Length; i++)
                if (steps[i].BurstRef >= 0 && chosen[i] is not null)
                {
                    f.BurstScope = (anchor.Name ?? "") + "|" + (anchor.Endpoint ?? "");
                    f.BurstFrom = chosen[i]!.E.Ticks;
                    f.BurstTo = anchor.Ticks;
                    break;
                }
            f.UsesTarget = steps.Any(x => x.FromTarget);
            f.Tie = anchor.Tie;
            found.Add(f);
        }

        var cands = _cand[p][0];
        if (_burstPb[p] && _occ.Count > 0)   // stacked sign-ins: each listed time is tried as the success the failures came before
        {
            var anchors = new List<ActEvent>(cands.Count);
            foreach (var i in cands) anchors.Add(_events[i]);
            var more = new List<ActEvent>();
            foreach (var a in anchors)
                if (_occ.TryGetValue(a.Fact, out var ts))
                    foreach (var t in ts) if (t != a.Ticks) more.Add(a with { Ticks = t, Last = t, Tie = a.Tie ^ t });
            anchors.AddRange(more);
            anchors.Sort(CompareEvents);
            foreach (var a in anchors) Try(a);
        }
        else
        {
            var ranks = new int[cands.Count];
            for (var i = 0; i < ranks.Length; i++) ranks[i] = _rank[cands[i]];
            Array.Sort(ranks);
            foreach (var r in ranks) Try(_events[_byRank[r]]);
        }
        foreach (var ix in index) if (ix is not null) System.Buffers.ArrayPool<long>.Shared.Return(ix.Entries);
        return found;
    }

    /// <summary>Equal values; a volume key is equal when the two serial lists share any serial.</summary>
    private static bool SameKey(JoinKind k, string? a, string? b)
    {
        if (a is null || b is null) return a is null && b is null;
        if (k != JoinKind.Vol) return string.Equals(a, b, k == JoinKind.Url ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase);   // a link's path is case-sensitive (bit.ly/AbC is not bit.ly/abc)
        return JoinKeys.VolParts(a).Intersect(JoinKeys.VolParts(b), StringComparer.Ordinal).Any();
    }

    /// <summary>The candidate is the folder holding the previous item, or sits inside the folder the previous item names (equal counts); a folder must be at least two levels deep.</summary>
    private static bool PathRelated(PathRel rel, string? prev, string? cand)
    {
        if (prev is null || cand is null) return false;
        var (child, folder) = rel == PathRel.FolderOfPrev ? (prev, cand) : (cand, prev);
        if (folder.Length < 4 || folder.AsSpan().Count('/') < 2) return false;
        if (child.Length == folder.Length) return string.Equals(child, folder, StringComparison.OrdinalIgnoreCase);
        return child.Length > folder.Length && child[folder.Length] == '/' && child.StartsWith(folder, StringComparison.OrdinalIgnoreCase);
    }

    private static bool Picked(StepRec?[] chosen, int fact)
    {
        foreach (var c in chosen) if (c is not null && c.E.Fact == fact) return true;
        return false;
    }

    private static bool Admissible(Playbook pb, Step st, in ActEvent anchor, in ActEvent prev, in ActEvent acctSrc, in ActEvent order, in ActEvent e)
    {
        var link = CorrelationTable.LinkOfStep(st);
        if (e.Noisy && link is LinkType.Value or LinkType.SideBySide) return false;
        if (link == LinkType.Value && st.On is not null && st.On != JoinKind.User && prev.Account is { } pa && e.Account is { } ea && !string.Equals(pa, ea, StringComparison.OrdinalIgnoreCase)) return false;   // a name link never ties two different people
        if (link == LinkType.SideBySide && !CorrelationTable.AccountLinkAllowed(acctSrc, e)) return false;   // an account-only link judges the last non-file-system step, never a corroborating row
        if (st.Contain && !(acctSrc.Orderable && (acctSrc.Traits & Traits.HasEnd) != 0 && e.Orderable && e.Ticks >= acctSrc.Ticks && e.Ticks <= acctSrc.End)) return false;   // needs a record-defined end; time alone never links
        if (st.Windowed && !(acctSrc.Orderable && e.Orderable && Math.Abs(e.Ticks - acctSrc.Ticks) <= st.WindowMinutes * TimeSpan.TicksPerMinute)) return false;
        if (!e.Orderable) { if (!st.AllowUndated || link is LinkType.SideBySide) return false; }   // a Bound or Undated record needs an opted-in step and a link that names something (never account plus time), and skips the order check
        else if (!st.Windowed && !st.Unordered && order.Orderable && e.Last < order.Ticks) return false;   // a windowed side-by-side step makes no order claim
        if (st.On == JoinKind.Path && ((prev.Traits | e.Traits) & Traits.Removable) != 0 && prev.Drive is { } da && e.Drive is { } db && da != db) return false;   // a removable file on E: is not the same file as one on C:
        if (st.PathRel != PathRel.None && !PathRelated(st.PathRel, prev.Path, e.Path)) return false;
        if (st.Pair is { } pair && !pair(prev, e)) return false;
        if (st.OtherVolume && e.Vol is not null && prev.Vol is not null && SameKey(JoinKind.Vol, e.Vol, prev.Vol)) return false;   // the copy must sit on a different volume
        if (pb.SharedKey is { } sk && !SameKey(sk, e.Key(sk), anchor.Key(sk))) return false;
        return true;
    }

    private StepRec? Burst(Step st, StepRec? refStep, StepIndex index, StepRec?[] chosen)
    {
        if (refStep is null || !refStep.E.Orderable || st.On is not { } on || refStep.E.Key(on) is not { } key || !GetRange(index, st, key, out var arr, out var lo, out var hi, out var verified)) return null;
        var also = st.Also is { } al ? refStep.E.Key(al) : null;
        if (st.Also is not null && also is null) return null;   // the second slot must be named by the referenced step
        var from = refStep.E.Ticks - st.BurstWindowMinutes * TimeSpan.TicksPerMinute;
        var count = 0;
        ActEvent first = default;
        long lastTicks = 0;
        for (var k = lo; k < hi; k++)
        {
            if (k > lo && arr[k] == arr[k - 1]) continue;   // one event indexed under two serials with equal hashes counts once
            var e = _events[_byRank[Low(arr[k])]];
            if (!verified && !KeyMatches(st, e, key)) continue;
            if (!(e.Orderable && !e.Proj.Corroborating && e.Ticks >= from && e.Ticks <= refStep.E.Ticks
                && !Picked(chosen, e.Fact) && (also is null || SameKey(st.Also!.Value, e.Key(st.Also!.Value), also)))) continue;
            if (count++ == 0) first = e;
            lastTicks = e.Ticks;
        }
        if (count < st.BurstMin || count == 0) return null;
        return new StepRec { E = first, Name = st.Name, Link = CorrelationTable.LinkOfStep(st), JoinKey = st.Also is { } a2 ? $"{on}+{a2}" : on.ToString(), JoinValue = key, Count = count, Last = lastTicks, Required = !st.Optional };
    }

    private bool PhoneOnlyScan() =>
        _moduleRows.Keys.Any(m => m.StartsWith("mobile.", StringComparison.Ordinal)) && !_moduleRows.Keys.Any(m => m.StartsWith("windows.", StringComparison.Ordinal) || m.StartsWith("macos.", StringComparison.Ordinal) || m.StartsWith("linux.", StringComparison.Ordinal) || m.StartsWith("crossplatform.", StringComparison.Ordinal));

    private readonly Dictionary<string, int> _actSources = new(StringComparer.Ordinal);

    /// <summary>What a rule considered, in words: the candidates its step counted (from the candidate lists), how many linked, and an all-rows total when the rule names one.</summary>
    private string CheckedText(int p, Playbook pb, int found)
    {
        var (step, what, linked, of) = pb.Checked ?? (0, "candidates for \"" + pb.Steps[0].Name + "\"", "linked", null);
        var total = of is null ? "" : _subRows.Where(kv => kv.Key.Item2 == of).Sum(kv => kv.Value).ToString("N0", CultureInfo.InvariantCulture) + " " + of.ToLowerInvariant() + "; ";
        return $"{total}{_cand[p][step].Count:N0} {what}; {found:N0} {linked}";
    }

    private static bool ComputerModule(string m) => m.StartsWith("windows.", StringComparison.Ordinal) || m.StartsWith("macos.", StringComparison.Ordinal) || m.StartsWith("linux.", StringComparison.Ordinal) || m.StartsWith("crossplatform.", StringComparison.Ordinal);

    private string PlaybookStatus(Playbook pb, int found)
    {
        if (!pb.Id.StartsWith("COR-PH", StringComparison.Ordinal) && PhoneOnlyScan()) return "not applicable to a phone";
        var missing = new SortedSet<string>(StringComparer.Ordinal);
        var empty = new SortedSet<string>(StringComparer.Ordinal);
        var phone = pb.Id.StartsWith("COR-PH", StringComparison.Ordinal);
        foreach (var st in pb.Steps.Where(x => !x.Optional))
        {
            var sources = CorrelationTable.Projections.Where(kv => kv.Value.Any(pr => st.Kinds.Contains(pr.Kind)) && (!phone || !ComputerModule(kv.Key.Module))).Select(kv => kv.Key).ToList();   // a phone rule is judged on phone and analyzer sources, never a computer collector
            if (sources.Count == 0) { missing.Add(string.Join("/", st.Kinds)); continue; }
            if (!sources.Any(s => _moduleRows.ContainsKey(s.Module))) { missing.Add(sources[0].Module); continue; }
            if (!sources.Any(s => _subRows.ContainsKey(s))) empty.Add(sources[0].Sub);
        }
        if (missing.Count > 0) return $"not evaluable: {string.Join(", ", missing)} did not run";
        if (empty.Count > 0 && found == 0) return phone ? $"source present, 0 rows ({string.Join(", ", empty)}: none on this phone, or not readable)" : $"source present, 0 rows ({string.Join(", ", empty)}: none occurred, or auditing was off)";
        return found > 0 ? $"evaluated, {found} found" : "evaluated, no match";
    }

    // ---- L2: generic chains ------------------------------------------------------------------------------

    private static int SortUnique(long[] a, int n)
    {
        Array.Sort(a, 0, n);
        var u = 0;
        for (var i = 0; i < n; i++) if (i == 0 || a[i] != a[i - 1]) a[u++] = a[i];
        return u;
    }

    private List<Finding> BuildChains(HashSet<int> citedByNamed, IReadOnlyList<Fact> facts)
    {
        var n = _events.Count;
        int nPath = 0, nSha = 0, nVol = 0, nEp = 0, nPh = 0;
        long maxItems = 0;   // upper bound, so every per-item table below is allocated once
        for (var i = 0; i < n; i++)
        {
            var e = _events[i];
            if (e.Noisy || e.ListOnly || e.Proj.Corroborating) continue;
            var k = 0;
            if (e.Path is not null) { nPath++; k++; }
            if (e.Sha1 is not null) { nSha++; k++; }
            if (e.Vol is not null && e.Kind != ActKind.Executed) { var parts = 1; foreach (var ch in e.Vol) if (ch == ';') parts++; parts = Math.Min(parts, JoinKeys.MaxVolParts); nVol += parts; k += parts; }
            if (e.Endpoint is not null && e.Kind is ActKind.Connected or ActKind.Listening or ActKind.Flagged) { nEp++; k++; }
            if (e.PhoneItem is not null) { nPh++; k++; }
            maxItems += k;
            if (e.Parent is not null && e.Path is not null && e.Parent.Contains('/')) { nPath++; maxItems++; }
        }
        var pathIds = new Dictionary<string, int>(nPath, StringComparer.Ordinal);
        var shaIds = new Dictionary<string, int>(nSha, StringComparer.Ordinal);
        var volIds = new Dictionary<string, int>(nVol, StringComparer.Ordinal);
        var epIds = new Dictionary<string, int>(nEp, StringComparer.Ordinal);
        var phIds = new Dictionary<string, int>(nPh, StringComparer.Ordinal);
        var idStock = new bool[maxItems];   // a path inside a stock system tree: judged once, when the item is first seen
        var parent = new int[maxItems];
        var degree = new int[maxItems];
        var ids = 0;
        int Id(Dictionary<string, int> d, string k, bool isPath = false)
        {
            if (!d.TryGetValue(k, out var i)) { d[k] = i = ids++; parent[i] = i; idStock[i] = isPath && CorrelationTable.IsSystemTree(k); }
            return i;
        }
        int Find(int x) { while (parent[x] != x) { parent[x] = parent[parent[x]]; x = parent[x]; } return x; }

        var edges = new long[1024];   // packed (low id, high id), de-duplicated below; grown on demand, since repeated pairs are most of the raw count
        var nEdges = 0;
        void Edge(int a, int b)
        {
            if (a == b) return;
            if (nEdges == edges.Length)
            {
                nEdges = SortUnique(edges, nEdges);   // compact first: only distinct pairs earn more room
                if (nEdges > edges.Length / 2) Array.Resize(ref edges, checked(edges.Length * 2));
            }
            edges[nEdges++] = a < b ? ((long)a << 32) | (uint)b : ((long)b << 32) | (uint)a;
        }
        var evStart = new int[n + 1];
        var flat = new int[maxItems];   // each event's item ids, back to back
        var nFlat = 0;
        for (var i = 0; i < n; i++)
        {
            evStart[i] = nFlat;
            var e = _events[i];
            if (e.Noisy || e.ListOnly || e.Proj.Corroborating) continue;
            var at = nFlat;
            if (e.Path is not null) flat[nFlat++] = Id(pathIds, e.Path, true);
            if (e.Sha1 is not null) flat[nFlat++] = Id(shaIds, e.Sha1);
            if (e.Vol is not null && e.Kind != ActKind.Executed)   // a program's volume is not a shared item: every file on that volume would join; each listed serial is an item
            {
                if (e.Vol.Contains(';')) foreach (var part in JoinKeys.VolParts(e.Vol)) flat[nFlat++] = Id(volIds, part);
                else flat[nFlat++] = Id(volIds, e.Vol);
            }
            if (e.Endpoint is not null && e.Kind is ActKind.Connected or ActKind.Listening or ActKind.Flagged) flat[nFlat++] = Id(epIds, e.Endpoint);
            if (e.PhoneItem is not null) flat[nFlat++] = Id(phIds, e.PhoneItem);
            for (var a = at; a < nFlat; a++)
                for (var b = a + 1; b < nFlat; b++) Edge(flat[a], flat[b]);
            if (e.Parent is not null && e.Parent.Contains('/') && e.Path is not null && !CorrelationTable.IsSystemTree(e.Parent)) Edge(Id(pathIds, e.Parent, true), Id(pathIds, e.Path, true));   // a stock-tree launcher (powershell, explorer) is shared by unrelated children, so even a flagged one never bridges them
        }
        evStart[n] = nFlat;
        var uniq = SortUnique(edges, nEdges);
        for (var i = 0; i < uniq; i++) { degree[(int)(edges[i] >> 32)]++; degree[Low(edges[i])]++; }
        var phoneEv = new int[ids];   // a phone item has no edges of its own, so its hub test counts the records that name it
        for (var i = 0; i < n; i++) if (_events[i].PhoneItem is { } pi && !_events[i].Noisy && !_events[i].ListOnly && !_events[i].Proj.Corroborating) phoneEv[phIds[pi]]++;
        var sigItem = new bool[ids];
        for (var i = 0; i < n; i++)
        {
            if (evStart[i] == evStart[i + 1] || _events[i].Signal is null) continue;
            for (var k = evStart[i]; k < evStart[i + 1]; k++) sigItem[flat[k]] = true;
        }
        var hub = new bool[ids];
        for (var i = 0; i < ids; i++)
        {
            var overHub = degree[i] > CorrelationTable.HubDegree || phoneEv[i] > CorrelationTable.PhoneHubDegree || idStock[i];
            if (overHub && sigItem[i]) _hubSignalItems++;   // an item that carries a signal is never cut
            else hub[i] = overHub;
        }
        for (var i = 0; i < uniq; i++)
        {
            var a = (int)(edges[i] >> 32); var b = Low(edges[i]);
            if (hub[a] || hub[b]) continue;
            var ra = Find(a); var rb = Find(b);
            if (ra != rb) parent[ra] = rb;
        }
        var corrByRoot = new Dictionary<int, List<int>>();   // file-system rows join a chain by path only after it is built; they add no edge
        for (var i = 0; i < n; i++)
        {
            var e = _events[i];
            if (!e.Proj.Corroborating || e.Path is null || !pathIds.TryGetValue(e.Path, out var cid) || hub[cid]) continue;
            var cr = Find(cid);
            if (!corrByRoot.TryGetValue(cr, out var cl)) corrByRoot[cr] = cl = new();
            cl.Add(i);
        }
        var size = new int[ids];   // only a component with a signal and a second record can become a chain, so only those get a member list
        var flagged = new bool[ids];
        for (var i = 0; i < n; i++)
        {
            var r = RootOf(i);
            if (r < 0) continue;
            size[r]++;
            if (_events[i].Signal is not null) flagged[r] = true;
        }
        var comps = new Dictionary<int, List<int>>();
        for (var i = 0; i < n; i++)
        {
            var r = RootOf(i);
            if (r < 0 || size[r] < 2 || !flagged[r]) continue;
            if (!comps.TryGetValue(r, out var l)) comps[r] = l = new();
            l.Add(i);
        }
        int RootOf(int ev)
        {
            for (var k = evStart[ev]; k < evStart[ev + 1]; k++) if (!hub[flat[k]]) return Find(flat[k]);
            return -1;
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
                RuleId = "COR-CHAIN-01", Name = "Linked Activity", Kind = "chain", Group = lead.Proj.Group, LeadFact = lead.Fact,
                First = evs.Where(e => e.Orderable).Select(e => e.Ticks).DefaultIfEmpty(0).Min(),
                AnchorKey = lead.Path ?? lead.Sha1 ?? lead.Vol ?? lead.Endpoint
                    ?? evs.Select(e => e.Path ?? e.Sha1 ?? e.Vol ?? e.Endpoint).Where(x => x is not null).OrderBy(x => x, StringComparer.Ordinal).FirstOrDefault() ?? "", Tie = lead.Tie,
                Completeness = $"{stages.Count} stages, {modules} sources" + (stepTotal > StepCap ? $"; {StepCap} of {stepTotal} artifacts shown" : ""),
                Others = new[]
                {
                    "Software installers and updaters follow the same sequence of arriving, running and starting automatically.",
                    "Unrelated programs can share one file or hash (a bundled library, a copy of the same installer).",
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
            f.Steps.Add(new StepRec { E = e, Name = e.Kind == ActKind.Deleted ? "File removed" : "Seen on disk", Link = LinkType.Record, JoinKey = "Path", JoinValue = e.Path, Last = e.Last });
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
        if (CorrelationTable.StageOf(e.Kind) is not { } s) return e.Kind switch { ActKind.FileSeen => "Seen on disk", ActKind.Flagged => "Matched an indicator", _ => CorrelationTable.KindLabel(e.Kind) };
        var p = CorrelationTable.StagePhrase(s);
        return char.ToUpperInvariant(p[0]) + p[1..];
    }

    // ---- L3: several signals on one item -------------------------------------------------------------------

    private List<Finding> BuildSignalGroups(HashSet<int> cited, IReadOnlyList<Fact> facts)
    {
        static string? ItemOf(in ActEvent e, out char kind)
        {
            if (e.Path is not null) { kind = 'p'; return e.Path; }
            if (e.Sha1 is not null) { kind = 'h'; return e.Sha1; }
            if (e.Sid is not null && e.Kind is ActKind.AccountCreated or ActKind.AccountChanged or ActKind.GroupChanged) { kind = 's'; return e.Sid; }   // an account's own privilege signals
            kind = ' '; return null;
        }
        var seen = new Dictionary<string, int>[3] { new(StringComparer.Ordinal), new(StringComparer.Ordinal), new(StringComparer.Ordinal) };   // signals per item: a group needs two, so single ones are never listed
        for (var i = 0; i < _events.Count; i++)
        {
            var e = _events[i];
            if (e.Noisy || e.ListOnly || e.Signal is null || cited.Contains(e.Fact)) continue;
            if (ItemOf(e, out var kind) is not { } item) continue;
            var d = seen[kind == 'p' ? 0 : kind == 'h' ? 1 : 2];
            d[item] = d.GetValueOrDefault(item) + 1;
        }
        var groups = new SortedDictionary<string, List<ActEvent>>(StringComparer.Ordinal);
        for (var i = 0; i < _events.Count; i++)
        {
            var e = _events[i];
            if (e.Noisy || e.ListOnly || e.Signal is null || cited.Contains(e.Fact)) continue;
            if (ItemOf(e, out var kind) is not { } item || seen[kind == 'p' ? 0 : kind == 'h' ? 1 : 2][item] < 2) continue;
            var key = kind + ":" + item;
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
                RuleId = "COR-SIGNALS-01", Name = "Several Signals on One Item", Kind = "signals", Group = evs[0].Proj.Group, AnchorKey = key,
                Tie = evs[0].Tie, LeadFact = evs[0].Fact, First = evs.Where(e => e.Orderable).Select(e => e.Ticks).DefaultIfEmpty(0).Min(),
                Severity = evs.Any(e => e.HighPlus) ? Severity.High : Severity.Medium,
                Completeness = $"{evs.Count} signals, {triage} groups, {modules} modules" + (evs.Count > StepCap ? $"; {StepCap} of {evs.Count} signals shown" : ""),
                Others = new[] { "Each match can have its own ordinary explanation. They are shown together as they relate to the same file or hash." },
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
            note = $"Quiet hours: not assessed ({total} dated {(total == 1 ? "act" : "acts")}; at least {OsArtifactRiskAnalyzer.MinimumSessionsForBaseline} are needed).";
            return quiet;
        }
        var busiest = perHour.Max();
        var any = false;
        for (var h = 0; h < 24; h++) if (perHour[h] < busiest * OsArtifactRiskAnalyzer.QuietHourShare) { quiet[h] = true; any = true; }
        note = any
            ? $"Quiet hours (local, UTC{(_tzMinutes >= 0 ? "+" : "-")}{Math.Abs(_tzMinutes) / 60:00}:{Math.Abs(_tzMinutes) % 60:00}): {string.Join(",", Enumerable.Range(0, 24).Where(h => quiet[h]))}; under {OsArtifactRiskAnalyzer.QuietHourShare:P0} of the busiest hour, as in App Usage."
            : "Quiet hours: none (every hour holds at least 5% of the busiest hour).";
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
    internal static bool NeedsEsc(char c) => char.IsControl(c) || (c > '\u007f' && char.GetUnicodeCategory(c) is UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator);

    internal static string Esc(string s)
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
        var q = InQuietHour(s.E, quiet) ? "; recorded in an hour with little other activity on this machine" : "";
        var by = s.E.Actor is not null && s.E.Proj.Kind is ActKind.AccountCreated or ActKind.GroupChanged or ActKind.AccountChanged ? $" by {SidName(s.E.Actor)}" : "";
        var flag = s.E.Signal is not null && s.Name != s.E.Signal ? $"; signal: {s.E.Signal}" : "";
        var via = s.E.PathFromMft ? $"; path taken from the current file entry (MFT entry {fact.Fields.GetValueOrDefault("mft_entry_number")}); the location at the time of the act is not confirmed" : "";
        var note = s.Note is null ? "" : "; " + s.Note;
        return Esc($"{s.Name}: {ItemText(s.E, facts)}{Detail(s.E, facts)}{by}{count} — {fact.SubArtifact}{eid}, {TimeText(s.E)}{flag}{q}{via}{note}");
    }

    private Fact ToFact(Finding f, IReadOnlyList<Fact> facts, bool[] quiet)
    {
        var steps = f.Steps;
        var anchor = steps[0].E;
        string title;
        if (f.Kind == "playbook")
            title = $"{CorrelationTable.Meaning(f.RuleId, f.Name)} \u2014 {(f.UsesTarget && anchor.Target is not null ? Leaf(anchor.Target) : Leaf(ItemText(anchor, facts)))}";
        else if (f.Kind == "chain")
        {
            var item = Leaf(ItemText(TitleEvent(f), facts));
            title = $"{(f.Stages.Contains(Stage.Persisted) ? "Persistence" : "Program Activity")} \u2014 {item}";
        }
        else title = $"Several Matches on One Item \u2014 {Leaf(ItemText(TitleEvent(f), facts))}";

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
            ["triage_group_label"] = CorrelationTable.GroupLabel(f.Group),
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
        if (f.Source is not null) fields["rule_source"] = f.Source;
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
                w.WriteString("link_label", CorrelationTable.LinkLabel(s.JoinKey, s.E.Kind, s.Link));
                w.WriteString("join_value", s.JoinValue);
                w.WriteNumber("record_count", s.Count);
                w.WriteString("signal", s.E.Signal);
                w.WriteEndObject();
            }
            w.WriteEndArray();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private Fact UnlinkedFact(List<StepRec> unlinked, int unlinkedTotal, List<(ActKind Kind, long Slot, int Count, double Threshold)> bursts, IReadOnlyList<Fact> facts, string cutNote)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartArray();
            foreach (var s in unlinked)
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
                w.WriteString("step", $"Burst: {b.Count} {CorrelationTable.KindPlural(b.Kind)} in one hour (usual maximum on this machine is {b.Threshold:0})");
                w.WriteString("module", "derived");
                w.WriteString("sub_artifact", CorrelationTable.KindLabel(b.Kind));
                w.WriteString("act_utc", Iso(b.Slot * TimeSpan.TicksPerHour));
                w.WriteString("time_kind", "exact");
                w.WriteEndObject();
            }
            w.WriteEndArray();
        }
        var n = unlinkedTotal + bursts.Count;
        return new Fact(CorrelationTable.ModuleId, CorrelationTable.FindingSub, FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["title"] = $"Unlinked signals ({n})" + (cutNote.Length > 0 ? " - " + cutNote : ""),
                ["rule_id"] = "COR-UNLINKED-01",
                ["finding_id"] = "COR-UNLINKED-01#1",
                ["triage_group"] = "Unlinked",
                ["triage_group_label"] = "Unlinked Signals",
                ["completeness"] = $"{unlinkedTotal} flagged {(unlinkedTotal == 1 ? "artifact" : "artifacts")} linked to nothing, {bursts.Count} {(bursts.Count == 1 ? "burst" : "bursts")}; " + (cutNote.Length > 0 ? cutNote : "all listed"),
                ["steps"] = Encoding.UTF8.GetString(ms.ToArray()),
                ["other_explanations"] = "These signals link to nothing else. Each can have its own ordinary explanation.",
                ["label"] = CorrelationTable.Label,
            }, Severity.Low);
    }

    private Fact CoverageFact(List<(string Id, string Name, string Status, int Found, string? Checked)> rules, int findings, int unlinked, int bursts, string quietNote, string cutNote)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartArray();
            foreach (var r in rules)
            {
                w.WriteStartObject();
                w.WriteString("rule_id", r.Id); w.WriteString("name", r.Name); w.WriteString("status", r.Status); w.WriteNumber("found", r.Found);
                if (r.Checked is not null) w.WriteString("checked", r.Checked);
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
                ["checked_span"] = _maxTicks > 0 ? $"{new DateTime(_minTicks, DateTimeKind.Utc):yyyy-MM-dd} \u2192 {new DateTime(_maxTicks, DateTimeKind.Utc):yyyy-MM-dd}" : null,
                ["checked_sources"] = _actSources.Count > 0 ? string.Join("; ", _actSources.OrderByDescending(kv => kv.Value).ThenBy(kv => kv.Key, StringComparer.Ordinal).Select(kv => $"{kv.Key} {kv.Value}")) : null,
            });
    }
}
