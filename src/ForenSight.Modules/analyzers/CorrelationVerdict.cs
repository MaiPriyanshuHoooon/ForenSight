using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

// docs/gateways/triage-verdict.md §6: ONE deterministic Triage Verdict fact. Classed indicators, capped lens scores, a hard-reason tier gate. Display score never decides the tier alone.

/// <summary>The verdict fact, the records it cites (fact index to the indicator ids that cite it), the coverage status and the footprint line.</summary>
internal sealed record VerdictResult(Fact Fact, IReadOnlyDictionary<int, SortedSet<string>> Cited, string Status, string FootprintLine);

internal static class CorrelationVerdict
{
    public const string RuleId = "TRIAGE-VERDICT-01", RuleName = "Triage verdict", FindingId = RuleId + "#1", Sub = "Triage Verdict";
    public const string Label = "Triage recommendation for handling this device · not an evaluative opinion of any person";
    public const string Caveat = "A low score is not evidence of innocence. It describes only what was examined.";
    public const int LensCap = 20, SeizeScore = 50, SeizeStrong = 3, ReviewScore = 20, BreadthIndicators = 4, StrongActPoints = 5, SampleCap = 3;
    public const string YaraLensMeta = "meta.forensight_lens";   // a YARA rule may declare: forensight_lens = "content" (compromise|concealment|data|money|content; default compromise)

    private const string Comp = "compromise", Hide = "concealment", Data = "data", Money = "money", Content = "content";
    private static readonly (string Key, string Name)[] Lenses =
    {
        (Comp, "Compromise"), (Hide, "Concealment & anti-forensics"), (Data, "Data movement"), (Money, "Money & crypto"), (Content, "Content of interest"),
    };

    /// <summary>One indicator: scores once, however many records repeat it. Class H hard, A act, P presence, X heuristic.</summary>
    private sealed record Ind(string Id, string Lens, char Cls, int Pts, string Label, params string[] SupersededBy);

    // Table order is evaluation order. Zero-point layers (chains, several-signals, unlinked, posture, hidden VM, conflicts, off-host, unusual hours) are deliberately absent: they never score.
    private static readonly Ind[] Table =
    {
        new("c2-established", Comp, 'H', 10, "Live connection to a listed address"),
        new("c2-attempt", Comp, 'H', 8, "Connection attempt to a listed address", "c2-established"),
        new("known-bad-image", Comp, 'H', 10, "Program image matches a known-bad hash set"),
        new("yara", Comp, 'H', 8, "File matches a YARA rule"),
        new("dropper", Comp, 'A', 6, "Program arrived and ran"),
        new("acct-abuse", Comp, 'A', 5, "Account misuse"),
        new("autostart-user", Comp, 'A', 5, "Auto-start from a user-writable folder"),
        new("heuristic", Comp, 'X', 2, "Binary or command heuristic"),
        new("log-cleared", Hide, 'A', 6, "Event log cleared"),
        new("vss-deleted", Hide, 'A', 6, "Recovery points deleted"),
        new("history-removed", Hide, 'A', 4, "History or download removed"),
        new("wiper-freespace", Hide, 'A', 3, "Wiper set to overwrite free space"),
        new("wiper", Hide, 'P', 1, "Wiper present", "wiper-freespace"),
        new("anon", Hide, 'A', 3, "Anonymity tool ran, or Tor with bridges"),
        new("tor-present", Hide, 'P', 1, "Tor present", "anon"),
        new("enc-used", Hide, 'A', 4, "Encrypted container used"),
        new("container", Hide, 'P', 2, "Container history or container on absent media", "enc-used"),
        new("enc-tool", Hide, 'P', 1, "Encryption tool installed", "container", "enc-used"),
        new("vpn", Hide, 'P', 1, "VPN configured"),
        new("usb-out", Data, 'A', 8, "Same file on removable media and in a user folder"),
        new("usb-run", Data, 'A', 5, "Program run from a removable volume"),
        new("archive-stage", Data, 'A', 4, "Archive inside a cloud-sync folder"),
        new("torrent-seeding", Data, 'A', 3, "Torrent uploaded more than downloaded"),
        new("torrent", Data, 'A', 2, "Torrent activity recorded", "torrent-seeding"),
        new("p2p-installed", Data, 'P', 1, "P2P client installed", "torrent", "torrent-seeding"),
        new("watchlist", Money, 'H', 10, "Address on a loaded watchlist"),
        new("wallet-used", Money, 'A', 5, "Wallet in use"),
        new("wallet-present", Money, 'P', 2, "Wallet app or files present", "wallet-used"),
        new("fin-number", Money, 'X', 3, "Checksum-valid financial number in a user file"),
        new("hash-match", Content, 'H', 10, "File matches an operator hash set"),
        new("flagged-act", Content, 'A', 6, "Flagged file arrived, opened or shared"),
        new("keyword", Content, 'X', 4, "Keyword or pattern hit in user-file text or typed searches"),
        new("enc-archive", Content, 'P', 2, "Encrypted archive"),
    };

    private static readonly Dictionary<string, string> RuleMap = new(StringComparer.Ordinal)
    {
        ["COR-DROPPER-01"] = "dropper", ["COR-DLRUN-01"] = "dropper", ["COR-RAT-01"] = "dropper", ["COR-SHELLDLRUN-01"] = "dropper", ["COR-DOCPROG-01"] = "dropper", ["COR-GATEKEEPER-01"] = "dropper",
        ["COR-ACCTABUSE-01"] = "acct-abuse", ["COR-PWGUESS-01"] = "acct-abuse", ["COR-REMOTERUN-01"] = "acct-abuse", ["COR-ACCTREVIVE-01"] = "acct-abuse", ["COR-EXPLICITCRED-01"] = "acct-abuse", ["COR-SSHKEY-01"] = "acct-abuse",
        ["COR-SVCUSER-01"] = "autostart-user", ["COR-TASKUSER-01"] = "autostart-user", ["COR-ROOTCRON-01"] = "autostart-user",
        ["COR-COVER-01"] = "log-cleared", ["COR-VSSDEL-01"] = "vss-deleted", ["COR-BROWSERWIPE-01"] = "history-removed", ["COR-DLDEL-01"] = "history-removed",
        ["COR-ANON-01"] = "anon", ["COR-ENCHIDE-01"] = "enc-used", ["COR-USBOUT-01"] = "usb-out", ["COR-USBRUN-01"] = "usb-run", ["COR-ARCHIVESTAGE-01"] = "archive-stage",
        ["COR-WALLET-01"] = "wallet-used", ["COR-FLAGIN-01"] = "flagged-act", ["COR-FLAGOPEN-01"] = "flagged-act", ["COR-P2PSHARE-01"] = "flagged-act", ["COR-CLOUDHIT-01"] = "flagged-act",
    };

    private static readonly Dictionary<string, string> PostureMap = new(StringComparer.Ordinal)
    {
        ["tor"] = "anon", ["tor-present"] = "tor-present", ["wiper-freespace"] = "wiper-freespace", ["wiper"] = "wiper", ["container-offhost"] = "container", ["container"] = "container",
        ["torrent-seeding"] = "torrent-seeding", ["torrent"] = "torrent", ["vpn-multi"] = "vpn", ["vpn"] = "vpn",   // wallet and watchlist read from their own records, never twice
    };

    private static readonly HashSet<PiiKind> FinancialKinds = new() { PiiKind.CreditCard, PiiKind.Iban, PiiKind.BitcoinAddress, PiiKind.EthereumAddress, PiiKind.TronAddress };

    private sealed class Acc
    {
        public int Rows;
        public readonly SortedSet<string> FindingIds = new(StringComparer.Ordinal);
        public readonly List<(string Text, int Index)> Cited = new();
        public readonly SortedSet<string> Modules = new(StringComparer.Ordinal);
        public string? SeizeList;
    }

    private static string? V(Fact f, string k) => f.Fields.GetValueOrDefault(k);

    private static readonly string[] TextFields = { "path", "image", "executable", "remote_address", "address", "matchedValue", "app", "tool", "name", "client", "torrent_name", "volume_path", "title" };

    private static string TextOf(Fact f)
    {
        foreach (var k in TextFields)
            if (V(f, k) is { Length: > 0 } v) return CorrelationEngine.Esc(v.Length > 160 ? v[..160] : v);
        return CorrelationEngine.Esc(f.SubArtifact);
    }

    private static bool IsMobile(Fact f) => f.ModuleId.StartsWith("mobile.", StringComparison.Ordinal) || (V(f, "sourceModuleId")?.StartsWith("mobile.", StringComparison.Ordinal) ?? false);

    private static bool UserText(Fact f) => V(f, "sourceSubArtifact") == "Document Content" || V(f, "fieldName") == "text_content";

    /// <summary>The operator lists marked seize-on-match ("name.seize.txt"), as "kind|name"; names are read from file names only.</summary>
    internal static HashSet<string> SeizeLists(string sidecarBaseDirectory)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Scan(string dir, string kind, Func<string, string> name, params string[] exts)
        {
            foreach (var file in SidecarPaths.ListFiles(dir))
            {
                if (!exts.Contains(Path.GetExtension(file), StringComparer.OrdinalIgnoreCase)) continue;
                var stem = Path.GetFileNameWithoutExtension(file);
                SidecarPaths.StripSeize(stem, out var seize);
                if (seize) set.Add(kind + "|" + name(stem));
            }
        }
        var hs = SidecarPaths.HashsetsDir(sidecarBaseDirectory);
        Scan(Path.Combine(hs, "known-bad"), "hash", s => HashsetLoader.ParseSeveritySuffix(s, Severity.High).Name, ".txt", ".csv", ".json", ".sha256", ".md5", ".hashidx", "");
        Scan(Path.Combine(sidecarBaseDirectory, "keywords"), "keyword", s => { var b = SidecarPaths.StripSeize(s, out _); return b.EndsWith(".substr", StringComparison.OrdinalIgnoreCase) ? b[..^".substr".Length] : b; }, ".txt");
        Scan(Path.Combine(sidecarBaseDirectory, "keywords-regex"), "regex", s => HashsetLoader.ParseSeveritySuffix(s, Severity.Medium).Name, ".txt");
        Scan(Path.Combine(sidecarBaseDirectory, "crypto-addresses"), "crypto", s => CryptoWatchlist.ParseSeveritySuffix(SidecarPaths.StripSeize(s, out _)).Name, ".txt");
        return set;
    }

    private static bool Any(string dir) => SidecarPaths.ListFiles(dir).Count > 0;

    /// <summary>Evaluates the verdict over the facts and the findings the engine has built; actsOn is false only on the defensive path where correlation rules are switched off.</summary>
    public static VerdictResult? Evaluate(IReadOnlyList<Fact> facts, IReadOnlyList<Fact> findings, IReadOnlyDictionary<int, string> refs, PostureResult posture,
        IReadOnlyDictionary<string, int> moduleRows, string sidecarBaseDirectory, bool actsOn)
    {
        if (moduleRows.Count > 0 && moduleRows.Keys.All(m => m.StartsWith("mobile.", StringComparison.Ordinal))) return null;   // a phone verdict is out of scope
        var acc = new Dictionary<string, Acc>(StringComparer.Ordinal);
        Acc Get(string id) { if (!acc.TryGetValue(id, out var a)) acc[id] = a = new Acc(); return a; }
        void Add(string id, int index, string? findingId, string text, string? module, string? seize = null)
        {
            var a = Get(id);
            a.Rows++;
            if (findingId is not null) a.FindingIds.Add(findingId);
            if (index >= 0 && !a.Cited.Contains((text, index))) a.Cited.Add((text, index));
            if (module is not null && !module.StartsWith("analyzers.", StringComparison.Ordinal)) a.Modules.Add(module);
            if (seize is not null) a.SeizeList ??= seize;
        }

        var seizeLists = SeizeLists(sidecarBaseDirectory);
        string? criticalIoc = null;
        var fdeVolumes = new SortedSet<string>(StringComparer.Ordinal);
        var encryptors = new SortedSet<string>(StringComparer.Ordinal);
        var c2Live = new SortedSet<string>(StringComparer.Ordinal);
        var c2Attempt = new SortedSet<string>(StringComparer.Ordinal);
        var encTools = new SortedSet<string>(StringComparer.Ordinal);
        var cloud = new SortedSet<string>(StringComparer.Ordinal);
        var usb = new SortedSet<string>(StringComparer.Ordinal);
        var usbSerials = new HashSet<string>(StringComparer.Ordinal);
        var docText = moduleRows.ContainsKey("crossplatform.contentextraction");
        var c2Established = false;
        foreach (var f in facts) if (f.ModuleId == "analyzers.liveioc" && f.SubArtifact == "C2 Endpoint Match" && f.Severity == Severity.CriticalIoc) c2Established = true;

        for (var i = 0; i < facts.Count; i++)
        {
            var f = facts[i];
            if (f.ModuleId == CorrelationTable.ModuleId || IsMobile(f)) continue;
            if (f.SubArtifact == "Document Content") docText = true;
            if (V(f, "noise_class") is { Length: > 0 } && !(f.Severity is { } nsv && nsv >= Severity.Medium)) continue;   // a stamped row DropSystemNoise will remove, unless an analyzer scored it Medium or above
            var rt = V(f, "record_type");
            var src = V(f, "sourceModuleId") ?? f.ModuleId;
            if (f.Severity == Severity.CriticalIoc) criticalIoc ??= f.SubArtifact + ": " + TextOf(f);
            switch (f.SubArtifact)
            {
                case "C2 Endpoint Match":
                {
                    var established = f.Severity == Severity.CriticalIoc;
                    var addr = $"{V(f, "remote_address")} ({V(f, "owner_command") ?? "program not recorded"})";
                    (established ? c2Live : c2Attempt).Add(addr);
                    Add(established ? "c2-established" : "c2-attempt", i, null, TextOf(f), src);
                    break;
                }
                case "Known-Bad Process Image":
                    if (V(f, "currently_running") == "true") c2Live.Add($"{V(f, "path")} (running known-bad image)");
                    Add("known-bad-image", i, null, TextOf(f), src);
                    break;
                case "YARA Hit":
                {
                    var lens = V(f, YaraLensMeta)?.Trim().ToLowerInvariant();
                    Add(lens is Hide or Data or Money or Content ? "yara@" + lens : "yara", i, null, TextOf(f), src);
                    break;
                }
                case "Hash Match":
                    Add("hash-match", i, null, TextOf(f), src, seizeLists.Contains("hash|" + V(f, "listOrSet")) ? "hash set '" + V(f, "listOrSet") + "'" : null);
                    break;
                case "Crypto Address Watchlist Hit":
                    Add("watchlist", i, null, TextOf(f), src, seizeLists.Contains("crypto|" + V(f, "listName")) ? "crypto watchlist '" + V(f, "listName") + "'" : null);
                    break;
                case "Keyword Hit" when UserText(f) || V(f, "sourceSubArtifact") == "Search Terms":
                    Add("keyword", i, null, TextOf(f), src, seizeLists.Contains("keyword|" + V(f, "listName")) ? "keyword list '" + V(f, "listName") + "'" : null);
                    break;
                case "Regex Hit" when UserText(f):
                    Add("keyword", i, null, TextOf(f), src, seizeLists.Contains("regex|" + V(f, "listName")) ? "regex list '" + V(f, "listName") + "'" : null);
                    break;
                case "PII Hit" when UserText(f) && V(f, "checksumValid") == "True" && V(f, "matchKind") is { } mk && mk.StartsWith("pii:", StringComparison.Ordinal)
                                    && Enum.TryParse<PiiKind>(mk[4..], out var kind) && FinancialKinds.Contains(kind):
                    Add("fin-number", i, null, TextOf(f), src);
                    break;
                case "Binary Integrity Heuristic" or "Suspicious Command Behaviour":
                    Add("heuristic", i, null, TextOf(f), src);
                    break;
                case "Persistence Path Evasion":
                    Add("autostart-user", i, null, TextOf(f), src);
                    break;
                case "Encrypted Archive":
                    Add("enc-archive", i, null, TextOf(f), src);
                    break;
                case "Active Full-Disk Encryption" or "On-Disk FDE Signature":
                    fdeVolumes.Add(V(f, "volume") ?? V(f, "path") ?? "an unnamed volume");
                    break;
                case "Running Encryptor Process":
                    encryptors.Add(V(f, "process_name") ?? V(f, "path") ?? "an encryption program");
                    break;
                case var s when s.StartsWith("Encrypted Container (corroborated", StringComparison.Ordinal):
                    Add("container", i, null, TextOf(f), src);
                    break;
                case "Dark-Web Apps" when rt == "installed item": Add("tor-present", i, null, TextOf(f), src); break;
                case "VPN Apps" when rt == "installed item": Add("vpn", i, null, TextOf(f), src); break;
                case "P2P Apps" when rt == "installed item": Add("p2p-installed", i, null, TextOf(f), src); break;
                case "Crypto Wallet Files" or "Crypto Wallet Apps" or "Wallet Contents" when rt is null or "installed item": Add("wallet-present", i, null, TextOf(f), src); break;
                case "Encryption & Anti-Forensics" when rt == "installed item":
                    Add("enc-tool", i, null, TextOf(f), src);
                    if (V(f, "app") is { } app) encTools.Add(app);
                    break;
                case "Cloud-Sync" when rt is "installed item" or "cloud account":
                    cloud.Add(V(f, "provider") ?? V(f, "app") ?? "a cloud-sync provider");
                    break;
                case "USB Device History":
                    usb.Add(V(f, "product") ?? V(f, "device_name") ?? V(f, "physical_device") ?? "unnamed device");
                    if (V(f, "serial_number") is { Length: > 0 } sn) usbSerials.Add(sn);
                    break;
            }
            if (f.ModuleId == "crossplatform.filecategory" && f.SubArtifact == "Encryption & Anti-Forensics" && rt == "container history" && V(f, "tool") is { } tool) encTools.Add(tool);
        }

        // posture signals: the same specs the retired posture analyzer scored, read here once
        if (actsOn && posture.Signals is { } signals)
            foreach (var s in signals)
                if (PostureMap.TryGetValue(s.Key, out var id))
                {
                    var a = Get(id);
                    a.Rows += s.Count;
                    foreach (var ci in s.Cited) { a.Cited.Add((CorrelationEngine.Esc(s.Sample.Length > 160 ? s.Sample[..160] : s.Sample), ci)); a.Modules.Add(facts[ci].ModuleId); }
                }

        // linked-act findings
        var byFinding = new Dictionary<string, List<int>>(StringComparer.Ordinal);
        foreach (var (idx, set) in refs)
            foreach (var fid in set.Split(',')) { if (!byFinding.TryGetValue(fid, out var l)) byFinding[fid] = l = new(); l.Add(idx); }
        if (actsOn)
            foreach (var fnd in findings)
            {
                if (V(fnd, "rule_id") is not { } rule || V(fnd, "finding_id") is not { } fid) continue;
                var id = rule == "COR-C2ORIGIN-01" ? (c2Established ? "c2-established" : "c2-attempt") : RuleMap.GetValueOrDefault(rule);
                if (id is null) continue;
                var a = Get(id);
                a.Rows++;
                a.FindingIds.Add(fid);
                foreach (var m in StepModules(fnd)) if (!m.StartsWith("analyzers.", StringComparison.Ordinal)) a.Modules.Add(m);
                if (byFinding.TryGetValue(fid, out var idxs))
                    foreach (var ci in idxs) if (facts[ci].ModuleId != CorrelationTable.ModuleId) a.Cited.Add((CorrelationEngine.Esc(facts[ci].SubArtifact + ": " + TextOf(facts[ci])), ci));
            }

        // indicators in table order, plus the YARA lens variants
        var inds = new List<Ind>(Table);
        foreach (var lens in new[] { Hide, Data, Money, Content })
            if (acc.ContainsKey("yara@" + lens)) inds.Add(new Ind("yara@" + lens, lens, 'H', 8, "File matches a YARA rule"));
        var present = inds.Where(x => acc.TryGetValue(x.Id, out var a) && a.Rows > 0).ToList();
        var presentIds = present.Select(x => x.Id).ToHashSet(StringComparer.Ordinal);
        var counted = present.Where(x => !x.SupersededBy.Any(presentIds.Contains)).ToList();
        var seizeHit = counted.FirstOrDefault(x => acc[x.Id].SeizeList is not null);
        var strong = counted.Where(x => x.Cls == 'H' || (x.Cls == 'A' && x.Pts >= StrongActPoints)).ToList();

        // lens states: what was examined (prerequisites), never inferred from the score
        bool Ran(params string[] m) => m.Any(moduleRows.ContainsKey);
        var c2List = Any(Path.Combine(sidecarBaseDirectory, "ioc", "c2-ips")) || Any(Path.Combine(sidecarBaseDirectory, "ioc", "c2-domains"));
        var hashList = Any(Path.Combine(SidecarPaths.HashsetsDir(sidecarBaseDirectory), "known-bad"));
        var yaraList = Any(Path.Combine(sidecarBaseDirectory, "yara-rules"));
        var cryptoList = Any(Path.Combine(sidecarBaseDirectory, "crypto-addresses"));
        var kwList = Any(Path.Combine(sidecarBaseDirectory, "keywords")) || Any(Path.Combine(sidecarBaseDirectory, "keywords-regex"));
        var fileCat = Ran("crossplatform.filecategory");
        var prereq = new Dictionary<string, (bool Met, string Gap)[]>
        {
            [Comp] = new[] { (actsOn, "correlation rules were switched off"), (Ran("analyzers.liveioc", "crossplatform.liveioc"), "the live indicator check did not run"), (c2List, "no C2 indicator list was loaded"), (hashList, "no known-bad hash set was loaded"), (yaraList, "no YARA rules were loaded") },
            [Hide] = new[] { (actsOn, "correlation rules were switched off"), (fileCat, "the file-category scan did not run"), (Ran("crossplatform.encryption"), "the encryption scan did not run") },
            [Data] = new[] { (actsOn, "correlation rules were switched off"), (fileCat, "the file-category scan did not run") },
            [Money] = new[] { (cryptoList, "no crypto address watchlist was loaded"), (fileCat, "the file-category scan did not run"), (docText, "document text was not read") },
            [Content] = new[] { (Ran("analyzers.keywordhash"), "the keyword and hash analyzer did not run"), (hashList, "no known-bad hash set was loaded"), (kwList, "no keyword list was loaded"), (docText, "document text was not read, so keyword and PII hits cover file names and typed searches only") },
        };

        var lensRows = new List<(string Key, string Name, string State, string Note, int Raw, int Score, List<Ind> Inds)>();
        foreach (var (key, name) in Lenses)
        {
            var mine = present.Where(x => x.Lens == key).ToList();
            var raw = counted.Where(x => x.Lens == key).Sum(x => x.Pts);
            var pr = prereq[key];
            var met = pr.Count(x => x.Met);
            var state = met == pr.Length ? "assessed" : met == 0 && raw == 0 ? "unassessed" : "partial";
            var gaps = string.Join("; ", pr.Where(x => !x.Met).Select(x => x.Gap));
            var note = state == "assessed" ? "" : (state == "unassessed" ? "Not assessed: " : "Partly assessed: ") + gaps + ".";
            lensRows.Add((key, name, state, note, raw, Math.Min(LensCap, raw), mine));
        }
        var score = lensRows.Sum(x => x.Score);

        // tier
        var strongLenses = strong.Select(x => x.Lens).Distinct().Count();
        var overrideKind = criticalIoc is not null ? "critical_ioc" : seizeHit is not null ? "seize_on_match" : "";
        var breadthLenses = counted.Select(x => x.Lens).Distinct().Count();
        var tier = overrideKind.Length > 0 || (strongLenses >= 2 && (score >= SeizeScore || strong.Count >= SeizeStrong)) ? "SEIZE"
            : score >= ReviewScore || strong.Count >= 1 || (counted.Count >= BreadthIndicators && breadthLenses >= 2) ? "REVIEW" : "LOW";
        var verdictText = tier switch
        {
            "SEIZE" => "SEIZE — strong indicators in what was checked",
            "REVIEW" => "REVIEW ON SCENE — some indicators in what was checked",
            _ => "LOW PRIORITY — no strong indicators in what was checked",
        };
        var explanation = overrideKind == "critical_ioc" ? $"A live indicator match forces SEIZE whatever the score ({criticalIoc})."
            : overrideKind == "seize_on_match" ? $"An operator list marked seize-on-match matched ({acc[seizeHit!.Id].SeizeList}); SEIZE is forced whatever the score."
            : tier == "SEIZE" ? $"SEIZE needs strong reasons in two areas: {strong.Count} strong reason(s) across {strongLenses} areas."
            : strong.Count > 0 && strongLenses < 2 ? $"Score {score}, but only one area has strong reasons. SEIZE needs strong reasons in two areas."
            : strong.Count > 0 ? $"Score {score}, with {strong.Count} strong reason(s) in {strongLenses} areas. SEIZE also needs a score of {SeizeScore} or {SeizeStrong} strong reasons."
            : tier == "REVIEW" ? $"Score {score}: no strong reason was found; REVIEW comes from the score or from several kinds of presence."
            : "No strong reason was found in what was examined.";

        // reasons: class, then points, then id; at most two per lens, one per indicator
        int ClassRank(char c) => c switch { 'H' => 0, 'A' => 1, 'X' => 2, _ => 3 };
        bool Forced(Ind x) => acc[x.Id].SeizeList is not null || (criticalIoc is not null && x.Id is "c2-established" or "known-bad-image");
        var ordered = counted.OrderBy(x => Forced(x) ? 0 : 1).ThenBy(x => ClassRank(x.Cls)).ThenByDescending(x => x.Pts).ThenBy(x => x.Id, StringComparer.Ordinal).ToList();
        var reasons = new List<Ind>();
        foreach (var x in ordered)
            if (reasons.Count < 5 && reasons.Count(r => r.Lens == x.Lens) < 2) reasons.Add(x);

        // cited records: up to three per scoring indicator, text order then index (a shuffled input cites the same records)
        var cited = new Dictionary<string, (string Text, int Index)[]>(StringComparer.Ordinal);
        var citedMap = new Dictionary<int, SortedSet<string>>();
        foreach (var x in present)
        {
            var take = acc[x.Id].Cited.Distinct().OrderBy(c => c.Text, StringComparer.Ordinal).ThenBy(c => ContentKey(facts[c.Index]), StringComparer.Ordinal).ThenBy(c => c.Index).Take(SampleCap).ToArray();
            cited[x.Id] = take;
            if (counted.Contains(x))
                foreach (var c in take) { if (!citedMap.TryGetValue(c.Index, out var set)) citedMap[c.Index] = set = new(StringComparer.Ordinal); set.Add(RuleId + "#" + x.Id); }
        }
        var confMods = (strong.Count > 0 ? strong : counted).SelectMany(x => acc[x.Id].Modules).Distinct().OrderBy(x => x, StringComparer.Ordinal).ToList();
        var confidence = tier == "LOW" ? "" : confMods.Count >= 4 ? "Strong" : confMods.Count >= 2 ? "Moderate" : "Weak";

        // actions, fixed order
        var actions = new List<(string Level, string Text, string? Reason, string? Ref)>();
        string? FirstFinding(string id) => acc.TryGetValue(id, out var a) ? a.FindingIds.FirstOrDefault() : null;
        string Join(IEnumerable<string> s) => string.Join(", ", s.Take(3));
        if (c2Live.Count > 0) actions.Add(("act", CorrelationEngine.Esc($"A live connection to a listed address is open ({Join(c2Live)}). Isolate the network before anything else. Do not browse from this machine."), c2Established ? "c2-established" : "known-bad-image", FirstFinding("c2-established")));
        if (c2Attempt.Count > 0 && c2Live.Count == 0) actions.Add(("act", CorrelationEngine.Esc($"A connection attempt to a listed address was recorded ({Join(c2Attempt)}). Keep the machine off the network."), "c2-attempt", FirstFinding("c2-attempt")));
        if (fdeVolumes.Count > 0 || encryptors.Count > 0)
            actions.Add(("act", CorrelationEngine.Esc(fdeVolumes.Count > 0 ? $"Full-disk encryption is active on {Join(fdeVolumes)}. Do not power off. Capture RAM and the recovery key first." : $"An encryption program is running ({Join(encryptors)}). Do not power off. Capture RAM first."), null, null));
        if (encTools.Count > 0 || presentIds.Contains("enc-used") || presentIds.Contains("container"))
            actions.Add(("info", CorrelationEngine.Esc($"{(encTools.Count > 0 ? Join(encTools) : "An encryption tool")} present. Look for containers on external media and image them too."), presentIds.Contains("enc-used") ? "enc-used" : presentIds.Contains("container") ? "container" : "enc-tool", FirstFinding("enc-used")));
        foreach (var o in posture.OffHost.Take(3))
            actions.Add(("act", CorrelationEngine.Esc($"{V(o, "item")} is not on this disk ({V(o, "location")}). Seize or request it before leaving."), null, null));
        foreach (var p in cloud.Take(3)) actions.Add(("info", CorrelationEngine.Esc($"{p} sync present. Note the account for a legal request."), null, null));
        if (usbSerials.Count > 0) actions.Add(("act", CorrelationEngine.Esc($"{usbSerials.Count} USB device serial(s) recorded. Find and seize the device(s), starting with {usb.First()}."), null, null));
        if (presentIds.Contains("watchlist") || presentIds.Contains("wallet-used") || presentIds.Contains("wallet-present"))
            actions.Add(("act", "Record the wallet addresses and capture the wallet files. Do not transact.", presentIds.Contains("watchlist") ? "watchlist" : presentIds.Contains("wallet-used") ? "wallet-used" : "wallet-present", FirstFinding("wallet-used")));
        if (presentIds.Contains("autostart-user")) actions.Add(("act", "Programs auto-start from user folders. Preserve them before power-down.", "autostart-user", FirstFinding("autostart-user")));
        var ram = Ran("crossplatform.ramacquisition");
        if (tier != "LOW" && !ram) actions.Add(("act", "RAM was not captured. Run --capture-ram before shutdown if the machine stays on.", null, null));

        // not examined
        var notExamined = new List<string>();
        void Not(bool cond, string text) { if (cond && !notExamined.Contains(text)) notExamined.Add(text); }
        Not(!actsOn, "Correlation rules were switched off for this scan, so linked-act indicators were not evaluated.");
        Not(!fileCat, "The file-category scan did not run: installed tools, wallets, torrents and cloud-sync folders were not examined.");
        Not(!Ran("crossplatform.encryption"), "The encryption scan did not run: encrypted containers and full-disk encryption were not examined.");
        Not(!Ran("analyzers.liveioc", "crossplatform.liveioc"), "The live indicator check did not run: running programs and connections were not checked against any list.");
        Not(!Ran("analyzers.keywordhash"), "The keyword, PII and hash analyzer did not run.");
        Not(!docText, "Document text was not read (content extraction did not run), so keyword and PII hits cover file names and typed searches only.");
        Not(!hashList, "No known-bad hash set was loaded.");
        Not(!c2List, "No C2 indicator list was loaded.");
        Not(!yaraList, "No YARA rules were loaded.");
        Not(!cryptoList, "No crypto address watchlist was loaded.");
        Not(!kwList, "No keyword list was loaded.");
        Not(!ram, "RAM was not captured.");

        var tableSha = TableSha256();
        var fact = new Fact(CorrelationTable.ModuleId, Sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["verdict"] = tier,
            ["verdict_text"] = verdictText,
            ["override"] = overrideKind,
            ["score"] = score.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["lenses"] = Json(w =>
            {
                w.WriteStartArray();
                foreach (var l in lensRows)
                {
                    w.WriteStartObject();
                    w.WriteString("key", l.Key); w.WriteString("name", l.Name); w.WriteString("state", l.State); w.WriteString("state_note", l.Note);
                    w.WriteNumber("score", l.Score); w.WriteNumber("raw", l.Raw); w.WriteBoolean("capped", l.Raw > LensCap);
                    w.WriteStartArray("indicators");
                    foreach (var x in l.Inds)
                    {
                        var a = acc[x.Id];
                        var sup = x.SupersededBy.FirstOrDefault(presentIds.Contains);
                        w.WriteStartObject();
                        w.WriteString("id", x.Id); w.WriteString("label", x.Label); w.WriteString("class", x.Cls.ToString());
                        w.WriteNumber("pts", sup is null ? x.Pts : 0); w.WriteNumber("rows", a.Rows);
                        if (sup is not null) w.WriteString("superseded_by", sup);
                        w.WriteStartArray("finding_ids"); foreach (var id in a.FindingIds) w.WriteStringValue(id); w.WriteEndArray();
                        w.WriteStartArray("cited");
                        foreach (var c in cited[x.Id]) { w.WriteStartObject(); w.WriteString("module", facts[c.Index].ModuleId); w.WriteString("sub_artifact", facts[c.Index].SubArtifact); w.WriteString("text", c.Text); w.WriteEndObject(); }
                        w.WriteEndArray();
                        w.WriteEndObject();
                    }
                    w.WriteEndArray();
                    w.WriteEndObject();
                }
                w.WriteEndArray();
            }),
            ["reasons"] = Json(w =>
            {
                w.WriteStartArray();
                foreach (var x in reasons)
                {
                    var a = acc[x.Id];
                    var first = cited[x.Id].FirstOrDefault().Text;
                    var text = x.Label + (first is { Length: > 0 } ? ": " + first : "") + (a.Rows > 1 ? $" (+{a.Rows - 1} more)" : "") + (a.SeizeList is { } sl ? $"; operator {sl} is marked seize-on-match" : "");
                    w.WriteStartObject();
                    w.WriteString("reason_id", x.Id); w.WriteString("lens", x.Lens); w.WriteString("class", x.Cls.ToString()); w.WriteNumber("pts", x.Pts); w.WriteString("text", text);
                    w.WriteStartArray("finding_ids"); foreach (var id in a.FindingIds) w.WriteStringValue(id); w.WriteEndArray();
                    w.WriteStartArray("modules"); foreach (var m in a.Modules) w.WriteStringValue(m); w.WriteEndArray();
                    w.WriteEndObject();
                }
                w.WriteEndArray();
            }),
            ["tier_explanation"] = explanation,
            ["actions"] = Json(w =>
            {
                w.WriteStartArray();
                foreach (var (level, text, reason, @ref) in actions)
                {
                    w.WriteStartObject();
                    w.WriteString("level", level); w.WriteString("text", text);
                    if (reason is not null) w.WriteString("reason_id", reason);
                    if (@ref is not null) w.WriteString("source_ref", @ref);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
            }),
            ["handling_flags"] = Json(w =>
            {
                w.WriteStartObject();
                w.WriteStartArray("fde_volumes"); foreach (var v in fdeVolumes) w.WriteStringValue(CorrelationEngine.Esc(v)); w.WriteEndArray();
                w.WriteStartArray("running_encryptors"); foreach (var v in encryptors) w.WriteStringValue(CorrelationEngine.Esc(v)); w.WriteEndArray();
                w.WriteEndObject();
            }),
            ["confidence"] = confidence,
            ["confidence_modules"] = tier == "LOW" ? "" : string.Join(",", confMods),
            ["not_examined"] = Json(w => { w.WriteStartArray(); foreach (var n in notExamined) w.WriteStringValue(n); w.WriteEndArray(); }),
            ["caveat"] = Caveat,
            ["points_table_sha256"] = tableSha,
            ["label"] = Label,
            ["finding_id"] = FindingId,
        }, null);
        var line = $"Triage verdict: {tier}, score {score}/100, lenses {string.Join(", ", lensRows.Select(l => $"{l.Key} {l.Score} {l.State}"))}, points table sha256 {tableSha}";
        return new VerdictResult(fact, citedMap, $"evaluated, {tier} {score}", line);
    }

    /// <summary>A record's whole content, so two records with the same display text still sort the same in any input order.</summary>
    private static string ContentKey(Fact f) =>
        f.ModuleId + "\0" + f.SubArtifact + "\0" + string.Join("\u0001", f.Fields.OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => k.Key + "=" + k.Value));

    private static IEnumerable<string> StepModules(Fact finding)
    {
        if (V(finding, "steps") is not { Length: > 0 } json) yield break;
        JsonDocument? doc = null;
        try { doc = JsonDocument.Parse(json); } catch (JsonException) { }
        if (doc is null) yield break;
        using (doc)
            foreach (var s in doc.RootElement.EnumerateArray())
                if (s.TryGetProperty("module", out var m) && m.GetString() is { } mod) yield return mod;
    }

    private static string Json(Action<Utf8JsonWriter> write)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms)) write(w);
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    /// <summary>The canonical points table (ids, lenses, classes, points, supersession, caps, tier thresholds), hashed so a report states which weights produced it.</summary>
    internal static string TableSha256()
    {
        var sb = new StringBuilder();
        sb.Append($"cap={LensCap};seize={SeizeScore}/{SeizeStrong};review={ReviewScore}/{BreadthIndicators};strongact={StrongActPoints}\n");
        foreach (var x in Table) sb.Append($"{x.Id}|{x.Lens}|{x.Cls}|{x.Pts}|{string.Join(",", x.SupersededBy)}\n");
        foreach (var (rule, id) in RuleMap.OrderBy(x => x.Key, StringComparer.Ordinal)) sb.Append($"{rule}>{id}\n");
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()))).ToLowerInvariant();
    }
}
