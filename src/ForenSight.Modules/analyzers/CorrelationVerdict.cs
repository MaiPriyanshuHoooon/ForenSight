using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

// docs/gateways/triage-verdict.md §6: ONE deterministic Triage Verdict fact. Classed indicators, capped lens scores, a hard-reason tier gate. Display score never decides the tier alone.

/// <summary>The verdict fact, the records it cites (fact index to the indicator ids that cite it), the coverage status and the footprint line.</summary>
internal sealed record VerdictResult(Fact Fact, IReadOnlyDictionary<int, SortedSet<string>> Cited, string Status, string FootprintLine);

/// <summary>What the scan really did: module ids that ran clean, that failed or were cut short, and the sidecar list kinds that loaded entries.</summary>
internal sealed record VerdictEvidence(IReadOnlySet<string> Ran, IReadOnlySet<string> Failed, IReadOnlySet<string> Loaded)
{
    private const string LoadedPrefix = "Keyword/Hash: loaded ";

    /// <summary>Built from ScanRunner's module credits and the footprint's own "loaded {kind} 'file'" lines, which loaders write only after a file yielded entries.</summary>
    public static VerdictEvidence From(IReadOnlyList<ModuleRun> runs, FootprintLog footprint)
    {
        var loaded = new HashSet<string>(StringComparer.Ordinal);
        foreach (var e in footprint.Snapshot())
            if (e.Detail.StartsWith(LoadedPrefix, StringComparison.Ordinal) && e.Detail.IndexOf(" '", LoadedPrefix.Length, StringComparison.Ordinal) is var q and > 0)
                loaded.Add(e.Detail[LoadedPrefix.Length..q]);
        return new VerdictEvidence(
            runs.Where(r => r.IncompleteReason is null && !r.NotRun).Select(r => r.Id).ToHashSet(StringComparer.Ordinal),
            runs.Where(r => r.IncompleteReason is not null && !r.NotRun).Select(r => r.Id).ToHashSet(StringComparer.Ordinal),
            loaded);
    }
}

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
        new("yara@concealment", Hide, 'H', 8, "File matches a YARA rule"),
        new("yara@data", Data, 'H', 8, "File matches a YARA rule"),
        new("yara@money", Money, 'H', 8, "File matches a YARA rule"),
        new("yara@content", Content, 'H', 8, "File matches a YARA rule"),
    };

    // Sub-artifacts that map straight to an indicator; the ones that need record_type "installed item" are in InstalledSubMap.
    private static readonly Dictionary<string, string> SubMap = new(StringComparer.Ordinal)
    {
        ["Binary Integrity Heuristic"] = "heuristic", ["Suspicious Command Behaviour"] = "heuristic", ["Persistence Path Evasion"] = "autostart-user", ["Encrypted Archive"] = "enc-archive",
    };

    private static readonly Dictionary<string, string> InstalledSubMap = new(StringComparer.Ordinal)
    {
        ["Dark-Web Apps"] = "tor-present", ["VPN Apps"] = "vpn", ["P2P Apps"] = "p2p-installed", ["Encryption & Anti-Forensics"] = "enc-tool",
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
        public readonly Top Cited;
        public readonly SortedSet<string> Modules = new(StringComparer.Ordinal);
        public string? SeizeList;   // the ordinal-smallest flagged list that matched, so the text never depends on fact order
        public Acc(Func<int, string> key) => Cited = new Top(key);
    }

    private sealed class Cand { public string Text = ""; public int Index; public string? Key; }

    /// <summary>The first SampleCap cited records by (text, content key, index); the content key is built only when two texts tie.</summary>
    private sealed class Top
    {
        private readonly Func<int, string> _key;
        private readonly List<Cand> _l = new(SampleCap + 1);
        public Top(Func<int, string> key) => _key = key;
        public IEnumerable<(string Text, int Index)> Items => _l.Select(c => (c.Text, c.Index));

        public void Add(string text, int index)
        {
            Cand? mine = null;
            var at = _l.Count;
            for (var i = 0; i < _l.Count; i++)
            {
                var e = _l[i];
                var c = string.CompareOrdinal(text, e.Text);
                if (c == 0)
                {
                    mine ??= new Cand { Text = text, Index = index, Key = _key(index) };
                    e.Key ??= _key(e.Index);
                    c = string.CompareOrdinal(mine.Key, e.Key);
                    if (c == 0) c = index.CompareTo(e.Index);
                    if (c == 0) return;
                }
                if (c < 0) { at = i; break; }
            }
            if (at >= SampleCap) return;
            _l.Insert(at, mine ?? new Cand { Text = text, Index = index });
            if (_l.Count > SampleCap) _l.RemoveAt(SampleCap);
        }
    }

    private static string? V(Fact f, string k) => f.Fields.GetValueOrDefault(k);

    private static readonly string[] TextFields = { "path", "image", "executable", "remote_address", "address", "matchedValue", "app", "tool", "name", "client", "torrent_name", "volume_path", "title", "target_path", "local_path", "command", "url", "host", "provider" };

    /// <summary>Cited text with control characters (NULs from recovered slack, line breaks) removed, then escaped for any left-over format characters.</summary>
    private static string Cln(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (var c in s) { if (c is '\t' or '\r' or '\n') sb.Append(' '); else if (!char.IsControl(c)) sb.Append(c); }
        return CorrelationEngine.Esc(sb.ToString().Trim());
    }

    private static string Cite(Fact f) => TextOf(f) is var t && t == Cln(f.SubArtifact) ? t : Cln(f.SubArtifact + ": " + TextOf(f));

    private static readonly string[] SystemRoots = { "tmp", "private", "etc", "var", "usr", "bin", "sbin", "opt", "lib", "lib64", "proc", "sys", "dev", "boot", "srv", "run", "snap", "cores", "System", "Library", "Applications" };
    private static readonly string[] WinSystemDirs = { "Windows", "Program Files", "Program Files (x86)", "ProgramData", "$WINDOWS.~BT", "System Volume Information", "Recovery" };
    private static readonly string[] ToolDirs = { ".cache", ".npm", ".cargo", ".rustup", ".gradle", ".m2", ".nuget", ".dotnet", ".pyenv", ".rbenv", ".nvm", ".conda", ".claude", ".vscode", ".gem", ".bundle", ".node-gyp", ".cocoapods", ".oh-my-zsh", ".zsh_sessions" };
    private static readonly string[] ProjectToolDirs = { ".git", ".tox", ".venv" };   // tool bookkeeping wherever a project sits
    private static readonly string[] AppDataVendors = { "Temp", "Packages", "Microsoft", "Google", "Mozilla", "Programs", "Adobe", "npm", "Code", "pip", "JetBrains", "Apple", "Apple Computer", "Discord", "Slack", "Zoom", "Dropbox", "Spotify", "Nuitka", "NuGet", "Docker", "Postman", "Opera Software", "BraveSoftware", "Comms", "ConnectedDevices", "CrashDumps", "D3DSCache", "VirtualStore" };

    internal const string SystemFolder = "system folder", ToolCache = "tool cache", AppData = "app data", NoiseRule = "system-noise rule";

    /// <summary>Why a hit path is not a person's document (a system tree, a tool cache or app-data folder directly under a home, a noise rule), or null when it is one. Cloud-sync folders, trash and user-named hidden folders (~/.private, C:\stash, UNC shares, %APPDATA%\stash) DO count: they are where files get hidden.
    /// Ceiling: anything under ~/Library other than iCloud Drive and CloudStorage is treated as app data.</summary>
    internal static string? NotUserFileReason(string? path, Func<string, bool> noise)
    {
        if (string.IsNullOrEmpty(path)) return null;
        var parts = path.Split('/', '\\', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length > 3 && parts[0] == "System" && parts[1] == "Volumes" && parts[2] == "Data") parts = parts[3..];   // macOS Data volume
        if (parts.Length > 0 && SystemRoots.Contains(parts[0], StringComparer.Ordinal)) return SystemFolder;
        if (parts.Length > 1 && parts[0].EndsWith(':') && WinSystemDirs.Contains(parts[1], StringComparer.OrdinalIgnoreCase)) return SystemFolder;
        var home = HomeChildIndex(parts);
        if (home >= 0 && home < parts.Length)
        {
            var seg = parts[home];
            if (ToolDirs.Contains(seg, StringComparer.OrdinalIgnoreCase)) return ToolCache;
            if (seg.Equals("Library", StringComparison.OrdinalIgnoreCase) && !(home + 1 < parts.Length && parts[home + 1] is "CloudStorage" or "Mobile Documents")) return AppData;   // app data, except cloud-sync roots
            if (seg.Equals("AppData", StringComparison.OrdinalIgnoreCase) && home + 2 < parts.Length && AppDataVendors.Contains(parts[home + 2], StringComparer.OrdinalIgnoreCase)) return AppData;
        }
        if (parts.Any(p => ProjectToolDirs.Contains(p, StringComparer.OrdinalIgnoreCase))) return ToolCache;
        return noise(path) ? NoiseRule : null;
    }

    /// <summary>Index of the first segment inside a home folder (/Users/x, /home/x, /root, C:\Users\x), or -1 when the path is not under one.</summary>
    private static int HomeChildIndex(string[] parts) => parts switch
    {
        [var u, _, ..] when u.Equals("Users", StringComparison.OrdinalIgnoreCase) || u == "home" => 2,
        ["root", ..] => 1,
        [var d, var u, _, ..] when d.EndsWith(':') && u.Equals("Users", StringComparison.OrdinalIgnoreCase) => 3,
        _ => -1,
    };

    internal static string Cut(string v)
    {
        if (v.Length <= 160) return v;
        return v[..(char.IsHighSurrogate(v[159]) ? 159 : 160)];   // never split a surrogate pair
    }

    private static string TextOf(Fact f)
    {
        foreach (var k in TextFields)
            if (V(f, k) is { Length: > 0 } v) return Cln(Cut(v));
        return Cln(f.SubArtifact);
    }

    private static bool IsMobile(Fact f) => f.ModuleId.StartsWith("mobile.", StringComparison.Ordinal) || (V(f, "sourceModuleId")?.StartsWith("mobile.", StringComparison.Ordinal) ?? false);

    // Hits score only from what a person wrote: user-file text, or a typed search term. A URL, path or profile name in the same fact never counts.
    private static bool DocText(Fact f) => V(f, "sourceSubArtifact") == "Document Content" && V(f, "fieldName") == "text_content";
    private static bool TypedTerm(Fact f) => V(f, "sourceSubArtifact") == "Search Terms" && V(f, "fieldName") == "term";

    /// <summary>The list a hit came from when its loader flagged that list seize-on-match; only the two analyzers that own the lists may stamp it.</summary>
    private static string? SeizeLabel(Fact f) =>
        V(f, "seize_on_match") != "true" || f.ModuleId is not ("analyzers.keywordhash" or "analyzers.liveioc") ? null : f.SubArtifact switch
        {
            "Hash Match" or "Known-Bad Process Image" => $"hash set '{V(f, "listOrSet")}'",
            "Crypto Address Watchlist Hit" => $"crypto watchlist '{V(f, "listName")}'",
            "Keyword Hit" => $"keyword list '{V(f, "listName")}'",
            "Regex Hit" => $"regex list '{V(f, "listName")}'",
            _ => null,
        };

    private static bool Any(string dir) => SidecarPaths.ListFiles(dir).Count > 0;

    /// <summary>Evaluates the verdict over the facts and the findings the engine has built; actsOn is false only on the defensive path where correlation rules are switched off.
    /// A phone-only scan gets no verdict. evidence is what the scan really did; null (no ScanRunner) falls back to "a module ran if it emitted a fact" and "a list exists if its folder has a file".</summary>
    public static VerdictResult? Evaluate(IReadOnlyList<Fact> facts, IReadOnlyList<Fact> findings, IReadOnlyDictionary<int, string> refs, PostureResult posture,
        IReadOnlyDictionary<string, int> moduleRows, string sidecarBaseDirectory, bool actsOn, bool phoneOnly, VerdictEvidence? evidence = null, SelfIdentity? selfId = null)
    {
        if (phoneOnly) return null;   // a phone verdict is out of scope
        var self = selfId ?? SelfIdentity.None;
        var selfRows = 0;
        var outsideDocs = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var docNoise = NoiseClassifier.DocumentPathIsNoise(sidecarBaseDirectory);
        bool UserDoc(string? p) { if (NotUserFileReason(p, docNoise) is not { } why) return true; outsideDocs[why] = outsideDocs.GetValueOrDefault(why) + 1; return false; }
        var acc = new Dictionary<string, Acc>(StringComparer.Ordinal);
        Acc Get(string id) { if (!acc.TryGetValue(id, out var a)) acc[id] = a = new Acc(i => ContentKey(facts[i])); return a; }
        void Add(string id, int index, string? findingId, string text, string? module, string? seize = null)
        {
            var a = Get(id);
            a.Rows++;
            if (findingId is not null) a.FindingIds.Add(findingId);
            if (index >= 0) a.Cited.Add(text, index);
            if (module is not null && !module.StartsWith("analyzers.", StringComparison.Ordinal)) a.Modules.Add(module);
            if (seize is not null && (a.SeizeList is null || string.CompareOrdinal(seize, a.SeizeList) < 0)) a.SeizeList = seize;
        }

        string? criticalIoc = null;
        var fdeVolumes = new SortedSet<string>(StringComparer.Ordinal);
        var encryptors = new SortedSet<string>(StringComparer.Ordinal);
        var c2Live = new SortedSet<string>(StringComparer.Ordinal);
        var c2Attempt = new SortedSet<string>(StringComparer.Ordinal);
        var encTools = new SortedSet<string>(StringComparer.Ordinal);
        var cloud = new SortedSet<string>(StringComparer.Ordinal);
        var usb = new SortedSet<string>(StringComparer.Ordinal);
        var usbSerials = new HashSet<string>(StringComparer.Ordinal);
        bool Ran(params string[] m) => m.Any(x => evidence is null ? moduleRows.ContainsKey(x) : evidence.Ran.Contains(x));
        bool Failed(params string[] m) => evidence is not null && m.Any(evidence.Failed.Contains);
        var docText = Ran("crossplatform.contentextraction");
        var c2Established = false;
        foreach (var f in facts) if (f.ModuleId == "analyzers.liveioc" && f.SubArtifact == "C2 Endpoint Match" && f.Severity == Severity.CriticalIoc && !IsMobile(f)) c2Established = true;

        for (var i = 0; i < facts.Count; i++)
        {
            var f = facts[i];
            if (f.ModuleId == CorrelationTable.ModuleId || IsMobile(f) || (self.IsSelf(f) && ++selfRows > 0)) continue;   // the tool never scores itself
            if (f.SubArtifact == "Document Content") docText = true;
            if (V(f, "noise_class") is { Length: > 0 } && !(f.Severity is { } nsv && nsv >= Severity.Medium)) continue;   // a stamped row DropSystemNoise will remove, unless an analyzer scored it Medium or above
            var rt = V(f, "record_type");
            var src = V(f, "sourceModuleId") ?? f.ModuleId;
            if (f.Severity == Severity.CriticalIoc && Cite(f) is var ci && (criticalIoc is null || string.CompareOrdinal(ci, criticalIoc) < 0)) criticalIoc = ci;   // the ordinal smallest, never the first seen
            if (SubMap.TryGetValue(f.SubArtifact, out var mapped) || (rt == "installed item" && InstalledSubMap.TryGetValue(f.SubArtifact, out mapped)))
            {
                Add(mapped, i, null, TextOf(f), src);
                if (mapped == "enc-tool" && V(f, "app") is { } app && !CorrelationTable.IsWiperName(app)) encTools.Add(app);   // a wiper is not a container tool
                continue;
            }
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
                    Add("known-bad-image", i, null, TextOf(f), src, SeizeLabel(f));
                    break;
                case "YARA Hit":
                {
                    var lens = V(f, YaraLensMeta)?.Trim().ToLowerInvariant();
                    Add(lens is Hide or Data or Money or Content ? "yara@" + lens : "yara", i, null, TextOf(f), src);
                    break;
                }
                case "Hash Match":
                    Add("hash-match", i, null, TextOf(f), src, SeizeLabel(f));
                    break;
                case "Crypto Address Watchlist Hit":
                    Add("watchlist", i, null, TextOf(f), src, SeizeLabel(f));
                    break;
                case "Keyword Hit" or "Regex Hit" when TypedTerm(f) || (DocText(f) && UserDoc(V(f, "path"))):
                    Add("keyword", i, null, TextOf(f), src, SeizeLabel(f));
                    break;
                case "PII Hit" when DocText(f) && UserDoc(V(f, "path")) && V(f, "checksumValid") == "True" && V(f, "matchKind") is { } mk && mk.StartsWith("pii:", StringComparison.Ordinal)
                                    && Enum.TryParse<PiiKind>(mk[4..], out var kind) && FinancialKinds.Contains(kind):
                    Add("fin-number", i, null, TextOf(f), src);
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
                case "Crypto Wallet Files" or "Crypto Wallet Apps" or "Wallet Contents" when rt is null or "installed item": Add("wallet-present", i, null, TextOf(f), src); break;
                case "Cloud-Sync" when rt is "installed item" or "cloud account":
                    cloud.Add(V(f, "provider") ?? V(f, "app") ?? "a cloud-sync provider");
                    break;
                case "USB Device History":
                    if (V(f, "serial_number") is { Length: > 0 } sn)
                    {
                        usbSerials.Add(sn);
                        var vp = string.Join(" ", new[] { V(f, "vendor"), V(f, "product") }.Where(x => !string.IsNullOrWhiteSpace(x)));
                        if (new[] { vp, V(f, "device_name"), V(f, "physical_device"), V(f, "volume_name") }.FirstOrDefault(x => !string.IsNullOrWhiteSpace(x)) is { } nm) usb.Add(nm);
                    }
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
                    foreach (var ci in s.Cited) { a.Cited.Add(Cln(Cut(s.Sample)), ci); a.Modules.Add(facts[ci].ModuleId); }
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
                    foreach (var ci in idxs) if (facts[ci].ModuleId != CorrelationTable.ModuleId) a.Cited.Add(Cite(facts[ci]), ci);
            }

        // indicators in table order
        var present = Table.Where(x => acc.TryGetValue(x.Id, out var a) && a.Rows > 0).ToList();
        var presentIds = present.Select(x => x.Id).ToHashSet(StringComparer.Ordinal);
        var counted = present.Where(x => !x.SupersededBy.Any(presentIds.Contains)).ToList();
        var seizeHit = counted.FirstOrDefault(x => acc[x.Id].SeizeList is not null);
        var strong = counted.Where(x => x.Cls == 'H' || (x.Cls == 'A' && x.Pts >= StrongActPoints)).ToList();

        // lens states: what was examined (prerequisites), never inferred from the score
        string Gap(string what, params string[] m) => Failed(m) ? $"{what} failed" : $"{what} did not run";
        bool Loaded(string dir, params string[] kinds) => evidence is null ? Any(dir) : kinds.Any(evidence.Loaded.Contains);
        var c2List = Loaded(Path.Combine(sidecarBaseDirectory, "ioc", "c2-ips"), "c2 IP list", "C2 domain list") || (evidence is null && Any(Path.Combine(sidecarBaseDirectory, "ioc", "c2-domains")));
        var hashList = Loaded(Path.Combine(SidecarPaths.HashsetsDir(sidecarBaseDirectory), "known-bad"), "known-bad hashset", "known-bad mmap index");
        var yaraList = evidence is null ? Any(Path.Combine(sidecarBaseDirectory, "yara-rules")) : evidence.Loaded.Contains("YARA binary") && evidence.Loaded.Contains("YARA rules file");
        var cryptoList = Loaded(Path.Combine(sidecarBaseDirectory, "crypto-addresses"), "crypto address watchlist");
        var kwList = Loaded(Path.Combine(sidecarBaseDirectory, "keywords"), "keyword list", "regex list") || (evidence is null && Any(Path.Combine(sidecarBaseDirectory, "keywords-regex")));
        var fileCat = Ran("crossplatform.filecategory");
        var live = Ran("analyzers.liveioc", "crossplatform.liveioc");
        var enc = Ran("crossplatform.encryption");
        var kwHash = Ran("analyzers.keywordhash");
        var prereq = new Dictionary<string, (bool Met, string Gap)[]>
        {
            [Comp] = new[] { (actsOn, "correlation rules were switched off"), (live, Gap("the live indicator check", "analyzers.liveioc", "crossplatform.liveioc")), (c2List, "no C2 indicator list was loaded"), (hashList, "no known-bad hash set was loaded"), (yaraList, "no usable YARA rules were loaded") },
            [Hide] = new[] { (actsOn, "correlation rules were switched off"), (fileCat, Gap("the file-category scan", "crossplatform.filecategory")), (enc, Gap("the encryption scan", "crossplatform.encryption")) },
            [Data] = new[] { (actsOn, "correlation rules were switched off"), (fileCat, Gap("the file-category scan", "crossplatform.filecategory")) },
            [Money] = new[] { (cryptoList, "no crypto address watchlist was loaded"), (fileCat, Gap("the file-category scan", "crossplatform.filecategory")), (docText, "document text was not read") },
            [Content] = new[] { (kwHash, Gap("the keyword and hash analyzer", "analyzers.keywordhash")), (hashList, "no known-bad hash set was loaded"), (kwList, "no keyword list was loaded"), (docText, "document text was not read, so keyword and PII hits cover typed searches only") },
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
            var take = acc[x.Id].Cited.Items.ToArray();
            cited[x.Id] = take;
            if (counted.Contains(x))
                foreach (var c in take) { if (!citedMap.TryGetValue(c.Index, out var set)) citedMap[c.Index] = set = new(StringComparer.Ordinal); set.Add(RuleId + "#" + x.Id); }
        }
        var confMods = (strong.Count > 0 ? strong : reasons).SelectMany(x => acc[x.Id].Modules).Distinct().OrderBy(x => x, StringComparer.Ordinal).ToList();
        var confidence = tier == "LOW" ? "" : confMods.Count >= 4 ? "Strong" : confMods.Count >= 2 ? "Moderate" : "Weak";

        // actions, fixed order
        var actions = new List<(string Level, string Text, string? Reason, string? Ref)>();
        string? FirstFinding(string id) => acc.TryGetValue(id, out var a) ? a.FindingIds.FirstOrDefault() : null;
        string Join(IEnumerable<string> s) => string.Join(", ", s.Take(3));
        if (c2Live.Count > 0) actions.Add(("act", Cln($"A live connection to a listed address is open ({Join(c2Live)}). Isolate the network before anything else. Do not browse from this machine."), c2Established ? "c2-established" : "known-bad-image", FirstFinding("c2-established")));
        if (c2Attempt.Count > 0 && c2Live.Count == 0) actions.Add(("act", Cln($"A connection attempt to a listed address was recorded ({Join(c2Attempt)}). Keep the machine off the network."), "c2-attempt", FirstFinding("c2-attempt")));
        if (fdeVolumes.Count > 0 || encryptors.Count > 0)
            actions.Add(("act", Cln(fdeVolumes.Count > 0 ? $"Full-disk encryption is active on {Join(fdeVolumes)}. Do not power off. Capture RAM and the recovery key first." : $"An encryption program is running ({Join(encryptors)}). Do not power off. Capture RAM first."), null, null));
        if (encTools.Count > 0 || presentIds.Contains("enc-used") || presentIds.Contains("container"))
            actions.Add(("info", Cln($"{(encTools.Count > 0 ? Join(encTools) : "An encryption tool")} present. Look for containers on external media and image them too."), presentIds.Contains("enc-used") ? "enc-used" : presentIds.Contains("container") ? "container" : "enc-tool", FirstFinding("enc-used")));
        foreach (var o in posture.OffHost.Take(3))
            actions.Add(("act", Cln($"{V(o, "item")} is not on this disk ({V(o, "location")}). Seize or request it before leaving."), null, null));
        foreach (var p in cloud.Take(3)) actions.Add(("info", Cln($"{p} sync present. Note the account for a legal request."), null, null));
        if (usbSerials.Count > 0) actions.Add(("act", Cln($"{usbSerials.Count} USB device serial(s) recorded. Find and seize the device(s){(usb.Count > 0 ? ", starting with " + usb.First() : "")}."), null, null));
        if (presentIds.Contains("watchlist") || presentIds.Contains("wallet-used") || presentIds.Contains("wallet-present"))
            actions.Add(("act", "Record the wallet addresses and capture the wallet files. Do not transact.", presentIds.Contains("watchlist") ? "watchlist" : presentIds.Contains("wallet-used") ? "wallet-used" : "wallet-present", FirstFinding("wallet-used")));
        if (presentIds.Contains("autostart-user")) actions.Add(("act", "Programs auto-start from user folders. Preserve them before power-down.", "autostart-user", FirstFinding("autostart-user")));
        var ram = Ran("crossplatform.ramacquisition");
        if (tier != "LOW" && !ram) actions.Add(("act", "RAM was not captured. Run --capture-ram before shutdown if the machine stays on.", null, null));

        // not examined
        var notExamined = new List<string>();
        void Not(bool cond, string text) { if (cond && !notExamined.Contains(text)) notExamined.Add(text); }
        Not(outsideDocs.Count > 0, $"{outsideDocs.Values.Sum():N0} content hit(s) outside user document folders not scored ({string.Join(", ", outsideDocs.Select(kv => $"{kv.Key}: {kv.Value:N0}"))}).");
        Not(selfRows > 0, $"{selfRows:N0} row(s) from ForenSight's own run (its process, binary and output folder) were not scored.");
        Not(!actsOn, "Correlation rules were switched off for this scan, so linked-act indicators were not evaluated.");
        Not(!fileCat, $"The file-category scan {(Failed("crossplatform.filecategory") ? "failed" : "did not run")}: installed tools, wallets, torrents and cloud-sync folders were not examined.");
        Not(!enc, $"The encryption scan {(Failed("crossplatform.encryption") ? "failed" : "did not run")}: encrypted containers and full-disk encryption were not examined.");
        Not(!live, $"The live indicator check {(Failed("analyzers.liveioc", "crossplatform.liveioc") ? "failed" : "did not run")}: running programs and connections were not checked against any list.");
        Not(!kwHash, $"The keyword, PII and hash analyzer {(Failed("analyzers.keywordhash") ? "failed" : "did not run")}.");
        Not(!docText, "Document text was not read (content extraction did not run), so keyword and PII hits cover typed searches only.");
        Not(!hashList, "No known-bad hash set was loaded.");
        Not(!c2List, "No C2 indicator list was loaded.");
        Not(!yaraList, "No usable YARA rules were loaded (rules and the yara binary must both be present).");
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
                w.WriteStartArray("fde_volumes"); foreach (var v in fdeVolumes) w.WriteStringValue(Cln(v)); w.WriteEndArray();
                w.WriteStartArray("running_encryptors"); foreach (var v in encryptors) w.WriteStringValue(Cln(v)); w.WriteEndArray();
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
        var seizeLists = present.Select(x => acc[x.Id].SeizeList).Where(l => l is not null).Distinct().OrderBy(l => l, StringComparer.Ordinal).ToList();
        var line = $"Triage verdict: {tier}, score {score}/100, override={(overrideKind.Length > 0 ? overrideKind : "none")}, lenses {string.Join(", ", lensRows.Select(l => $"{l.Key} {l.Score} {l.State}"))}, points table sha256 {tableSha}"
            + (seizeLists.Count > 0 ? $"; seize-flagged lists matched: {string.Join(", ", seizeLists)}" : "");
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

    /// <summary>The canonical points table (ids, lenses, classes, points, supersession, caps, tier thresholds, and every map that routes a record to an indicator), hashed so a report states which weights produced it.</summary>
    internal static string TableSha256()
    {
        var sb = new StringBuilder();
        sb.Append($"cap={LensCap};seize={SeizeScore}/{SeizeStrong};review={ReviewScore}/{BreadthIndicators};strongact={StrongActPoints}\n");
        foreach (var x in Table) sb.Append($"{x.Id}|{x.Lens}|{x.Cls}|{x.Pts}|{string.Join(",", x.SupersededBy)}\n");
        foreach (var (name, map) in new[] { ("rule", RuleMap), ("sub", SubMap), ("installed", InstalledSubMap), ("posture", PostureMap) })
            foreach (var (k, id) in map.OrderBy(x => x.Key, StringComparer.Ordinal)) sb.Append($"{name}:{k}>{id}\n");
        sb.Append("financial:").Append(string.Join(",", FinancialKinds.OrderBy(k => k.ToString(), StringComparer.Ordinal))).Append('\n');
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()))).ToLowerInvariant();
    }
}
