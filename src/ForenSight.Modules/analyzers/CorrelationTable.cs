using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Analyzers;

// docs/decisions/correlation-engine.md §3.2-3.5: the engine is generic, everything it knows about a
// source or a story is DATA in this file. A new sub-artifact is one Projection row; a new playbook is
// one Playbook row. Nothing here reads a fact -- the engine does.

/// <summary>What a person (or an attacker) DID, in about twenty words.</summary>
internal enum ActKind
{
    Downloaded, Executed, FileSeen, Persisted, Installed, Connected, Listening, LoggedOn, LogonFailed,
    ExplicitLogon, Session, AccountCreated, AccountChanged, GroupChanged, LogCleared, ContainerMounted,
    Opened, DeviceConnected, Deleted, Command, Browsed, Flagged,
    // Phone triage (Gateways #26/#27): a message or call with another person, a calendar entry, a photo taken, a note written.
    Communicated, Scheduled, Captured, Wrote,
}

/// <summary>The seven stages a generic chain is read in (gateway §3.5).</summary>
internal enum Stage { Arrived, Ran, Persisted, Connected, Account, Hid, Opened }

/// <summary>What a timestamp means. Only Exact, List and Range-start may order steps or count in the heatmap.</summary>
internal enum TimeKind { Undated, Exact, List, Range, Bound }

/// <summary>The identifier slots a record can name. Two records link only through the SAME slot with an equal value. Sha1 is the content-hash slot: it also carries a file's SHA-256 (Norm.Sha256), and a 40-digit and a 64-digit digest never equal each other.</summary>
internal enum JoinKind { Path, Sha1, Vol, Endpoint, Pid, Sid, Name, Group, Actor, Parent, Target, NameSize, Fingerprint, User, Code, Url, Payee }

internal enum Norm { Path, CommandPath, Sha1, Sha256, Vol, Sid, Name, Endpoint, FileName, PidRef, Raw, VolPath, CommandTarget, ToolName, NameSize, Fingerprint, FileUrl, ShellPath, CronCommand, ParentDir, QuarantineTarget, AppStem, AppName, BundleApp, SearchTool, BundleStem, BrowserProfile, SudoTarget, CronUser, RootAlways, SystemScopeRoot, LoginEndpoint, TorrentContent, FileOwner, Counterpart, Code, Url, Payee, PayeeSelf, PayId, Sender, AttachHash }

/// <summary>How a step's item path relates to the previous step's: the candidate is the folder holding it, or sits inside the folder it names (equal counts).</summary>
internal enum PathRel { None, FolderOfPrev, InsidePrev }

/// <summary>How a link between two steps is made, derived from the join slot by <see cref="CorrelationTable.LinkOf"/>. SideBySide is account plus a window, no identifier, and is capped at Medium.</summary>
internal enum LinkType { Identity, Record, Value, SideBySide }

/// <summary>Facts about the object of an act, read once from its record (so a step filter never sees raw fields).</summary>
[Flags]
internal enum Traits
{
    None = 0, Removable = 1, NotTrusted = 2, HasEnd = 4, EndClamped = 8, Risk = 16, NetLogon = 64, JustCreated = 128,
    // Phone facts: read once from the record (Incoming..AlphaSender) or stamped in Finish from Contacts / Device (Saved..NoInstallRecord).
    Incoming = 256, Outgoing = 512, Sideloaded = 1024, TakeoverSms = 2048, TakeoverOther = 4096, AlphaSender = 16384,
    Saved = 32768, OwnNumber = 65536, NoInstallRecord = 131072, NoContacts = 262144,   // NoContacts: Contacts was never collected, so "not in Contacts" cannot be judged
}

/// <summary>Which catalogue family a program belongs to.</summary>
internal enum Family : byte { None, Anonymity, AntiForensic, Encryption, RemoteAccess, Crypto, Vault }

[Flags]
internal enum Sig { None = 0, Analyzer = 1, Always = 2, Catalogue = 4, Command = 8, Unsigned = 16, UserWritable = 32, Family = 64, Package = 128 }

/// <summary>The seven triage groups (gateway §3.4b), in display order.</summary>
internal enum Triage { Matches = 1, Hiding, Accounts, Internet, Crypto, Removable, Execution }

/// <summary>Which fields of a fact feed one join slot, and how they are normalised. The first non-empty field wins.</summary>
internal sealed record Key(JoinKind Kind, Norm Norm, string[] Fields);

/// <summary>How one (module, sub-artifact) becomes act events. Account entries read "sid:field", "name:field" or "profile:field".</summary>
internal sealed record Projection(
    ActKind Kind,
    TimeKind Time = TimeKind.Undated,
    string[]? TimeFields = null,
    string[]? Account = null,
    Key[]? Keys = null,
    string[]? EventIds = null,
    Func<Fact, bool>? When = null,
    string[]? Item = null,
    string[]? Process = null,
    string[]? Parent = null,
    string[]? Detail = null,
    Triage Group = Triage.Execution,
    Sig Sig = Sig.None,
    string? AlwaysReason = null,
    string[]? CommandFields = null,
    Func<ActEvent, bool>? SignalWhen = null,
    bool Corroborating = false,
    string[]? EndFields = null,
    string? Tag = null,
    bool NoCount = false);   // a second view of a fact already counted: feeds a playbook, never the activity counts

/// <summary>One step of a playbook. Step 0 is the anchor. Each later step links to the previous chosen step through
/// <see cref="On"/> (same slot, equal value); order is enforced on EVERY step, and the shared value on every link.</summary>
internal sealed record Step(
    string Name,
    ActKind[] Kinds,
    Func<ActEvent, bool>? Where = null,
    JoinKind? On = null,
    bool Optional = false,
    int BurstMin = 0,
    int BurstWindowMinutes = 0,
    int BurstRef = -1,
    bool AllowUndated = false,
    JoinKind? Also = null,
    bool Within = false,
    int WindowMinutes = 0,
    bool Distinct = false,
    bool FromTarget = false,
    bool Unordered = false,
    string? SkipNote = null,
    int From = -1,
    bool OtherVolume = false,
    Func<ActEvent, ActEvent, bool>? Pair = null,
    PathRel PathRel = PathRel.None,
    bool NoPrior = false)
{
    /// <summary>Same account and the act inside the previous account step's record-defined [start, end].</summary>
    public bool Contain => Within && On is null;
    /// <summary>Side by side with a window: account only, |delta| within the window, no order claim.</summary>
    public bool Windowed => WindowMinutes > 0 && On is null && !Within;
}

/// <summary>A named story. <see cref="SharedKey"/> forces every step to carry the anchor's value (Hayabusa trap #2).</summary>
internal sealed record Playbook(
    string Id,
    string Name,
    Triage Group,
    Step[] Steps,
    string[] OtherExplanations,
    JoinKind? SharedKey = null,
    bool Episodic = false,
    bool RequireSignal = false,
    string? Note = null,
    int MinSteps = 0,
    Func<ActEvent, string?>? AnchorBy = null,
    bool AnchorAccount = false,
    Func<ActEvent, bool>? AnchorFinal = null,   // judged in Finish, once every event is known (a Where runs at Observe, before the rest of the log is seen)
    Func<ActEvent?[], Severity>? Rate = null,   // when set, the rule decides its own severity from the chosen steps (null = step skipped)
    (int Step, string What, string Linked, string? Of)? Checked = null);   // coverage wording: candidates counted at Step, how many linked, and an optional all-rows total (Of = sub-artifact name)

internal static class CorrelationTable
{
    public const string ModuleId = "analyzers.correlation";
    public const string FindingSub = "Correlated Finding";
    public const string ActivitySub = "Activity Day";
    public const string CoverageSub = "Correlation Coverage";
    public const string OffHostSub = "Off-host Evidence";
    public const string Label = "Investigative lead, not a conclusion";
    public static readonly HashSet<string> ContactJudged = new(StringComparer.Ordinal) { "COR-PH1-01", "COR-PH5-01", "COR-PH6-01" };   // rules whose High needs the address book
    public const string DeferredW2 = "waiting for a projection";
    public const int FindingCapPerRule = 50;
    public const int HubDegree = 6;
    public const int PhoneHubDegree = 12;   // a counterpart or app named by more records than this is a hub (a close contact, a stock app), not a link

    private static string[] F(params string[] f) => f;
    private static Key K(JoinKind kind, Norm norm, params string[] fields) => new(kind, norm, fields);
    private static Key[] Ks(params Key[] keys) => keys;

    // ---- Stage map (gateway §3.5) ---------------------------------------------------------------

    public static Stage? StageOf(ActKind kind) => kind switch
    {
        ActKind.Downloaded or ActKind.DeviceConnected or ActKind.Installed => Stage.Arrived,
        ActKind.Executed or ActKind.Command or ActKind.Session => Stage.Ran,
        ActKind.Persisted => Stage.Persisted,
        ActKind.Connected or ActKind.Listening => Stage.Connected,
        ActKind.AccountCreated or ActKind.AccountChanged or ActKind.GroupChanged or ActKind.LoggedOn
            or ActKind.LogonFailed or ActKind.ExplicitLogon => Stage.Account,
        ActKind.LogCleared or ActKind.Deleted or ActKind.ContainerMounted => Stage.Hid,
        ActKind.Opened => Stage.Opened,
        _ => null,
    };

    public static string StagePhrase(Stage s) => s switch
    {
        Stage.Arrived => "arrived",
        Stage.Ran => "ran",
        Stage.Persisted => "set to start automatically",
        Stage.Connected => "connected to the network",
        Stage.Account => "account activity",
        Stage.Hid => "removed data",
        _ => "was opened",
    };

    /// <summary>Plain group name for the report; the raw enum stays in triage_group.</summary>
    public static string GroupLabel(Triage g) => g switch
    {
        Triage.Matches => "Indicator Matches",
        Triage.Hiding => "Data Hiding and Removal",
        Triage.Accounts => "Accounts and Sign-Ins",
        Triage.Internet => "Internet Activity",
        Triage.Crypto => "Cryptocurrency",
        Triage.Removable => "Removable Media and Sharing",
        _ => "Program Execution",
    };

    public static string KindLabel(ActKind k) => k switch
    {
        ActKind.LogonFailed => "Failed sign-in", ActKind.LoggedOn => "Sign-in", ActKind.ExplicitLogon => "Explicit-credential sign-in",
        ActKind.AccountCreated => "Account created", ActKind.AccountChanged => "Account changed", ActKind.GroupChanged => "Group changed",
        ActKind.LogCleared => "Log cleared", ActKind.ContainerMounted => "Container mounted", ActKind.DeviceConnected => "Device connected",
        ActKind.FileSeen => "File seen", ActKind.Deleted => "File deleted", ActKind.Downloaded => "Download", ActKind.Executed => "Program run",
        _ => k.ToString(),
    };

    /// <summary>Plural phrase for a burst step, with no raw enum name.</summary>
    public static string KindPlural(ActKind k) => k switch
    {
        ActKind.LogonFailed => "failed sign-ins", ActKind.Deleted => "file deletions", ActKind.Downloaded => "downloads", ActKind.Executed => "program runs",
        ActKind.LoggedOn => "sign-ins", ActKind.Connected => "connections", ActKind.FileSeen => "file entries", ActKind.Command => "commands",
        _ => KindLabel(k).ToLowerInvariant() + " events",
    };

    /// <summary>Plain words for a step's join key ("Path" is "same file"); a composite "A+B" joins both.</summary>
    public static string? LinkLabel(string? joinKey, ActKind kind, LinkType? link)
    {
        if (joinKey is null) return link switch { LinkType.SideBySide => "same account, close in time", LinkType.Value => "same account, during the session", _ => null };
        var accountAct = kind is ActKind.LoggedOn or ActKind.LogonFailed or ActKind.ExplicitLogon or ActKind.AccountCreated or ActKind.AccountChanged or ActKind.GroupChanged or ActKind.LogCleared or ActKind.Session;
        var parts = joinKey.Split('+').Select(k => k switch
        {
            "Path" => "same file", "Sha1" => "same hash", "Sid" => "same account", "Name" => accountAct ? "same account name" : "same name",
            "Vol" => "same volume", "Endpoint" => "same address", "Pid" => "same process", "Fingerprint" => "same device key",
            "User" => "same account", "Code" => "same code", "Url" => "same web address", "Payee" => "same payee", "Group" => "same group",
            "Actor" => "same account", "Parent" => "same parent program", "Target" => "same download target", "NameSize" => "same name and size",
            _ => "same value",
        }).Distinct().ToArray();
        return string.Join(" and ", parts);
    }

    /// <summary>The plain heading each rule's finding title carries before the object; a rule not listed uses its own name.</summary>
    public static string Meaning(string ruleId, string name) => ruleId switch
    {
        "COR-SVCUSER-01" or "COR-TASKUSER-01" => "Persistence",
        "COR-ROOTCRON-01" => "Persistence With Root Access",
        "COR-DROPPER-01" => "Downloaded Program Ran",
        "COR-DLRUN-01" => "Download Command Then Program Ran",
        "COR-SHELLDLRUN-01" => "Shell Download Then Program Ran",
        "COR-GATEKEEPER-01" => "Downloaded Program Opened",
        "COR-DOCPROG-01" => "Document Launched a Program",
        "COR-RAT-01" => "Remote Access Tool Ran",
        "COR-RATSCREEN-01" => "Remote-Control App Can See the Screen",
        "COR-SEARCHINST-01" => "Tool Searched For, Then Installed",
        "COR-APPGONE-01" => "Installed App No Longer Found",
        "COR-REMOTERUN-01" => "Remote Access Then New Program",
        "COR-C2ORIGIN-01" => "Connection to a Listed Address",
        "COR-PWGUESS-01" or "COR-ACCTREVIVE-01" => "Account Takeover Pattern",
        "COR-EXPLICITCRED-01" => "Sign-in With Another Account's Credentials",
        "COR-ACCTABUSE-01" => "New Administrator Account",
        "COR-SSHKEY-01" => "SSH Key Added and Used",
        "COR-COVER-01" or "COR-BROWSERWIPE-01" or "COR-VSSDEL-01" => "Deleted Evidence",
        "COR-DLDEL-01" => "Downloaded Then Deleted",
        "COR-ENCHIDE-01" => "Encrypted Container Use",
        "COR-ANON-01" => "Anonymous Browsing Tool",
        "COR-HIDDENVM-01" => "Virtual Machine With Disk Files",
        "COR-FLAGIN-01" => "Matched File Downloaded",
        "COR-FLAGOPEN-01" => "Matched File Opened",
        "COR-CLOUDHIT-01" => "Matched File in Cloud Sync",
        "COR-P2PSHARE-01" => "Matched File in File-Sharing Folder",
        "COR-WALLET-01" => "Crypto Wallet in Use",
        "COR-USBOUT-01" => "Same File on a USB Drive and in a User Folder",
        "COR-USBRUN-01" => "Program Ran From a USB Drive",
        "COR-ARCHIVESTAGE-01" => "Archive Placed in Cloud Sync",
        "COR-PH11-01" => "Media on a Hash List Sent On",
        _ => name,
    };

    /// <summary>The link strength a join slot gives: a SHA-1 or SID is an identity, a name is a value, no slot is side by side (account plus time), anything else is a record both rows name.</summary>
    public static LinkType LinkOf(JoinKind? on) => on switch
    {
        null => LinkType.SideBySide,
        JoinKind.Sha1 or JoinKind.Sid or JoinKind.Fingerprint or JoinKind.Payee => LinkType.Identity,
        JoinKind.Name or JoinKind.NameSize or JoinKind.User => LinkType.Value,
        _ => LinkType.Record,
    };

    /// <summary>A step's link: an interval-containment step is a record-defined range (Value); otherwise its slot decides.</summary>
    public static LinkType LinkOfStep(Step st) => st.Contain ? LinkType.Value : LinkOf(st.On);

    /// <summary>Gateway §3.4: an account-only link may join only the rare kinds (log cleared, account created or changed, group changed, failed-logon burst); a catalogue anti-forensic program run is also rare.</summary>
    public static bool AccountLinkAllowed(ActEvent a, ActEvent b) => IsRare(a) && IsRare(b);

    private static bool IsRare(ActEvent e) => IsRare(e.Kind) || (e.Kind == ActKind.Executed && (e.Family is Family.AntiForensic || IsAnonymityRun(e)))
        || (e.Kind == ActKind.Downloaded && IsAnonymityInstaller(e.Path))
        || e.Proj.Tag == "rootelev" || (e.Proj.Tag == "posixpersist" && IsStagingPath(e.Path)) || e.Signal == RecoveryDeletionSignal;   // a jump to root, a startup entry in a temporary folder and a recovery-point deletion are rare acts

    private static bool IsRare(ActKind k) => k is ActKind.LogCleared or ActKind.AccountCreated or ActKind.AccountChanged or ActKind.GroupChanged or ActKind.LogonFailed;

    // ---- Playbooks (P1: Account abuse; P2 adds rows here) ---------------------------------------

    private static bool IsAdminGroup(ActEvent e) =>
        e.Group is { } g && (g == "S-1-5-32-544" || g.EndsWith("-512", StringComparison.Ordinal) || g.EndsWith("-519", StringComparison.Ordinal));

    private static bool HumanCreator(ActEvent e) =>
        JoinKeys.IsHumanSid(e.Actor) && !string.Equals(e.Actor, e.Sid, StringComparison.OrdinalIgnoreCase);

    public static readonly Playbook[] Playbooks =
    {
        new("COR-ACCTABUSE-01", "New Administrator Account", Triage.Accounts,
            new[]
            {
                new Step("Account created", new[] { ActKind.AccountCreated }, HumanCreator),
                new Step("Added to Administrators", new[] { ActKind.GroupChanged }, IsAdminGroup, JoinKind.Sid),
                new Step("Signed in", new[] { ActKind.LoggedOn }, null, JoinKind.Sid),
                new Step("Failed sign-ins", new[] { ActKind.LogonFailed }, null, JoinKind.Name,
                    Optional: true, BurstMin: 5, BurstWindowMinutes: 10, BurstRef: 2),
            },
            new[]
            {
                "IT staff or a provisioning script creating a service account, adding it to Administrators and signing in to test it.",
                "The creating account may be a help-desk, installer or management-tool account.",
                "A mistyped password on a new account also gives failed sign-ins before the first success.",
            },
            SharedKey: JoinKind.Sid),

        new("COR-DROPPER-01", "Downloaded Program Ran", Triage.Execution,
            new[]
            {
                new Step("Downloaded", new[] { ActKind.Downloaded }),
                new Step("Program ran", new[] { ActKind.Executed }, null, JoinKind.Path),
                new Step("File hash recorded", new[] { ActKind.FileSeen }, HasHash, JoinKind.Path, AllowUndated: true),
                new Step("Copy of file found", new[] { ActKind.FileSeen }, e => HasHash(e) && IsStagingPath(e.Path) && (e.Traits & (Traits.NotTrusted | Traits.Risk)) != 0, JoinKind.Sha1, AllowUndated: true, Distinct: true),
                new Step("Set to start automatically", new[] { ActKind.Persisted }, null, JoinKind.Path, AllowUndated: true),
                new Step("Running now", new[] { ActKind.Executed }, RunningNow, JoinKind.Path, Optional: true, AllowUndated: true),
                new Step("Connected", new[] { ActKind.Connected }, null, JoinKind.Pid, Optional: true, AllowUndated: true),
            },
            new[]
            {
                "A portable app or updater that copies itself into AppData and adds a Run entry.",
                "A downloaded tool copied by the user and added to startup.",
            }),

        new("COR-RAT-01", "Remote-Control Tool Set Up", Triage.Internet,
            new[]
            {
                new Step("Remote-control program found", new[] { ActKind.Executed, ActKind.Downloaded, ActKind.Persisted }, e => e.Family == Family.RemoteAccess),
                new Step("Program ran", new[] { ActKind.Executed }, null, JoinKind.Path, AllowUndated: true),
                new Step("Set to start automatically", new[] { ActKind.Persisted }, null, JoinKind.Path, AllowUndated: true),
                new Step("Running now", new[] { ActKind.Executed }, RunningNow, JoinKind.Path, Optional: true, AllowUndated: true),
                new Step("Connected", new[] { ActKind.Connected }, null, JoinKind.Pid, Optional: true, AllowUndated: true),
            },
            new[]
            {
                "Remote support installed by the organisation.",
                "Remote access to this machine by its owner from another location.",
            }),

        new("COR-RATSCREEN-01", "Remote-Control App Allowed to Record the Screen", Triage.Internet,
            new[]
            {
                new Step("Allowed to record the screen", new[] { ActKind.Persisted }, e => e.Proj.Tag == "screengrant" && e.Family == Family.RemoteAccess),
                new Step("Installer downloaded", new[] { ActKind.Downloaded }, null, JoinKind.Name, Optional: true, AllowUndated: true, Unordered: true, From: 0),
                new Step("Allowed to control the computer", new[] { ActKind.Persisted }, e => e.Proj.Tag == "controlgrant", JoinKind.Name, Optional: true, AllowUndated: true, Unordered: true, From: 0),
                new Step("Program ran", new[] { ActKind.Executed }, null, JoinKind.Name, Optional: true, AllowUndated: true, Unordered: true, From: 0),
            },
            new[]
            {
                "Remote support from an employer's IT desk, or help from a relative.",
                "Remote access to this Mac by its owner from another location.",
            },
            Note: "macOS only. Shows that the permission was allowed, not that the screen was recorded or that anyone connected. Items link by app name. An installer with a version number in its name is not linked, and the permission is still reported. High when the permission is linked to a download, a control permission or a run; Medium on its own.",
            Rate: s => s.Skip(1).Any(x => x is not null) ? Severity.High : Severity.Medium),

        new("COR-SEARCHINST-01", "Privacy or Remote-Access Tool Searched For, Then Installed", Triage.Hiding,
            new[]
            {
                new Step("Searched for", new[] { ActKind.Browsed }, e => e.Proj.Tag == "toolsearch"),
                new Step("Installed", new[] { ActKind.Installed }, e => e.Proj.Tag == "pkginstall", JoinKind.Name,
                    Pair: (a, b) => a.Orderable && b.Orderable && b.Ticks >= a.Ticks && b.Ticks - a.Ticks <= TimeSpan.TicksPerDay),
                new Step("Program ran", new[] { ActKind.Executed }, null, JoinKind.Name, Optional: true),
            },
            new[]
            {
                "Encryption or remote-access software used for work or to protect personal files.",
                "An existing user looking up the program's website before an update.",
            },
            Note: "Covers known encryption, anonymity, wiping and remote-access tools named in a web search and installed within one day. Items link by program name. Only an installer package leaves an install record, so an application copied into place by hand is not linked. An install record can also be an update."),

        new("COR-APPGONE-01", "Downloaded App Installed, Used and No Longer Found", Triage.Execution,
            new[]
            {
                new Step("Installed", new[] { ActKind.Installed }, e => e.Proj.Tag == "pkginstall"),
                new Step("Downloaded", new[] { ActKind.Downloaded }, null, JoinKind.Name, Unordered: true, Pair: (a, b) => a.Orderable && b.Orderable && b.Ticks <= a.Ticks),
                new Step("Last used, and no longer found", new[] { ActKind.Executed }, e => e.Proj.Tag == "appgone", JoinKind.Name, AllowUndated: true, From: 0),
            },
            new[]
            {
                "Ordinary removal of software no longer needed.",
                "The application was moved to another folder or drive.",
            },
            Note: "macOS only. macOS records no removal date, so the last use is shown. Items link by application name.",
            Rate: _ => Severity.Low),

        new("COR-DLRUN-01", "Script Downloaded and Run", Triage.Internet,
            new[]
            {
                new Step("Download command ran", new[] { ActKind.Executed, ActKind.Command, ActKind.Persisted }, e => e.Target is not null),
                new Step("Command matched an indicator", new[] { ActKind.Flagged }, null, JoinKind.Target, Optional: true, AllowUndated: true),
                new Step("Downloaded file ran", new[] { ActKind.Executed }, null, JoinKind.Path, FromTarget: true),
                new Step("Set to start automatically", new[] { ActKind.Persisted }, null, JoinKind.Path, Optional: true, AllowUndated: true),
            },
            new[]
            {
                "Software installers and admin scripts fetch components the same way.",
                "A tool fetched by hand with the same command.",
            }),

        new("COR-SVCUSER-01", "New Service From a User Folder", Triage.Execution,
            new[]
            {
                new Step("Service installed", new[] { ActKind.Persisted }, e => e.Proj.Tag == "service" && IsStagingPath(e.Path)),
                new Step("Program ran", new[] { ActKind.Executed }, null, JoinKind.Path),
                new Step("Unsigned or downloaded", new[] { ActKind.FileSeen, ActKind.Downloaded }, e => e.Kind == ActKind.Downloaded || (e.Traits & Traits.NotTrusted) != 0, JoinKind.Path, Optional: true, AllowUndated: true, Unordered: true),
            },
            new[]
            {
                "Driver and hardware-utility installers register a service from a temporary folder.",
            }),

        new("COR-TASKUSER-01", "Scheduled Task Runs a User-Folder Program", Triage.Execution,
            new[]
            {
                new Step("Task set to run from user folder", new[] { ActKind.Persisted }, TaskWorthALook),
                new Step("Program ran", new[] { ActKind.Executed }, null, JoinKind.Path, AllowUndated: true),
                new Step("Running now", new[] { ActKind.Executed }, RunningNow, JoinKind.Path, Optional: true, AllowUndated: true),
                new Step("Connected", new[] { ActKind.Connected }, null, JoinKind.Pid, Optional: true, AllowUndated: true),
            },
            new[]
            {
                "A per-user updater (Zoom, Discord, Teams) registered by its installer.",
            }),

        new("COR-COVER-01", "Event Log Cleared", Triage.Hiding,
            new[]
            {
                new Step("Event log cleared", new[] { ActKind.LogCleared }, HumanClearer),
                new Step("Cleaner program ran", new[] { ActKind.Executed }, e => e.Family == Family.AntiForensic, WindowMinutes: 120),
                new Step("Wiper settings found", new[] { ActKind.FileSeen }, e => e.Proj.Tag == "wiper", JoinKind.Name, Optional: true, AllowUndated: true),
            },
            new[]
            {
                "Routine maintenance: an administrator clearing a log and running a cleaner on one day.",
                "A cleaner run for disk space, unrelated to the cleared log.",
            },
            Episodic: true,
            Note: "A log cleared by a system or machine account is not used. A program run known only from Prefetch has no account and cannot pair. Programs pair by name within 120 minutes. cipher /w is not checked."),

        new("COR-ENCHIDE-01", "Encrypted Container Program Used", Triage.Hiding,
            new[]
            {
                new Step("Container program ran", new[] { ActKind.Executed }, e => e.Family == Family.Encryption),
                new Step("Container in program history", new[] { ActKind.ContainerMounted }, null, JoinKind.Name, AllowUndated: true),
                new Step("Container confirmed encrypted", new[] { ActKind.Flagged }, e => e.Proj.Tag == "corroborated", JoinKind.Path, Optional: true, AllowUndated: true, Unordered: true),
                new Step("Opened on a volume", new[] { ActKind.Opened }, null, JoinKind.Path, Optional: true, AllowUndated: true, SkipNote: "volume not identified"),
                new Step("USB device connected", new[] { ActKind.DeviceConnected }, null, JoinKind.Vol, Optional: true, AllowUndated: true, Unordered: true,
                    SkipNote: "device not identified; {removable}volume serial {vol}"),
            },
            new[]
            {
                "Encryption used to protect personal or business data.",
            }),

        new("COR-DLDEL-01", "Downloaded, Then Deleted", Triage.Hiding,
            new[]
            {
                new Step("Downloaded", new[] { ActKind.Downloaded }),
                new Step("Matched an indicator", new[] { ActKind.Flagged }, null, JoinKind.Path, Optional: true, AllowUndated: true),
                new Step("Ran after download", new[] { ActKind.Executed }, null, JoinKind.Path, Optional: true),
                new Step("Deleted", new[] { ActKind.Deleted }, e => !e.Proj.Corroborating, JoinKind.Path),
                new Step("Deletion confirmed elsewhere", new[] { ActKind.Deleted }, e => e.Proj.Corroborating, JoinKind.Path, Optional: true, AllowUndated: true, Unordered: true),
            },
            new[]
            {
                "Routine tidying of the Downloads folder.",
                "An installer deleted after installation.",
            },
            RequireSignal: true,
            Note: "A deletion that bypassed the Recycle Bin, and a download that never ran and has no flag, are not checked."),

        new("COR-PWGUESS-01", "Failed Sign-Ins, Then Success", Triage.Accounts,
            new[]
            {
                new Step("Signed in over the network", new[] { ActKind.LoggedOn }, e => e.Endpoint is not null && (e.Traits & Traits.NetLogon) != 0),
                new Step("Failed sign-ins", new[] { ActKind.LogonFailed }, null, JoinKind.Name, BurstMin: 5, BurstWindowMinutes: 10, BurstRef: 0, Also: JoinKind.Endpoint),
            },
            new[]
            {
                "A forgotten, recently changed password.",
                "A stale saved credential in a mapped drive or service retrying.",
                "An address shared by many people (NAT, VPN gateway, jump host).",
                "A local tool, service, SSH tunnel or port-forward, which appear as 127.0.0.1.",
            },
            SharedKey: JoinKind.Name),

        new("COR-REMOTERUN-01", "Remote Session Ran New Programs", Triage.Accounts,
            new[]
            {
                new Step("Remote session", new[] { ActKind.Session }, e => e.Endpoint is not null),
                new Step("Program ran in session", new[] { ActKind.Executed }, e => IsStagingPath(e.Path) || e.Signal is not null, Within: true),
                new Step("Set to start automatically", new[] { ActKind.Persisted }, null, JoinKind.Path, Optional: true, AllowUndated: true),
            },
            new[]
            {
                "A remote-support or administrator session.",
                "The same account may have had another session open at the time.",
            },
            Episodic: true,
            Note: "The session record has no logon ID, so a program is tied to the session by account and time only."),

        new("COR-ANON-01", "Anonymity Tool Used", Triage.Internet,
            new[]
            {
                new Step("Anonymity tool ran", new[] { ActKind.Executed }, IsAnonymityRun),
                new Step("Installer downloaded", new[] { ActKind.Downloaded }, e => IsAnonymityInstaller(e.Path), WindowMinutes: 7 * 24 * 60, Optional: true),
                new Step("Running now", new[] { ActKind.Executed }, RunningNow, JoinKind.Path, Optional: true, AllowUndated: true, Unordered: true, From: 0),
                new Step("Local proxy port open", new[] { ActKind.Listening }, e => e.Proj.Tag == "torproxy", JoinKind.Pid, Optional: true, AllowUndated: true, Unordered: true),
            },
            new[]
            {
                "Ordinary privacy-focused browsing, such as for journalism or research.",
                "Tor Browser bundled with other software.",
            },
            Note: "Starts from a program run named in the anonymity list or run from a Tor Browser folder. One more step is needed: an installer download by the same profile within 7 days, a live process, or a listener on 127.0.0.1:9050 or 9150. The installer link is account plus time. Prefetch and Process Snapshot rows have no account and do not pair with the installer. Installers are recognised by file name and extension.",
            MinSteps: 2,
            AnchorBy: e => TorFolder(e.Path) ?? e.Name ?? e.Path,
            AnchorAccount: true),

        new("COR-FLAGOPEN-01", "Match in Opened File", Triage.Matches,
            new[]
            {
                new Step("Matched file", new[] { ActKind.Flagged }, FlaggedFile),
                new Step("Opened or run", new[] { ActKind.Opened, ActKind.Executed }, null, JoinKind.Path, AllowUndated: true),
                new Step("Arrival recorded", new[] { ActKind.Downloaded, ActKind.Opened }, e => e.Kind == ActKind.Downloaded || (e.Traits & Traits.Removable) != 0, JoinKind.Path, Optional: true, AllowUndated: true, Unordered: true, From: 0),
            },
            new[]
            {
                "The file was opened by an investigator, an antivirus program or a backup program.",
                "The file was opened before it matched an indicator.",
            },
            Note: "A personal-data match never starts this rule. A ShellBags folder entry matches its exact path only, not the files inside. The record does not show whether the file was opened before or after it was flagged."),

        new("COR-FLAGIN-01", "Match in Downloaded File", Triage.Matches,
            new[]
            {
                new Step("Matched file", new[] { ActKind.Flagged }, FlaggedFile),
                new Step("Arrived", new[] { ActKind.Downloaded, ActKind.Opened }, e => e.Kind == ActKind.Downloaded || (e.Traits & Traits.Removable) != 0, JoinKind.Path, AllowUndated: true),
                new Step("Removable device connected", new[] { ActKind.DeviceConnected }, null, JoinKind.Vol, Optional: true, AllowUndated: true, Unordered: true,
                    SkipNote: "device not identified; {removable}volume serial {vol}"),
            },
            new[]
            {
                "Received from a colleague or vendor.",
                "A security research sample set.",
            },
            Note: "A removable volume is recognised from the drive type the shell recorded; a drive reported as fixed is not recognised."),

        new("COR-C2ORIGIN-01", "Connection to an Address on an Indicator List", Triage.Internet,
            new[]
            {
                new Step("Connected to address on indicator list", new[] { ActKind.Flagged }, e => e.Proj.Tag == "c2" && e.Pid is not null && e.Pid != "0"),
                new Step("Owning program found", new[] { ActKind.Executed }, e => e.Proj.Tag is "snapshot" or "docchild" && e.Path is not null && !IsSystemTree(e.Path), JoinKind.Pid, AllowUndated: true, Pair: OwnerIsImage),   // pid reuse: the connection's owner must be this image
                new Step("Origin or start-up entry", new[] { ActKind.Downloaded, ActKind.Opened, ActKind.Persisted }, e => e.Kind != ActKind.Opened || (e.Traits & Traits.Removable) != 0, JoinKind.Path, AllowUndated: true),
            },
            new[]
            {
                "A stale or shared indicator (a CDN or cloud address) on an ordinary program.",
            },
            Note: "Needs a loaded command-and-control indicator list naming the address. The process ID links only within the one live pass. A connection with no owning process ID, a match with no owner command, and a program in the Windows or Program Files folders are not checked."),

        new("COR-USBOUT-01", "Same File on Removable Media and in User Folder", Triage.Removable,
            new[]
            {
                new Step("Opened from a removable volume", new[] { ActKind.Opened }, e => e.NameSize is not null && e.Vol is not null && (e.Traits & Traits.Removable) != 0 && !IsSystemTree(e.Path)),
                new Step("Same-name file in user folder", new[] { ActKind.Opened, ActKind.FileSeen },
                    e => e.Path is { } p && p.StartsWith("/users/", StringComparison.Ordinal) && (e.Proj.Corroborating || (e.Kind == ActKind.Opened && (e.Traits & Traits.Removable) == 0)),
                    JoinKind.NameSize, AllowUndated: true, OtherVolume: true),
                new Step("Removable device connected", new[] { ActKind.DeviceConnected }, null, JoinKind.Vol, Optional: true, AllowUndated: true, Unordered: true, From: 0,
                    SkipNote: "device not identified; {removable}volume serial {vol}"),
            },
            new[]
            {
                "A personal backup of the same files.",
                "The file may have been copied in from the removable volume, as its name and size do not show the direction.",
            },
            Note: "A copy is inferred from file name and size only; the direction cannot be told. Only drives the shell reports as removable are recognised. Files under 1 KB and program, system or housekeeping files (.exe .dll .sys .msi .msp .drv .ocx .cpl .scr .lnk .tmp .ini .inf .cat .mui) are not matched. When the target is the removable volume itself, its own File Activity Timeline row can fill step 1, so the copy may be one file. The device step needs a volume serial in USB history, which is empty on Windows 11.",
            AnchorBy: e => e.NameSize + "|" + e.Vol,
            AnchorAccount: true),

        new("COR-USBRUN-01", "Program Run From Removable Volume", Triage.Removable,
            new[]
            {
                new Step("Program ran", new[] { ActKind.Executed }, e => e.Vol is not null && !IsSystemTree(e.Path)),
                new Step("Volume is removable", new[] { ActKind.Opened }, e => (e.Traits & Traits.Removable) != 0, JoinKind.Vol, AllowUndated: true),
                new Step("Removable device connected", new[] { ActKind.DeviceConnected }, null, JoinKind.Vol, Optional: true, AllowUndated: true, Unordered: true,
                    SkipNote: "device not identified; {removable}volume serial {vol}"),
            },
            new[]
            {
                "Portable apps run from a personal USB drive.",
            },
            Note: "Needs the Prefetch executable path and volume serial. Only volumes the shell reports as removable are recognised. A drive letter never links.",
            AnchorBy: e => (e.Path ?? e.Name) + "|" + e.Vol),

        // ---- P5 / W2 playbooks (Linux, macOS and the remaining Windows rows) ----------------------------

        new("COR-ROOTCRON-01", "Root Access and Temporary-Folder Startup Entry", Triage.Accounts,
            new[]
            {
                new Step("Startup entry set to run from temporary folder", new[] { ActKind.Persisted }, e => e.Proj.Tag == "posixpersist" && IsStagingPath(e.Path) && (e.Account is not null || e.User is not null)),
                new Step("Same account switched to root", new[] { ActKind.Command }, e => e.Proj.Tag == "rootelev", null, Optional: true),
                new Step("Entry's account switched to root", new[] { ActKind.Command }, e => e.Proj.Tag == "rootelev", JoinKind.User, Optional: true, AllowUndated: true, From: 0),
            },
            new[]
            {
                "An administrator installing a service that keeps a helper in a temporary folder.",
                "The switch to root may be routine maintenance by the same account.",
            },
            Note: "One of the two root steps is needed: the same account (account alone, both acts rare) or the account the entry runs as. A startup entry has no time, so no order or window is claimed. A su line names no invoking account, so it links only by the account the entry runs as.",
            MinSteps: 2,
            AnchorAccount: true),

        new("COR-SHELLDLRUN-01", "Download and Run From Shell", Triage.Execution,
            new[]
            {
                new Step("Download command ran", new[] { ActKind.Command }, e => e.Proj.Tag == "shellhist" && e.Target is not null && UserOrStaging(e.Target)),
                new Step("Made executable or run", new[] { ActKind.Command, ActKind.Executed }, null, JoinKind.Path, AllowUndated: true, Unordered: true, FromTarget: true),
                new Step("Set to start automatically", new[] { ActKind.Persisted }, null, JoinKind.Path, Optional: true, AllowUndated: true, Unordered: true, FromTarget: true, From: 0),
            },
            new[]
            {
                "An administrator or developer fetching a tool by hand and running it.",
                "A setup script that fetches and starts a component the same way.",
            },
            Note: "Files link by the literal destination path, not by history line order, which is not recorded. A download to a relative or variable path, or piped straight into a shell with no file, cannot link and stays a single signal."),

        new("COR-SSHKEY-01", "SSH Key Added, Then Used", Triage.Accounts,
            new[]
            {
                new Step("Key listed as authorised", new[] { ActKind.Persisted }, e => e.Proj.Tag == "authkey"),
                new Step("Signed in with that key", new[] { ActKind.LoggedOn }, null, JoinKind.Fingerprint, NoPrior: true,
                    Pair: (k, l) => k.User is not null && string.Equals(k.User, l.Name, StringComparison.OrdinalIgnoreCase) && k.Ticks > 0 && l.Ticks >= k.Ticks && l.Ticks - k.Ticks <= 30 * TimeSpan.TicksPerDay),
            },
            new[]
            {
                "A key added by the account owner.",
                "A key added by an administrator or a provisioning tool.",
            },
            Note: "The link is the key fingerprint both records name. The sign-in must be to the account whose home holds the authorized_keys file, and only sign-ins after the file change count. The file change time can be set by its owner, so it is a lead and not proof of when the key was added. The key counts only when that change is before the sign-in and within 30 days of it, and not when the same key already signed in earlier. Any later edit refreshes the time of every key in the file. An entry with no file time does not start the rule. The macOS half cannot fire as no macOS module records authorized_keys.",
            AnchorAccount: true),

        new("COR-P2PSHARE-01", "Match in File-Sharing Folder", Triage.Removable,
            new[]
            {
                new Step("Matched file", new[] { ActKind.Flagged }, FlaggedFile),
                new Step("File or folder shared by file-sharing program", new[] { ActKind.FileSeen }, e => e.Proj.Tag == "torrent", JoinKind.Path, AllowUndated: true, PathRel: PathRel.FolderOfPrev),
            },
            new[]
            {
                "The file was downloaded for personal use and not shared.",
                "A shared folder that also holds unrelated files.",
            },
            Note: "The flagged file is, or sits inside, the file or folder named by an uploading torrent under its save location. A torrent that never uploaded, and files beside it, do not link. A renamed content folder, or a multi-file torrent without its own subfolder, cannot link."),

        new("COR-CLOUDHIT-01", "Match in Cloud-Sync Folder", Triage.Removable,
            new[]
            {
                new Step("Matched file", new[] { ActKind.Flagged }, FlaggedFile),
                new Step("Cloud-sync folder", new[] { ActKind.FileSeen }, e => e.Proj.Tag == "cloudroot", JoinKind.Path, AllowUndated: true, PathRel: PathRel.FolderOfPrev),
            },
            new[]
            {
                "An ordinary file that sits in a synced folder.",
                "A file placed in the folder by a colleague or the sync program.",
            },
            Note: "A personal-data match never starts this rule. The record shows the file sits in the synced folder, not that it was uploaded."),

        new("COR-ARCHIVESTAGE-01", "Archive in Cloud-Sync Folder", Triage.Removable,
            new[]
            {
                new Step("Archive file", new[] { ActKind.FileSeen }, e => e.Proj.Tag == "archive"),
                new Step("Cloud-sync folder", new[] { ActKind.FileSeen }, e => e.Proj.Tag == "cloudroot", JoinKind.Path, AllowUndated: true, PathRel: PathRel.FolderOfPrev),
            },
            new[]
            {
                "A routine backup, or a file sent to a colleague.",
            },
            Note: "No upload is identified for an archive that never sat in a sync folder. A copy on removable media is covered by the removable-media rule. The run of an archive program has no identifier tying it to one archive and is not checked."),

        new("COR-BROWSERWIPE-01", "Browser History Removed", Triage.Hiding,
            new[]
            {
                new Step("Site missing from history", new[] { ActKind.Browsed }, e => e.Proj.Tag == "missing"),
                new Step("Deleted history recovered", new[] { ActKind.Browsed }, e => e.Proj.Tag == "recovered", JoinKind.Name, AllowUndated: true, Unordered: true),
            },
            new[]
            {
                "The browser's own history expiry, or history cleared in the browser.",
            },
            Note: "A profile with only one of the two records does not count. The profile is matched by browser, profile folder name and home folder, so two accounts with a profile named Default stay apart. An anti-forensic program run is not paired as browser records have no account.",
            AnchorBy: e => e.Name),

        new("COR-HIDDENVM-01", "Virtual Machine With Disk Files", Triage.Hiding,
            new[]
            {
                new Step("Virtual machine registered", new[] { ActKind.FileSeen }, e => e.Proj.Tag == "vminv"),
                new Step("Disk file in machine folder", new[] { ActKind.FileSeen }, e => e.Proj.Tag == "vmdisk", JoinKind.Path, AllowUndated: true, PathRel: PathRel.InsidePrev),
            },
            new[]
            {
                "Local virtualisation for development or testing.",
            },
            Note: "The disk file must sit inside the folder of the machine's configuration file. Whether the disk is on removable or external storage is not part of this link."),

        new("COR-GATEKEEPER-01", "App Opened Past Gatekeeper", Triage.Execution,
            new[]
            {
                new Step("Quarantine flag removed", new[] { ActKind.Command }, e => e.Proj.Tag == "shellhist" && e.Name is not null && (e.Path?.EndsWith("/xattr", StringComparison.Ordinal) == true || !AppleSignedPath(e.Path))),   // an absolute xattr names the tool, not the target
                new Step("Downloaded", new[] { ActKind.Downloaded }, null, JoinKind.Name, Optional: true, AllowUndated: true, Unordered: true),
                new Step("App opened or set to start", new[] { ActKind.Executed, ActKind.Persisted }, null, JoinKind.Name, From: 0, AllowUndated: true),
            },
            new[]
            {
                "A trusted app opened for the first time after the Gatekeeper prompt.",
            },
            Note: "macOS downloads have a file name and no path, so items link by name (a value link, not an identity). The privacy-grant step is not checked. The app-ran branch links the App Usage name, or for an unrecognised app the last part of its bundle ID, so it fires only when that part is the .app name. An item under /System, /usr, /bin or /sbin does not start the rule."),

        new("COR-WALLET-01", "Crypto Wallet in Use", Triage.Crypto,
            new[]
            {
                new Step("Wallet program or file found", new[] { ActKind.FileSeen }, e => e.Proj.Tag == "walletapp"),
                new Step("Wallet holds seed phrase or public key", new[] { ActKind.FileSeen }, e => e.Proj.Tag == "walletkey", JoinKind.Path, AllowUndated: true, PathRel: PathRel.InsidePrev),
                new Step("Address on watchlist", new[] { ActKind.Flagged }, e => e.Proj.Tag == "walletaddr", JoinKind.Name, Optional: true, AllowUndated: true),
                new Step("Program ran", new[] { ActKind.Executed }, null, JoinKind.Name, Optional: true, AllowUndated: true, Unordered: true, From: 0),
            },
            new[]
            {
                "Ordinary personal cryptocurrency use.",
            },
            Note: "A wallet with no parsed seed phrase or extended public key does not count. A watchlist match has no file path, so it links by the address the wallet file lists.",
            AnchorBy: e => e.Name ?? e.Path,
            AnchorAccount: true),

        new("COR-DOCPROG-01", "Document Launched a Program", Triage.Execution,
            new[]
            {
                new Step("Document program started a command interpreter", new[] { ActKind.Executed }, e => e.Proj.Tag == "docchild"),
            },
            new[]
            {
                "A document add-in or an office program's update helper.",
            },
            Note: "One record names both the program and its parent. On macOS only a live process snapshot has a parent, so a launch that ended before the scan is not seen. A file the interpreter wrote and then ran is not followed.",
            AnchorBy: e => e.Parent + ">" + (e.Path ?? e.Name),
            AnchorAccount: true),

        new("COR-VSSDEL-01", "Recovery Points Deleted", Triage.Hiding,
            new[]
            {
                new Step("Recovery-point deletion command ran", new[] { ActKind.Executed, ActKind.Command }, e => e.Signal == RecoveryDeletionSignal),
                new Step("Event log cleared by same account", new[] { ActKind.LogCleared }, HumanClearer, WindowMinutes: 120, Optional: true),
            },
            new[]
            {
                "Routine backup rotation or a disk-cleanup script.",
            },
            Note: "The command alone is the finding. The list of shadow copies left on the machine is not used; it is empty on most hosts.",
            AnchorAccount: true),

        new("COR-ACCTREVIVE-01", "Disabled Account Re-Enabled", Triage.Accounts,
            new[]
            {
                new Step("Account enabled by another account", new[] { ActKind.AccountChanged }, e => e.Proj.Tag == "enabled" && HumanCreator(e)),
                new Step("Signed in", new[] { ActKind.LoggedOn }, null, JoinKind.Sid),
            },
            new[]
            {
                "An administrator re-enabling an account for a returning user.",
            },
            SharedKey: JoinKind.Sid,
            Note: "An enable logged within ten minutes after the same account was created is part of the creation and does not start the rule. The log records that the account was enabled, not how long it had been disabled.",
            AnchorFinal: e => (e.Traits & Traits.JustCreated) == 0),

        new("COR-EXPLICITCRED-01", "Sign-In With Another Account's Credentials", Triage.Accounts,
            new[]
            {
                new Step("Signed in with another account's credentials", new[] { ActKind.ExplicitLogon }, e => e.Proj.Tag == "explicit" && JoinKeys.IsHumanSid(e.Actor)),
                new Step("Program started within 15 minutes", new[] { ActKind.Executed }, null, JoinKind.User,
                    Pair: (a, b) => b.Orderable && a.Orderable && b.Ticks >= a.Ticks && b.Ticks - a.Ticks <= 15 * TimeSpan.TicksPerMinute && !string.Equals(a.Account, b.Account, StringComparison.OrdinalIgnoreCase)),
            },
            new[]
            {
                "A run-as for administrative work.",
                "A scheduled task started under a service account.",
            },
            Note: "The link is the target account's name (a value link, not an identity). A record with no target domain, such as a local loopback, does not start the rule.",
            AnchorAccount: true),

        // ---- Phones: records link only through an identifier both name; time only orders them ----
        new("COR-PH1-01", "One-Time Code Passed On", Triage.Accounts,
            new[]
            {
                new Step("One-time code received", new[] { ActKind.Communicated }, e => MsgKey(e, "msgcode", Traits.Incoming)),
                new Step("Same code sent within 30 minutes", new[] { ActKind.Communicated }, e => MsgKey(e, "msgcode", Traits.Outgoing), JoinKind.Code, Pair: CodePassedOn),
                new Step("Call with that person earlier", new[] { ActKind.Communicated }, e => e.Proj.Tag == "call" && (e.Traits & (Traits.Incoming | Traits.Outgoing)) != 0, JoinKind.Name, Optional: true, Unordered: true,
                    Pair: (a, b) => a.Orderable && b.Orderable && b.Ticks < a.Ticks),
                new Step("Sign-in alert from same sender", new[] { ActKind.Communicated }, e => e.Proj.Tag == "msgalert" && e.User is not null, JoinKind.User, Optional: true, Unordered: true, From: 0,
                    Pair: (a, b) => a.Orderable && b.Orderable && b.Ticks > a.Ticks),
            },
            new[]
            {
                "A code shared with family.",
                "A code for an account two people share.",
            },
            Note: "SMS and iMessage only; WhatsApp bodies are not collected. A new-login or password-changed message from the same sender ID (operator prefix such as VK- or AX- ignored) after the code is an optional step. The code is read next to OTP, one-time or verification-code wording, and an outgoing message links on its first 4-8 digit number. The recipient must be a full phone number or e-mail that is not the phone's own and not a short code or sender ID. High needs the earlier call and a recipient not in Contacts (Contacts must have been collected).",
            Rate: s => s[2] is not null && (s[1]!.Value.Traits & (Traits.Saved | Traits.NoContacts)) == 0 ? Severity.High : Severity.Medium,
            Checked: (0, "code messages received", "sent on", null)),

        new("COR-PH2-01", "Sideloaded App With Broad Access", Triage.Execution,
            new[]
            {
                new Step("Installed outside a store with broad access", new[] { ActKind.Installed },
                    e => (e.Traits & Traits.Sideloaded) != 0 && (e.Traits & (Traits.TakeoverSms | Traits.TakeoverOther)) != 0),
                new Step("Used after install", new[] { ActKind.Executed }, e => e.Proj.Tag == "appuse", JoinKind.Name, Optional: true),
            },
            new[]
            {
                "A work app installed by an IT department.",
                "A developer's test build.",
            },
            Note: "Android only. Tested on synthetic data and not yet seen on a real phone. The installer is not a store. SMS access is a granted permission; accessibility, notification-listener and device-admin access come from the phone's enabled-services settings and active-admin list, which are also not yet checked on a real phone. Launcher-icon and app-name rows are shown and not scored.",
            Rate: s => s[1] is not null && (s[0]!.Value.Traits & Traits.TakeoverSms) != 0 ? Severity.High : Severity.Medium,
            Checked: (0, "sideloaded with takeover access", "found", "Installed Applications")),

        AppFamily("COR-PH3-01", "Remote-Control App Installed, Then Used", Triage.Internet, Family.RemoteAccess, "remote-control",
            "Support from an employer's IT desk, or help given to a relative.",
            "Installed then used, linked by package. The caller who asked for the install shares no identifier with it and is not linked. An install with no usage is an unlinked signal, not a finding. An iPhone backup has no App Usage, so installs show only as unlinked signals. The SMS that carried the access code names no package and is not linked.",
            s => s[1] is not null && s[0]!.Value.Orderable ? Severity.High : Severity.Medium),

        new("COR-PH5-01", "Message Link Opened", Triage.Internet,
            new[]
            {
                new Step("Link received", new[] { ActKind.Communicated }, e => MsgKey(e, "msgurl", Traits.Incoming)),
                new Step("Link opened in browser", new[] { ActKind.Browsed }, e => e.Token is not null, JoinKind.Url),
            },
            new[]
            {
                "A link the person expected.",
                "A service message with a tracking link.",
            },
            Note: "Links on the exact link (scheme, www., trailing slash and host case ignored; path case and query kept), never on the site. A bare domain with no path or query links nothing. A message with several links uses the first. High when the sender is a full number not in Contacts (Contacts must have been collected) and not a registered sender ID. The app installed afterwards shows only when COR-PH2-01 or COR-PH3-01 fires on its own.",
            Rate: s => (s[0]!.Value.Traits & (Traits.Saved | Traits.AlphaSender | Traits.NoContacts)) == 0 && s[0]!.Value.Name is { } n && (n.Contains('@') || n.Length >= 8) ? Severity.High : Severity.Medium,
            Checked: (0, "links received", "opened in the browser", null)),

        new("COR-PH6-01", "Payment to Caller", Triage.Accounts,
            new[]
            {
                new Step("Call or message with a number", new[] { ActKind.Communicated }, e => (e.Proj.Tag is "call" or "message" or "payid") && e.Token is not null && (e.Traits & (Traits.Incoming | Traits.Outgoing)) != 0),
                new Step("Bank or UPI payment to that number", new[] { ActKind.Communicated }, e => e.Proj.Tag == "payment" && e.Token is not null, JoinKind.Payee),
            },
            new[]
            {
                "A payment to a friend, a relative or a delivery or service person the owner phoned.",
            },
            Note: "The payee named in a debit message (a 10-digit mobile number, an exact UPI ID or a checksum-valid wallet address) equals an earlier contact's number, or a UPI ID or wallet that contact sent in a message. High when that person is not in Contacts (Contacts must have been collected). Call length and app are shown as detail and not scored. An OTP message is never a payment.",
            Rate: s => (s[0]!.Value.Traits & (Traits.Saved | Traits.NoContacts)) == 0 ? Severity.High : Severity.Medium,
            Checked: (1, "debit messages naming a payee number", "name an earlier contact", null)),

        new("COR-PH11-01", "Media on a Hash List Sent On", Triage.Matches,
            new[]
            {
                new Step("Attachment matched hash list", new[] { ActKind.Flagged }, e => e.Proj.Tag == "mediahash" && e.Token is not null && e.Name is not null),
                new Step("Same file sent to another person", new[] { ActKind.Communicated }, e => MsgKey(e, "msgmedia", Traits.Outgoing), JoinKind.Code,
                    Pair: (a, b) => a.Orderable && b.Orderable && b.Ticks >= a.Ticks && b.Name is { } n && !string.Equals(n, a.Name, StringComparison.OrdinalIgnoreCase) && (b.Traits & Traits.OwnNumber) == 0),
            },
            new[] { "Media forwarded to police, a parent or a platform as a report." },
            Note: "Links by the attachment's SHA-256 (the first attachment of a message with several). The recipient must differ from the person the flagged copy came from or went to. Needs a hash list from the operator.",
            Rate: _ => Severity.High,
            Checked: (0, "flagged message attachments", "were forwarded to another contact", null)),

        AppFamily("COR-PH7-01", "Anonymity App Installed, Then Used", Triage.Hiding, Family.Anonymity, "anonymity",
            "Ordinary privacy use, such as a VPN or Tor for news or travel.",
            "Installed then used, linked by package. The list holds Tor, Orbot and Onion Browser names, not general VPN apps. An install with no usage, and every iPhone install, is an unlinked signal."),

        AppFamily("COR-PH8-01", "Crypto Wallet App Installed, Then Used", Triage.Crypto, Family.Crypto, "crypto-wallet",
            "Ordinary personal cryptocurrency use.",
            "Installed then used, linked by package. An app being present says nothing about holdings. An install with no usage, and every iPhone install, is an unlinked signal."),

        new("COR-PH17-01", "App Used, No Install Record", Triage.Hiding,
            new[] { new Step("App used with no install record", new[] { ActKind.Executed }, e => e.Proj.Tag == "appuse" && e.Family != Family.None) },
            new[] { "The owner uninstalled an app after using it.", "An update that replaced the package." },
            Note: "Covers remote control, anonymity, crypto wallet, hidden vault and wipe tool apps only. Reads as no install record found, never deleted. Judged only when Installed Applications was collected. High for a remote-control app.",
            AnchorFinal: e => (e.Traits & Traits.NoInstallRecord) != 0,
            Rate: s => s[0]!.Value.Family == Family.RemoteAccess ? Severity.High : Severity.Medium,
            Checked: (0, "catalogue-list apps used", "have no install record", null)),

        new("COR-PH31-01", "Account Set Up With Another Person's Code", Triage.Accounts,
            new[]
            {
                new Step("Messaging-app code received", new[] { ActKind.Communicated }, e => MsgKey(e, "msgcode", Traits.Incoming) && e.Name is not null && (e.Traits & Traits.AlphaSender) == 0),
                new Step("Account registered to that number", new[] { ActKind.Communicated }, e => e.Proj.Tag == "acct", JoinKind.Name, AllowUndated: true),
            },
            new[] { "A relative's WhatsApp or Telegram account set up on this phone." },
            Note: "Android only (no iPhone account list). Not yet seen on a real phone. Assumes the messaging app's account name is the phone number. A number that is one of this phone's own is left out. The account row has no time, so the link is the number only.",
            AnchorFinal: e => (e.Traits & Traits.OwnNumber) == 0,
            Rate: _ => Severity.High,
            Checked: (0, "messaging-app codes received from a person", "match an account on this phone", "Accounts")),

        AppFamily("COR-PH23-01", "Wipe Tool Installed, Then Used", Triage.Hiding, Family.AntiForensic, "wipe-tool",
            "Storage freed, or the phone prepared for sale.",
            "Secure-delete and file-shredder apps. Installed then used, linked by package. An install with no usage, and every iPhone install, is an unlinked signal."),

        AppFamily("COR-PH9-01", "Hidden-Vault App Installed, Then Used", Triage.Hiding, Family.Vault, "hidden-vault",
            "Personal photos stored privately.",
            "Calculator-vault and photo-hider apps. Installed then used, linked by package. An install with no usage, and every iPhone install, is an unlinked signal."),
    };

    private static Playbook AppFamily(string id, string name, Triage g, Family fam, string label, string other, string note, Func<ActEvent?[], Severity>? rate = null) =>
        new(id, name, g,
            new[]
            {
                new Step("App installed", new[] { ActKind.Installed }, e => e.Family == fam),
                new Step("Used", new[] { ActKind.Executed }, e => e.Proj.Tag == "appuse", JoinKind.Name),
            },
            new[] { other }, Note: note, Rate: rate, Checked: (0, "in the " + label + " list", "used", "Installed Applications"));

    public static string FamilyLabel(Family f) => f switch { Family.RemoteAccess => "remote-control", Family.Anonymity => "anonymity", Family.Crypto => "crypto-wallet", Family.Vault => "hidden-vault", Family.AntiForensic => "wipe-tool", _ => "catalogue" };

    private static bool MsgKey(ActEvent e, string tag, Traits dir) => e.Proj.Tag == tag && e.Token is not null && (e.Traits & dir) != 0;

    /// <summary>The same code, sent to someone else within 30 minutes: not the sender, not the phone's own number, not a short code.</summary>
    private static bool CodePassedOn(ActEvent a, ActEvent b) =>
        a.Orderable && b.Orderable && b.Ticks >= a.Ticks && b.Ticks - a.Ticks <= 30 * TimeSpan.TicksPerMinute
        && b.Name is { } n && !string.Equals(n, a.Name, StringComparison.OrdinalIgnoreCase) && (b.Traits & Traits.OwnNumber) == 0 && (n.Contains('@') || n.Length >= 8);

    /// <summary>A flagged item that names a file: a Medium-or-above hash, YARA, keyword, regex or known-bad-image hit. A PII hit never qualifies.</summary>
    /// <summary>The connection's owner is this image: the full path when both name one, else the tool name; a missing owner never matches.</summary>
    private static bool OwnerIsImage(ActEvent conn, ActEvent image) =>
        conn.OwnerPath is not null && image.Path is not null ? conn.OwnerPath == image.Path : conn.Name is not null && conn.Name == image.Name;

    private static bool FlaggedFile(ActEvent e) => e.Proj.Tag == "flagfile" && e.Signal is not null && e.Path is not null;

    /// <summary>A program run that is an anonymity tool: in the catalogue, or anything run from inside a Tor Browser folder.</summary>
    private static bool IsAnonymityRun(ActEvent e) => e.Family == Family.Anonymity || TorFolder(e.Path) is not null;

    /// <summary>The Tor Browser folder a path sits in (up to and including the folder), else null.</summary>
    internal static string? TorFolder(string? pathKey)
    {
        if (pathKey is null) return null;
        var at = pathKey.IndexOf("/tor browser/", StringComparison.Ordinal);
        return at < 0 ? null : pathKey[..(at + 12)];
    }

    private static readonly string[] AnonInstallerMarks = { "torbrowser", "tor-browser", "tor_browser", "tor browser" };
    private static readonly string[] InstallerExts = { ".exe", ".msi", ".dmg", ".apk", ".zip", ".tar.xz", ".iso", ".img", ".ova", ".jar" };
    private static readonly string[] AnonInstallerStarts = { "i2pinstall", "i2p-", "tails-", "whonix-" };

    /// <summary>A downloaded file whose name is an anonymity-tool installer; matched on the file name only.</summary>
    internal static bool IsAnonymityInstaller(string? pathKey)
    {
        if (pathKey is null) return false;
        var leaf = pathKey[(pathKey.LastIndexOf('/') + 1)..];
        if (!InstallerExts.Any(x => leaf.EndsWith(x, StringComparison.Ordinal))) return false;
        foreach (var m in AnonInstallerMarks) if (leaf.Contains(m, StringComparison.Ordinal)) return true;
        foreach (var m in AnonInstallerStarts) if (leaf.StartsWith(m, StringComparison.Ordinal)) return true;
        return false;
    }

    /// <summary>The signal text for a program in a user-writable folder.</summary>
    public const string UserWritableSignal = "Runs from a user-writable folder";

    /// <summary>The signal text a command that deletes recovery points carries (see <see cref="BehaviourRules.RecoveryDeletion"/>).</summary>
    public const string RecoveryDeletionSignal = "Command pattern: " + BehaviourRules.RecoveryDeletion;

    /// <summary>A log clear by a person's account: the built-in service accounts (SYSTEM, LOCAL SERVICE, NETWORK SERVICE) never anchor.</summary>
    private static bool HumanClearer(ActEvent e) => !IsServiceAccount(e.Actor) && !IsServiceAccount(e.Account);

    private static bool IsServiceAccount(string? a) =>
        a is not null && (a.EndsWith("S-1-5-18", StringComparison.OrdinalIgnoreCase) || a.EndsWith("S-1-5-19", StringComparison.OrdinalIgnoreCase)
            || a.EndsWith("S-1-5-20", StringComparison.OrdinalIgnoreCase) || a is "name:system" or "name:local service" or "name:network service" || a.EndsWith("$", StringComparison.Ordinal));   // a machine account ends in $

    /// <summary>A loopback logon against one of these is a service retrying, not a person guessing: machine accounts, the built-in service identities, anonymous logon and the DWM-/UMFD- session accounts.</summary>
    public static bool NotAPerson(string? account, string? name, string? sid) =>
        IsServiceAccount(account) || IsServiceAccount(sid) || IsServiceAccount(name is null ? null : "name:" + name)
        || name is "anonymous logon" || (name is not null && (name.StartsWith("dwm-", StringComparison.Ordinal) || name.StartsWith("umfd-", StringComparison.Ordinal)));

    /// <summary>Only the Amcache projection carries a SHA-1 on a file-seen row; a 64-digit SHA-256 (File Hash, Document Content) joins copies but is not the Amcache record this step reads.</summary>
    private static bool HasHash(ActEvent e) => e.Sha1 is { Length: 40 };

    /// <summary>A live process row: it has a pid and no act time.</summary>
    private static bool RunningNow(ActEvent e) => e.Pid is not null && !e.Orderable;

    /// <summary>A scheduled task in a staging folder that is unsigned or untrusted, or whose command carries a signal other than the folder itself (a trusted per-user updater is left out).</summary>
    private static bool TaskWorthALook(ActEvent e) =>
        e.Proj.Tag == "task" && IsStagingPath(e.Path)
        && ((e.Traits & Traits.NotTrusted) != 0 || (e.Signal is { } s && !s.StartsWith(UserWritableSignal, StringComparison.Ordinal)));

    // ---- Projections -----------------------------------------------------------------------------

    private static readonly string[] WinArt = { "windows.artifacts", "windows.artifacts.lab" };
    private static readonly string[] WinEvt = { "windows.eventlogs", "windows.eventlogs.lab" };
    private static readonly string[] Analyzers =
        { "analyzers.keywordhash", "analyzers.liveioc", "analyzers.osartifacts", "analyzers.encryption", "analyzers.carvedname" };

    private static readonly Dictionary<(string Module, string Sub), Projection[]> _projections = BuildProjections();

    /// <summary>Per-sub-artifact projection lookup, O(1) per fact.</summary>
    public static IReadOnlyDictionary<(string Module, string Sub), Projection[]> Projections => _projections;

    private static Dictionary<(string, string), Projection[]> BuildProjections()
    {
        var d = new Dictionary<(string, string), Projection[]>();
        void Add(string[] modules, string sub, params Projection[] p) { foreach (var m in modules) d[(m, sub)] = p; }
        string[] Os = { "crossplatform.osmetrics" }, Live = { "crossplatform.liveioc" }, Cat = { "crossplatform.filecategory" },
                 Br = { "crossplatform.browser" }, Del = { "crossplatform.deletedfiles" }, Enc = { "crossplatform.encryption" };

        // -- Windows execution and file-use evidence
        Add(WinArt, "Amcache", new Projection(ActKind.FileSeen, TimeKind.Bound, F("key_last_write_utc"),
            Keys: Ks(K(JoinKind.Path, Norm.Path, "path"), K(JoinKind.Sha1, Norm.Sha1, "sha1")),
            Item: F("path", "key"), Detail: F("Publisher|publisher", "Product|product_name"), Sig: Sig.Catalogue));
        Add(WinArt, "BAM/DAM", new Projection(ActKind.Executed, TimeKind.Exact, F("last_execution_utc"),
            Account: F("sid:user_sid"), Keys: Ks(K(JoinKind.Path, Norm.Path, "image_path"), K(JoinKind.Sid, Norm.Sid, "user_sid"), K(JoinKind.Name, Norm.ToolName, "image_path")),
            Item: F("image_path"), Process: F("image_path"), Sig: Sig.UserWritable | Sig.Catalogue));
        Add(WinArt, "Prefetch", new Projection(ActKind.Executed, TimeKind.List, F("last_run_times_utc"),
            Keys: Ks(K(JoinKind.Name, Norm.ToolName, "executable"), K(JoinKind.Path, Norm.Path, "executable_path"), K(JoinKind.Vol, Norm.Vol, "volume_serial")),
            Item: F("executable"), Process: F("executable"), Detail: F("Run count|run_count"), Sig: Sig.Catalogue));
        Add(WinArt, "UserAssist", new Projection(ActKind.Executed, TimeKind.Exact, F("last_executed_utc"),
            Account: F("name:user"), Keys: Ks(K(JoinKind.Path, Norm.Path, "name_rot13_decoded"), K(JoinKind.Name, Norm.ToolName, "name_rot13_decoded")),
            Item: F("name_rot13_decoded"), Process: F("name_rot13_decoded"), Detail: F("Run count|run_count"),
            Sig: Sig.UserWritable | Sig.Catalogue));
        Add(WinArt, "Shimcache", new Projection(ActKind.FileSeen, TimeKind.Bound, F("last_modified_utc"),
            Keys: Ks(K(JoinKind.Path, Norm.Path, "path")), Item: F("path"), Sig: Sig.Catalogue));
        Add(WinArt, "Run Keys", new Projection(ActKind.Persisted, TimeKind.Bound, F("key_last_write_utc"),
            Keys: Ks(K(JoinKind.Path, Norm.CommandPath, "executable", "command"), K(JoinKind.Target, Norm.CommandTarget, "command")), Item: F("executable", "command"),
            Process: F("executable", "command"), Detail: F("Entry name|name", "Registry hive|hive"),
            Sig: Sig.UserWritable | Sig.Unsigned | Sig.Command | Sig.Catalogue, CommandFields: F("command")));
        Add(WinArt, "Scheduled Tasks", new Projection(ActKind.Persisted, TimeKind.Bound, F("registration_date"),
            Account: F("name:author"), Keys: Ks(K(JoinKind.Path, Norm.CommandPath, "executable", "exec_command"), K(JoinKind.Target, Norm.CommandTarget, "exec_command", "exec_arguments")),
            Item: F("executable", "exec_command"), Process: F("executable", "exec_command"), Detail: F("Task|task_name", "Trigger|trigger_summary"),
            Sig: Sig.UserWritable | Sig.Unsigned | Sig.Command | Sig.Catalogue, CommandFields: F("exec_command", "exec_arguments"), Tag: "task"));
        Add(WinArt, "ShellBags", new Projection(ActKind.Opened, TimeKind.Bound, F("key_last_write_utc"),
            Account: F("name:user"), Keys: Ks(K(JoinKind.Path, Norm.Path, "resolved_path")), Item: F("resolved_path", "bag_path")));
        var lnk = new Projection(ActKind.Opened, TimeKind.Bound, F("accessed_utc", "modified_utc"),
            Account: F("profile:source_file"),
            Keys: Ks(K(JoinKind.Path, Norm.Path, "target_path"), K(JoinKind.Vol, Norm.Vol, "volume_serial_number"), K(JoinKind.NameSize, Norm.NameSize, "target_path", "file_size_bytes")),
            Item: F("target_path"), Detail: F("Drive type|drive_type"));
        Add(WinArt, "LNK Files", lnk);
        Add(WinArt, "JumpList (AutomaticDestinations)", lnk);
        Add(WinArt, "JumpList (CustomDestinations)", lnk);

        // -- Windows event logs (act time = the person's act; user_sid is the WRITER and is never read, CLAUDE.md 1b)
        Add(WinEvt, "Logon Events",
            new Projection(ActKind.LoggedOn, TimeKind.Range, F("first_event_utc", "time_created_utc"), Account: F("sid:data_TargetUserSid", "name:data_TargetUserName"),
                EventIds: F("4624"), Keys: Ks(K(JoinKind.Sid, Norm.Sid, "data_TargetUserSid"), K(JoinKind.Name, Norm.Name, "data_TargetUserName"),
                    K(JoinKind.Endpoint, Norm.LoginEndpoint, "data_IpAddress")),
                Item: F("data_TargetUserName"), Detail: F("Logon type|logon_type|data_LogonType", "From address|data_IpAddress"), Group: Triage.Accounts),
            new Projection(ActKind.LogonFailed, TimeKind.Exact, F("time_created_utc"), Account: F("name:data_TargetUserName"),
                EventIds: F("4625"), Keys: Ks(K(JoinKind.Name, Norm.Name, "data_TargetUserName"), K(JoinKind.Endpoint, Norm.LoginEndpoint, "data_IpAddress")),
                Item: F("data_TargetUserName"), Detail: F("From address|data_IpAddress"), Group: Triage.Accounts),
            new Projection(ActKind.ExplicitLogon, TimeKind.Exact, F("time_created_utc"), Account: F("sid:data_SubjectUserSid"),
                EventIds: F("4648"), Keys: Ks(K(JoinKind.Actor, Norm.Sid, "data_SubjectUserSid"), K(JoinKind.Name, Norm.Name, "data_TargetUserName"), K(JoinKind.User, Norm.Name, "data_TargetUserName")),
                When: f => TargetResolved(f), Item: F("data_TargetUserName"), Group: Triage.Accounts, Tag: "explicit"),   // a target with a domain is a real second identity
            new Projection(ActKind.ExplicitLogon, TimeKind.Exact, F("time_created_utc"), Account: F("sid:data_SubjectUserSid"),
                EventIds: F("4648"), Keys: Ks(K(JoinKind.Actor, Norm.Sid, "data_SubjectUserSid"), K(JoinKind.Name, Norm.Name, "data_TargetUserName")),
                When: f => !TargetResolved(f), Item: F("data_TargetUserName"), Group: Triage.Accounts));
        Add(WinEvt, "Account Changes",
            new Projection(ActKind.AccountCreated, TimeKind.Exact, F("time_created_utc"), Account: F("sid:data_SubjectUserSid"), EventIds: F("4720"),
                Keys: Ks(K(JoinKind.Sid, Norm.Sid, "data_TargetSid"), K(JoinKind.Actor, Norm.Sid, "data_SubjectUserSid"), K(JoinKind.Name, Norm.Name, "data_TargetUserName")),
                Item: F("data_TargetUserName"), Group: Triage.Accounts, Sig: Sig.Always, AlwaysReason: "Account created", SignalWhen: HumanCreator),
            new Projection(ActKind.AccountChanged, TimeKind.Exact, F("time_created_utc"), Account: F("sid:data_SubjectUserSid"), EventIds: F("4722"),
                Keys: Ks(K(JoinKind.Sid, Norm.Sid, "data_TargetSid"), K(JoinKind.Actor, Norm.Sid, "data_SubjectUserSid"), K(JoinKind.Name, Norm.Name, "data_TargetUserName")),
                Item: F("data_TargetUserName"), Group: Triage.Accounts, Tag: "enabled"),
            new Projection(ActKind.AccountChanged, TimeKind.Exact, F("time_created_utc"), Account: F("sid:data_SubjectUserSid"), EventIds: F("4726"),
                Keys: Ks(K(JoinKind.Sid, Norm.Sid, "data_TargetSid"), K(JoinKind.Actor, Norm.Sid, "data_SubjectUserSid"), K(JoinKind.Name, Norm.Name, "data_TargetUserName")),
                Item: F("data_TargetUserName"), Group: Triage.Accounts),
            new Projection(ActKind.GroupChanged, TimeKind.Exact, F("time_created_utc"), Account: F("sid:data_SubjectUserSid"), EventIds: F("4728", "4732", "4756"),
                Keys: Ks(K(JoinKind.Sid, Norm.Sid, "data_MemberSid"), K(JoinKind.Group, Norm.Sid, "data_TargetSid"), K(JoinKind.Actor, Norm.Sid, "data_SubjectUserSid")),
                Item: F("data_MemberName", "data_MemberSid"), Detail: F("Group|data_TargetUserName"), Group: Triage.Accounts,
                Sig: Sig.Always, AlwaysReason: "Account added to an administrator group", SignalWhen: IsAdminGroup));
        Add(WinEvt, "Log Tampering", new Projection(ActKind.LogCleared, TimeKind.Exact, F("time_created_utc"),
            Account: F("sid:data_SubjectUserSid", "name:data_SubjectUserName"), EventIds: F("1102", "104"),
            Keys: Ks(K(JoinKind.Actor, Norm.Sid, "data_SubjectUserSid")), Item: F("data_Channel", "channel"), Group: Triage.Hiding,
            Sig: Sig.Always, AlwaysReason: "Event log cleared"));
        var exec4688 = new Projection(ActKind.Executed, TimeKind.Exact, F("first_event_utc", "time_created_utc"), Account: F("sid:data_SubjectUserSid"), EventIds: F("4688"),
            Keys: Ks(K(JoinKind.Path, Norm.Path, "data_NewProcessName"), K(JoinKind.Name, Norm.ToolName, "data_NewProcessName"), K(JoinKind.Parent, Norm.Path, "data_ParentProcessName"), K(JoinKind.Actor, Norm.Sid, "data_SubjectUserSid"),
                K(JoinKind.Target, Norm.CommandTarget, "data_CommandLine"), K(JoinKind.User, Norm.Name, "data_SubjectUserName")),
            Item: F("data_NewProcessName"), Process: F("data_NewProcessName"), Parent: F("data_ParentProcessName"),
            Sig: Sig.UserWritable | Sig.Command | Sig.Catalogue, CommandFields: F("data_CommandLine"));
        Add(WinEvt, "Process Execution",
            exec4688 with { When = f => !DocSpawn(f, "data_ParentProcessName", "data_NewProcessName") },
            exec4688 with { When = f => DocSpawn(f, "data_ParentProcessName", "data_NewProcessName"), Tag = "docchild" },
            new Projection(ActKind.Command, TimeKind.Exact, F("first_event_utc", "time_created_utc"), EventIds: F("4104", "4103"), Keys: Ks(K(JoinKind.Target, Norm.CommandTarget, "data_ScriptBlockText", "script_text")),
                Item: F("channel"), Sig: Sig.Command, CommandFields: F("data_ScriptBlockText", "script_text")));
        Add(WinEvt, "Service Installs", new Projection(ActKind.Persisted, TimeKind.Exact, F("time_created_utc"), Account: F("sid:data_SubjectUserSid"),
            EventIds: F("7045", "4697"), Keys: Ks(K(JoinKind.Path, Norm.CommandPath, "data_ImagePath", "data_ServiceFileName")),
            Item: F("data_ServiceName"), Process: F("data_ImagePath", "data_ServiceFileName"), Sig: Sig.UserWritable | Sig.Catalogue, Tag: "service"));
        var session = new Projection(ActKind.Session, TimeKind.Range, F("first_event_utc", "time_created_utc"), Account: F("name:user_account"),
            Keys: Ks(K(JoinKind.Endpoint, Norm.Endpoint, "data_Address")), Item: F("user_account"), Detail: F("From address|data_Address"), Group: Triage.Accounts,
            EndFields: F("logoff_time_utc", "last_event_utc"));
        Add(WinEvt, "RDP Sessions", session);
        Add(WinEvt, "Interactive Sessions", session with { Detail = null });   // a LOCAL address is no endpoint, so only a remote session carries one
        Add(WinEvt, "Task Events",
            new Projection(ActKind.Persisted, TimeKind.Exact, F("time_created_utc"), Account: F("name:data_UserContext"), EventIds: F("106", "140"),
                Keys: Ks(K(JoinKind.Name, Norm.Name, "data_TaskName")), Item: F("data_TaskName")),
            new Projection(ActKind.Executed, TimeKind.Exact, F("time_created_utc"), EventIds: F("200"),
                Keys: Ks(K(JoinKind.Path, Norm.CommandPath, "data_ActionName")), Item: F("data_ActionName"), Process: F("data_ActionName"),
                Sig: Sig.UserWritable | Sig.Catalogue));

        // -- File-system sources (gateway §3.1a): corroborating only, read lazily in Finish, never an anchor, a signal or a count
        Projection Fs(ActKind kind, Triage g, Func<Fact, bool> when, string[]? time, string[] item, string[] detail, string[] pathFields, TimeKind tk = TimeKind.Undated, string[]? acct = null, Key? extra = null) =>
            new(kind, tk, time, Account: acct, Keys: extra is null ? Ks(K(JoinKind.Path, Norm.VolPath, pathFields)) : Ks(K(JoinKind.Path, Norm.VolPath, pathFields), extra), When: when, Item: item, Detail: detail, Group: g, Corroborating: true);
        bool Usn(Fact f, bool del) => !IsFsSummary(f) && HasToken(f.Fields.GetValueOrDefault("change_types"), "FileDelete") == del;
        var usnItem = F("path", "file_name");
        var usnDetail = F("Changes|change_types", "MFT record|mft_entry_number");
        Add(new[] { "windows.artifacts.lab" }, "NTFS $UsnJrnl",
            Fs(ActKind.Deleted, Triage.Hiding, f => Usn(f, true), F("first_change_utc"), usnItem, usnDetail, F("path"), TimeKind.Exact),
            Fs(ActKind.FileSeen, Triage.Matches, f => Usn(f, false), F("first_change_utc"), usnItem, usnDetail, F("path"), TimeKind.Exact));
        Add(new[] { "windows.artifacts.lab" }, "File Activity Timeline",
            Fs(ActKind.FileSeen, Triage.Matches, f => !IsFsSummary(f), F("si_created_utc"), usnItem, F("MFT record|record_number", "Size (bytes)|file_size_bytes"), F("path"), TimeKind.Bound,
                F("vprofile:path"), K(JoinKind.NameSize, Norm.NameSize, "file_name", "file_size_bytes")));
        Add(Del, "NTFS $MFT (Deleted)",
            Fs(ActKind.Deleted, Triage.Hiding, _ => true, null, F("original_path", "path", "file_name"),
                F("Last metadata change|si_mft_changed_utc", "MFT record|record_number", "Size (bytes)|size_bytes"), F("original_path", "path"), acct: F("name:user_account")));
        Add(new[] { "macos.artifacts.lab" }, "macOS FSEvents",
            Fs(ActKind.Deleted, Triage.Hiding, f => HasToken(f.Fields.GetValueOrDefault("event_flags_decoded"), "Removed"), null, F("path"), F("Events|event_flags_decoded", "Records merged|record_count"), F("path")),
            Fs(ActKind.FileSeen, Triage.Matches, f => !HasToken(f.Fields.GetValueOrDefault("event_flags_decoded"), "Removed"), null, F("path"), F("Events|event_flags_decoded", "Records merged|record_count"), F("path")));

        // -- Cross-platform collectors
        Add(Os, "USB Device History", new Projection(ActKind.DeviceConnected, TimeKind.List, F("connect_times", "last_connected", "first_connected"),
            Keys: Ks(K(JoinKind.Vol, Norm.Vol, "volume_serial")), Item: F("physical_device", "product", "device_name"),
            Detail: F("Serial|serial_number", "Volume serial|volume_serial"), Group: Triage.Removable));
        Add(Os, "Installed Applications", new Projection(ActKind.Installed, TimeKind.Bound, F("key_last_write_utc"),
            Keys: Ks(K(JoinKind.Path, Norm.Path, "install_location")), Item: F("name")));
        Add(Os, "Recently Logged-On Users", new Projection(ActKind.LoggedOn, TimeKind.Bound, F("key_last_write_utc"),
            Account: F("sid:sid"), Keys: Ks(K(JoinKind.Sid, Norm.Sid, "sid")), Item: F("user"), Group: Triage.Accounts));
        Add(Del, "Recycle Bin", new Projection(ActKind.Deleted, TimeKind.Exact, F("deletion_time_utc"), Account: F("sid:user_sid", "profile:user_home"),
            Keys: Ks(K(JoinKind.Path, Norm.Path, "original_path")), Item: F("original_path", "deleted_name"), Group: Triage.Hiding));
        Add(Del, "Trash", new Projection(ActKind.Deleted, TimeKind.Exact, F("deletion_time_utc"), Account: F("profile:user_home"),
            Keys: Ks(K(JoinKind.Path, Norm.Path, "original_path")), Item: F("original_path", "deleted_name"), Group: Triage.Hiding));
        Add(Live, "Network Connections",
            new Projection(ActKind.Listening, Keys: Ks(K(JoinKind.Endpoint, Norm.Endpoint, "local_address"), K(JoinKind.Pid, Norm.Raw, "pid")),
                When: f => IsListen(f) && !IsTorProxy(f), Item: F("local_address"), Process: F("owner_command"), Group: Triage.Internet),
            new Projection(ActKind.Listening, Keys: Ks(K(JoinKind.Endpoint, Norm.Endpoint, "local_address"), K(JoinKind.Pid, Norm.Raw, "pid")),
                When: f => IsListen(f) && IsTorProxy(f), Item: F("local_address"), Process: F("owner_command"), Group: Triage.Internet, Tag: "torproxy"),
            new Projection(ActKind.Connected, Keys: Ks(K(JoinKind.Endpoint, Norm.Endpoint, "remote_address"), K(JoinKind.Pid, Norm.Raw, "pid")),
                When: f => !IsListen(f), Item: F("remote_address"), Process: F("owner_command"), Detail: F("State|state"), Group: Triage.Internet));
        var snapshot = new Projection(ActKind.Executed,
            Keys: Ks(K(JoinKind.Path, Norm.Path, "image"), K(JoinKind.Name, Norm.ToolName, "image"), K(JoinKind.Pid, Norm.Raw, "pid"), K(JoinKind.Parent, Norm.PidRef, "ppid"), K(JoinKind.Target, Norm.CommandTarget, "cmdline")),
            Item: F("image"), Process: F("image"), Parent: F("parent_process"), Sig: Sig.UserWritable | Sig.Catalogue, Tag: "snapshot");
        Add(Live, "Process Snapshot", snapshot with { When = f => !DocSpawn(f, "parent_process", "image") }, snapshot with { When = f => DocSpawn(f, "parent_process", "image"), Tag = "docchild" });
        Add(Live, "Persistence (Live Snapshot)", new Projection(ActKind.Persisted, Account: F("name:run_as_account"),
            Keys: Ks(K(JoinKind.Path, Norm.CommandPath, "target"), K(JoinKind.Target, Norm.CommandTarget, "target")), Item: F("target", "name"), Process: F("target"),
            Detail: F("Type|type", "Entry|name"), Sig: Sig.UserWritable | Sig.Command | Sig.Catalogue, CommandFields: F("target")));
        Add(Live, "Binary Integrity", new Projection(ActKind.FileSeen, Keys: Ks(K(JoinKind.Path, Norm.Path, "path")), Item: F("path")));

        // -- File categories (catalogue hits are FileSeen with Bound times)
        Projection Cp(Triage g, Sig sig = Sig.None, string? why = null) =>
            new(ActKind.FileSeen, TimeKind.Bound, F("modified_utc", "created_utc"), Keys: Ks(K(JoinKind.Path, Norm.Path, "path")),
                Item: F("matched_name", "path", "app"), Detail: F("Program|app"), Group: g, Sig: sig, AlwaysReason: why);
        Add(Cat, "Dark-Web Apps", Cp(Triage.Internet, Sig.Always, "Anonymity-network program found"));
        Add(Cat, "Encryption & Anti-Forensics",
            Cp(Triage.Hiding, Sig.Always, "Encryption or data-removal program found") with { When = f => !IsToolRecord(f) },
            new Projection(ActKind.ContainerMounted, TimeKind.Bound, F("config_last_written_utc"),
                Account: F("profile:config_source"), Keys: Ks(K(JoinKind.Path, Norm.Path, "volume_path"), K(JoinKind.Name, Norm.ToolName, "tool")), When: f => RecordType(f) == "container history",
                Item: F("volume_path"), Detail: F("Tool|tool"), Group: Triage.Hiding, Sig: Sig.Always, AlwaysReason: "Container program history lists an encrypted volume"),
            new Projection(ActKind.FileSeen, TimeKind.Bound, F("config_last_written_utc"),
                Account: F("profile:config_source"), Keys: Ks(K(JoinKind.Name, Norm.ToolName, "tool")), When: f => RecordType(f) == "anti-forensic tool config",
                Item: F("tool"), Detail: F("Free-space overwrite|free_space_overwrite_enabled"), Group: Triage.Hiding, Sig: Sig.Always, AlwaysReason: "Data-removal program is configured", Tag: "wiper"));
        Add(Cat, "VPN Apps", Cp(Triage.Internet));
        Add(Cat, "Messaging Apps", Cp(Triage.Internet));
        Add(Cat, "Gaming Apps", Cp(Triage.Execution));
        Add(Cat, "P2P Apps", Cp(Triage.Removable) with { When = f => RecordType(f) != "torrent activity" },
            new Projection(ActKind.FileSeen, Keys: Ks(K(JoinKind.Path, Norm.TorrentContent, "save_path", "torrent_name")), When: f => RecordType(f) == "torrent activity" && long.TryParse(f.Fields.GetValueOrDefault("bytes_uploaded"), out var up) && up > 0,   // a folder is "shared" only when the client uploaded
                Item: F("torrent_name", "save_path"), Detail: F("Uploaded (bytes)|bytes_uploaded"), Group: Triage.Removable, Tag: "torrent"));
        Add(Cat, "Cloud-Sync", Cp(Triage.Removable) with { Keys = Ks(K(JoinKind.Path, Norm.Path, "path", "cloud_root", "local_path")), Tag = "cloudroot" });
        Projection Wl(string tag, params Key[] extra) => Cp(Triage.Crypto) with { Account = F("profile:path"), Tag = tag, Keys = Ks(new[] { K(JoinKind.Path, Norm.Path, "path") }.Concat(extra).ToArray()) };
        Add(Cat, "Crypto Wallet Apps", Wl("walletapp", K(JoinKind.Name, Norm.ToolName, "app")));
        Add(Cat, "Crypto Wallet Files", Wl("walletapp", K(JoinKind.Name, Norm.ToolName, "app")));
        Add(Cat, "Wallet Contents", Wl("walletkey", K(JoinKind.Name, Norm.Raw, "address")) with { When = HasKeyMaterial }, Wl("walletplain", K(JoinKind.Name, Norm.Raw, "address")) with { When = f => !HasKeyMaterial(f) });
        Add(Cat, "Virtual Machine Apps",
            Cp(Triage.Hiding) with { When = f => RecordType(f) == "vm inventory", Keys = Ks(K(JoinKind.Path, Norm.ParentDir, "config_path")), Tag = "vminv", Item = F("vm_name", "config_path"), Detail = F("Hypervisor|hypervisor") },
            Cp(Triage.Hiding) with { When = f => RecordType(f) != "vm inventory" });
        Add(Cat, "Virtual Machine Disk Files", Cp(Triage.Hiding) with { Tag = "vmdisk" });
        Add(Cat, "Potential Encrypted Container", Cp(Triage.Hiding));
        Add(Cat, "Archive Contents", Cp(Triage.Removable) with { Tag = "archive" });
        Add(Cat, "Archive Encryption", Cp(Triage.Hiding) with { Tag = "archive" });
        Projection WithSha(Projection p) => p with { Keys = Ks(K(JoinKind.Path, Norm.Path, "path"), K(JoinKind.Sha1, Norm.Sha256, "sha256")) };   // identical copies at other paths link through the digest
        Add(new[] { "linux.containers.lab" }, "File Hash", WithSha(Cp(Triage.Matches)));
        Add(Cat, "EFS Encrypted File", Cp(Triage.Hiding));
        Add(Cat, "File Hash", WithSha(Cp(Triage.Matches)));
        Add(new[] { "crossplatform.contentextraction" }, "Document Content", new Projection(ActKind.FileSeen,   // a document read for its text (or an identical copy of one): no act time, joined by path and SHA-256
            Keys: Ks(K(JoinKind.Path, Norm.Path, "path"), K(JoinKind.Sha1, Norm.Sha256, "source_doc_sha256", "sha256")), When: f => !string.IsNullOrEmpty(f.Fields.GetValueOrDefault("source_doc_sha256")),
            Item: F("path"), Detail: F("Same content as|same_content_as"), Group: Triage.Matches, NoCount: true));
        Add(Enc, "Running Encryptor Process", new Projection(ActKind.Executed, Keys: Ks(K(JoinKind.Pid, Norm.Raw, "pid")),
            Item: F("process_name"), Process: F("process_name"), Group: Triage.Hiding, Sig: Sig.Analyzer));

        // -- Browser
        Add(Br, "Downloads", new Projection(ActKind.Downloaded, TimeKind.Exact, F("start_utc", "visit_time_utc", "quarantined_utc"),
            Account: F("profile:target_path"), Keys: Ks(K(JoinKind.Path, Norm.Path, "target_path")), Item: F("target_path", "source_url"), Detail: F("Source|source_url"), Group: Triage.Internet, Sig: Sig.Family, When: f => !IsRemoteInstaller(f)),
            new Projection(ActKind.Downloaded, TimeKind.Exact, F("start_utc", "visit_time_utc", "quarantined_utc"),
            Account: F("profile:target_path"), Keys: Ks(K(JoinKind.Path, Norm.Path, "target_path"), K(JoinKind.Name, Norm.AppStem, "target_path")), Item: F("target_path", "source_url"), Detail: F("Source|source_url"), Group: Triage.Internet, Sig: Sig.Family, When: IsRemoteInstaller));
        Add(Br, "Browsing History", new Projection(ActKind.Browsed, TimeKind.Exact, F("visit_time_utc"), Item: F("url"), Group: Triage.Internet));
        Add(Br, "Search Terms", new Projection(ActKind.Browsed, TimeKind.Exact, F("searched_at_utc"), Item: F("term"), Group: Triage.Internet, When: f => SearchTool(f.Fields.GetValueOrDefault("term")) is null),
            new Projection(ActKind.Browsed, TimeKind.Exact, F("searched_at_utc"), Keys: Ks(K(JoinKind.Name, Norm.SearchTool, "term")), Item: F("term"), Group: Triage.Internet, Tag: "toolsearch", When: f => SearchTool(f.Fields.GetValueOrDefault("term")) is not null));
        Add(Br, "Bookmarks", new Projection(ActKind.Browsed, TimeKind.Exact, F("date_added_utc"), Item: F("url"), Group: Triage.Internet));
        Add(Br, "Autofill (Metadata)", new Projection(ActKind.Browsed, TimeKind.Exact, F("date_last_used_utc"), Item: F("field_name"), Group: Triage.Internet));
        Add(Br, "Saved Logins (Metadata)", new Projection(ActKind.Browsed, TimeKind.Exact, F("date_created_utc"), Item: F("origin_url"), Group: Triage.Internet));
        Add(Br, "Open Tabs / Sessions", new Projection(ActKind.Browsed, TimeKind.Exact, F("last_accessed_utc"), Item: F("url"), Group: Triage.Internet));
        Add(Br, "Deleted History (Recovered)", new Projection(ActKind.Browsed, TimeKind.Bound, F("visit_time_utc", "last_visit_utc"), Keys: Ks(K(JoinKind.Name, Norm.BrowserProfile, "browser", "profile", "home_folder")), Item: F("url"), Group: Triage.Hiding, Tag: "recovered"));
        Add(Br, "Sites Missing From History", new Projection(ActKind.Browsed, Keys: Ks(K(JoinKind.Name, Norm.BrowserProfile, "browser", "profile", "home_folder")), Item: F("host", "url"), Group: Triage.Hiding, Tag: "missing"));

        // -- Linux and macOS act sources (P5). The account is the ACTOR or the OBJECT's owner, never the WRITER: journald uid and auditd login_uid are not read (CLAUDE.md 1b).
        string[] Lin = { "linux.artifacts", "linux.artifacts.lab" }, Mac = { "macos.artifacts", "macos.artifacts.lab" }, LinMac = { "linux.artifacts", "linux.artifacts.lab", "macos.artifacts", "macos.artifacts.lab" };
        Func<string, Func<Fact, bool>> Ev = t => f => EventType(f) == t;
        Projection[] Auth() => new[]
        {
            new Projection(ActKind.LoggedOn, TimeKind.Exact, F("timestamp_utc"), Account: F("name:user"), When: Ev("login_success"),
                Keys: Ks(K(JoinKind.Name, Norm.Name, "user"), K(JoinKind.Endpoint, Norm.LoginEndpoint, "remote"), K(JoinKind.Fingerprint, Norm.Fingerprint, "fingerprint_sha256")),
                Item: F("user"), Detail: F("Method|detail", "From address|remote"), Group: Triage.Accounts, Tag: "netlogin"),
            new Projection(ActKind.LogonFailed, TimeKind.Exact, F("timestamp_utc"), Account: F("name:user"), When: Ev("login_failure"),
                Keys: Ks(K(JoinKind.Name, Norm.Name, "user"), K(JoinKind.Endpoint, Norm.LoginEndpoint, "remote")),
                Item: F("user"), Detail: F("Reason|detail", "From address|remote"), Group: Triage.Accounts),
            new Projection(ActKind.Command, TimeKind.Exact, F("timestamp_utc"), Account: F("name:user"), When: f => EventType(f) == "sudo" && SudoToRoot(f),
                Keys: Ks(K(JoinKind.Target, Norm.CommandTarget, "detail"), K(JoinKind.User, Norm.SudoTarget, "elevated_to", "raw_line")), Item: F("detail"), Detail: F("Ran as|elevated_to"), Sig: Sig.Command, CommandFields: F("detail"), Tag: "rootelev"),
            new Projection(ActKind.Command, TimeKind.Exact, F("timestamp_utc"), Account: F("name:user"), When: f => EventType(f) == "sudo" && !SudoToRoot(f),
                Keys: Ks(K(JoinKind.Target, Norm.CommandTarget, "detail")), Item: F("detail"), Detail: F("Ran as|elevated_to"), Sig: Sig.Command, CommandFields: F("detail")),
            new Projection(ActKind.Command, TimeKind.Exact, F("timestamp_utc"), When: f => EventType(f) == "session_opened" && f.Fields.GetValueOrDefault("process") == "su" && f.Fields.GetValueOrDefault("user") == "root",
                Keys: Ks(K(JoinKind.User, Norm.Name, "user")), Item: F("raw_line"), Tag: "rootelev"),   // the su line names the target, not the person: no account
            new Projection(ActKind.Command, TimeKind.Exact, F("timestamp_utc"), Account: F("name:user"), When: f => EventType(f) == "su" && (f.Fields.GetValueOrDefault("detail") ?? "").StartsWith("to root ", StringComparison.Ordinal),
                Item: F("detail"), Tag: "rootelev"),
        };
        Add(Lin, "Auth / Logons (journald)", Auth());
        Add(Lin, "Auth/Sudo Log", Auth());
        Add(Lin, "Audit Log (auditd)",
            new Projection(ActKind.Command, TimeKind.Exact, F("timestamp_utc"), Account: F("name:user_account"), When: Ev("elevation"),
                Keys: Ks(K(JoinKind.Path, Norm.CommandPath, "executable"), K(JoinKind.Target, Norm.CommandTarget, "command_line"), K(JoinKind.Endpoint, Norm.Endpoint, "remote_addr"), K(JoinKind.Name, Norm.ToolName, "executable")),
                Item: F("command_line", "executable"), Process: F("executable"), Detail: F("Outcome|outcome", "Terminal|terminal", "Elevations|elevations"), Sig: Sig.Command, CommandFields: F("command_line"), Tag: "rootelev"),
            new Projection(ActKind.LoggedOn, TimeKind.Exact, F("timestamp_utc"), Account: F("name:user_account"), When: f => EventType(f) == "login" && !AuditFailed(f),
                Keys: Ks(K(JoinKind.Name, Norm.Name, "user_account"), K(JoinKind.Endpoint, Norm.LoginEndpoint, "remote_addr")),
                Item: F("user_account"), Detail: F("Outcome|outcome", "Terminal|terminal", "From address|remote_addr"), Group: Triage.Accounts, Tag: "netlogin"),
            new Projection(ActKind.LogonFailed, TimeKind.Exact, F("timestamp_utc"), Account: F("name:user_account"), When: f => EventType(f) == "login" && AuditFailed(f),
                Keys: Ks(K(JoinKind.Name, Norm.Name, "user_account"), K(JoinKind.Endpoint, Norm.LoginEndpoint, "remote_addr")),
                Item: F("user_account"), Detail: F("Terminal|terminal", "From address|remote_addr"), Group: Triage.Accounts),
            new Projection(ActKind.Executed, TimeKind.Exact, F("timestamp_utc"), Account: F("name:user_account"), When: Ev("cron_session"),
                Keys: Ks(K(JoinKind.Path, Norm.CommandPath, "executable"), K(JoinKind.Target, Norm.CommandTarget, "command_line"), K(JoinKind.Name, Norm.ToolName, "executable")),
                Item: F("command_line", "executable"), Process: F("executable"), Detail: F("Outcome|outcome")));
        Add(Lin, "Auth / Logons (wtmp/btmp/utmp)",
            new Projection(ActKind.LoggedOn, TimeKind.Exact, F("timestamp_utc"), Account: F("name:user"), When: f => f.Fields.GetValueOrDefault("source") == "wtmp" && f.Fields.GetValueOrDefault("type") == "USER_PROCESS",
                Keys: Ks(K(JoinKind.Name, Norm.Name, "user"), K(JoinKind.Endpoint, Norm.LoginEndpoint, "remote_ip", "remote_host_or_addr")), Item: F("user"), Detail: F("Terminal|tty_line"), Group: Triage.Accounts, Tag: "netlogin"),
            new Projection(ActKind.LogonFailed, TimeKind.Exact, F("timestamp_utc"), Account: F("name:user"), When: f => f.Fields.GetValueOrDefault("source") == "btmp",
                Keys: Ks(K(JoinKind.Name, Norm.Name, "user"), K(JoinKind.Endpoint, Norm.LoginEndpoint, "remote_ip", "remote_host_or_addr")), Item: F("user"), Detail: F("Terminal|tty_line"), Group: Triage.Accounts));
        Add(Lin, "Last Login (lastlog)", new Projection(ActKind.LoggedOn, TimeKind.Bound, F("last_login_utc"), Account: F("name:username"),
            Keys: Ks(K(JoinKind.Name, Norm.Name, "username"), K(JoinKind.Endpoint, Norm.LoginEndpoint, "remote_host")), Item: F("username"), Group: Triage.Accounts));
        Add(Lin, "Auth / Logons (wtmpdb/lastlog2)", new Projection(ActKind.LoggedOn, TimeKind.Bound, F("login_utc", "last_login_utc"), Account: F("name:user"), When: f => f.Fields.GetValueOrDefault("type") != "BOOT_TIME",
            Keys: Ks(K(JoinKind.Name, Norm.Name, "user"), K(JoinKind.Endpoint, Norm.LoginEndpoint, "remote_host_or_addr")), Item: F("user"), Group: Triage.Accounts));
        Add(LinMac, "Shell Command History", new Projection(ActKind.Command, TimeKind.Exact, F("timestamp_utc"), Account: F("profile:source_file"),
            Keys: Ks(K(JoinKind.Target, Norm.CommandTarget, "command"), K(JoinKind.Path, Norm.ShellPath, "command"), K(JoinKind.Name, Norm.QuarantineTarget, "command")),
            Item: F("command"), Detail: F("Shell|shell", "Order in history|sequence"), Sig: Sig.Command, CommandFields: F("command"), Tag: "shellhist"));
        Add(Lin, "Persistence (cron)", new Projection(ActKind.Persisted, Account: F("name:owner", "cron:entry"), Keys: Ks(K(JoinKind.Path, Norm.CronCommand, "entry", "has_embedded_user_field"), K(JoinKind.User, Norm.Name, "owner"), K(JoinKind.User, Norm.CronUser, "entry", "has_embedded_user_field")),
            Item: F("entry"), Process: F("entry"), Detail: F("Source|source_kind"), Sig: Sig.UserWritable | Sig.Command, CommandFields: F("entry"), Tag: "posixpersist"));
        Add(Lin, "Persistence (systemd units)", new Projection(ActKind.Persisted, Account: F("profile:source_file"), Keys: Ks(K(JoinKind.Path, Norm.CommandPath, "exec_start"), K(JoinKind.User, Norm.SystemScopeRoot, "scope")),
            Item: F("unit_name"), Process: F("exec_start"), Detail: F("Provenance|provenance", "Scope|scope"), Sig: Sig.UserWritable | Sig.Command, CommandFields: F("exec_start"), Tag: "posixpersist"));
        Add(Lin, "Persistence (XDG autostart)", new Projection(ActKind.Persisted, Account: F("profile:source_file"), Keys: Ks(K(JoinKind.Path, Norm.CommandPath, "exec")),
            Item: F("name"), Process: F("exec"), Detail: F("Enabled|autostart_enabled"), Sig: Sig.UserWritable | Sig.Command, CommandFields: F("exec"), Tag: "posixpersist"));
        Add(Lin, "Persistence (rc.local)", new Projection(ActKind.Persisted, Keys: Ks(K(JoinKind.Path, Norm.ShellPath, "entry"), K(JoinKind.User, Norm.RootAlways, "entry")),
            Item: F("entry"), Process: F("entry"), Sig: Sig.UserWritable | Sig.Command, CommandFields: F("entry"), Tag: "posixpersist"));
        Add(Lin, "System Journal (journald)", new Projection(ActKind.Executed, TimeKind.Exact, F("first_run_utc"), Account: F("name:account"), When: Ev("cron_run_summary"),   // only the cron run summary is an act; every other row is ambient logging
            Keys: Ks(K(JoinKind.Target, Norm.CommandTarget, "command"), K(JoinKind.Path, Norm.ShellPath, "command")), Item: F("command"), Process: F("command"), Detail: F("Runs|run_count", "Last run|last_run_utc"),
            Sig: Sig.Command, CommandFields: F("command")));
        Add(Lin, "Recent Files (XBEL)", new Projection(ActKind.Opened, TimeKind.Exact, F("visited_utc", "modified_utc", "added_utc"), Account: F("profile:source_file"),
            Keys: Ks(K(JoinKind.Path, Norm.FileUrl, "href")), Item: F("href"), Detail: F("File type|mime_type")));
        Add(Lin, "SSH Keys/Trust", new Projection(ActKind.Persisted, TimeKind.Bound, F("file_modified_utc"), Account: F("profile:source_file"), When: f => f.Fields.GetValueOrDefault("artifact") == "authorized_keys",
            Keys: Ks(K(JoinKind.Fingerprint, Norm.Fingerprint, "fingerprint_sha256"), K(JoinKind.User, Norm.FileOwner, "source_file")), Item: F("comment", "fingerprint_sha256"), Detail: F("Key type|key_type", "Fingerprint|fingerprint_sha256"), Group: Triage.Accounts, Tag: "authkey"));
        var container = new Projection(ActKind.Executed, TimeKind.Exact, F("state_started_at", "started_at", "created"), Account: F("profile:storage_root"),
            Keys: Ks(K(JoinKind.Name, Norm.ToolName, "names", "name", "image_ref"), K(JoinKind.Target, Norm.CommandTarget, "process_args")),
            Item: F("names", "name", "image_ref"), Process: F("image_ref", "image"), Detail: F("Command|process_args", "Running|running|state_running", "Exit code|exit_code|state_exit_code"),
            Sig: Sig.Catalogue | Sig.Command, CommandFields: F("process_args"));
        Add(new[] { "linux.containers", "linux.containers.lab" }, "Docker Container", container);
        Add(new[] { "linux.containers", "linux.containers.lab" }, "Podman Container", container);

        // -- Phones (Gateways #26/#27). Field names are the shared vocabulary (docs/manual/12-data-formats.md), so one row serves both platforms.
        string[] Ph = { "mobile.android", "mobile.ios" };
        var counterpart = Ks(K(JoinKind.Name, Norm.Counterpart, "counterpart", "whatsapp_id"), K(JoinKind.Payee, Norm.PayeeSelf, "counterpart"));   // the payee slot carries the number itself so a payment message can name it
        Projection Body(string tag, Func<Fact, bool> when, params Key[] key) => new(ActKind.Communicated, TimeKind.Exact, F("timestamp_utc"), Keys: Ks(new[] { K(JoinKind.Name, Norm.Counterpart, "counterpart") }.Concat(key).ToArray()),
            When: when, Item: F("counterpart_name", "counterpart"), Detail: F("Direction|direction", "App|app", "Number|counterpart"), Group: Triage.Internet, Tag: tag, NoCount: true);
        foreach (var msgSub in new[] { "Messages", "WhatsApp Messages" })   // WhatsApp rows are their own sub-artifact, same projection
        Add(Ph, msgSub, new Projection(ActKind.Communicated, TimeKind.Exact, F("timestamp_utc"), Keys: counterpart, Item: F("counterpart_name", "counterpart", "chat_name", "whatsapp_id"),
            Detail: F("Direction|direction", "App|app", "Number|counterpart"), Group: Triage.Internet, Tag: "message"),
            Body("msgcode", f => HasBody(f) && Dir(f) is "incoming" or "outgoing", K(JoinKind.Code, Norm.Code, "body", "direction"), K(JoinKind.User, Norm.Sender, "counterpart")),
            Body("msgalert", f => HasBody(f) && Dir(f) == "incoming" && AlertWords.Any(w => f.Fields["body"]!.Contains(w, StringComparison.OrdinalIgnoreCase)), K(JoinKind.User, Norm.Sender, "counterpart")),
            Body("msgurl", f => HasBody(f) && Dir(f) == "incoming" && (f.Fields["body"]!.Contains("http", StringComparison.OrdinalIgnoreCase) || f.Fields["body"]!.Contains("www.", StringComparison.OrdinalIgnoreCase)), K(JoinKind.Url, Norm.Url, "body")),
            Body("payment", f => HasBody(f) && Dir(f) == "incoming", K(JoinKind.Payee, Norm.Payee, "body")),
            Body("payid", f => HasBody(f) && Dir(f) == "incoming", K(JoinKind.Payee, Norm.PayId, "body")),
            Body("msgmedia", f => Dir(f) == "outgoing" && !string.IsNullOrEmpty(f.Fields.GetValueOrDefault("attachment_sha256")), K(JoinKind.Code, Norm.AttachHash, "attachment_sha256")));
        foreach (var callSub in new[] { "Call Log", "WhatsApp Calls" })
        Add(Ph, callSub, new Projection(ActKind.Communicated, TimeKind.Exact, F("timestamp_utc"), Keys: counterpart, Item: F("counterpart_name", "counterpart", "chat_name", "whatsapp_id", "participants"),
            Detail: F("Direction|direction", "Duration (s)|duration_seconds", "App|app"), Group: Triage.Internet, Tag: "call"));
        // A WhatsApp group or chat notice (one row per notice): one the owner caused (from_me) is the person's act and counts; a notice another member caused is attributed to that actor (a join, a removal, a
        // subject change by someone else) and is NoCount, because it would have been written had the owner been asleep. Neither joins the message or call playbooks (own tag).
        Add(new[] { "mobile.ios" }, "WhatsApp Group Events",
            new Projection(ActKind.Communicated, TimeKind.Exact, F("timestamp_utc"), Item: F("chat_name", "action"),
                Detail: F("Action|action", "Affected|affected_members", "Group|chat_name"), Group: Triage.Internet, Tag: "wagroup", When: f => f.Fields.GetValueOrDefault("from_me") == "true"),
            new Projection(ActKind.Communicated, TimeKind.Exact, F("timestamp_utc"), Keys: Ks(K(JoinKind.Name, Norm.Counterpart, "counterpart", "whatsapp_id")), Item: F("counterpart_name", "counterpart", "whatsapp_id", "chat_name"),
                Detail: F("Action|action", "Affected|affected_members", "Group|chat_name"), Group: Triage.Internet, Tag: "wagroup", NoCount: true, When: f => f.Fields.GetValueOrDefault("from_me") != "true"));
        // A user install's firstInstallTime is the moment the person installed it (Exact). A preinstalled package's is the
        // factory image or the first boot, so it only bounds when the app existed (Bound), never a person's act.
        Add(new[] { "mobile.android" }, "Installed Applications",
            new Projection(ActKind.Installed, TimeKind.Exact, F("installed_on"), When: f => f.Fields.GetValueOrDefault("install_type") == "user",
                Keys: Ks(K(JoinKind.Name, Norm.Raw, "package")), Item: F("application", "package"), Detail: F("Installer|installer", "Risk|risk_indicator", "Has launcher icon|launchable", "Permissions|granted_permissions"), Sig: Sig.Family | Sig.Package),
            new Projection(ActKind.Installed, TimeKind.Bound, F("installed_on"), When: f => f.Fields.GetValueOrDefault("install_type") != "user",
                Keys: Ks(K(JoinKind.Name, Norm.Raw, "package")), Item: F("application", "package"), Detail: F("Installer|installer", "Risk|risk_indicator"), Sig: Sig.Family | Sig.Package));
        Add(new[] { "mobile.ios" }, "Installed Applications", new Projection(ActKind.Installed, TimeKind.Bound, F("installed_on"),
            Keys: Ks(K(JoinKind.Name, Norm.Raw, "package")), Item: F("application", "package"), Sig: Sig.Family | Sig.Package));
        Add(Ph, "App Usage", new Projection(ActKind.Executed, TimeKind.Range, F("start_utc"), Keys: Ks(K(JoinKind.Name, Norm.Raw, "package")),
            Item: F("application", "package"), Detail: F("Time used (s)|duration_seconds"), EndFields: F("end_utc"), Tag: "appuse", Sig: Sig.Family));
        Add(new[] { "mobile.android" }, "Accounts", new Projection(ActKind.Communicated, Keys: Ks(K(JoinKind.Name, Norm.Counterpart, "account_name")), Item: F("account_name"), Detail: F("App|application", "Account type|account_type"),
            Group: Triage.Accounts, Tag: "acct", When: f => f.Fields.GetValueOrDefault("account_type") is "com.whatsapp" or "com.whatsapp.w4b" or "org.telegram.messenger" or "org.thoughtcrime.securesms", NoCount: true));
        Add(new[] { "mobile.ios" }, "Accounts", new Projection(ActKind.Communicated, Keys: Ks(K(JoinKind.Name, Norm.Counterpart, "account_name")), Item: F("account_name"), Detail: F("App|application", "Account type|account_type"),
            Group: Triage.Accounts, Tag: "acct", When: f => (f.Fields.GetValueOrDefault("status") ?? "").StartsWith("signed in", StringComparison.Ordinal), NoCount: true));   // an account the person is signed in to now; signed-out and expired ones name no live identity
        Add(Ph, "Calendar", new Projection(ActKind.Scheduled, TimeKind.Range, F("start_utc"), Item: F("title"), Detail: F("Location|location", "Attendees|attendees"),
            EndFields: F("end_utc"), Group: Triage.Internet));
        Add(Ph, "Media", new Projection(ActKind.Captured, TimeKind.Exact, F("taken_utc"), Keys: Ks(K(JoinKind.Name, Norm.FileName, "file_name")),
            Item: F("path", "file_name"), Detail: F("Camera|camera", "Size (bytes)|size_bytes"), Group: Triage.Matches));
        // A saved or downloaded file on the phone: a file-seen step (no act time of its own); modified_utc is a file time, so it only bounds, as for Document Content.
        Add(Ph, "Phone Documents", new Projection(ActKind.FileSeen, TimeKind.Bound, F("modified_utc"),
            Keys: Ks(K(JoinKind.Path, Norm.Path, "path"), K(JoinKind.Sha1, Norm.Sha256, "source_doc_sha256", "sha256")),
            Item: F("path"), Detail: F("Same content as|same_content_as", "Location|location"), Group: Triage.Matches, NoCount: true));
        // timestamp_utc is the capture time for a Camera shot and the time it reached the library otherwise; an asset with an origin (shared library or album, another iCloud user) is not this person's act.
        Add(new[] { "mobile.ios" }, "Photos", new Projection(ActKind.Captured, TimeKind.Exact, F("timestamp_utc"), Keys: Ks(K(JoinKind.Name, Norm.FileName, "original_file_name", "file_name")),
            Item: F("file_name"), Detail: F("Kind|kind", "Type|type", "Saved by|saved_by", "Deleted|deleted"), Group: Triage.Matches,
            When: f => f.Fields.GetValueOrDefault("origin") is null or { Length: 0 }));   // an "Other source (saved type N)" row is also held back until that type is measured on a real phone
        // iPhone Wi-Fi: a manual join (user_joined_utc) is the person choosing a network and counts as an act; an automatic join is the phone reconnecting on its own (machinery), so it is not projected.
        // A removal is projected whenever removed_utc is present (a network removed and later re-added is still a removal) but is NoCount: the list names no actor, and a mass removal is the shape of a
        // network-settings reset, which the collector discloses (removed_with_others, footprint line); the Deleted burst finding is worded for file deletion, so removals stay out of it.
        Add(new[] { "mobile.ios" }, "iPhone Wi-Fi Networks",
            new Projection(ActKind.Connected, TimeKind.Exact, F("user_joined_utc"), Keys: Ks(K(JoinKind.Name, Norm.Name, "ssid")), Item: F("ssid"),
                Detail: F("Security|security_type", "Access points|bssid", "How it was added|how_it_was_added"), Group: Triage.Internet,
                When: f => !string.IsNullOrEmpty(f.Fields.GetValueOrDefault("user_joined_utc"))),
            new Projection(ActKind.Deleted, TimeKind.Exact, F("removed_utc"), Keys: Ks(K(JoinKind.Name, Norm.Name, "ssid")), Item: F("ssid"),
                Detail: F("Security|security_type", "Status|status", "Removed with|removed_with_others"), Group: Triage.Hiding, NoCount: true,
                When: f => !string.IsNullOrEmpty(f.Fields.GetValueOrDefault("removed_utc"))));
        // Saved Wi-Fi Networks (macOS known-networks store): user_joined_utc (JoinedByUserAt) is the person choosing the network, as on the iPhone; the automatic join (auto_joined_utc) is the Mac reconnecting and is not projected.
        // Windows and Linux rows carry no user_joined_utc, so they project nothing.
        Add(new[] { "crossplatform.osmetrics" }, "Saved Wi-Fi Networks",
            new Projection(ActKind.Connected, TimeKind.Exact, F("user_joined_utc"), Keys: Ks(K(JoinKind.Name, Norm.Name, "ssid")), Item: F("ssid"),
                Detail: F("Security|security_type", "Access point|bssid", "How it was added|how_it_was_added"), Group: Triage.Internet,
                When: f => !string.IsNullOrEmpty(f.Fields.GetValueOrDefault("user_joined_utc"))));
        // One row per app, kind, direction and person or group: times_utc lists every event start (a List, like Prefetch); NoCount because Messages and Call Log already count the acts they hold.
        Add(new[] { "mobile.ios" }, "Contact Interactions", new Projection(ActKind.Communicated, TimeKind.List, F("times_utc", "first_utc"), Keys: counterpart, Item: F("counterpart_name", "counterpart", "chat_name"),
            Detail: F("Direction|direction", "App|app", "Kind|kind", "Interactions|record_count"), Group: Triage.Internet, Tag: "interaction", NoCount: true));
        Add(new[] { "mobile.ios" }, "Notes", new Projection(ActKind.Wrote, TimeKind.Range, F("created_utc"), Item: F("title"), Detail: F("Folder|folder", "Locked|locked", "Deleted|deleted"),
            EndFields: F("modified_utc"), Group: Triage.Internet));
        // Phase 5 sysdiagnose: the installer journal names a person's install or removal. Exact when the phone's zone is known (a DST shift before capture can move a line by 1 h, disclosed in the footprint:
        // Bound would take every install out of ordering and the heatmap, a far bigger loss); a row with only timestamp_local (no zone) is Undated, never ordered as UTC.
        static bool Zoned(Fact f) => !string.IsNullOrEmpty(f.Fields.GetValueOrDefault("timestamp_utc"));
        static bool Installed(Fact f) => f.Fields.GetValueOrDefault("action") is "installed" or "updated" or "installed or updated";
        Add(new[] { "mobile.ios.sysdiagnose" }, "App Install History",
            new Projection(ActKind.Installed, TimeKind.Exact, F("timestamp_utc"), When: f => Installed(f) && Zoned(f),
                Keys: Ks(K(JoinKind.Name, Norm.Raw, "package")), Item: F("package"), Detail: F("Action|action", "Installer|installer", "Version|version"), Sig: Sig.Family | Sig.Package),
            new Projection(ActKind.Installed, TimeKind.Undated, When: f => Installed(f) && !Zoned(f),
                Keys: Ks(K(JoinKind.Name, Norm.Raw, "package")), Item: F("package"), Detail: F("Action|action", "Installer|installer", "Local time|timestamp_local"), Sig: Sig.Family | Sig.Package),
            new Projection(ActKind.Deleted, TimeKind.Exact, F("timestamp_utc"), When: f => f.Fields.GetValueOrDefault("action") == "removed" && Zoned(f), Group: Triage.Hiding,
                Keys: Ks(K(JoinKind.Name, Norm.Raw, "package")), Item: F("package"), Detail: F("Action|action", "Removed by|requested_by")),
            new Projection(ActKind.Deleted, TimeKind.Undated, When: f => f.Fields.GetValueOrDefault("action") == "removed" && !Zoned(f), Group: Triage.Hiding,
                Keys: Ks(K(JoinKind.Name, Norm.Raw, "package")), Item: F("package"), Detail: F("Action|action", "Removed by|requested_by", "Local time|timestamp_local")));
        // Phase 5 Android Syslogs: the log's install and uninstall bursts name a person's act (the package broadcast). Install and uninstall carry a join key; unlock and USB rows project without one; screen on/off, boot and the 'removed to be replaced' step record no act kind here.
        static bool Android(Fact f, params string[] events) => events.Contains(f.Fields.GetValueOrDefault("event")) && !string.IsNullOrEmpty(f.Fields.GetValueOrDefault("package"));
        static bool Dated(Fact f) => !string.IsNullOrEmpty(f.Fields.GetValueOrDefault("timestamp_utc"));
        Add(new[] { "mobile.android.syslogs" }, "Android Log Events",
            new Projection(ActKind.Installed, TimeKind.Exact, F("timestamp_utc"), When: f => Android(f, "App installed", "App updated") && Dated(f),
                Keys: Ks(K(JoinKind.Name, Norm.Raw, "package")), Item: F("package"), Detail: F("Event|event", "Log lines|record_count"), Sig: Sig.Family | Sig.Package),
            new Projection(ActKind.Installed, TimeKind.Undated, When: f => Android(f, "App installed", "App updated") && !Dated(f),
                Keys: Ks(K(JoinKind.Name, Norm.Raw, "package")), Item: F("package"), Detail: F("Event|event", "Local time|timestamp_local")),
            new Projection(ActKind.Deleted, TimeKind.Exact, F("timestamp_utc"), When: f => Android(f, "App uninstalled") && Dated(f), Group: Triage.Hiding,
                Keys: Ks(K(JoinKind.Name, Norm.Raw, "package")), Item: F("package"), Detail: F("Event|event", "Log lines|record_count")),
            new Projection(ActKind.Deleted, TimeKind.Undated, When: f => Android(f, "App uninstalled") && !Dated(f), Group: Triage.Hiding,
                Keys: Ks(K(JoinKind.Name, Norm.Raw, "package")), Item: F("package"), Detail: F("Event|event", "Local time|timestamp_local")),
            // A person unlocking the phone is a logon (the macOS Screen Unlocked row does the same); a cable or a trusted computer appearing is a device connecting. Dated rows only: an undated one cannot order a step.
            new Projection(ActKind.LoggedOn, TimeKind.Exact, F("timestamp_utc"), When: f => f.Fields.GetValueOrDefault("event") == "Phone unlocked" && Dated(f),
                Item: F("event"), Detail: F("Log lines|record_count"), Group: Triage.Accounts),
            new Projection(ActKind.DeviceConnected, TimeKind.Exact, F("timestamp_utc"), When: f => f.Fields.GetValueOrDefault("event") is "USB cable connected" or "USB debugging used by a trusted computer" && Dated(f),
                Item: F("event"), Detail: F("Log lines|record_count"), Group: Triage.Removable));
        Add(Ph, "Browsing History", new Projection(ActKind.Browsed, TimeKind.Exact, F("visit_time_utc"), Keys: Ks(K(JoinKind.Url, Norm.Url, "url")), Item: F("url"), Group: Triage.Internet, Tag: "visit"));

        Add(Mac, "App Usage", new Projection(ActKind.Executed, TimeKind.Range, F("start_utc"), Keys: Ks(K(JoinKind.Name, Norm.BundleStem, "bundle_id"), K(JoinKind.Name, Norm.ToolName, "app")), Item: F("app", "bundle_id"), Detail: F("Time in front|focused_seconds", "Focus records|record_count"),
            EndFields: F("end_utc")));
        Add(Mac, "App Intents", new Projection(ActKind.Communicated, TimeKind.Range, F("time_utc"), Keys: Ks(K(JoinKind.Name, Norm.BundleStem, "bundle_id")), Item: F("app", "intent"), Detail: F("Intent|intent", "Donations|record_count"),
            EndFields: F("last_time_utc"), When: f => f.Fields.GetValueOrDefault("intent") != "Alarm"),
            new Projection(ActKind.Scheduled, TimeKind.Range, F("time_utc"), Keys: Ks(K(JoinKind.Name, Norm.BundleStem, "bundle_id")), Item: F("app", "intent"), Detail: F("Intent|intent", "Donations|record_count"),
            EndFields: F("last_time_utc"), When: f => f.Fields.GetValueOrDefault("intent") == "Alarm"));   // an alarm set is a schedule entry, not a communication
        Add(Mac, "Download Provenance (Quarantine)", new Projection(ActKind.Downloaded, TimeKind.Exact, F("quarantined_utc"), Keys: Ks(K(JoinKind.Name, Norm.AppStem, "file_name")),   // the downloading app is an agent, not a person: no account
            Item: F("file_name"), Detail: F("Source|downloaded_from_url", "Downloaded by|responsible_app_name"), Group: Triage.Internet, Sig: Sig.Family));
        Add(Mac, "Downloads Without Source URL", new Projection(ActKind.Downloaded, TimeKind.Exact, F("quarantined_utc"), Keys: Ks(K(JoinKind.Name, Norm.AppStem, "file_name")),
            Item: F("file_name", "responsible_app_name"), Detail: F("Arrived by|arrival_method"), Group: Triage.Internet));
        // NoCount: an installer record names no person and an update writes one too, so it feeds the install rules only
        Add(Mac.Concat(WinEvt).ToArray(), "Application Installs and Removals", new Projection(ActKind.Installed, TimeKind.Exact, F("time_created_utc"), Keys: Ks(K(JoinKind.Name, Norm.AppName, "application")),
            Item: F("application"), Detail: F("Version|version", "Source|source"), Tag: "pkginstall", NoCount: true, When: f => f.Fields.GetValueOrDefault("action") == "Installed"));
        Add(Mac, "Removed Applications", new Projection(ActKind.Executed, TimeKind.Bound, F("last_used_utc"), Keys: Ks(K(JoinKind.Name, Norm.BundleApp, "package_id")),
            Item: F("application"), Detail: F("State|action", "Source|source"), Tag: "appgone", NoCount: true));
        Add(Mac, "AirDrop History", new Projection(ActKind.Downloaded, TimeKind.Exact, F("transfer_time_utc"), When: f => f.Fields.GetValueOrDefault("direction") == "Received",
            Item: F("file_names", "direction"), Detail: F("Items|item_count", "Source|source"), Group: Triage.Internet));
        Add(Mac, "Recent Items (MRU)", new Projection(ActKind.Opened, Account: F("profile:source_file"), When: f => !(f.Fields.GetValueOrDefault("fidelity") ?? "").StartsWith("REDUCED", StringComparison.Ordinal),   // a reduced row holds no decoded path
            Keys: Ks(K(JoinKind.Path, Norm.Path, "path")), Item: F("path"), Detail: F("List|list")));
        Add(Mac, "Persistence (On-Disk Catalog)", new Projection(ActKind.Persisted, Account: F("profile:source_file"),
            Keys: Ks(K(JoinKind.Path, Norm.CommandPath, "program", "program_arguments"), K(JoinKind.Name, Norm.ToolName, "program", "name")),
            Item: F("name"), Process: F("program", "program_arguments"), Detail: F("Type|type", "Scope|scope"), Sig: Sig.UserWritable | Sig.Command | Sig.Catalogue, CommandFields: F("program", "program_arguments")));
        Add(Mac, "Privacy Grants (TCC)", new Projection(ActKind.Persisted, TimeKind.Bound, F("last_modified_utc"), When: f => f.Fields.GetValueOrDefault("auth_value") is "Allowed" or "Limited" && RemoteGrant(f) is null,
            Keys: Ks(K(JoinKind.Name, Norm.ToolName, "client")), Item: F("client"), Detail: F("Permission|service", "Granted|auth_value")),
            Grant("screengrant"), Grant("controlgrant"));
        static Projection Grant(string tag) => new(ActKind.Persisted, TimeKind.Bound, F("last_modified_utc"), When: f => RemoteGrant(f) == tag,
            Keys: Ks(K(JoinKind.Name, Norm.BundleStem, "client")), Item: F("client"), Detail: F("Permission|service", "Granted|auth_value"), Group: Triage.Internet, Tag: tag, Sig: Sig.Family);
        Projection[] Ul() => new[]
        {
            new Projection(ActKind.Command, TimeKind.Exact, F("event_time"), Account: F("name:user_account"), When: Event("Sudo Command"),
                Keys: Ks(K(JoinKind.Target, Norm.CommandTarget, "command")), Item: F("command", "summary"), Detail: F("Ran as|run_as", "Outcome|outcome"), Sig: Sig.Command, CommandFields: F("command")),
            new Projection(ActKind.LoggedOn, TimeKind.Exact, F("event_time"), Account: F("name:user_account"), When: Event("SSH Login"),
                Keys: Ks(K(JoinKind.Name, Norm.Name, "user_account"), K(JoinKind.Endpoint, Norm.LoginEndpoint, "remote_address"), K(JoinKind.Fingerprint, Norm.Fingerprint, "fingerprint_sha256")),
                Item: F("user_account"), Detail: F("Method|auth_method", "From address|remote_address"), Group: Triage.Accounts, Tag: "netlogin"),
            new Projection(ActKind.LogonFailed, TimeKind.Exact, F("event_time"), Account: F("name:user_account"), When: f => EventName(f) is "SSH Login Failed" or "SSH Invalid User" or "Sudo Authentication Failure",
                Keys: Ks(K(JoinKind.Name, Norm.Name, "user_account"), K(JoinKind.Endpoint, Norm.LoginEndpoint, "remote_address")),
                Item: F("user_account"), Detail: F("Method|auth_method", "From address|remote_address"), Group: Triage.Accounts),
            new Projection(ActKind.Opened, TimeKind.Exact, F("event_time"), When: f => (EventName(f) ?? "").StartsWith("Downloaded File Opened", StringComparison.Ordinal),   // the logging process's owner is the writer: no account
                Keys: Ks(K(JoinKind.Path, Norm.Path, "file_path")), Item: F("file_path"), Detail: F("Risk|risk_indicator"), Group: Triage.Internet),
            new Projection(ActKind.LoggedOn, TimeKind.Exact, F("event_time"), Account: F("name:user_account"), When: f => EventName(f) is "Console Login" or "Screen Unlocked",
                Keys: Ks(K(JoinKind.Name, Norm.Name, "user_account")), Item: F("user_account", "summary"), Group: Triage.Accounts),
        };
        Add(Mac, "Unified Logs", Ul());
        Add(Mac, "Unified Logs (Lab)", Ul());

        // -- Analyzer findings: each is a flagged item, a signal when Medium or above
        Projection Fl(Triage g, bool hasPath = true, params string[] item) =>
            new(ActKind.Flagged, Keys: hasPath ? Ks(K(JoinKind.Path, Norm.CommandPath, "path", "subject")) : null,
                Item: item.Length > 0 ? item : F("path", "subject"), Group: g, Sig: Sig.Analyzer);
        var MediaHash = new Projection(ActKind.Flagged, TimeKind.Exact, F("timestamp_utc"), Keys: Ks(K(JoinKind.Name, Norm.Counterpart, "counterpart"), K(JoinKind.Code, Norm.AttachHash, "sha256")),
            When: f => f.Fields.GetValueOrDefault("sourceSubArtifact") is "Messages" or "WhatsApp Messages" && (f.Fields.GetValueOrDefault("sourceModuleId") ?? "").StartsWith("mobile.", StringComparison.Ordinal),
            Item: F("sha256", "counterpart"), Group: Triage.Matches, Tag: "mediahash", NoCount: true);   // a flagged message attachment; the Hash Match row stays its own signal
        foreach (var sub in new[] { "Keyword Hit", "PII Hit", "Seed Phrases", "Regex Hit", "YARA Hit", "YARA Scan Result", "Hash Match", "Hash Match (Conflict)",
                     "Known-Bad Process Image", "Known-Bad Image (Conflict)" })
        {
            var p = Fl(Triage.Matches, true, "path", "matchedValue", "ruleName");
            if (sub is "Keyword Hit" or "Regex Hit" or "YARA Hit" or "Hash Match" or "Known-Bad Process Image") p = p with { Tag = "flagfile", Keys = Ks(K(JoinKind.Path, Norm.Path, "path")) };   // a flagged file's path is a plain path, never a command line
            Add(Analyzers, sub, sub == "Hash Match" ? new[] { p with { Item = F("path", "matchedValue", "ruleName", "sha256", "counterpart") }, MediaHash } : new[] { p });   // an attachment hit has no path: the hash or the person names it
        }
        Add(Analyzers, "Crypto Address Watchlist Hit", Fl(Triage.Crypto, true, "path", "matchedValue") with { Keys = Ks(K(JoinKind.Path, Norm.Path, "path"), K(JoinKind.Name, Norm.Raw, "address")), Item = F("address", "path", "matchedValue"), Tag = "walletaddr" });   // the hit names an address, usually no path
        foreach (var sub in new[] { "Persistence Path Evasion", "Binary Integrity Heuristic", "Executable Download" })
            Add(Analyzers, sub, Fl(Triage.Execution));
        Add(Analyzers, "Suspicious Command Behaviour", Fl(Triage.Execution) with { Keys = Ks(K(JoinKind.Path, Norm.CommandPath, "path", "subject"), K(JoinKind.Target, Norm.Raw, "download_target")) });
        Projection C2() => new(ActKind.Flagged,
            Keys: Ks(K(JoinKind.Endpoint, Norm.Endpoint, "remote_address"), K(JoinKind.Pid, Norm.Raw, "pid"), K(JoinKind.Name, Norm.ToolName, "owner_command")),
            Item: F("remote_address"), Group: Triage.Internet, Sig: Sig.Analyzer, Tag: "c2");
        Add(Analyzers, "C2 Endpoint Match", C2());
        Add(Analyzers, "Duplicate MAC Address", Fl(Triage.Internet, false, "mac"));
        Add(Analyzers, "Encrypted Container (corroborated by the container tool's own history)", Fl(Triage.Hiding, true, "path", "process_name", "volume") with { Tag = "corroborated" });
        foreach (var sub in new[] { "Active Full-Disk Encryption", "Running Encryptor Process",
                     "Potential Encrypted Container (heuristic — not confirmable)" })
            Add(Analyzers, sub, Fl(Triage.Hiding, true, "path", "process_name", "volume"));
        foreach (var sub in new[] { "EFS Encrypted File", "Archive Encryption", "Potential Encrypted Container" })
            Add(Analyzers, sub, Fl(Triage.Hiding));
        foreach (var sub in new[] { "Unusual-Hours Activity", "Privacy Grant Risk" })
            Add(Analyzers, sub, Fl(Triage.Execution, false, "app", "client", "path"));
        return d;
    }

    /// <summary>Sub-artifacts that describe a program binary, never the person; a built-in PII hit sourced from one is listed, never linked.</summary>
    internal static readonly HashSet<string> ProgramMetadataSources = new(StringComparer.Ordinal)
        { "Amcache", "Shimcache", "Prefetch", "Installed Applications", "Binary Integrity" };

    /// <summary>Metadata-source fields that name the object itself or hold a command line; a PII hit there is a full signal whatever its source.</summary>
    internal static readonly HashSet<string> ObjectOrCommandFields = new(StringComparer.Ordinal) { "uninstall_string", "path", "executable", "raw_entry" };

    /// <summary>Burst, rewrite and bulk-create rows summarise many files; they name no single item.</summary>
    private static readonly string[] FsSummaryFields = { "burst_summary", "rewrite_summary", "bulk_create_summary", "file_names" };

    private static bool IsFsSummary(Fact f)
    {
        foreach (var k in FsSummaryFields)
            if (f.Fields.TryGetValue(k, out var v) && !string.IsNullOrEmpty(v)) return true;
        return false;
    }

    /// <summary>True when a comma-separated decoded flag list holds the whole token (ExtendedAttrRemoved is not Removed).</summary>
    internal static bool HasToken(string? list, string token)
    {
        if (list is null) return false;
        var rest = list.AsSpan();
        while (true)
        {
            var cut = rest.IndexOf(',');
            if ((cut < 0 ? rest : rest[..cut]).Trim().SequenceEqual(token)) return true;
            if (cut < 0) return false;
            rest = rest[(cut + 1)..];
        }
    }

    private static readonly string[] AlertWords = { "new login", "new device", "signed in", "sign-in", "sign in to", "logged in", "login from", "password changed", "password was changed" };

    private static bool HasBody(Fact f) => f.Fields.TryGetValue("body", out var b) && !string.IsNullOrEmpty(b);
    private static string? Dir(Fact f) => f.Fields.GetValueOrDefault("direction");
    private static string? EventType(Fact f) => f.Fields.GetValueOrDefault("event_type");
    private static string? EventName(Fact f) => f.Fields.GetValueOrDefault("event");
    private static Func<Fact, bool> Event(string name) => f => EventName(f) == name;
    private static bool AuditFailed(Fact f) => (f.Fields.GetValueOrDefault("outcome") ?? "").StartsWith("Fail", StringComparison.OrdinalIgnoreCase);

    /// <summary>A sudo row runs as root unless it says otherwise: the merged row names the target, an unmerged one carries USER=root in its line.</summary>
    private static bool SudoToRoot(Fact f) =>
        f.Fields.GetValueOrDefault("elevated_to") is { Length: > 0 } t ? t == "root" : (f.Fields.GetValueOrDefault("raw_line") ?? "").Contains("USER=root", StringComparison.Ordinal);

    private static bool HasKeyMaterial(Fact f) =>
        f.Fields.GetValueOrDefault("has_seed_phrase") == "True" || (int.TryParse(f.Fields.GetValueOrDefault("xpub_count"), out var n) && n > 0)
        || !string.IsNullOrEmpty(f.Fields.GetValueOrDefault("seed_phrase")) || !string.IsNullOrEmpty(f.Fields.GetValueOrDefault("private_keys"))
        || !string.IsNullOrEmpty(f.Fields.GetValueOrDefault("master_private_key"));

    private static bool TargetResolved(Fact f) => f.Fields.GetValueOrDefault("data_TargetDomainName") is { Length: > 0 } d && d != "-";

    private static readonly HashSet<string> DocApps = new(StringComparer.Ordinal)
    {
        "winword", "excel", "powerpnt", "outlook", "onenote", "msaccess", "mspub", "visio", "acrord", "acrobat", "foxitreader",
        "microsoft word", "microsoft excel", "microsoft powerpoint", "microsoft outlook", "preview", "pages", "numbers", "keynote", "adobe acrobat", "acrobat reader",
    };
    private static readonly HashSet<string> ScriptHosts = new(StringComparer.Ordinal) { "cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "bash", "sh", "zsh", "osascript", "rundll", "regsvr", "certutil", "python", "python3", "perl" };   // ToolName drops a 32/64 suffix, so rundll32 and regsvr32 arrive as rundll and regsvr

    /// <summary>A document or reader program that started a command interpreter: the child record names its parent, so one record carries the link.</summary>
    private static bool DocSpawn(Fact f, string parentField, string childField)
    {
        if (f.Fields.GetValueOrDefault(childField) is not { Length: > 0 } child || JoinKeys.ToolName(child) is not { } cn || !ScriptHosts.Contains(cn)) return false;   // most rows stop at the cheap child test
        if (f.Fields.GetValueOrDefault(parentField) is not { Length: > 0 } parent) return false;
        var pn = parent.AsSpan().IndexOfAny('/', '\\') >= 0 ? JoinKeys.ToolName(parent) : JoinKeys.ToolName(parent.IndexOf(" (", StringComparison.Ordinal) is var at and > 0 ? parent[..at] : parent);   // "Microsoft Word (123) (pid 123)" names the program before its first bracket
        return pn is not null && DocApps.Contains(pn);
    }

    private static bool AppleSignedPath(string? p) =>   // the OS's own folders, whose apps Apple signs: clearing a flag there is not a Gatekeeper bypass
        p is not null && (p.StartsWith("/system/", StringComparison.Ordinal) || p.StartsWith("/usr/bin/", StringComparison.Ordinal) || p.StartsWith("/usr/sbin/", StringComparison.Ordinal) || p.StartsWith("/usr/libexec/", StringComparison.Ordinal) || p.StartsWith("/bin/", StringComparison.Ordinal) || p.StartsWith("/sbin/", StringComparison.Ordinal) || p.StartsWith("/library/apple/", StringComparison.Ordinal));

    private static bool UserOrStaging(string? p) =>
        IsStagingPath(p) || (p is not null && (p.StartsWith("/home/", StringComparison.Ordinal) || p.StartsWith("/users/", StringComparison.Ordinal) || p.StartsWith("/root/", StringComparison.Ordinal)));

    private static string? RecordType(Fact f) => f.Fields.GetValueOrDefault("record_type");

    private static bool IsToolRecord(Fact f) => RecordType(f) is "container history" or "anti-forensic tool config";


    private static bool IsTorProxy(Fact f) =>
        f.Fields.TryGetValue("local_address", out var a) && a is "127.0.0.1:9050" or "127.0.0.1:9150" or "[::1]:9050" or "[::1]:9150";

    private static bool IsListen(Fact f) =>
        f.Fields.TryGetValue("state", out var s) && s is not null && s.StartsWith("LISTEN", StringComparison.OrdinalIgnoreCase);

    // ---- Not-an-act and deferred ------------------------------------------------------------------

    private const string Bulk = "bulk system output (one row per file-system record, not per act)";
    private const string Inventory = "inventory or configuration listing; records no act";
    private const string State = "system state at one point in time; records no act";
    private const string Carved = "carved fragment with no act time";
    private const string Auto = "written automatically by the operating system or a service";
    private const string Diag = "scan diagnostic or disclosure row";

    /// <summary>Sub-artifacts that are not acts, each with the reason (tripwire-tested against the About-this-artifact registry).</summary>
    public static readonly IReadOnlyDictionary<string, string> NotAnAct = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["App Usage Day"] = "daily aggregate of App Usage sittings; the sittings are projected on their own",
        ["Spotlight Store"] = Bulk,
        ["Document Extraction"] = "a content match inside a file, not an act; the file's own acts are projected from file-system and activity sources",
        ["Files With No Findings"] = "coverage disclosure of files read without a hit; records no act",
        ["Event Record"] = "uncurated Lab catch-all bucket; curated event ids are projected under their own sub-artifacts",
        ["APFS Snapshot (Deleted)"] = Bulk, ["ext4 Journal (Deleted)"] = Bulk, ["XFS Log (Deleted)"] = Bulk,
        ["Btrfs Backup Roots / Orphaned Leaves (Deleted)"] = Bulk, ["Podman Deleted File (Whiteout)"] = Bulk,
        ["Podman Upper Layer"] = Bulk, ["Podman Volume Content"] = Bulk, ["Podman Image Baseline"] = Bulk, ["Podman Container Changes"] = Bulk,
        ["Recovered Archives"] = Carved, ["Recovered Databases"] = Carved, ["Recovered Documents"] = Carved, ["Recovered Media"] = Carved,
        ["Recovered Pictures"] = Carved, ["Carved File"] = Carved, ["Carving Summary"] = Diag, ["Carved File Naming"] = "derived naming of a carved object; carries no act time",
        ["QuickLook Thumbnail Cache"] = "system thumbnail cache", ["Cache (Metadata)"] = "browser cache bookkeeping written by the browser itself",
        ["Cookies (Metadata)"] = "set by sites automatically as pages load", ["Top Sites"] = "ranking computed by the browser",
        ["Extensions"] = Inventory, ["Browser Wallet Extensions"] = Inventory, ["Recoverability Disclosure"] = Diag, ["Collection Blocked"] = Diag, ["RAM Capture Manifest"] = Diag,
        ["Recovered Encryption Keys"] = "a key held in memory has no time of act; memory carries no timestamps", ["Memory Pattern Hits"] = "a string held in memory has no time of act; memory carries no timestamps", ["Memory Key Scan Summary"] = Diag,
        ["External IP"] = "lookup started by the operator", ["Desktop Screenshot"] = "captured by the scan",
        ["Log Integrity"] = Diag,
        ["Screenshot Text"] = "text read from a screenshot the Photos or Media row already records; the act of capturing it is projected on its own",
        ["Phone Watchlist Hit"] = "single-record signal; the call, message or device row it names is projected on its own", ["Known Stalkerware Package"] = "single-record signal; the Installed Applications row it names is projected on its own",
        ["Phone Indicator Match"] = "single-record signal; the phone row it names is projected on its own where it records an act", ["Phone Indicator Heuristic"] = "single-record signal; the Shutdown Delays row it names records no act",
        [FindingSub] = "correlation output; not read back", [ActivitySub] = "correlation output; not read back", [CoverageSub] = "correlation output; not read back",
        ["User Accounts"] = "identity directory used to resolve SIDs; records no act", ["Hardware Footprint"] = State, ["OS Install Info"] = State,
        ["Wi-Fi Networks (Visible)"] = State, ["Connected Devices (ARP)"] = State, ["Firewall"] = Inventory,
        ["Mapped Network Drives"] = Inventory, ["Mounted Devices"] = Inventory, ["Device Events"] = Auto,
        ["Volume Shadow Copies"] = State, ["FDE Volume State"] = State, ["Volume Header Signature"] = State, ["BitLocker Recovery Key"] = Inventory,
        ["Page & Hibernation Files"] = State, ["Page & Hibernation Files — Export"] = State, ["Hardware Memory"] = State, ["Memory Pressure"] = State,
        ["Memory Statistics"] = State, ["Process Memory Footprint"] = State, ["Process Memory Map"] = State, ["Swap Usage"] = State,
        ["APFS Recovery Volume"] = State, ["Gatekeeper Configuration"] = Inventory, ["OS Install Log"] = Auto,
        ["Mount Config (fstab)"] = Inventory, ["Accounts (passwd/group)"] = "identity directory; records no act",
        ["Docker Daemon Socket"] = Inventory, ["Docker Volume"] = Inventory, ["Podman Volume"] = Inventory,
        ["Docker Container Log"] = "log output of software running inside a container", ["Podman Container Log"] = "log output of software running inside a container",
        ["Container Log Summary"] = "log output of software running inside a container",
        ["Package History (dpkg/apt)"] = "package-manager transaction log; names no actor, and the installs a user chose already show in Installed Applications and in the sudo command",
        ["Package History (dnf/yum)"] = "package-manager transaction log; names no actor, and the installs a user chose already show in Installed Applications and in the sudo command",
        ["Package History RPMDB"] = State, ["System Log (syslog/messages)"] = "ambient system logging; the user-intent events (logons, sudo, cron) are projected from the auth, journald and audit sources",
        ["Docker Registry Credentials"] = Inventory,
        [CorrelationVerdict.Sub] = "correlation summary; records no act",
        [OffHostSub] = "an unscored pointer to evidence that is not on this host; records no act",
        ["WhatsApp Group Summary"] = "per-chat roll-up of the WhatsApp Group Events rows, which carry each notice's own time and actor; it counts them and records no act of its own",
        ["Device"] = "the phone's identity and settings; records no act", ["Contacts"] = "address book entries; names people, records no act (joined through Messages and Call Log)",
        ["Bluetooth Devices"] = Inventory, ["Crash Logs"] = Auto,
        ["User File Counts"] = Inventory, ["User File List"] = Inventory,
        ["Outgoing RDP Connections"] = "saved client history; the time is when the entry was last written, not when a connection was made",
        ["Notifications"] = "an app's alert posted to the phone; it records a message or event arriving, not something the person did (the messages themselves are read from Messages)",
        ["Setup and Reset History"] = "device-state record kept to answer whether the phone was wiped or restored; the setup time is when Setup Assistant last exited, which an update also writes, so it is not projected as a person's act",
        ["App Permissions"] = "standing privacy settings; the time is when a setting last changed (by a prompt answer, Settings or the system) and many rows share a day, so it is not projected as a single act",
        ["SIM Cards"] = "SIMs the phone has held; a list of identities, and the one time kept is the subscriber record's last update, not a person's act",
        ["Android Wi-Fi Networks"] = "saved-network list; Android keeps one last-connected time that an automatic reconnect overwrites, and nothing separates a person joining from the phone rejoining on its own (the iPhone does keep that split), so it is not projected as an act",
        ["Shutdown Delays"] = "reboot record of the phone; updates and automatic restarts write it too, so a restart is not a person's act (the lingering-program fields are read by the indicator matcher)",
        ["Running Processes"] = State, ["Process Activity"] = "power-log telemetry of every program the phone ran; apps and the OS launch themselves, so it records no act by a person",
        ["Activation History"] = "activation-service bookkeeping; names no actor (an erase or re-activation is read from the row itself)",
        ["iPhone Unified Log Events"] = "curated system-log entries written by the OS and its services; names no actor",
        ["Crash History"] = "crashes and hangs are written by the OS whether or not anyone is present; read by the indicator matcher, records no act by a person",
        ["Permission Use"] = "an app's use of a permission is made by the app (often in the background), not by a person; read by the indicator matcher",
        ["Trusted ADB Keys"] = "a trust setting stored on the phone; the time the owner approved a computer is not kept in the bugreport text, so it records no dated act",
        ["Logged Process Starts"] = "the phone starts app processes by itself; an inventory read by the indicator matcher, records no act by a person",
    };

    /// <summary>Sub-artifacts waiting for a projection. Empty since P5/W2 and kept so a macOS or Linux sub-artifact added without one lands in Unknown, never silently (a test pins it empty).</summary>
    public static readonly IReadOnlySet<string> Deferred = new HashSet<string>(StringComparer.Ordinal);

    public enum Coverage { Projected, NotAnAct, Deferred, Unknown }

    private static readonly HashSet<string> _projectedSubs = new(_projections.Keys.Select(k => k.Sub), StringComparer.Ordinal);

    /// <summary>Where a sub-artifact stands: projected under some module, listed as not-an-act, deferred, or unknown.</summary>
    public static Coverage StatusOf(string sub) =>
        _projectedSubs.Contains(sub) ? Coverage.Projected
        : NotAnAct.ContainsKey(sub) ? Coverage.NotAnAct
        : Deferred.Contains(sub) ? Coverage.Deferred
        : Coverage.Unknown;

    // ---- Catalogue and path signals ---------------------------------------------------------------

    private static readonly HashSet<string> AntiForensicTokens = new(StringComparer.OrdinalIgnoreCase) { "bleachbit", "sdelete", "sdelete64", "eraser", "ccleaner", "ccleaner64" };

    /// <summary>Remote-control and remote-support program base names (the file-category catalogue has no such category); the sidecar extends this list.</summary>
    private static readonly string[] RemoteAccessNames =
    {
        "anydesk", "teamviewer", "screenconnect", "connectwisecontrol", "rustdesk", "ngrok", "splashtop", "atera", "ateraagent", "meshagent",
        "tacticalrmm", "simplehelp", "remotepc", "supremo", "ultraviewer",
    };

    private static readonly Lazy<Dictionary<string, Family>> KnownTools = new(() => CatalogueFamilies(null));

    /// <summary>The first word of a web search that names a known encryption, anonymity, wiping or remote-access tool.</summary>
    internal static string? SearchTool(string? term) =>
        term?.ToLowerInvariant().Split(' ', '+', '-', '.', ',', '/', '"', '?').FirstOrDefault(w => w.Length > 2 && KnownTools.Value.ContainsKey(w));

    private static bool IsRemoteName(string? stem) => stem is not null && RemoteAccessNames.Contains(stem);

    private static bool IsRemoteInstaller(Fact f) => IsRemoteName(JoinKeys.AppStem(f.Fields.GetValueOrDefault("target_path")));

    /// <summary>The kind of macOS permission a known remote-control app was allowed: screen or control; null for any other app, permission or a refusal.</summary>
    private static string? RemoteGrant(Fact f) =>
        f.Fields.GetValueOrDefault("auth_value") is not ("Allowed" or "Limited") || !IsRemoteName(JoinKeys.BundleStem(f.Fields.GetValueOrDefault("client"))) ? null
        : f.Fields.GetValueOrDefault("service") switch
        {
            "kTCCServiceScreenCapture" => "screengrant",
            "kTCCServiceAccessibility" or "kTCCServicePostEvent" => "controlgrant",
            _ => null,
        };

    /// <summary>Android package names and iOS bundle ids, each confirmed against a store listing (Google Play page, App Store lookup, or the vendor's source); a name matches exactly, never by prefix.</summary>
    private static readonly (Family Family, string[] Ids)[] PhonePackages =
    {
        (Family.RemoteAccess, new[] { "com.anydesk.anydeskandroid", "com.teamviewer.teamviewer.market.mobile", "com.teamviewer.quicksupport.market", "com.teamviewer.host.market",
            "com.carriez.flutter_hbb", "com.sand.airdroid", "com.sand.airsos",
            "com.anydesk.AnyDesk", "com.teamviewer.rc", "com.teamviewer.teamviewerQS", "com.carriez.flutterHbb", "com.sandstudio.airdroid.iphone" }),
        (Family.Anonymity, new[] { "org.torproject.android", "org.torproject.torbrowser", "org.torproject.torbrowser_alpha", "org.torproject.orbot", "com.miketigas.OnionBrowser" }),
        (Family.Crypto, new[] { "io.metamask", "com.wallet.crypto.trustapp", "exodusmovement.exodus", "org.toshi",
            "io.metamask.MetaMask", "com.sixdays.trust", "exodus-movement.exodus", "org.toshi.distribution", "app.phantom",
            "com.coinbase.android", "com.binance.dev", "com.ledger.live", "io.bluewallet.bluewallet", "org.electrum.electrum", "com.okinc.okex.gp",
            "com.vilcsak.bitcoin2", "com.czzhao.binance" }),
        (Family.AntiForensic, new[] { "com.cbinnovations.androideraser", "com.ekyoulabs.zerofill", "com.summersoft.datashredder", "com.alshibraini.secureshred" }),
        (Family.Vault, new[] { "com.enchantedcloud.photovault", "com.kii.safe", "com.macymind.calculatorlock",
            "net.newsoftwares.NSVault", "com.keepsafe.KeepSafe", "com.smartanuj.hideitpro", "com.nq.vault" }),
    };

    /// <summary>Program base names of the anonymity, encryption and anti-forensic families (catalogue plus a short built-in list), each with its family.</summary>
    public static Dictionary<string, Family> CatalogueFamilies(IEnumerable<string>? extra, IEnumerable<string>? extraRemote = null)
    {
        var names = new Dictionary<string, Family>(StringComparer.OrdinalIgnoreCase);
        names["tor"] = Family.Anonymity;
        foreach (var n in AntiForensicTokens) names[n] = Family.AntiForensic;
        foreach (var n in new[] { "veracrypt", "truecrypt", "cryptomator" }) names[n] = Family.Encryption;
        foreach (var rule in FileCategoryCatalog.BuiltIn())
        {
            if (rule.Category is not ("Dark-Web Apps" or "Encryption & Anti-Forensics")) continue;
            var token = new string(rule.App.Split(' ', '(')[0].Where(char.IsLetterOrDigit).ToArray()).ToLowerInvariant();
            if (token.Length < 3) continue;
            names[token] = rule.Category == "Dark-Web Apps" ? Family.Anonymity : AntiForensicTokens.Contains(token) ? Family.AntiForensic : Family.Encryption;
        }
        if (extra is not null) foreach (var n in extra) names.TryAdd(n, Family.Encryption);
        foreach (var n in RemoteAccessNames) names.TryAdd(n, Family.RemoteAccess);
        foreach (var (fam, ids) in PhonePackages) foreach (var id in ids) names.TryAdd(id, fam);
        if (extraRemote is not null) foreach (var n in extraRemote) names.TryAdd(n, Family.RemoteAccess);
        return names;
    }

    /// <summary>Folders an unprivileged person (or a dropped program) can write to and programs seldom live in legitimately.
    /// AppData\Local is left out on purpose: per-user installers (Teams, OneDrive, Code) live there.</summary>
    private static readonly string[] Staging =
    {
        "/downloads/", "/desktop/", "/appdata/local/temp/", "/appdata/roaming/", "/users/public/", "/windows/temp/", "/programdata/", "/$recycle.bin/", "/tmp/", "/dev/shm/",
    };

    /// <summary>The stock launcher trees: /windows/ and the Unix binary folders and /System/. Any file there is shared by far too many records to bridge two chains. A staging folder inside them (/windows/temp/) is not stock; Program Files is not listed because a tool installed there is a program someone chose.</summary>
    public static bool IsSystemTree(string? pathKey)
    {
        if (pathKey is null || IsStagingPath(pathKey)) return false;
        foreach (var root in StockRoots) if (pathKey.StartsWith(root, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private static readonly string[] StockRoots = { "/windows/", "/bin/", "/usr/bin/", "/usr/sbin/", "/sbin/", "/system/" };

    /// <summary>True when an application name is one of the anti-forensic wipers (BleachBit, CCleaner, SDelete, Eraser), whatever the version or bitness suffix.</summary>
    public static bool IsWiperName(string? app) =>
        app is not null && AntiForensicTokens.Contains(new string(app.Split(' ', '(')[0].Where(char.IsLetterOrDigit).ToArray()));

    public static bool IsStagingPath(string? pathKey)
    {
        if (pathKey is null || pathKey.Contains("/programdata/microsoft/", StringComparison.Ordinal)) return false;
        foreach (var s in Staging) if (pathKey.Contains(s, StringComparison.Ordinal)) return true;
        return false;
    }
}
