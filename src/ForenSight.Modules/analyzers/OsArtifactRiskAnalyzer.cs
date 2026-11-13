using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>
/// Scores two OS-artifact patterns the collectors deliberately leave unscored: privacy grants that
/// hand an application the keys to the machine, and activity at hours that are abnormal FOR THIS
/// MACHINE. Both are correlation over facts already in the store — zero target access.
///
/// Neither rule can reach Critical. That tier is reserved for an active full-disk-encryption state
/// or a live indicator (UI.md), and a recorded grant or a timestamp is neither. The off-hours rule
/// is a pattern match over timestamps with no corroboration available, so it is capped at Medium:
/// promotion past Medium requires a checksum-grade confirmation, which no heuristic can supply.
/// </summary>
public sealed class OsArtifactRiskAnalyzer : IAnalyzerModule
{
    public string Id => "analyzers.osartifacts";
    public string DisplayName => "Artifact Risk";

    // TCC services that grant reach over the whole machine rather than one device or folder.
    // Full Disk Access and Accessibility are the two that matter most: the first reads every user
    // file including other apps' databases, the second can drive the UI and synthesise input.
    /// <summary>Grants that reach the whole machine. These set the ceiling: held by a command
    /// interpreter or a loose binary they score High.</summary>
    private static readonly Dictionary<string, string> SensitiveServices = new(StringComparer.Ordinal)
    {
        ["kTCCServiceSystemPolicyAllFiles"] = "Full Disk Access — read every file on the system, including other applications' private databases",
        ["kTCCServiceAccessibility"] = "Accessibility — observe and control the user interface of any application, and synthesise input",
        ["kTCCServiceScreenCapture"] = "Screen Recording — capture the contents of the screen",
        ["kTCCServiceListenEvent"] = "Input Monitoring — observe keystrokes system-wide, including in other applications",
        ["kTCCServicePostEvent"] = "Input synthesis — inject keystrokes and clicks into other applications",
        ["kTCCServiceDeveloperTool"] = "Developer Tool — run without the usual execution restrictions",
        ["kTCCServiceSystemPolicySysAdminFiles"] = "System administration files — modify system-level configuration",
        ["kTCCServiceEndpointSecurityClient"] = "Endpoint Security client — observe system-wide process and file events",
        ["kTCCServiceAppleEvents"] = "Apple Events — drive other applications programmatically, inheriting what they can reach",
    };

    /// <summary>
    /// Grants that reach real user data but not the whole machine. Scored one tier below the
    /// machine-wide set, because an investigator still needs to see that an application could read
    /// the address book or watch the camera — and because leaving them out was why this view showed
    /// 16 rows out of 307 collected grants, which reads as "almost nothing was granted" when the
    /// truth is "almost nothing was assessed".
    /// </summary>
    private static readonly Dictionary<string, string> DataServices = new(StringComparer.Ordinal)
    {
        ["kTCCServiceCamera"] = "Camera",
        ["kTCCServiceMicrophone"] = "Microphone",
        ["kTCCServiceAddressBook"] = "Contacts",
        ["kTCCServicePhotos"] = "Photo library",
        ["kTCCServicePhotosAdd"] = "Photo library (add)",
        ["kTCCServiceCalendar"] = "Calendar",
        ["kTCCServiceReminders"] = "Reminders",
        ["kTCCServiceMediaLibrary"] = "Media library",
        ["kTCCServiceSystemPolicyDesktopFolder"] = "Desktop folder",
        ["kTCCServiceSystemPolicyDocumentsFolder"] = "Documents folder",
        ["kTCCServiceSystemPolicyDownloadsFolder"] = "Downloads folder",
        ["kTCCServiceSystemPolicyRemovableVolumes"] = "Removable volumes — read files on attached external media",
        ["kTCCServiceSystemPolicyNetworkVolumes"] = "Network volumes",
        ["kTCCServiceSystemPolicyAppData"] = "Other applications' data directories",
        ["kTCCServiceSystemPolicyAppBundles"] = "Other applications' bundles — modify installed applications",
        ["kTCCServiceFileProviderDomain"] = "File provider domain — access a cloud provider's synced files",
        ["kTCCServiceUbiquity"] = "iCloud data",
        ["kTCCServiceLiverpool"] = "Location services",
        ["kTCCServiceMotion"] = "Motion sensors",
        ["kTCCServiceBluetoothAlways"] = "Bluetooth — discover and connect to nearby devices",
        ["kTCCServiceWillow"] = "Home data",
        ["kTCCServiceSpeechRecognition"] = "Speech recognition",
    };

    /// <summary>Clients whose whole purpose is running whatever they are told to. A grant to one of
    /// these is effectively a grant to anything the operator, a script, or an attacker with shell
    /// access chooses to run through it — which is why it outranks the same grant to a normal app.</summary>
    private static readonly HashSet<string> InterpreterClients = new(StringComparer.OrdinalIgnoreCase)
    {
        "com.apple.Terminal", "com.googlecode.iterm2", "com.apple.ScriptEditor2", "com.apple.osascript",
        "dev.warp.Warp-Stable", "co.zeit.hyper", "net.kovidgoyal.kitty", "io.alacritty",
        "com.microsoft.VSCode", "com.jetbrains.intellij", "com.apple.dt.Xcode", "org.python.python",
    };

    public Task<IReadOnlyList<Fact>> AnalyzeAsync(AnalysisContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        var findings = new List<Fact>();
        findings.AddRange(ScorePrivacyGrants(context, cancellationToken));
        findings.AddRange(ScoreExecutableDownloads(context, cancellationToken));
        findings.AddRange(ScoreOffHoursUsage(context, cancellationToken));

        foreach (var _ in findings)
            context.Progress.ReportHits(1);

        return Task.FromResult<IReadOnlyList<Fact>>(findings);
    }

    // ---- Privacy grants -------------------------------------------------------------------------

    private IEnumerable<Fact> ScorePrivacyGrants(AnalysisContext context, CancellationToken ct)
    {
        var scored = 0;
        foreach (var fact in context.Facts)
        {
            ct.ThrowIfCancellationRequested();

            if (fact.SubArtifact != "Privacy Grants (TCC)")
                continue;
            // Only an ALLOWED grant is a capability. A denied or unrecognised row is a record of a
            // request, not of access, and scoring it would flag every prompt the user turned down.
            if (fact.Fields.GetValueOrDefault("auth_value") != "Allowed")
                continue;

            var service = fact.Fields.GetValueOrDefault("service");
            if (service is null)
                continue;
            var machineWide = SensitiveServices.TryGetValue(service, out var capability);
            if (!machineWide && !DataServices.TryGetValue(service, out capability))
                continue;

            var client = fact.Fields.GetValueOrDefault("client") ?? "unknown client";
            var isInterpreter = InterpreterClients.Contains(client);
            // A bare filesystem path rather than a bundle identifier means an unsigned or loose
            // binary was granted this, not an installed application.
            var isLooseBinary = client.StartsWith('/');
            var isApple = client.StartsWith("com.apple.", StringComparison.Ordinal) && !isInterpreter;

            var severity = machineWide
                ? (isInterpreter || isLooseBinary ? Severity.High : isApple ? Severity.Low : Severity.Medium)
                // A device/data grant is one tier down: notable on a third party, expected on Apple's own.
                : (isInterpreter || isLooseBinary ? Severity.Medium : Severity.Low);

            var why = isInterpreter
                ? "This client runs arbitrary commands on request, so this grant extends to anything run through it."
                : isLooseBinary
                    ? "This grant is held by a bare executable path rather than an installed application bundle."
                    : isApple
                        ? "Held by an Apple system component, where this grant is usually expected."
                        : "Held by a third-party application.";

            scored++;
            yield return new Fact(Id, "Privacy Grant Risk", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["client"] = client,
                    ["client_app"] = Common.BundleIdNames.FriendlyName(client),
                    // The tier, as a plain column beside the application, so the table can be read
                    // and sorted without decoding a badge colour.
                    ["risk"] = severity.ToString(),
                    ["reach"] = machineWide ? "machine-wide" : "specific data or device",
                    ["service"] = service,
                    ["capability_granted"] = capability,
                    ["scope"] = fact.Fields.GetValueOrDefault("scope"),
                    ["granted_utc"] = fact.Fields.GetValueOrDefault("last_modified_utc"),
                    ["source_db"] = fact.Fields.GetValueOrDefault("source_db"),
                    ["assessment"] = why,
                    ["scoring_note"] = "A granted permission is a CAPABILITY, not an action: this records what the " +
                                       "application is allowed to do, never that it did it. Many of these grants are " +
                                       "legitimate and were approved by the user on purpose. Corroborate against " +
                                       "execution and file-access evidence before drawing any conclusion.",
                },
                severity);
        }

        if (scored > 0)
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Privacy Grant Risk: scored {scored} ALLOWED grant(s) over {SensitiveServices.Count} machine-wide and " +
                $"{DataServices.Count} data/device TCC services. Denied and unrecognised grants are deliberately not scored — they record a request, " +
                "not access. High is reserved for a grant held by a command interpreter or a bare executable path; " +
                "Apple's own components scored Low. Nothing here reaches Critical: a recorded grant is a capability, " +
                "not a live indicator.");
    }

    // ---- Executable downloads -------------------------------------------------------------------

    /// <summary>What a downloaded file of this kind could do once opened. Anything that can execute
    /// or install is worth a reviewer's eye; a PDF or a JPEG is not, and is deliberately absent so
    /// this does not just re-list every download.</summary>
    private static readonly Dictionary<string, string> ExecutableKinds = new(StringComparer.Ordinal)
    {
        ["Executable"] = "runs code directly once opened",
        ["Installer"] = "installs software, typically with elevated privileges",
        ["Script"] = "runs whatever commands it contains, in plain text that can be read before running it",
        ["Disk Image"] = "mounts a volume that can carry an application bundle",
        ["Browser Extension"] = "adds code to the browser, with access to the pages the user visits",
    };

    /// <summary>
    /// Flags downloads that could execute. A quarantine event proves a file ARRIVED — it never
    /// proves it was opened or run, so this stays Medium and says so: it is a list of what to look
    /// at on disk next, not a finding about what happened.
    /// </summary>
    private IEnumerable<Fact> ScoreExecutableDownloads(AnalysisContext context, CancellationToken ct)
    {
        var scored = 0;
        foreach (var fact in context.Facts)
        {
            ct.ThrowIfCancellationRequested();

            if (fact.SubArtifact != "Download Provenance (Quarantine)")
                continue;
            var kind = fact.Fields.GetValueOrDefault("file_type");
            if (kind is null || !ExecutableKinds.TryGetValue(kind, out var whatItDoes))
                continue;

            scored++;
            yield return new Fact(Id, "Executable Download", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["file_name"] = fact.Fields.GetValueOrDefault("file_name"),
                    ["risk"] = Severity.Medium.ToString(),
                    ["file_type"] = kind,
                    ["file_extension"] = fact.Fields.GetValueOrDefault("file_extension"),
                    ["why_it_matters"] = whatItDoes,
                    ["domain"] = fact.Fields.GetValueOrDefault("domain"),
                    ["downloaded_from_url"] = fact.Fields.GetValueOrDefault("downloaded_from_url"),
                    ["downloaded_by"] = fact.Fields.GetValueOrDefault("responsible_app")
                                        ?? fact.Fields.GetValueOrDefault("responsible_app_name"),
                    ["quarantined_utc"] = fact.Fields.GetValueOrDefault("quarantined_utc"),
                    ["scoring_note"] = "A quarantine event records that a file ARRIVED on this machine. It is not " +
                                       "evidence that the file was opened, installed or run, and most downloads of " +
                                       "these kinds are ordinary software. Treat this as a list of files to locate " +
                                       "and examine on disk, and corroborate execution against App Usage and " +
                                       "persistence evidence before concluding anything.",
                },
                Severity.Medium);
        }

        if (scored > 0)
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Executable Download: flagged {scored} download(s) whose file type can execute or install " +
                $"({string.Join(", ", ExecutableKinds.Keys)}). Documents, images and media are deliberately not " +
                "flagged. Capped at Medium — arrival is not execution. Downloads whose source URL the browser never " +
                "recorded carry no file name or extension and therefore cannot be classified here at all; their " +
                "count is disclosed by the collector.");
    }

    // ---- Off-hours activity ---------------------------------------------------------------------

    /// <summary>Below this many sessions there is no baseline to be unusual against, and the rule
    /// stays silent rather than calling a quiet machine anomalous.</summary>
    internal const int MinimumSessionsForBaseline = 200;

    /// <summary>An hour holding less than this share of the busiest hour's activity is quiet for
    /// this machine.</summary>
    internal const double QuietHourShare = 0.05;

    /// <summary>A session must last at least this long to count as a person using the machine —
    /// without it, one-second background focus blips dominate every quiet hour.</summary>
    private const int MinimumSessionSeconds = 60;

    /// <summary>
    /// Flags application sessions that fall in hours which are abnormal for THIS machine, rather
    /// than against a fixed "nobody works at 3am" assumption — a night-shift worker's baseline is
    /// their own. The histogram is built from the machine's own app-usage sessions in ITS OWN local
    /// time zone, an hour is "quiet" when it holds under 5% of the busiest hour's activity, and
    /// only sessions of real length in those hours are reported.
    /// </summary>
    private IEnumerable<Fact> ScoreOffHoursUsage(AnalysisContext context, CancellationToken ct)
    {
        var sessions = context.Facts
            .Where(f => f.SubArtifact == "App Usage" && f.ModuleId == "macos.artifacts")
            .Select(f => (
                Hour: int.TryParse(f.Fields.GetValueOrDefault("start_local_hour"), out var h) ? h : -1,
                Seconds: long.TryParse(f.Fields.GetValueOrDefault("focused_seconds"), out var d) ? d : 0,
                App: f.Fields.GetValueOrDefault("app") ?? f.Fields.GetValueOrDefault("bundle_id") ?? "unknown application",
                Start: f.Fields.GetValueOrDefault("start_utc")))
            .Where(s => s.Hour >= 0)
            .ToList();

        if (sessions.Count < MinimumSessionsForBaseline)
        {
            // Zero is disclosed too: a silent zero is how this rule went dark when a field it filtered on was removed.
            context.Footprint.Record(FootprintKind.Other, Id,
                    $"Off-hours activity: NOT assessed — only {sessions.Count} app-usage session(s) are available and " +
                    $"at least {MinimumSessionsForBaseline} are needed before this machine's own working hours can be " +
                    "characterised. Absence of a finding here is absence of a baseline, not evidence of normal hours.");
            yield break;
        }

        var perHour = new int[24];
        foreach (var s in sessions)
            perHour[s.Hour]++;

        var busiest = perHour.Max();
        var quietHours = Enumerable.Range(0, 24).Where(h => perHour[h] < busiest * QuietHourShare).ToHashSet();
        if (quietHours.Count == 0)
        {
            // Disclosed, not silent: "no unusual hours" and "the rule never ran" must not look the
            // same in a report. Verified on a real host that is genuinely used around the clock —
            // its quietest hour still held 12% of peak activity, so nothing qualified.
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Off-hours activity: assessed across {sessions.Count} app-usage session(s) and NO hour qualified as " +
                $"unusual for this machine — every hour of the day holds at least {QuietHourShare:P0} of the busiest " +
                $"hour's activity (peak {busiest} sessions). This machine shows round-the-clock use, so hour-of-day " +
                "carries no signal here. This is a measured result, not a rule that failed to run.");
            yield break;
        }

        var groups = sessions
            .Where(s => quietHours.Contains(s.Hour) && s.Seconds >= MinimumSessionSeconds)
            .GroupBy(s => (s.Hour, s.App))
            .OrderByDescending(g => g.Sum(s => s.Seconds))
            .ToList();

        var quietHourList = string.Join(", ", quietHours.OrderBy(h => h).Select(h => $"{h:00}:00"));

        foreach (var group in groups)
        {
            ct.ThrowIfCancellationRequested();
            var total = group.Sum(s => s.Seconds);

            yield return new Fact(Id, "Unusual-Hours Activity", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["app"] = group.Key.App,
                    ["risk"] = Severity.Medium.ToString(),
                    ["local_hour"] = $"{group.Key.Hour:00}:00",
                    ["session_count"] = group.Count().ToString(),
                    ["total_seconds"] = total.ToString(),
                    ["first_session_utc"] = group.Min(s => s.Start),
                    ["last_session_utc"] = group.Max(s => s.Start),
                    ["baseline"] = $"This machine's activity peaks at {perHour.ToList().IndexOf(busiest):00}:00 " +
                                   $"({busiest} sessions). The {group.Key.Hour:00}:00 hour holds {perHour[group.Key.Hour]}, " +
                                   $"under {QuietHourShare:P0} of the peak, across {sessions.Count} sessions total.",
                    ["quiet_hours_for_this_machine"] = quietHourList,
                    ["scoring_note"] = "Unusual means unusual FOR THIS MACHINE, measured against its own recorded " +
                                       "hours in its own local time zone — not against an assumption about when " +
                                       "people work. This is a timing pattern with no corroboration, so it stays " +
                                       "Medium and is a lead to check, never a finding on its own: a shifted sleep " +
                                       "schedule, travel, a scheduled job and a second person using the machine all " +
                                       "produce this exact signal. The time zone is the one the machine is set to, " +
                                       "which may not be where it was when the activity happened.",
                },
                Severity.Medium);
        }

        if (groups.Count > 0)
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Off-hours activity: {groups.Count} app/hour group(s) flagged against this machine's OWN baseline of " +
                $"{sessions.Count} app-usage sessions (quiet hours, local time: {quietHourList}). Sessions shorter " +
                $"than {MinimumSessionSeconds}s are excluded as background focus changes rather than use. Capped at " +
                "Medium — a timing pattern cannot be corroborated to a higher tier.");
    }
}
