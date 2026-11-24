namespace ForenSight.Modules.Windows;

/// <summary>
/// Gateway #20 (docs/decisions/windows-event-logs.md §5.3) curated Live-tier channel list, plus the
/// filename encoding shared by both <c>windows.eventlogs</c> (Live, this list only) and
/// <c>windows.eventlogs.lab</c> (Lab, every <c>*.evtx</c> file actually present — no hardcoded list,
/// see <c>WindowsEventLogsLabModule</c>'s doc comment for why enumerating the directory beats a
/// version-brittle 213-channel hardcode).
/// </summary>
internal static class EventLogChannels
{
    // Microsoft-Windows-Partition/Diagnostic and Microsoft-Windows-Kernel-PnP/Configuration are OWNED by UsbRegistryCollector
    // (crossplatform.osmetrics, USB Device History); they are deliberately absent from Live and dropped by IsHighValueRecord in Lab.
    /// <summary>The 8 curated Live-tier channels — gateway §5.3, exact set, do not add/remove without
    /// a gateway amendment.</summary>
    public static readonly string[] Live =
    [
        "Security",
        "System",
        "Application",
        "Microsoft-Windows-PowerShell/Operational",
        "Windows PowerShell",
        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
        "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
        "Microsoft-Windows-TaskScheduler/Operational",
    ];

    /// <summary>
    /// The Lab tier's TARGET EVENT SET — Gateway #19 §6 targeted collection applied to event records.
    ///
    /// The Lab tier reads every <c>*.evtx</c> on the host, and on a real Windows 11 machine that is
    /// mostly platform chatter: measured 2026-09-02, of 50,952 generic "Event Record" facts the three
    /// largest contributors were Store/Operational (8,351), AppXDeploymentServer/Operational (6,699)
    /// and PushNotification-Platform/Operational (1,535) — app-install and notification plumbing that
    /// no investigation reads. This set names what an examiner does read.
    ///
    /// SATISFIES §6.3: an event ID is the record's OWN IDENTITY — what the artifact provably IS, never
    /// where it sits, which is the distinction §1 drew and the reason a path denylist was rejected. The
    /// dismissed count is disclosed per channel in the footprint, <c>--all-event-ids</c> reverses it
    /// from the CLI, and nothing carrying a finding is dismissed: every record
    /// <see cref="EventLogsCollector.Bucket"/> buckets is kept regardless of this set, which is what
    /// keeps 1102/104 log-clearing — the one record class with a severity floor — always collected.
    ///
    /// The Live tier does NOT use this: it curates 8 channels by <c>Bucket</c> already (§5.3), and that
    /// list is gateway-locked.
    /// </summary>
    private static readonly HashSet<int> SecurityTargets =
    [
        4624, 4625, 4634, 4647, 4648, // logon / logoff / explicit-credential
        4672,                          // special privileges assigned — admin-equivalent logon
        4688,                          // process creation
        4698, 4702,                    // scheduled task created / updated
        4720, 4728, 4732,              // account created, added to global/local privileged group
        4768, 4776,                    // Kerberos TGT, NTLM credential validation
        5140, 5145,                    // network share accessed / detailed file-share access
        1102,                          // audit log cleared
    ];

    /// <summary>System-channel targets: service installation and lifecycle (the classic persistence
    /// and lateral-movement trail — PsExec, a dropped service), plus 104 log clearing.</summary>
    private static readonly HashSet<int> SystemTargets = [7045, 7034, 7036, 104];

    /// <summary>PowerShell targets across BOTH the modern and classic channels. 4104 (script-block
    /// logging) and 4103 (module logging) are the modern ones. 400 and 800 are kept because the
    /// classic "Windows PowerShell" channel — 4,938 records on the measured host — emits neither of
    /// those: 800 carries the pipeline's actual command text and 400 marks an engine start. 600
    /// (provider lifecycle) and 403 are deliberately NOT kept; they are the channel's own noise.</summary>
    private static readonly HashSet<int> PowerShellTargets = [4103, 4104, 400, 800];

    /// <summary>True when this record is one the Lab tier collects. See the target-set docs above.</summary>
    public static bool IsHighValueRecord(string channel, int eventId) => channel switch
    {
        "Security" => SecurityTargets.Contains(eventId),
        "System" => SystemTargets.Contains(eventId),
        "Microsoft-Windows-PowerShell/Operational" or "Windows PowerShell" => PowerShellTargets.Contains(eventId),
        // Sysmon does not ship with Windows. Its presence means someone deliberately installed
        // process/network/registry auditing, so every record in it is investigative by construction —
        // there is no such thing as Sysmon noise on a host that had to be configured to produce it.
        _ => channel.StartsWith("Microsoft-Windows-Sysmon/", StringComparison.OrdinalIgnoreCase),
    };

    /// <summary>A channel's logical name (e.g. <c>Microsoft-Windows-PowerShell/Operational</c>) to its
    /// on-disk filename under <c>System32\winevt\Logs</c> (<c>Microsoft-Windows-PowerShell%4Operational
    /// .evtx</c>) — Windows encodes the channel-path separator as the literal 3-character sequence
    /// <c>%4</c> in the filename, verified against the real VM's <c>Logs</c> directory listing.</summary>
    public static string ChannelToFileName(string channel) => channel.Replace("/", "%4") + ".evtx";

    /// <summary>Inverse of <see cref="ChannelToFileName"/> — used by the Lab tier, which enumerates
    /// actual files on disk and needs to recover the logical channel name for display/bucketing.
    /// </summary>
    public static string FileNameToChannel(string fileNameWithoutExtension) => fileNameWithoutExtension.Replace("%4", "/");
}
