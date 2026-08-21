namespace ForenSight.Modules.Windows;

/// <summary>
/// Gateway #20 (docs/gateways/windows-event-logs.md §5.3) curated Live-tier channel list, plus the
/// filename encoding shared by both <c>windows.eventlogs</c> (Live, this list only) and
/// <c>windows.eventlogs.lab</c> (Lab, every <c>*.evtx</c> file actually present — no hardcoded list,
/// see <c>WindowsEventLogsLabModule</c>'s doc comment for why enumerating the directory beats a
/// version-brittle 213-channel hardcode).
/// </summary>
internal static class EventLogChannels
{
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
