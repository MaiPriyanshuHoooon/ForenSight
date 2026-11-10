namespace ForenSight.Gui.Models;

/// <summary>Presentation only: which card group, icon and plain-language line a module gets on the Modules screen. Keyed by module id; an id missing here still shows (Other group, its own DisplayName, no description).</summary>
public sealed record ModuleInfo(string Group, string Icon, string Description);

public static class ModulePresentation
{
    public const string GroupActivity = "User activity and execution";
    public const string GroupFiles = "Files and storage";
    public const string GroupNetwork = "Network and live state";
    public const string GroupCrypto = "Encryption and memory";
    public const string GroupLab = "Lab modules";
    public const string GroupOther = "Other";

    /// <summary>Order the groups appear in, and the one-line subtitle under each title.</summary>
    public static readonly IReadOnlyList<(string Title, string Subtitle)> Groups = new[]
    {
        (GroupActivity, "What the person ran, opened and visited."),
        (GroupFiles, "What is on the disks, and what was removed."),
        (GroupNetwork, "What the machine is, and what it is doing right now."),
        (GroupCrypto, "Evidence that can vanish at power-off."),
        (GroupLab, "Deeper, slower analysis. Meant for the lab, not the scene."),
        (GroupOther, "Other modules available for this target."),
    };

    private static readonly Dictionary<string, ModuleInfo> Map = new()
    {
        ["windows.artifacts"] = new(GroupActivity, "user", "Prefetch, Amcache, Shimcache, Run keys, LNK files, Jump Lists and USB history."),
        ["windows.eventlogs"] = new(GroupActivity, "doc", "Logons, account changes, service installs, process execution and remote sessions."),
        ["macos.artifacts"] = new(GroupActivity, "user", "Persistence, app usage, download provenance, privacy grants, recent items, shell history and unified logs."),
        ["linux.artifacts"] = new(GroupActivity, "terminal", "Logons, the sudo log, shell history, and systemd and cron persistence."),
        ["crossplatform.browser"] = new(GroupActivity, "globe", "History, downloads, bookmarks, search terms and saved-login names for every browser profile."),
        ["crossplatform.filecategory"] = new(GroupFiles, "folder", "Hashes and sorts files, and flags wallets, VPNs, cloud sync, messaging and anti-forensic apps."),
        ["crossplatform.deletedfiles"] = new(GroupFiles, "trash", "Names and traces of removed files from the Recycle Bin or Trash and the file-system records."),
        ["crossplatform.liveioc"] = new(GroupNetwork, "wifi", "Running programs, open connections and startup entries, matched against known-bad lists."),
        ["crossplatform.osmetrics"] = new(GroupNetwork, "cpu", "Accounts and recent logons, installed software, hardware identity, USB and Wi-Fi history."),
        ["crossplatform.encryption"] = new(GroupCrypto, "lock", "Whether disks are encrypted and unlocked right now, plus encrypted containers and running encryptors."),
        ["crossplatform.ramacquisition"] = new(GroupCrypto, "layers", "Saves a copy of memory: keys, open documents and chats that exist only while the machine is on. Not zero-footprint."),
        ["crossplatform.contentextraction"] = new(GroupLab, "doc", "Reads text inside documents and images so their contents become searchable."),
        ["crossplatform.carving"] = new(GroupLab, "scan", "Searches free space for deleted files that have not been overwritten yet."),
        ["windows.artifacts.lab"] = new(GroupLab, "user", "A minute-by-minute timeline of every file on the volume, from the NTFS file table and change journal."),
        ["windows.eventlogs.lab"] = new(GroupLab, "doc", "Every event-log file on the machine and every record in it, with no event-ID filter."),
        ["macos.artifacts.lab"] = new(GroupLab, "user", "File-system events, the Spotlight store and the extra unified-log events."),
        ["linux.artifacts.lab"] = new(GroupLab, "terminal", "The system journal, syslog and the audit log."),
    };

    /// <summary>Lab modules always land in the Lab group, whatever the map says, so a new Lab module is still separated.</summary>
    public static ModuleInfo For(string id, bool labOnly)
    {
        if (Map.TryGetValue(id, out var info))
            return labOnly ? info with { Group = GroupLab } : info;
        return new ModuleInfo(labOnly ? GroupLab : GroupOther, "box", "");
    }

    /// <summary>The cost chip on an option, from the CLI flag it mirrors. Null when it has nothing worth flagging.</summary>
    public static string? OptionTag(string flag, bool slow) => flag switch
    {
        "--external-ip" or "--reverse-dns" or "--active-network-sweep" => "Uses the network",
        "--wifi-passwords" or "--bitlocker-recovery-key" => "Reads account secrets",
        _ => slow ? "Slow" : null,
    };

    /// <summary>24px-grid line-icon path data (the design's shell.js set, rects and circles converted to paths).</summary>
    public static readonly IReadOnlyDictionary<string, string> Icons = new Dictionary<string, string>
    {
        ["user"] = "M8.3 8.5a3.7 3.7 0 1 0 7.4 0a3.7 3.7 0 1 0 -7.4 0z M4.5 20c.8-3.7 3.7-5.5 7.5-5.5s6.7 1.8 7.5 5.5",
        ["doc"] = "M7 3.5h7l4 4V19a1.5 1.5 0 0 1-1.5 1.5h-9A1.5 1.5 0 0 1 6 19V5A1.5 1.5 0 0 1 7.5 3.5z M14 3.5V8h4",
        ["terminal"] = "M6 5H18a2.5 2.5 0 0 1 2.5 2.5V16.5a2.5 2.5 0 0 1 -2.5 2.5H6a2.5 2.5 0 0 1 -2.5 -2.5V7.5a2.5 2.5 0 0 1 2.5 -2.5z M7.5 10l3 2.5-3 2.5M12.5 15h4",
        ["globe"] = "M3.5 12a8.5 8.5 0 1 0 17 0a8.5 8.5 0 1 0 -17 0z M3.5 12h17M12 3.5c2.5 2.6 3.6 5.4 3.6 8.5s-1.1 5.9-3.6 8.5c-2.5-2.6-3.6-5.4-3.6-8.5S9.5 6.1 12 3.5z",
        ["folder"] = "M3.5 7.5a2 2 0 0 1 2-2h4l2 2.2h7a2 2 0 0 1 2 2V17a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z",
        ["trash"] = "M5 7h14M9.5 7V4.5h5V7M7 7l.8 12.5h8.4L17 7",
        ["wifi"] = "M3.5 9.5a12 12 0 0 1 17 0M6.5 12.8a8 8 0 0 1 11 0M9.5 16a4 4 0 0 1 5 0 M11.2 19a0.8 0.8 0 1 0 1.6 0a0.8 0.8 0 1 0 -1.6 0z",
        ["cpu"] = "M9 6.5H15a2.5 2.5 0 0 1 2.5 2.5V15a2.5 2.5 0 0 1 -2.5 2.5H9a2.5 2.5 0 0 1 -2.5 -2.5V9a2.5 2.5 0 0 1 2.5 -2.5z M9.5 3.5v3M14.5 3.5v3M9.5 17.5v3M14.5 17.5v3M3.5 9.5h3M3.5 14.5h3M17.5 9.5h3M17.5 14.5h3",
        ["lock"] = "M8 10.5H16a2.5 2.5 0 0 1 2.5 2.5V17.5a2.5 2.5 0 0 1 -2.5 2.5H8a2.5 2.5 0 0 1 -2.5 -2.5V13a2.5 2.5 0 0 1 2.5 -2.5z M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5",
        ["layers"] = "M12 4l9 4.5-9 4.5-9-4.5z M3 12.5l9 4.5 9-4.5M3 16.5l9 4.5 9-4.5",
        ["scan"] = "M4 8V6a2 2 0 0 1 2-2h2M16 4h2a2 2 0 0 1 2 2v2M20 16v2a2 2 0 0 1-2 2h-2M8 20H6a2 2 0 0 1-2-2v-2M4 12h16",
        ["box"] = "M12 3.5l8 4.2v8.6l-8 4.2-8-4.2V7.7z M4 7.7l8 4.3 8-4.3M12 12v8.5",
        ["key"] = "M4.5 15a3.5 3.5 0 1 0 7 0a3.5 3.5 0 1 0 -7 0z M10.5 12.5L19 4M16 7l2.5 2.5",
        ["download"] = "M12 4v11M7.5 11l4.5 4.5L16.5 11M5 19.5h14",
        ["search"] = "M4.5 11a6.5 6.5 0 1 0 13 0a6.5 6.5 0 1 0 -13 0z M16 16l4 4",
        ["info"] = "M3.5 12a8.5 8.5 0 1 0 17 0a8.5 8.5 0 1 0 -17 0z M12 11v5.5M12 7.8v.2",
        ["shield"] = "M12 3.5l7 2.5v5.5c0 4.2-2.8 7.4-7 9-4.2-1.6-7-4.8-7-9V6z M9 12l2.2 2.2L15.2 10",
        ["clock"] = "M3.5 12a8.5 8.5 0 1 0 17 0a8.5 8.5 0 1 0 -17 0z M12 7.5V12l3 2",
        ["check"] = "M5 12.5l4.5 4.5L19 7.5",
        ["laptop"] = "M6.5 5H17.5a2 2 0 0 1 2 2V13.5a2 2 0 0 1 -2 2H6.5a2 2 0 0 1 -2 -2V7a2 2 0 0 1 2 -2z M2.5 19h19",
        ["usb"] = "M12 3.5v14M12 7.5l-3.5 2.5M12 12l4-2.5 M10.2 19a1.8 1.8 0 1 0 3.6 0a1.8 1.8 0 1 0 -3.6 0z M6.8 10a1.2 1.2 0 1 0 2.4 0a1.2 1.2 0 1 0 -2.4 0z M15.1 7.5H16.9a0.6 0.6 0 0 1 0.6 0.6V9.4a0.6 0.6 0 0 1 -0.6 0.6H15.1a0.6 0.6 0 0 1 -0.6 -0.6V8.1a0.6 0.6 0 0 1 0.6 -0.6z",
        ["pulse"] = "M3 12h4l2.5-6 4 12 2.5-6H21",
        ["alert"] = "M12 4l9 15.5H3z M12 10v4M12 16.8v.2",
        ["external"] = "M14 4.5h5.5V10M19.5 4.5L11 13M18 14v4a1.5 1.5 0 0 1-1.5 1.5h-10A1.5 1.5 0 0 1 5 18V8a1.5 1.5 0 0 1 1.5-1.5H10",
        ["gear"] = "M8.8 12a3.2 3.2 0 1 0 6.4 0a3.2 3.2 0 1 0 -6.4 0z M12 3v2.6M12 18.4V21M3 12h2.6M18.4 12H21M5.6 5.6l1.9 1.9M16.5 16.5l1.9 1.9M5.6 18.4l1.9-1.9M16.5 7.5l1.9-1.9",
        ["target"] = "M4 12a8 8 0 1 0 16 0a8 8 0 1 0 -16 0z M8.5 12a3.5 3.5 0 1 0 7 0a3.5 3.5 0 1 0 -7 0z M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3",
    };
}
