namespace ForenSight.Core;

public sealed record ScanSetting(string Name, string State, string Note);

public static class ScanSettings
{
    public const string StateOn = "On";
    public const string StateInert = "On (inert)";
    public const string StateOff = "Off";

    private static ScanSetting On(string name, string note) => new(name, StateOn, note);

    private static ScanSetting Inert(string name, string note) => new(name, StateInert, note);

    private static ScanSetting Off(string name, string note) => new(name, StateOff, note);

    public static List<ScanSetting> Describe(CollectionContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        var os = context.HostOs;
        var mac = os == HostOs.MacOS;
        var windows = os == HostOs.Windows;

        return new List<ScanSetting>
        {
            context.LabMode
                ? On("Lab Mode (heavy analysis)",
                    "Heavy analysis was unlocked for this run: document parsing, OCR and deep indexing were permitted.")
                : Off("Lab Mode (heavy analysis)",
                    "Live Triage only — fast metadata, hashing and high-value-directory work. No heavy analysis stage was available to run."),

            context.EncryptionFileTriageEnabled
                ? On("Encrypted-file triage (EFS bit, archive encryption bit, entropy)",
                    "The File Category walk additionally read the EFS/encryption attribute, the archive encryption bit, and the Shannon entropy of its unclassified large residue.")
                : Off("Encrypted-file triage (EFS bit, archive encryption bit, entropy)",
                    "NOT looked for. No file body was read to test for encryption and no entropy was measured, so this scan cannot say whether encrypted files are present."),

            (context.BitLockerRecoveryKeyOptIn, windows) switch
            {
                (true, true) => On("BitLocker recovery-key read",
                    "The BitLocker recovery key and protectors the operating system already holds were read for every BitLocker volume found. This reads a real secret and is itemised in the footprint log."),
                (true, false) => Inert("BitLocker recovery-key read",
                    $"The flag was accepted but is inert on {os}: BitLocker recovery-key extraction is a Windows-only capability. No recovery key was read on this host."),
                (false, true) => Off("BitLocker recovery-key read",
                    "NOT looked for. BitLocker protector presence and type only — no recovery key or other secret was read from the operating system."),
                (false, false) => Off("BitLocker recovery-key read",
                    $"NOT looked for, and not applicable on {os}: BitLocker is a Windows feature."),
            },

            (context.ActiveNetworkSweepOptIn, context.LabMode) switch
            {
                (true, true) => Inert("Active network sweep (subnet device discovery)",
                    "The flag was accepted but is inert in Lab Mode: a Lab target is a mounted image or export, so sweeping would probe the examiner's own network and misattribute the devices found. No packet was emitted."),
                (true, false) => On("Active network sweep (subnet device discovery)",
                    "One UDP datagram per candidate host was emitted on eligible interfaces so this host's own IP stack would resolve them. Emitted packets are observable by other machines on that network segment and every subnet swept is itemised in the footprint log."),
                (false, _) => Off("Active network sweep (subnet device discovery)",
                    "NOT looked for. No packet was emitted onto the network — only the passive ARP cache the host already held was read."),
            },

            (context.ScreenshotOptIn, mac) switch
            {
                (true, true) => On("Desktop screenshot capture",
                    "A screenshot of the live desktop was captured and written to the report output folder only."),
                (true, false) => Inert("Desktop screenshot capture",
                    $"The flag was accepted but is inert on {os}: desktop capture is implemented for macOS only in this version. No screenshot was taken."),
                (false, _) => Off("Desktop screenshot capture",
                    "NOT looked for. No screenshot of the target's desktop was taken."),
            },

            (context.CaptureRamOptIn, mac) switch
            {
                (true, true) => On("RAM capture",
                    "Logical volatile state was collected. macOS on Apple Silicon has no physical memory image path, so no raw memory image was produced."),
                (true, false) => On("RAM capture",
                    "A physical memory image was acquired to the output destination. This loads a kernel driver or module on Windows and Linux, itemised in the footprint log."),
                (false, _) => Off("RAM capture",
                    "NOT looked for. No memory was acquired and no acquisition driver or kernel module was loaded on the target."),
            },

            (context.ContentExtractionEnabled, context.LabMode) switch
            {
                (true, true) => On("Document and OCR content extraction",
                    "Document, e-mail and image bodies under the target were opened and parsed, and scanned material was passed to the OCR sidecar."),
                (true, false) => Inert("Document and OCR content extraction",
                    "The flag was accepted but is inert without Lab Mode, which is off for this run. No document, e-mail or image body was opened or OCR'd."),
                (false, _) => Off("Document and OCR content extraction",
                    "NOT looked for. No document, e-mail or image body was opened, parsed or OCR'd, so no file content was searched — only metadata."),
            },

            (context.CarveUnallocatedOptIn, context.LabMode) switch
            {
                (true, true) => On("Unallocated-space signature carving",
                    "The target surface was scanned for file signatures and every matching body was carved into the output folder and hashed."),
                (true, false) => Inert("Unallocated-space signature carving",
                    "The flag was accepted but is inert without Lab Mode, which is off for this run. Nothing was carved."),
                (false, _) => Off("Unallocated-space signature carving",
                    "NOT looked for. Unallocated space was not carved, so no deleted file body was recovered by signature in this scan."),
            },

            (context.CarveFreeSpaceOnly, context.CarveUnallocatedOptIn) switch
            {
                (true, true) => On("Carving restricted to free space only",
                    "Carving covered the filesystem's free extents ONLY. File slack, volume slack and partially overwritten allocated regions were deliberately NOT scanned. If the allocation map could not be read the carver fell back to the full surface and said so in the footprint log."),
                (true, false) => Inert("Carving restricted to free space only",
                    "The flag was accepted but is inert: it only narrows unallocated-space carving, which is off for this run."),
                (false, true) => Off("Carving restricted to free space only",
                    "Not restricted. Carving covered the whole target surface, including file slack and volume slack."),
                (false, false) => Off("Carving restricted to free space only",
                    "Not set. Had carving been enabled it would have covered the whole target surface rather than free extents alone."),
            },

            (context.RecoverFileVaultSnapshotsOptIn, mac) switch
            {
                (true, true) => On("APFS FileVault snapshot recovery (mount and diff)",
                    "A local Time Machine snapshot was eligible to be mounted read-only, but only where the zero-footprint raw-device tier — which always runs first — recovered nothing."),
                (true, false) => Inert("APFS FileVault snapshot recovery (mount and diff)",
                    $"The flag was accepted but is inert on {os}: APFS FileVault snapshot recovery is a macOS-only capability. No snapshot was mounted."),
                (false, true) => Off("APFS FileVault snapshot recovery (mount and diff)",
                    "NOT looked for. No snapshot was mounted; deleted-file recovery used the zero-footprint raw-device tier only."),
                (false, false) => Off("APFS FileVault snapshot recovery (mount and diff)",
                    $"NOT looked for, and not applicable on {os}: APFS FileVault snapshots are a macOS feature."),
            },
        };
    }
}
