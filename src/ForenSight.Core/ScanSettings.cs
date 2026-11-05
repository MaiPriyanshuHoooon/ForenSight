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

        var settings = new List<ScanSetting>
        {
            context.LabMode
                ? On("Lab Mode (heavy analysis)",
                    "Heavy analysis was unlocked for this run: document parsing, OCR and deep indexing were permitted.")
                : Off("Lab Mode (heavy analysis)",
                    "Live Triage only — fast metadata, hashing and high-value-directory work. No heavy analysis stage was available to run."),

            (context.HashAllOptIn, context.LabMode) switch
            {
                (true, true) => On("Widened file hashing (--hash-all)",
                    "Three things were enabled for this run. The hash sweep was widened from the Downloads/Desktop/removable-media directories to EVERY readable file on the mounted fixed volume(s), at full depth — including stock operating-system directories, which this pipeline deliberately never excludes because that is where a planted binary blends in best. That sweep was additionally handed to any SIZE-LESS known-bad set, which cannot prefilter on size, so every candidate given to it is opened. The 500MB per-file cap on collection-time hashing still applies unchanged — this flag widens WHERE we look, never how big a single file may be, so a larger file was NOT read and NOT matched (each is named in the footprint log). Files are still only hashed at all when a known-bad set is loaded, and a file whose extension claims a flat, non-container format AND whose header confirms it is skipped without being hashed — each skip is counted in the footprint log."),
                (true, false) => Inert("Widened file hashing (--hash-all)",
                    "The flag was accepted but is inert outside Lab Mode. The hash sweep stayed scoped to the high-value directories rather than widening to whole volumes, and a size-less known-bad set stayed scoped to catalog-matched files. The 500MB per-file hashing cap was in force, as it is on every run."),
                (false, _) => Off("Widened file hashing (--hash-all)",
                    "NOT enabled. Two limits were in force beyond the 500MB per-file cap that applies on every run. The hash sweep covered the Downloads/Desktop/removable-media directories only, never whole volumes, so a file elsewhere was NOT hashed and could not be matched at all. And any SIZE-LESS known-bad set was scoped to catalog-matched files only, so files under Downloads/Desktop/removable media were NOT hashed against it. A SIZED set was unaffected and received the full sweep. Every skipped file is named individually in the footprint log — a file's absence from the hash results is NOT evidence that it failed to match."),
            },

            context.EncryptionFileTriageEnabled
                ? On("Encrypted-file triage (EFS bit, archive encryption bit, entropy)",
                    "The File Category walk additionally read the EFS/encryption attribute, the archive encryption bit, and the Shannon entropy of its unclassified large residue.")
                : Off("Encrypted-file triage (EFS bit, archive encryption bit, entropy)",
                    "NOT looked for. No file body was read to test for encryption and no entropy was measured, so this scan cannot say whether encrypted files are present."),

            (context.BitLockerRecoveryKeyOptIn, windows) switch
            {
                (true, true) => On("BitLocker recovery-key read",
                    "Enabled: for every BitLocker volume found, the recovery key and protectors the operating system already holds were requested. This asks the OS for a real secret. Whether a key was actually returned for any given volume is stated per volume in the footprint log and in the volume's own facts — this row records that the option was ON, not that a key was obtained."),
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
                    "NOT looked for. No packet was emitted onto the network by this tool. Device discovery was limited to the passive ARP cache the host already held, and then only if a module that reads it was part of this run."),
            },

            context.ReverseDnsOptIn
                ? On("Reverse DNS (PTR) lookup of remote endpoints",
                    "Enabled: the remote address of each live network connection was submitted for PTR resolution FROM THIS HOST, using whatever resolver the target machine is configured to use — up to 256 distinct addresses. Every one of those is an outbound DNS query the operator initiated and cannot recall; it is visible to that resolver and may appear in the target's own logs. The exact count is in the footprint log. The raw IP address is retained on every connection: a hostname is an additional column, never a replacement, and a PTR record is asserted by whoever owns the address block rather than verified.")
                : Off("Reverse DNS (PTR) lookup of remote endpoints",
                    "NOT looked for. No name-resolution query left this host, so remote endpoints are reported as raw addresses only. A blank hostname means the lookup was deliberately not performed — it is NOT a finding that the address has no reverse record."),

            context.ExternalIpOptIn
                ? On("External IP lookup (outbound internet request)",
                    "Enabled: one HTTPS GET was made from this host to a public IP-echo service (api.ipify.org) to learn the target's public IP. That is an outbound connection originating from the target machine — it is observable by anyone watching that network and may appear in the target's own logs. Whether it returned an address is stated in the footprint log.")
                : Off("External IP lookup (outbound internet request)",
                    "NOT looked for. No outbound internet request was made and no packet left this host for the internet, so this scan cannot say what the target's public IP is. A blank external IP here means the lookup was deliberately not performed — it is NOT a finding that the machine was offline or had no internet connectivity."),

            (context.ScreenshotOptIn, mac) switch
            {
                (true, true) => On("Desktop screenshot capture",
                    "Enabled: a screenshot of the live desktop was attempted, written to the report output folder only. Whether a frame was actually captured (a locked screen, no logged-in GUI session, or a denied screen-recording permission all prevent it) is stated in the footprint log — this row records that the option was ON, not that an image exists."),
                (true, false) => Inert("Desktop screenshot capture",
                    $"The flag was accepted but is inert on {os}: desktop capture is implemented for macOS only in this version. No screenshot was taken."),
                (false, _) => Off("Desktop screenshot capture",
                    "NOT looked for. No screenshot of the target's desktop was taken."),
            },

            (context.CaptureRamOptIn, mac) switch
            {
                (true, true) => On("RAM capture",
                    "Enabled: logical volatile state collection was attempted; what it returned is in the footprint log and the volatile-state facts. macOS on Apple Silicon has no physical memory image path, so no raw memory image was produced."),
                (true, false) => On("RAM capture",
                    $"Enabled: physical memory acquisition to the output destination was attempted on {os}, which loads a kernel driver or module. Whether the acquisition actually succeeded, and what driver/module was loaded, is stated in the footprint log and the acquisition manifest — this row records that the option was ON, not that an image exists."),
                (false, _) => Off("RAM capture",
                    "NOT looked for. No memory was acquired and no acquisition driver or kernel module was loaded on the target."),
            },

            (context.ContentExtractionEnabled, context.LabMode) switch
            {
                (true, true) => On("Document and OCR content extraction",
                    "Enabled: document, e-mail and image bodies under the target were opened and parsed, and scanned material was passed to the OCR sidecar where one was present. Per-file parse failures and a missing OCR sidecar are stated in the footprint log — this row records that the option was ON."),
                (true, false) => Inert("Document and OCR content extraction",
                    "The flag was accepted but is inert without Lab Mode, which is off for this run. No document, e-mail or image body was opened or OCR'd."),
                (false, _) => Off("Document and OCR content extraction",
                    "NOT looked for. No document, e-mail or image body was opened, parsed or OCR'd, so no file content was searched — only metadata."),
            },

            (context.OcrEnabled, context.ContentExtractionEnabled && context.LabMode) switch
            {
                (true, true) => On("OCR of images and scanned PDFs",
                    "Enabled: images and PDFs with no text layer were passed to the OCR sidecar where one was present. Whether it was provisioned, and what it cost, is in the footprint log."),
                (false, true) => Off("OCR of images and scanned PDFs",
                    "TURNED OFF by the operator (--no-ocr). Documents, e-mails and PDFs with a text layer were still read in full, but no image and no scanned/image-only PDF page was read for text and the OCR sidecar was never started. The footprint log counts what was skipped. Text that exists only inside a picture or a scan was NOT searched — its absence from this report is not a finding."),
                (false, false) => Inert("OCR of images and scanned PDFs",
                    "--no-ocr was accepted but is inert: document content extraction (Lab Mode plus --content-extraction) is not on for this run, so there was nothing to OCR either way."),
                (true, false) => Off("OCR of images and scanned PDFs",
                    "Not applicable: document content extraction is not on for this run, so no image or scanned PDF was read for text."),
            },

            (context.CarveUnallocatedOptIn, context.LabMode) switch
            {
                (true, true) => On("Signature carving of deleted files",
                    "Enabled: the target was scanned for file signatures, and every matching body the carver could reach was written to the output folder and hashed. Which part of the disk was scanned is the next row. Whether the raw surface was readable at all (carving needs elevation and a readable block device) is stated in the footprint log — this row records that the option was ON, not that anything was recovered."),
                (true, false) => Inert("Signature carving of deleted files",
                    "The flag was accepted but is inert without Lab Mode, which is off for this run. Nothing was carved."),
                (false, _) => Off("Signature carving of deleted files",
                    "NOT looked for. The disk was not carved, so no deleted file body was recovered by signature in this scan."),
            },

            (context.CarveWholeDisk, context.CarveUnallocatedOptIn) switch
            {
                (true, true) => On("Carve the whole disk (allocated + free space)",
                    "Carving covered the WHOLE surface: free space plus allocated clusters, file slack and volume slack (--carve-whole-disk). Slower than the default free-space carve and it re-finds many live files, but nothing on the surface was skipped."),
                (true, false) => Inert("Carve the whole disk (allocated + free space)",
                    "The flag was accepted but is inert: carving is off for this run."),
                (false, true) => Off("Carve the whole disk (allocated + free space)",
                    "Not set. Carving covered the filesystem's FREE SPACE only (--carve-unallocated): file slack, volume slack and partially overwritten allocated regions were NOT scanned. If the allocation map could not be read the carver fell back to the whole surface and said so in the footprint log."),
                (false, false) => Off("Carve the whole disk (allocated + free space)",
                    "Not set. Had carving been enabled it would have covered free space only."),
            },

            context.HideUnknownLocationDeleted
                ? On("Hide deleted files whose original location is unknown",
                    "Deleted-file records no recovery tier could resolve an original folder for were dropped from the " +
                    "report rather than kept alongside the ones it could. The exact count hidden is in the footprint log. " +
                    "Recovery still read the whole volume; a record dropped here still exists in the evidence.")
                : Off("Hide deleted files whose original location is unknown",
                    "NOT hidden. Deleted-file records with no recorded original folder were kept in the report " +
                    "alongside the ones with a known location, so nothing recovered was withheld for this reason."),

            On("Preview thumbnail and camera/EXIF attribution on flagged files",
                "Always on, and deliberately NARROW: a preview thumbnail and the EXIF Make/Model/Owner/" +
                "Serial tags are read ONLY from facts an analyzer already scored High or Critical AND " +
                "that carry a file path that still exists. No other file is opened by this stage. So the " +
                "ABSENCE of camera attribution on a row means only that the row was not in that flagged " +
                "subset — it does NOT mean the file carried no EXIF, and it is NOT evidence that the file " +
                "is unrelated to a camera. Every file this stage did open is named individually in the " +
                "footprint log."),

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

            (context.RecoverMemorySwapFilesOptIn && context.LabMode, windows) switch
            {
                (true, true) => On("Page/hibernation file raw export (pagefile.sys/hiberfil.sys/swapfile.sys)",
                    "Whichever of pagefile.sys/hiberfil.sys/swapfile.sys were present were streamed byte-for-byte to --output/memory-artifacts/, each hashed (SHA-256). hiberfil.sys was exported STILL Xpress-Huffman compressed — this pipeline does not decompress it. All three are LIVE OS-managed files the OS may rewrite at any time (pagefile.sys by the running memory manager, hiberfil.sys by Fast Startup/hibernation, swapfile.sys by suspended UWP apps), so NONE are reproducible: a differing SHA-256 across two acquisitions of the same file is expected live-acquisition behavior, not evidence of tampering. Measured on one VM across three consecutive runs: pagefile.sys hashed differently every run, hiberfil.sys was stable for two runs then changed on the third, and swapfile.sys was stable only because it was unused."),
                (true, false) => Inert("Page/hibernation file raw export (pagefile.sys/hiberfil.sys/swapfile.sys)",
                    $"The flag was accepted but is inert on {os}: this export is Windows-only. Nothing was exported."),
                (false, true) => Off("Page/hibernation file raw export (pagefile.sys/hiberfil.sys/swapfile.sys)",
                    "NOT exported. Presence/size/timestamp metadata was still reported by the Live tier; no file content was read."),
                (false, false) => Off("Page/hibernation file raw export (pagefile.sys/hiberfil.sys/swapfile.sys)",
                    $"NOT exported, and not applicable on {os}: this export is a Windows-only capability."),
            },
        };

        if (context.ParallelModules is { } parallel)
        {
            // Claim a RAM capture ran first only when a physical one was actually requested on a capable host.
            var ram = context.CaptureRamOptIn && os != HostOs.MacOS && context.ModuleIdsInRun.Contains("crossplatform.ramacquisition")
                ? "the physical RAM capture ran first and alone"
                : "any physical RAM capture would have run first and alone (none was taken in this run)";
            settings.Add(parallel.Cap > 1
                ? On("Parallel module collection",
                    $"Up to {parallel.Cap} collector modules ran at the same time — cap {parallel.Reason}. Whole-volume walks never overlapped each other, bulk writers to the output folder never overlapped each other, and {ram}. What each module collects does not depend on this; the per-module start and finish times in the footprint log record exactly which modules overlapped.")
                : Off("Parallel module collection",
                    $"Collector modules ran one at a time, in registry order — cap {parallel.Reason}; {ram}."));
        }

        if (context.WorkerThreads is { } workers)
            settings.Add(On("Worker threads",
                $"Up to {workers.Cap} threads inside one module for file hashing, YARA and $MFT deleted-file hashing — {workers.Reason}. " +
                (context.WorkerCap is null
                    ? "Loops that already scale with the core count kept their own formula."
                    : $"Loops that scale with the core count were also capped at {workers.Cap}.") +
                " What each module collects does not depend on this."));

        return settings;
    }
}
