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
                ? On("Lab Mode",
                    "Heavy analysis was available: document parsing, OCR and deep indexing.")
                : Off("Lab Mode",
                    "Live Triage only: fast metadata, hashing and high-value folders. No heavy analysis was available."),

            (context.HashAllOptIn, context.LabMode) switch
            {
                (true, true) => On("Hash All Files",
                    "The hash sweep covered every readable file on the mounted fixed volumes, including stock operating system folders, instead of Downloads, Desktop and removable media only. " +
                    "Known-bad sets without file sizes were checked against every candidate file. The 500MB per-file hashing limit still applied, so larger files were not read or matched; each is named in the Scan Activity Log. " +
                    "Files are hashed only when a known-bad set is loaded. A file with a flat, non-container extension and a matching header is skipped, and each skip is counted in the Scan Activity Log."),
                (true, false) => Inert("Hash All Files",
                    "The option was set but has no effect outside Lab Mode. The hash sweep stayed on the high-value folders. The 500MB per-file hashing limit applied, as on every scan."),
                (false, _) => Off("Hash All Files",
                    "The hash sweep covered Downloads, Desktop and removable media only, with a 500MB per-file limit. Files elsewhere were not hashed or matched. " +
                    "Known-bad sets without file sizes were checked against catalogue-matched files only; sets with sizes received the full sweep. " +
                    "Each skipped file is named in the Scan Activity Log. A file missing from the hash results has not been checked and is not recorded as a non-match."),
            },

            context.HashCollectedFilesOptIn
                ? On("Hash Collected Files",
                    "Every file named by the final artifacts, and each artifact store a module parsed, was read in full after collection and given an MD5 and a SHA-256, up to the 500MB per-file limit. " +
                    "Folders, links, pipes, sockets, devices, cloud-only files, network shares and other volumes were not read. Each skip is counted in the Scan Activity Log. A file without a digest has not been checked.")
                : Off("Hash Collected Files",
                    "Files named by the results were not read again for hashing. Only the hashes taken by individual modules are recorded. A file without a hash has not been checked and is not recorded as a non-match."),

            context.EncryptionFileTriageEnabled
                ? On("Find Encrypted Files",
                    "The File Types walk also read the encryption attribute, the archive encryption flag and the entropy of large unclassified files.")
                : Off("Find Encrypted Files",
                    "No file body was read to test for encryption and no entropy was calculated. This scan cannot show whether encrypted files are present."),

            (context.BitLockerRecoveryKeyOptIn, windows) switch
            {
                (true, true) => On("BitLocker Recovery Key Search",
                    "For each BitLocker volume found, the recovery key and protectors held by Windows were requested. Whether a key was returned is stated per volume in the Scan Activity Log and the volume's artifacts."),
                (true, false) => Inert("BitLocker Recovery Key Search",
                    $"The option was set but has no effect on {os}. BitLocker key extraction is available on Windows only. No key was read."),
                (false, true) => Off("BitLocker Recovery Key Search",
                    "Only BitLocker protector presence and type were recorded. No recovery key or other secret was read."),
                (false, false) => Off("BitLocker Recovery Key Search",
                    $"Not applicable on {os}. BitLocker is a Windows feature."),
            },

            (context.ActiveNetworkSweepOptIn, context.LabMode) switch
            {
                (true, true) => Inert("Local Network Sweep",
                    "The option was set but has no effect in Lab Mode. A Lab target is a mounted image or export, so a sweep would check the examiner's own network. No packet was sent."),
                (true, false) => On("Local Network Sweep",
                    "One UDP datagram was sent to each candidate host on eligible interfaces so this host's network stack would resolve them. Other machines on the segment can observe these packets. Each subnet scanned is listed in the Scan Activity Log."),
                (false, _) => Off("Local Network Sweep",
                    "No packet was sent to the network. Device discovery used the ARP cache the host already held, and only when a module that reads it was part of the scan."),
            },

            context.ReverseDnsOptIn
                ? On("Reverse DNS Lookup",
                    "The remote address of each live network connection (up to 256 distinct addresses) was sent for name lookup from this host, using the resolver the target machine is configured to use. " +
                    "These queries are visible to that resolver and can appear in the target's logs. The count is in the Scan Activity Log. " +
                    "Every connection keeps its IP address; the host name is an extra column. A reverse record is stated by the owner of the address block and is not verified.")
                : Off("Reverse DNS Lookup",
                    "No name lookup left this host, so remote endpoints show IP addresses only. A blank host name means no lookup was made."),

            context.ExternalIpOptIn
                ? On("External IP Lookup",
                    "One HTTPS request was made from this host to a public IP-echo service (api.ipify.org) to find the public IP address. It is an outbound connection from the target machine, observable on that network and can appear in the target's logs. Whether an address was returned is in the Scan Activity Log.")
                : Off("External IP Lookup",
                    "No outbound internet request was made, so this scan cannot show the target's public IP address. A blank external IP means no lookup was made."),

            (context.ScreenshotOptIn, mac) switch
            {
                (true, true) => On("Desktop Screenshot",
                    "A screenshot of the live desktop was attempted and written to the report output folder only. A locked screen, no signed-in session or denied screen-recording permission prevents capture. Whether an image was captured is in the Scan Activity Log."),
                (true, false) => Inert("Desktop Screenshot",
                    $"The option was set but has no effect on {os}. Desktop capture is available on macOS only. No screenshot was taken."),
                (false, _) => Off("Desktop Screenshot",
                    "No screenshot of the target's desktop was taken."),
            },

            (context.CaptureRamOptIn, mac) switch
            {
                (true, true) => On("RAM Capture",
                    "Collection of logical volatile state was attempted; the result is in the Scan Activity Log and the volatile-state artifacts. macOS on Apple Silicon has no physical memory image path, so no raw memory image was produced."),
                (true, false) => On("RAM Capture",
                    $"Physical memory acquisition to the output destination was attempted on {os}. It loads a kernel driver or module. Whether it succeeded and which driver or module was loaded is in the Scan Activity Log and the acquisition manifest."),
                (false, _) => Off("RAM Capture",
                    "No memory was acquired and no acquisition driver or kernel module was loaded on the target."),
            },

            (context.ScanMemoryKeysOptIn, mac) switch
            {
                (true, false) => On("Memory Key Scan",
                    "The captured memory image was searched for encryption keys and secret patterns after capture. Recovered keys are in the report in full and in the keys folder of the output; handle that folder as evidence. Results and any skipped step are in the Scan Activity Log."),
                (true, true) => Inert("Memory Key Scan", "The option was set but macOS gives no physical memory image, so no key search was possible."),
                (false, _) => Off("Memory Key Scan", "The memory image, if any, was not searched for encryption keys."),
            },

            (context.ContentExtractionEnabled, context.LabMode) switch
            {
                (true, true) => On("Document Content Extraction",
                    "Document, email and image bodies under the target were opened and parsed, and scanned material was passed to the OCR sidecar when one was present. Per-file parse failures and a missing OCR sidecar are in the Scan Activity Log."),
                (true, false) => Inert("Document Content Extraction",
                    "The option was set but needs Lab Mode, which was off. No document, email or image body was opened."),
                (false, _) => Off("Document Content Extraction",
                    "No document, email or image body was opened or parsed. File content was not searched; only metadata was."),
            },

            (context.OcrEnabled, context.ContentExtractionEnabled && context.LabMode) switch
            {
                (true, true) => On("OCR of Images and Scanned PDFs",
                    "Images and PDFs with no text layer were passed to the OCR sidecar when one was present. Whether it was provisioned and what it cost is in the Scan Activity Log."),
                (false, true) => Off("OCR of Images and Scanned PDFs",
                    "OCR was turned off by the operator (--no-ocr). Documents, emails and PDFs with a text layer were read in full. No image or scanned PDF page was read for text, and the OCR sidecar was not started. " +
                    "The Scan Activity Log counts what was skipped. Text that exists only inside a picture or scan was not searched."),
                (false, false) => Inert("OCR of Images and Scanned PDFs",
                    "--no-ocr was set but has no effect: content extraction (Lab Mode plus --content-extraction) was not on, so there was nothing to OCR."),
                (true, false) => Off("OCR of Images and Scanned PDFs",
                    "Not applicable. Content extraction was not on, so no image or scanned PDF was read for text."),
            },

            (context.CarveUnallocatedOptIn, context.LabMode) switch
            {
                (true, true) => On("Carve Free Space",
                    "The target was scanned for file signatures. Every matching file the carver could reach was written to the output folder and hashed. The next row states which part of the disk was scanned. " +
                    "Carving needs elevation and a readable block device; whether the raw surface was readable is in the Scan Activity Log."),
                (true, false) => Inert("Carve Free Space",
                    "The option was set but needs Lab Mode, which was off. Nothing was carved."),
                (false, _) => Off("Carve Free Space",
                    "The disk was not carved. No deleted file was recovered by signature in this scan."),
            },

            (context.CarveWholeDisk, context.CarveUnallocatedOptIn) switch
            {
                (true, true) => On("Carve Whole Disk",
                    "Carving covered the whole surface: free space, allocated clusters, file slack and volume slack (--carve-whole-disk). It is slower than a free-space carve and finds many live files again, but no part of the surface was skipped."),
                (true, false) => Inert("Carve Whole Disk",
                    "The option was set but has no effect because carving was off."),
                (false, true) => Off("Carve Whole Disk",
                    "Carving covered free space only (--carve-unallocated). File slack, volume slack and partly overwritten allocated areas were not scanned. If the allocation map could not be read, the carver used the whole surface and stated so in the Scan Activity Log."),
                (false, false) => Off("Carve Whole Disk",
                    "Not set. If carving were on, it would cover free space only."),
            },

            context.HideUnknownLocationDeleted
                ? On("Hide Deleted Files With Unknown Location",
                    "Deleted-file records with no recoverable original folder were left out of the report. The count is in the Scan Activity Log. " +
                    "Recovery still read the whole volume, and the left-out records remain in the evidence.")
                : Off("Hide Deleted Files With Unknown Location",
                    "Deleted-file records with no recorded original folder were kept in the report with the ones that have a known location."),

            On("Match Previews and Camera Details",
                "Reads the thumbnail and camera details of High and Critical files."),

            (context.RecoverFileVaultSnapshotsOptIn, mac) switch
            {
                (true, true) => On("Recover FileVault Snapshots",
                    "A local Time Machine snapshot could be mounted read-only, only where the raw-device recovery, which always runs first, found nothing."),
                (true, false) => Inert("Recover FileVault Snapshots",
                    $"The option was set but has no effect on {os}. APFS snapshot recovery is available on macOS only. No snapshot was mounted."),
                (false, true) => Off("Recover FileVault Snapshots",
                    "No snapshot was mounted. Deleted-file recovery used the raw-device tier only."),
                (false, false) => Off("Recover FileVault Snapshots",
                    $"Not applicable on {os}. APFS FileVault snapshots are a macOS feature."),
            },

            (context.RecoverMemorySwapFilesOptIn && context.LabMode, windows) switch
            {
                (true, true) => On("Page and Hibernation File Export",
                    "Each of pagefile.sys, hiberfil.sys and swapfile.sys that was present was copied byte for byte to --output/memory-artifacts/ and hashed (SHA-256). hiberfil.sys was exported still compressed (Xpress-Huffman); it is not decompressed. " +
                    "Windows can rewrite all three files at any time, so a second export of the same file can hash differently."),
                (true, false) => Inert("Page and Hibernation File Export",
                    $"The option was set but has no effect on {os}. This export is available on Windows only. Nothing was exported."),
                (false, true) => Off("Page and Hibernation File Export",
                    "Not exported. Presence, size and timestamps were still reported by the Live tier; no file content was read."),
                (false, false) => Off("Page and Hibernation File Export",
                    $"Not applicable on {os}. This export is available on Windows only."),
            },
        };

        if (context.ParallelModules is { } parallel)
        {
            // Claim a RAM capture ran first only when a physical one was actually requested on a capable host.
            var ram = context.CaptureRamOptIn && os != HostOs.MacOS && context.ModuleIdsInRun.Contains("crossplatform.ramacquisition")
                ? "the RAM capture ran first and alone"
                : "a RAM capture, if requested, would have run first and alone (none was taken in this scan)";
            settings.Add(parallel.Cap > 1
                ? On("Parallel Modules",
                    $"Up to {parallel.Cap} modules ran at the same time ({parallel.Reason}). Whole-volume walks did not overlap, bulk writers to the output folder did not overlap, and {ram}. The start and finish time of each module is in the Scan Activity Log. Parallel running does not change what a module collects.")
                : Off("Parallel Modules",
                    $"Modules ran one at a time, in registry order ({parallel.Reason}); {ram}."));
        }

        if (context.WorkerThreads is { } workers)
            settings.Add(On("Worker Threads",
                $"Up to {workers.Cap} threads inside one module for file hashing, YARA and $MFT deleted-file hashing ({workers.Reason}). " +
                (context.WorkerCap is null
                    ? "Loops that scale with the core count kept their own formula."
                    : $"Loops that scale with the core count were also capped at {workers.Cap}.") +
                " The number of threads does not change what a module collects."));

        if (context.Device is not null)
            settings.Add((context.OcrScreenshotsOptIn || context.LabMode, context.OcrEnabled) switch
            {
                (true, true) => On("Phone Screenshot and Document Text",
                    "Screenshots, scanned documents and pictures saved on the phone were read for text with the bundled OCR, and the text was searched for seed phrases and other sensitive values. Counts and any skipped screenshot are in the Scan Activity Log."),
                (true, false) => Off("Phone Screenshot and Document Text",
                    "OCR was turned off by the operator (--no-ocr), so no screenshot or scanned document was read for text."),
                (false, _) => Off("Phone Screenshot and Document Text",
                    "The phone's screenshots and scanned documents were not read for text. A seed phrase or password shown only in a screenshot or a scanned page was not searched for."),
            });

        return settings;
    }
}
