using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using ForenSight.Core;

namespace ForenSight.Modules.Mobile.Android;

/// <summary>
/// Gateway #26 (APPROVED 2026-10-26): an unlocked Android phone over USB. The Collector app is the
/// primary reader (content providers, streamed over a socket; installing it writes the app itself to the phone, the collected
/// data never is); ADB is
/// the per-artifact fallback; every row says which path produced it (<c>source</c>).
///
/// VERIFIED ON HARDWARE on one phone only (<see cref="VerificationNote"/>); CI replays a fake <c>adb</c>. The
/// Real-Host Verification Gate wants ≥2 makers, so other makers stay unverified.
/// </summary>
public sealed class AndroidPhoneModule : ICollectorModule
{
    public const string ModuleId = "mobile.android";

    /// <summary>What has been verified on real hardware (Gateway #26 §8), stated with its limits.</summary>
    internal const string VerificationNote = "Android Phone: verified on hardware on one Samsung Galaxy M21 (SM-M215F), Android 12 (2026-10-30; " +
        "device identity, SMS, MMS, Call Log, Contacts, Calendar, apps, App Usage, Media, Accounts, paired Bluetooth and takeover access checked " +
        "against the phone's own providers and dumpsys). Other makers and Android versions have not been verified; " +
        "results from them may be empty or partial.";

    public string Id => ModuleId;
    public string DisplayName => "Android Phone";
    public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };
    public TargetKind TargetKind => TargetKind.AndroidDevice;
    public ModuleLoad LoadFor(CollectionContext context) => ModuleLoad.None; // runs beside its Android sibling: the phone, not this disk, sets the pace, and the adb server is shared (PhoneRun)

    /// <summary>A provider read over adb streams for as long as this (years of SMS on a slow phone), not the 60 s default.</summary>
    private static readonly TimeSpan ContentQueryTimeout = TimeSpan.FromMinutes(30);

    /// <summary>Artifacts the ADB fallback can read when the app could not.</summary>
    internal static readonly string[] FallbackArtifacts = { "sms", "calls", "contacts", "calendar", "apps", "accounts", "bluetooth" };

    /// <summary>The app sees what Android shows an ordinary app: only the accounts visible to it (Android 8+), and no bonded
    /// devices while Bluetooth is off. dumpsys reads the system's own list, so it is read too and wins when it holds more.</summary>
    private static readonly string[] SystemViewArtifacts = { "accounts", "bluetooth" };

    /// <summary>Artifacts only the app can read.</summary>
    internal static readonly (string Artifact, string Name)[] AppOnly = { ("mms", "MMS messages"), ("usage", "App Usage"), ("media", "Media listing") };

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        if (context.Device is not { Kind: TargetKind.AndroidDevice } device)
        {
            Disclose(context, "Android Phone: this run's target is not an Android phone, so nothing was collected.");
            return Array.Empty<Fact>();
        }
        PhoneCopyLedger.Clear(); // a copy left by an earlier or cancelled scan in this process is never this scan's to keep or delete
        Disclose(context, VerificationNote);
        Disclose(context, "Changes made to this phone: USB debugging was enabled by the operator; this " +
            "computer's ADB public key is stored on the phone. When the Collector app runs, installing it writes to the phone: its APK and " +
            "compiled code under /data/app and /data/dalvik-cache (or the app's oat folder), the package manager's records (packages.xml / " +
            "package-restrictions), the runtime-permission grants (-g) and the usage-stats app-op; uninstalling it at the end removes the " +
            "package but the package manager and system logs keep a record of both the install and the removal, and freed storage is not " +
            "wiped. The collected data is never written to the phone: it streams over USB straight into this case folder.");

        var adb = AdbClient.Create(context.SidecarBaseDirectory, device.Identifier, context.Footprint, Id);
        if (adb is null)
        {
            Disclose(context, "Android Phone: " + MobileTools.Missing("adb", MobileTools.AdbFolder));
            return Array.Empty<Fact>();
        }
        Disclose(context, $"Android Phone: using adb at '{adb.AdbPath}' (from {adb.Origin}).");
        Disclose(context, AdbClient.HostFootprint());
        PhoneRun.EnterAdb(context);
        try
        {
            return await CollectFromAsync(context, device, adb, cancellationToken);
        }
        finally
        {
            // The sibling Android module may still be on the same adb server; the last one out stops it.
            if (PhoneRun.LeaveAdb(context))
                await adb.StopServerAsync();
            else
                Disclose(context, "Android Phone: the adb server was left running for the other Android module still collecting; it stops the server when it finishes.");
        }
    }

    private async Task<IReadOnlyList<Fact>> CollectFromAsync(CollectionContext context, DeviceTarget device, AdbClient adb, CancellationToken cancellationToken)
    {
        var progress = context.Progress;
        progress.SetActivity("Android: checking the phone");
        if (await TryAsync(context, "adb get-state", () => adb.GetStateAsync(cancellationToken),
                cancellationToken) is not var (stateExit, state, _))
            return Array.Empty<Fact>();
        if (stateExit != 0 || state.Trim() != "device")
        {
            Disclose(context, $"Android Phone: {device} is not ready (adb get-state: '{state.Trim()}'). Unlock it and accept the USB debugging prompt. Nothing was collected.");
            return Array.Empty<Fact>();
        }
        // The cable is the trust boundary (Gateway #26 §5): a serial that adb reaches over the network is refused.
        var listed = await TryAsync(context, "adb devices -l", () => adb.RunAsync("Device", new[] { "devices", "-l" }, cancellationToken, TimeSpan.FromSeconds(30)),
            cancellationToken);
        var (listExit, listing, _) = listed ?? (-1, "", "");
        var line = listExit == 0 ? AdbText.ParseDevices(listing).FirstOrDefault(l => l.Serial == device.Identifier) : null;
        if (line is null || AdbText.Transport(line, OperatingSystem.IsWindows()) != AdbText.AdbTransport.Usb)
        {
            Disclose(context, line is null
                ? $"Android Phone: {device} is not in 'adb devices -l', so whether it is on a USB cable cannot be confirmed. Nothing was collected."
                : $"Android Phone: {device} — {AdbText.NetworkRefusal}. Nothing was collected.");
            return Array.Empty<Fact>();
        }

        // Identity steps that time out cost only their own fields: the scan carries on with what it has.
        var props = AdbText.ParseGetprop(await TryShellAsync(context, adb, cancellationToken, "getprop") ?? "");
        var deviceFields = AdbSystemCollectors.DeviceFields(props, device.Identifier);
        var offset = AdbSystemCollectors.ParseOffset(await TryShellAsync(context, adb, cancellationToken, "date", "+%z"));
        var zone = AdbSystemCollectors.FindZone(deviceFields["timezone"]);
        var airplane = AdbSystemCollectors.AirplaneOn(await TryShellAsync(context, adb, cancellationToken, "settings", "get", "global", "airplane_mode_on"));
        deviceFields["airplane_mode"] = airplane is { } a ? PhoneFacts.Bool(a) : null;
        if (airplane == false)
            Disclose(context, "Android Phone: warning — airplane mode is off. The phone can receive messages, calls and remote-wipe commands " +
                "while it is being examined (airplane mode is recommended; this is a warning, not a refusal).");

        await ReadImeiAsync(context, adb, props, deviceFields, cancellationToken);

        var selection = context.PhoneCategories;
        bool Wanted(string artifact) => PhoneDataCategories.Selected(selection, CategoryOf(artifact));
        var os = PhoneDataCategories.Selected(selection, PhoneDataCategories.Os);
        if (selection is not null)
            Disclose(context, "Android Phone: " + PhoneDataCategories.Describe(TargetKind.AndroidDevice, selection));

        // 1. The Collector app — not installed at all when no selected category needs it (one less change to the phone).
        var phoneFolder = Path.Combine(context.OutputDirectory, "phone");
        var session = new CollectorSession(adb, context, Id) { WantWifiKeys = os, PhoneSdk = int.TryParse(props.GetValueOrDefault("ro.build.version.sdk"), NumberStyles.None, CultureInfo.InvariantCulture, out var sdk) ? sdk : null };
        var evidence = new PhoneEvidenceManifest(context.OutputDirectory);
        AgentStreamParser? agent = null;
        var appNeeded = selection is null || selection.Any(c => c != PhoneDataCategories.Files); // every Android category has an artifact the app streams
        if (!appNeeded)
            Disclose(context, "Android Phone: the Collector app was not installed — no selected category needs it, so the install/uninstall changes listed above did not happen.");
        else
        {
            progress.SetActivity("Android: running the Collector app");
            try { agent = await session.RunAsync(phoneFolder, cancellationToken); }
            catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
            {
                // Includes the session's own stream timeout (an OperationCanceledException from its linked token):
                // that is an agent failure, so the ADB fallback below still runs.
                Disclose(context, $"Android Phone: the Collector app failed — {ex.GetType().Name}: {ex.Message}.");
            }
        }
        if (session.ApkSha256 is { } apkSha)
            evidence.Add(session.ApkInstalled ? "forensight-collector.apk (installed on the phone by this scan)" : "forensight-collector.apk (refused or install not confirmed — not installed by this scan)", "ForenSight's own Collector app APK, read from the tool medium (not phone data)", apkSha, session.ApkBytes, null, "the Collector app run");
        if (session.StreamSha256 is { } streamSha && session.StreamPath is { } streamPath)
            evidence.Add("Collector app stream (adb forward, loopback)", "raw bytes the Collector app sent, saved exactly as received", streamSha, session.StreamBytes, evidence.StoredAs(streamPath), "every artifact the Collector app delivered");
        if (session.WifiKeysOutput is { } wifiRaw)
        {
            // saved as received, like the app's stream; it holds the saved Wi-Fi passwords the Wi-Fi rows quote
            var wifiPath = Path.Combine(phoneFolder, "wifi-keys.ndjson");
            Directory.CreateDirectory(phoneFolder);
            var wifiBytes = new UTF8Encoding(false).GetBytes(wifiRaw);
            await File.WriteAllBytesAsync(wifiPath, wifiBytes, cancellationToken);
            evidence.Add("Wi-Fi key helper output (shell user, app_process)", "raw lines the privileged Wi-Fi helper printed, saved exactly as received", Convert.ToHexString(SHA256.HashData(wifiBytes)).ToLowerInvariant(), wifiBytes.Length, evidence.StoredAs(wifiPath), "the saved Wi-Fi passwords");
        }
        if (agent is null && appNeeded)
            Disclose(context, $"Android Phone: the Collector app did not run ({session.Refusal ?? "see above"}). Every artifact below falls back to ADB.");
        else if (agent is not null)
            DiscloseAgent(context, agent);

        // The app streams every artifact (PROTOCOL.md has no per-artifact request), so unselected ones are dropped here; the raw stream keeps them.
        var facts = new List<Fact>(agent?.Facts ?? new List<Fact>());
        if (AgentStreamParser.CloseUnpairedSessions(facts) is { Slices: > 0 } closure)
            Disclose(context, $"Android Phone: App Usage — {closure.Slices:N0} foreground slice{(closure.Slices == 1 ? "" : "s")} from the Collector app (RESUMED to PAUSED per app). A lost pause event leaves a slice open for hours, so a slice is closed when another app's slice begins inside it: " +
                $"{closure.Cut:N0} slice{(closure.Cut == 1 ? "" : "s")} were shortened (the app's own end is kept as collector_end_utc). Total foreground time {closure.HoursBefore:N1} h before, {closure.HoursAfter:N1} h after; longest slice {closure.LongestBeforeSeconds / 3600.0:N1} h before, {closure.LongestAfterSeconds / 3600.0:N1} h after. " +
                "Screen-off and shutdown events do not close a slice here (the app's stream does not carry them), so a slice that no other app follows is kept as reported and may still be too long.");
        var unselectedFromApp = facts.RemoveAll(f => f.SubArtifact != PhoneFacts.Device && !PhoneDataCategories.SelectedFor(TargetKind.AndroidDevice, selection, f.SubArtifact));
        if (unselectedFromApp > 0)
            Disclose(context, $"Android Phone: {unselectedFromApp:N0} row{(unselectedFromApp == 1 ? "" : "s")} the Collector app streamed belong to categories not selected by the operator and were dropped (they remain in the saved raw stream).");
        if (Wanted("media"))
        {
            var trashedMedia = facts.Count(f => f.SubArtifact == PhoneFacts.Media && f.Fields.GetValueOrDefault("deleted") == "true");
            Disclose(context, agent is not null && agent.Done.ContainsKey("media")
                ? $"Android Phone: Media — {trashedMedia:N0} trashed item{(trashedMedia == 1 ? "" : "s")} (Android 11+ MediaStore, queried with MATCH_INCLUDE) listed with deleted = true; a deletion time is derived as the trash expiry minus the 30-day trash window. " +
                  "Trash coverage is partial: Android 10 and older have no MediaStore trash, a maker's own recycle bin (for example Samsung's Gallery) is not read, and an item emptied from the trash is gone."
                : "Android Phone: Media — the Collector app did not deliver the media listing, so trashed items were not checked.");
        }
        var provenance = new List<string>();

        // 2. The ADB fallback, per artifact the app did not deliver.
        var fallback = AgentStreamParser.ForFallback(Id);
        foreach (var artifact in FallbackArtifacts)
        {
            if (!Wanted(artifact))
            {
                provenance.Add($"{artifact}: not selected by the operator");
                continue;
            }
            if (agent is not null && agent.Done.ContainsKey(artifact) && !agent.Errors.ContainsKey(artifact))
            {
                if (SystemViewArtifacts.Contains(artifact))
                {
                    var system = AgentStreamParser.ForFallback(Id);
                    var why = await RunFallbackAsync(adb, artifact, system, zone, offset, cancellationToken);
                    var appCount = facts.Count(f => ArtifactOf(f) == artifact);
                    if (system.Facts.Count > appCount)
                    {
                        facts.RemoveAll(f => ArtifactOf(f) == artifact);
                        facts.AddRange(system.Facts);
                        provenance.Add($"{artifact}: {system.Facts.Count:N0} via ADB (dumpsys, the system's own list; the Collector app could see only {appCount:N0})");
                        continue;
                    }
                    provenance.Add($"{artifact}: {agent.Done[artifact]:N0} via the Collector app (dumpsys cross-check: {system.Facts.Count:N0}{(why is null ? "" : $", {why}")})");
                    continue;
                }
                provenance.Add($"{artifact}: {agent.Done[artifact]:N0} via the Collector app");
                continue;
            }
            // A reader that streamed some rows and then failed leaves partial rows; the fallback re-reads the
            // whole provider, so the partial copy is removed first (one act, one row).
            if (agent is not null)
                facts.RemoveAll(f => ArtifactOf(f) == artifact);
            progress.SetActivity($"Android: {artifact} via ADB");
            var before = fallback.Facts.Count;
            var note = await RunFallbackAsync(adb, artifact, fallback, zone, offset, cancellationToken);
            provenance.Add($"{artifact}: {fallback.Facts.Count - before:N0} via ADB fallback" + (note is null ? "" : $" ({note})"));
        }
        foreach (var (artifact, name) in AppOnly)
        {
            if (!Wanted(artifact))
                provenance.Add($"{artifact}: not selected by the operator");
            else if (agent is not null && agent.Done.ContainsKey(artifact) && !agent.Errors.ContainsKey(artifact))
                provenance.Add($"{artifact}: {agent.Done[artifact]:N0} via the Collector app");
            else if (facts.Count(f => ArtifactOf(f) == artifact) is var partial and > 0)
                provenance.Add($"{artifact}: PARTIAL — {partial:N0} row{(partial == 1 ? "" : "s")} arrived before the Collector app stopped; {name} has no ADB fallback, " +
                    "so the list is incomplete" + (agent?.Errors.GetValueOrDefault(artifact) is { } perr ? $" (the app reported: {perr})" : ""));
            else
                provenance.Add($"{artifact}: Not collected: {name} can only be read by the Collector app" +
                    (agent?.Errors.GetValueOrDefault(artifact) is { } err ? $", which reported: {err}" : ", which did not run"));
        }
        facts.AddRange(fallback.Facts);

        // 3. One Device row: getprop, completed by the app's own record.
        var agentDevice = facts.FirstOrDefault(f => f.SubArtifact == PhoneFacts.Device);
        if (agentDevice is not null)
        {
            facts.Remove(agentDevice);
            foreach (var (k, v) in agentDevice.Fields)
                if (v is not null && (!deviceFields.TryGetValue(k, out var mine) || mine is null))
                    deviceFields[k] = v;
        }
        // Posture: props + the package list already collected + one read of the policy service.
        if (!os)
            deviceFields["root_indicators"] = deviceFields["device_owner"] = deviceFields["profile_owner"] = "not selected by the operator (OS Artifacts)";
        else
        {
            await ReadPostureAsync(context, adb, props, facts, deviceFields, cancellationToken);
            await ReadWifiAsync(context, adb, facts, session, cancellationToken);
            await ReadSimCardsAsync(context, adb, facts, cancellationToken);
            await ReadSetupHistoryAsync(context, adb, facts, cancellationToken);
        }
        deviceFields["connected_via"] = agent is null ? "USB (ADB)" : $"ADB + Collector app v{agent.AgentVersion ?? "?"}";
        deviceFields["source"] = agent is null ? AdbFallback.Source : "adb + collector app";
        facts.Insert(0, PhoneFacts.Make(Id, PhoneFacts.Device, deviceFields));

        if (PhoneDataCategories.Selected(selection, PhoneDataCategories.Comms))
            await ReadNotificationsAsync(context, adb, facts, (agent?.Apps.Values ?? Enumerable.Empty<AgentStreamParser.AppRecord>()).Concat(fallback.Apps.Values), cancellationToken);

        // 4. Noise rules (Gateway #26 §7), removed at collection and disclosed with counts.
        facts = ApplyNoiseRules(context, facts, (agent?.Apps.Values ?? Enumerable.Empty<AgentStreamParser.AppRecord>()).Concat(fallback.Apps.Values));

        if (Wanted("media"))
            facts.AddRange(await ReadScreenshotsAsync(context, adb, facts, cancellationToken));
        if (PhoneDataCategories.Selected(selection, PhoneDataCategories.Files))
            facts.AddRange(await ReadDocumentsAsync(context, adb, cancellationToken));

        Disclose(context, PhoneCoverage.ApplyAndroid(facts));

        // 5. Name the other party from the phone's own address book.
        var named = PhoneFacts.NameCounterparts(facts, PhoneFacts.ContactIndex(facts.Where(f => f.SubArtifact == PhoneFacts.Contacts)));

        // The raw logcat capture moved to the Syslogs module (mobile.android.syslogs), which parses the bugreport's own log sections.
        evidence.Write(context, Id, phoneFolder);

        Disclose(context, "Android Phone: what was collected and how — " + string.Join("; ", provenance) +
            $". {named:N0} message/call row{(named == 1 ? "" : "s")} were given a contact name from the phone's address book.");
        Disclose(context, "Android Phone coverage note: WhatsApp, Telegram, Instagram and Signal chat databases, browser history and every " +
            "other app's private files are not readable at the logical level — Android's app sandbox blocks every non-root reader, the " +
            "Collector app included. Their absence here is a limit of the method, not evidence that they are empty.");
        progress.ReportItems(facts.Count);
        return facts;
    }

    /// <summary>Only these folders count as the phone's screenshots; the match is on the whole folder name, so a look-alike such as "Screenshots2" is not read.</summary>
    internal static bool IsScreenshotPath(string? path) =>
        path is { Length: > 0 } && path.StartsWith("/", StringComparison.Ordinal) && !path.Any(char.IsControl) && !path.Split('/').Contains("..")
        && (path.Contains("/DCIM/Screenshots/", StringComparison.OrdinalIgnoreCase) || path.Contains("/Pictures/Screenshots/", StringComparison.OrdinalIgnoreCase));

    /// <summary>Copies each screenshot from the Media listing to scratch with <c>adb pull</c> (a read; nothing is written to the phone) and reads it with OCR; empty when the step is off.</summary>
    private async Task<List<Fact>> ReadScreenshotsAsync(CollectionContext context, AdbClient adb, List<Fact> facts, CancellationToken ct)
    {
        if (ScreenshotOcr.WhyOff(context) is { } why)
        {
            Disclose(context, $"Android Phone: Screenshot Text — screenshots were not read for text: {why}.");
            return new List<Fact>();
        }
        var listing = facts.Where(f => f.SubArtifact == PhoneFacts.Media && IsScreenshotPath(f.Fields.GetValueOrDefault("path")) && f.Fields.GetValueOrDefault("mime_type") is null or { Length: 0 } or ['i', 'm', 'a', 'g', 'e', ..]).ToList();
        if (listing.Count == 0)
            Disclose(context, "Android Phone: Screenshot Text — the Media listing named no picture in DCIM/Screenshots or Pictures/Screenshots" +
                (facts.Any(f => f.SubArtifact == PhoneFacts.Media) ? "." : " (the Media listing needs the Collector app, which did not deliver it), so there was nothing to read."));
        if (listing.Count == 0)
            return new List<Fact>();
        var scratch = context.NewScratchPath("android-screenshots");
        Directory.CreateDirectory(scratch);
        var shots = new List<ScreenshotOcr.Shot>();
        var uncopied = 0;
        foreach (var f in listing)
        {
            var remote = f.Fields["path"]!;
            var ext = Path.GetExtension(remote).ToLowerInvariant();
            var local = Path.Combine(scratch, Guid.NewGuid().ToString("N") + (ext is ".png" or ".jpg" or ".jpeg" or ".webp" or ".bmp" ? ext : ".img"));
            try
            {
                // the phone path is one argument, never a shell string, and is the phone's own record of a file under its Screenshots folder
                var (exit, _, _) = await adb.RunAsync("Screenshot Text", new[] { "pull", remote, local }, ct, TimeSpan.FromMinutes(2));
                if (exit == 0 && File.Exists(local))
                    shots.Add(new ScreenshotOcr.Shot(local, f.Fields.GetValueOrDefault("file_name") ?? Path.GetFileName(remote), remote, f.Fields.GetValueOrDefault("taken_utc"), "adb pull (copy read from the phone)"));
                else
                    uncopied++;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                uncopied++;
            }
        }
        var (rows, line) = await ScreenshotOcr.RunAsync(Id, "Android Phone", context, shots, 0, "", uncopied, ct);
        Disclose(context, line + " Copying a file with adb reads it on the phone, which can update that file's last-accessed time there; nothing is written to the phone.");
        return rows;
    }

    private static readonly string[] DocumentRoots = { "/storage/emulated/0/Download", "/storage/emulated/0/Documents" };

    /// <summary>One line of <c>stat -c %s:%Y:%n</c> (size, mtime, path); null for a line that is not that shape or names a path outside the two folders.</summary>
    internal static (long Size, long Modified, string Path)? ParseStatLine(string line)
    {
        var parts = line.TrimEnd('\r').Split(':', 3);
        if (parts.Length != 3 || !long.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var size) || !long.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var mtime))
            return null;
        var path = parts[2];
        return PhoneDocuments.IsSafePhonePath(path) && path.StartsWith("/", StringComparison.Ordinal) && DocumentRoots.Any(r => path.StartsWith(r + "/", StringComparison.Ordinal)) ? (size, mtime, path) : null;
    }

    /// <summary>Files in the phone's Download and Documents folders: one read-only <c>find</c> with <c>stat</c>, then <c>adb pull</c> per file to scratch (a read; nothing is written to the phone).</summary>
    private async Task<List<Fact>> ReadDocumentsAsync(CollectionContext context, AdbClient adb, CancellationToken ct)
    {
        string stdout;
        try
        {
            // constant paths and format only; the phone's names come back as untrusted text
            var (exit, so, _) = await adb.RunAsync("Phone Documents", new[] { "shell", "find", DocumentRoots[0], DocumentRoots[1], "-type", "f", "-exec", "stat", "-c", "%s:%Y:%n", "{}", "+" }, ct, TimeSpan.FromMinutes(2));
            stdout = so;
            if (exit != 0 && string.IsNullOrWhiteSpace(so))
            {
                Disclose(context, $"Android Phone: Phone Documents — the folder listing failed (exit {exit}); Download and Documents could not be read.");
                return new List<Fact>();
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Disclose(context, $"Android Phone: Phone Documents — the folder listing could not run ({ex.GetType().Name}: {ex.Message}).");
            return new List<Fact>();
        }
        var scratch = context.NewScratchPath("android-documents");
        Directory.CreateDirectory(scratch);
        var items = new List<PhoneDocuments.Candidate>();
        int refused = 0, trashed = 0;
        foreach (var line in stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            if (ParseStatLine(line) is not { } st) { refused++; continue; }
            var name = st.Path[(st.Path.LastIndexOf('/') + 1)..];
            var isTrash = name.StartsWith(".trashed-", StringComparison.Ordinal);
            if (isTrash) trashed++;
            var folder = st.Path.StartsWith(DocumentRoots[0] + "/", StringComparison.Ordinal) ? "Download" : "Documents";
            var remote = st.Path;
            var ext = Path.GetExtension(name).ToLowerInvariant();
            items.Add(new PhoneDocuments.Candidate(name, remote, isTrash ? folder + " (trashed)" : folder, null, st.Size, PhoneFacts.FromUnixSeconds(st.Modified), null, "adb pull (copy read from the phone)", false,
                async token =>
                {
                    var local = Path.Combine(scratch, Guid.NewGuid().ToString("N") + (ext.Length is > 0 and <= 8 && ext.All(c => char.IsAsciiLetterOrDigit(c) || c == '.') ? ext : ""));
                    var (code, _, _) = await adb.RunAsync("Phone Documents", new[] { "pull", remote, local }, token, TimeSpan.FromMinutes(5));
                    return code == 0 && File.Exists(local) ? local : null;
                }));
        }
        var note = $"{items.Count:N0} file{(items.Count == 1 ? "" : "s")} listed in Download and Documents ({trashed:N0} trashed){(refused > 0 ? $", {refused:N0} lines refused as not a file record" : "")}";
        var outcome = await PhoneDocuments.RunAsync(Id, "Android Phone", context, items, note, ct);
        Disclose(context, outcome.Line + " Copying a file with adb reads it on the phone, which can update that file's last-accessed time there; nothing is written to the phone.");
        Disclose(context, "Android Phone: Keyboard learned words and typed-text caches (Gboard, Samsung Keyboard) sit in the keyboard app's private storage, which Android does not open to a non-root USB reader. They were not read; their absence here is a limit of the method.");
        return outcome.Rows;
    }

    /// <summary>IMEI / MEID into the Device row: service call, maker props, saved bugreport; else the *#06# advice. Read-only.</summary>
    private async Task ReadImeiAsync(CollectionContext context, AdbClient adb, IReadOnlyDictionary<string, string> props, Dictionary<string, string?> deviceFields, CancellationToken ct)
    {
        var (found, trail) = await AndroidImei.ResolveAsync(adb, props, Path.Combine(context.OutputDirectory, "phone"), ct);
        deviceFields["imei"] = found?.Imei1;
        deviceFields["imei_2"] = found?.Imei2;
        deviceFields["meid"] = found?.Meid;
        deviceFields["imei_source"] = found is { Any: true } ? found.Source + "; Luhn check digit valid" : AndroidImei.NotFoundAdvice;
        Disclose(context, "Android Phone: IMEI/MEID — " + (found is { Any: true } ? $"recovered from {found.Source}" : AndroidImei.NotFoundAdvice) + $" Tried in order: {string.Join("; ", trail)}. " +
            "Every IMEI shown passed the Luhn check digit. The service-call transaction codes and the maker property names are from AOSP and community sources and are unverified on hardware. " +
            "The Collector app does not read it: on Android 10 and later TelephonyManager.getImei needs READ_PRIVILEGED_PHONE_STATE, which only system apps hold.");
    }

    /// <summary>Posture (OS Artifacts): root indicators, device-owner/MDM status and takeover access on the app rows.</summary>
    private async Task ReadPostureAsync(CollectionContext context, AdbClient adb, IReadOnlyDictionary<string, string> props, List<Fact> facts, Dictionary<string, string?> deviceFields, CancellationToken cancellationToken)
    {
        var devicePackages = facts.Where(f => f.SubArtifact == PhoneFacts.InstalledApplications).Select(f => f.Fields.GetValueOrDefault("package") ?? "").ToList();
        deviceFields["root_indicators"] = AdbSystemCollectors.RootIndicators(props, devicePackages.Count == 0 ? null : devicePackages);
        var policyText = await TryShellAsync(context, adb, cancellationToken, "dumpsys", "device_policy");
        var (deviceOwner, profileOwner) = AdbSystemCollectors.ParseDevicePolicy(policyText);
        // Takeover access is not a granted permission: read the enabled-service settings and active admins instead (read-only; checked on the Galaxy M21).
        var accessibility = AndroidApps.ServicePackages(await TryShellAsync(context, adb, cancellationToken, "settings", "get", "secure", "enabled_accessibility_services"));
        var listeners = AndroidApps.ServicePackages(await TryShellAsync(context, adb, cancellationToken, "settings", "get", "secure", "enabled_notification_listeners"));
        var admins = AdbSystemCollectors.ParseActiveAdmins(policyText);
        for (var i = 0; i < facts.Count; i++)
            if (facts[i].SubArtifact == PhoneFacts.InstalledApplications && AndroidApps.WithTakeover(facts[i].Fields, accessibility, listeners, admins) is var withTakeover && !ReferenceEquals(withTakeover, facts[i].Fields))
                facts[i] = facts[i] with { Fields = withTakeover };
        Disclose(context, $"Android Phone: takeover access (accessibility service, notification listener, device admin) is read from 'settings get secure enabled_accessibility_services', 'enabled_notification_listeners' and the active admins in 'dumpsys device_policy' — {accessibility.Count:N0}, {listeners.Count:N0} and {admins.Count:N0} package{(admins.Count == 1 ? "" : "s")} found.");
        deviceFields["device_owner"] = deviceOwner;
        deviceFields["profile_owner"] = profileOwner;
        if (deviceOwner is null)
            Disclose(context, "Android Phone: 'dumpsys device_policy' was refused or unreadable, so device-owner / work-profile (MDM) status is unknown. " +
                "That parser has read a real dump (Galaxy M21, no owner), but has not yet met a phone that has an owner.");
    }

    /// <summary>Saved Wi-Fi networks (OS Artifacts): one 'cmd wifi list-networks' and one 'dumpsys wifi', merged to one row per network.</summary>
    private async Task ReadWifiAsync(CollectionContext context, AdbClient adb, List<Fact> facts, CollectorSession session, CancellationToken ct)
    {
        async Task<string?> Run(params string[] tokens)
        {
            try { return await adb.ShellAsync(AndroidWifi.SubArtifact, ct, tokens); }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                Disclose(context, $"Android Wi-Fi Networks: 'adb shell {string.Join(' ', tokens)}' failed — {ex.GetType().Name}: {ex.Message}.");
                return null;
            }
        }
        var list = await Run("cmd", "wifi", "list-networks");
        var dump = await Run("dumpsys", "wifi");
        var r = AndroidWifi.Parse(list, dump);
        var keys = AndroidWifiKeys.Parse(session.WifiKeysOutput);
        var (withPassword, keyOnly, keySkipped) = AndroidWifiKeys.Apply(r.Networks, keys.Keys);
        facts.AddRange(r.Networks.Select(n => AndroidWifi.ToFact(Id, n)));
        Disclose(context, $"Android Wi-Fi Networks: {r.Networks.Count:N0} saved network{(r.Networks.Count == 1 ? "" : "s")}, one row each — 'cmd wifi list-networks' listed {r.ListRows:N0} (Android 11+ only), the Configured networks section of 'dumpsys wifi' held {r.DumpRows:N0}; " +
            $"a network both saw is one row naming both sources. {r.NotUsers:N0} Passpoint, carrier-provisioned, app-suggested or temporary network(s) were removed at collection — they are not networks the person joined. " +
            $"Neither of those commands prints a password; {r.PasswordLinesRedacted:N0} line{(r.PasswordLinesRedacted == 1 ? "" : "s")} in their output that looked like one were not used (password-like text is masked in this log)." +
            (list is null ? " 'cmd wifi list-networks' was refused or is not supported on this Android version." : "") + (dump is null ? " 'dumpsys wifi' was refused." : ""));
        Disclose(context, WifiKeysDisclosure(session, keys, withPassword, keyOnly, keySkipped));
        if (dump is not null && !r.DumpSection)
            Disclose(context, "Android Wi-Fi Networks: the 'WifiConfigManager - Configured networks Begin/End' markers were missing or appeared more than once in 'dumpsys wifi', so no dumpsys row was read (a nearby access point's name can imitate a marker).");
        if (r.DumpOnly > 0)
            Disclose(context, $"Android Wi-Fi Networks: {r.DumpOnly:N0} dumpsys network{(r.DumpOnly == 1 ? "" : "s")} were not in the 'cmd wifi list-networks' answer and were not recorded — with list-networks available, dumpsys only adds detail to networks it listed.");
        if (r.Unrecognised is { } sample)
            Disclose(context, $"Android Wi-Fi Networks: the phone's output was not in a recognised format, so no network was recorded. What was seen (passwords masked) — {sample}.");
        Disclose(context, "Android Wi-Fi Networks: unverified on hardware — the password helper follows AOSP (WifiServiceImpl.getPrivilegedConfiguredNetworks, Android 11 to 14) and WiFiList's calls and has never run on a real phone; the parsers follow AOSP source (WifiShellCommand list-networks, WifiConfiguration.toString, WifiConfigManager.dump; Android 10 to 15), not a real phone's output. " +
            "Only the Configured networks section of 'dumpsys wifi' is read, never its scan results. dumpsys prints 'last connected' as the phone's local clock without a zone (and, up to Android 14, without a year), so it is shown as that text and not converted to UTC; AOSP prints no creation time. " +
            "Output is untrusted text: a saved network whose name contains line breaks could still imitate a dumpsys header line inside the configured section when list-networks is unavailable (Android 10).");
    }

    /// <summary>SIM Cards (OS Artifacts): the siminfo table via 'content query'; 'dumpsys isub' only when that gives nothing usable.</summary>
    private async Task ReadSimCardsAsync(CollectionContext context, AdbClient adb, List<Fact> facts, CancellationToken ct)
    {
        async Task<string?> Run(params string[] tokens)
        {
            try { return await adb.ShellAsync(AndroidSimCards.SubArtifact, ct, tokens); }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                Disclose(context, $"Android Phone: SIM Cards — 'adb shell {string.Join(' ', tokens)}' failed ({ex.GetType().Name}: {ex.Message}).");
                return null;
            }
        }
        var sims = AndroidSimCards.ParseSimInfo(await Run("content", "query", "--uri", "content://telephony/siminfo", "--projection", string.Join(':', AndroidSimCards.Projection)), out var simRejected);
        var how = "'content query --uri content://telephony/siminfo'";
        if (sims.Count == 0)
        {
            sims = AndroidSimCards.ParseIsub(await Run("dumpsys", "isub"));
            how = sims.Count == 0 ? "'content query' (siminfo) and 'dumpsys isub' both gave no SIM" : "'dumpsys isub' (siminfo gave nothing usable)";
            if (simRejected)
                Disclose(context, "Android Phone: SIM Cards — the siminfo output was refused: its row numbering broke sequence or a row was cut short, which means a stored value (a SIM-written name or number) contains a line that imitates a new row. None of it was used.");
        }
        var merged = AndroidSimCards.Merge(sims);
        facts.AddRange(merged.Select(m => AndroidSimCards.ToFact(Id, m)));
        Disclose(context, $"Android Phone: SIM Cards — {merged.Count:N0} SIM{(merged.Count == 1 ? "" : "s")} from {how}, merged by ICCID. The siminfo table keeps no insert or last-seen time and has no IMSI column, so first seen, last seen and IMSI are empty (the IMSI is not read by this query). " +
            "Android 10 and later can blank or mask the ICCID and number for the shell user: a masked ICCID is shown as the phone printed it and cannot be merged. Unverified on hardware: the provider columns and the dumpsys format follow AOSP (TelephonyProvider, SubscriptionController).");
    }

    /// <summary>Setup and Reset History (OS Artifacts): one 'stat' of five default storage folders, two 'settings get', and the install times already collected.</summary>
    private async Task ReadSetupHistoryAsync(CollectionContext context, AdbClient adb, List<Fact> facts, CancellationToken ct)
    {
        string? stat = null;
        try
        {
            // fixed paths only; a missing folder makes stat exit non-zero but still prints the others, so stdout is read whatever the exit code
            var run = await adb.RunAsync(AndroidSetupHistory.SubArtifact, new[] { "shell", "stat", "-c", "%Y:%n" }.Concat(AndroidSetupHistory.StorageFolders).ToArray(), ct, TimeSpan.FromSeconds(30));
            stat = run.StdOut;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            Disclose(context, $"Android Phone: Setup and Reset History — 'stat' of the default storage folders failed ({ex.GetType().Name}: {ex.Message}).");
        }
        async Task<string?> Setting(string ns, string key)
        {
            try { return AndroidSetupHistory.SettingValue(await adb.ShellAsync(AndroidSetupHistory.SubArtifact, ct, "settings", "get", ns, key)); }
            catch (Exception ex) when (!ct.IsCancellationRequested) { Disclose(context, $"Android Phone: Setup and Reset History — 'settings get {ns} {key}' failed ({ex.GetType().Name})."); return null; }
        }
        var setup = await Setting("secure", "user_setup_complete");
        var provisioned = await Setting("global", "device_provisioned");
        var rows = AndroidSetupHistory.ToFacts(Id, AndroidSetupHistory.EarliestFolder(stat), AndroidSetupHistory.EarliestUserInstall(facts), setup, provisioned);
        facts.AddRange(rows);
        Disclose(context, $"Android Phone: Setup and Reset History — {rows.Count:N0} row{(rows.Count == 1 ? "" : "s")}. Android keeps no reset log a USB reader can open, so the times are upper bounds: the earliest change time of the default storage folders (read with one 'stat', which does not change them) and the oldest user-app install time. " +
            "System packages are not used (their install time is the factory image date), and user 0's creation time and ro.runtime.firstboot are not used (never set, and rewritten every boot). Unverified on hardware.");
    }

    /// <summary>Notifications (Messages & Calls): one 'dumpsys notification --noredact'; system status noise is removed at collection and counted.</summary>
    private async Task ReadNotificationsAsync(CollectionContext context, AdbClient adb, List<Fact> facts, IEnumerable<AgentStreamParser.AppRecord> apps, CancellationToken ct)
    {
        async Task<string?> Run(params string[] tokens)
        {
            try { return await adb.ShellAsync(AndroidNotifications.SubArtifact, ct, tokens); }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                Disclose(context, $"Android Phone: Notifications — 'adb shell {string.Join(' ', tokens)}' failed ({ex.GetType().Name}: {ex.Message}).");
                return null;
            }
        }
        // Android's own key list first (message text can imitate the dump's structure), then the package uids, then the one dump
        var keyText = await Run("cmd", "notification", "list");
        var keys = keyText is null ? null : keyText.Split('\n').Select(l => l.Trim()).Where(l => l.Length is > 0 and <= 512 && l.Count(c => c == '|') >= 4).ToList();
        var uidText = await Run("pm", "list", "packages", "-U");
        var uids = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var l in (uidText ?? "").Split('\n'))
            if (System.Text.RegularExpressions.Regex.Match(l.Trim(), @"^package:([A-Za-z0-9._]+) uid:(\d+)") is { Success: true } um && int.TryParse(um.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var uidValue))
                uids[um.Groups[1].Value] = uidValue;
        var dump = await Run("dumpsys", "notification", "--noredact");
        if (dump is null)
        {
            Disclose(context, "Android Phone: Notifications — 'dumpsys notification --noredact' was refused, so no notification was read.");
            return;
        }
        var systemApps = apps.Where(a => a.System).Select(a => a.Package).ToHashSet(StringComparer.Ordinal);
        var r = AndroidNotifications.Parse(dump, keys, uids.Count > 0 ? uids : null, systemApps);
        var labels = facts.Where(f => f.SubArtifact == PhoneFacts.InstalledApplications).GroupBy(f => f.Fields.GetValueOrDefault("package") ?? "")
            .ToDictionary(g => g.Key, g => g.First().Fields.GetValueOrDefault("application") ?? g.Key, StringComparer.Ordinal);
        facts.AddRange(r.Notes.Select(n => AndroidNotifications.ToFact(Id, n, labels.GetValueOrDefault(n.Package) ?? n.Package)));
        var check = r.Listed < 0
            ? "'cmd notification list' was unavailable, so the records could NOT be checked against Android's own key list and a message that imitates the dump's structure could have added a row."
            : $"Every current notification was checked against Android's own key list ('cmd notification list': {r.Listed:N0} key{(r.Listed == 1 ? "" : "s")}) and the package and uid it names: {r.Rejected:N0} record{(r.Rejected == 1 ? "" : "s")} failed the check and were dropped" +
              (r.Missing > 0 ? $", and {r.Missing:N0} listed notification{(r.Missing == 1 ? "" : "s")} had no readable record in the dump (the dump may have been cut short or altered by message text)." : ".");
        Disclose(context, $"Android Phone: Notifications — {r.Notes.Count:N0} row{(r.Notes.Count == 1 ? "" : "s")} from 'dumpsys notification --noredact' ({r.Current:N0} showing now, {r.Archived:N0} recently dismissed). " +
            $"{r.Dropped:N0} system status notice{(r.Dropped == 1 ? "" : "s")} (system-category status and transport notices, charging, USB debugging and ongoing notices from the system's own packages; a user app's media-player or ongoing notice is kept) were removed at collection as machinery; {r.Merged:N0} exact duplicate{(r.Merged == 1 ? "" : "s")} among the current ones were merged (record_count). " +
            "Message notifications are kept, including their text. Message text can imitate the dump's structure: " + check + " The dump cannot prove who sent a message. " +
            "This is only what is on the phone now: the phone keeps at most the last five dismissed notifications in this dump, and those carry no text or time (each is its own row); Android 11's notification history is kept in a protected folder and cannot be read over USB. " +
            "Notification text is written by the apps and is untrusted. Unverified on hardware: the parser follows AOSP (NotificationManagerService, NotificationRecord.dump).");
    }

    /// <summary>The footprint line for the password column: what ran on the phone, what it found, or exactly why there is no password.</summary>
    internal static string WifiKeysDisclosure(CollectorSession session, AndroidWifiKeys.Outcome keys, int withPassword, int keyOnly, int keySkipped)
    {
        // said on every path once the process was started: output, no output, timeout or exception
        var ran = session.WifiHelperStarted
            ? "A process ran on the phone as the adb shell user (app_process started from the installed Collector app's code, calling the Wi-Fi service's getPrivilegedConfiguredNetworks); it wrote nothing to the phone, but the phone's own logs (logcat, system and audit logs) may record that it ran and the service call." +
              (session.WifiHelperTimedOut ? " It timed out, and the phone-side process may have outlived the host's kill of the adb command." : "") + " "
            : "";
        const string none = "The password column is empty; that is not evidence the networks have none.";
        if (session.WifiKeysOutput is null)
            return "Android Wi-Fi Networks: " + ran + "No Wi-Fi passwords were read — " + (session.WifiKeysWhyNot ?? (session.WantWifiKeys ? "the Collector app did not run, and the password helper ships inside it" : "OS Artifacts were not selected")) + ". " + none;
        if (keys.State != "ok")
            return "Android Wi-Fi Networks: " + ran + $"No passwords came back — {keys.State ?? "no status line"}{(keys.Message is null ? "" : ": " + AndroidWifi.Redact(keys.Message))}. " +
                (keys.State is "unsupported" or "refused" ? "Reading saved Wi-Fi passwords needs Android 11 or later, or root. " : "") + none;
        return "Android Wi-Fi Networks: " + ran + $"The helper returned {keys.Keys.Count:N0} saved network{(keys.Keys.Count == 1 ? "" : "s")}; {withPassword:N0} password/identity value{(withPassword == 1 ? "" : "s")} were put on the matching rows, {keyOnly:N0} network{(keyOnly == 1 ? "" : "s")} with a password had no row and got their own, " +
            $"{keySkipped:N0} Passpoint, app-suggested, temporary or carrier network{(keySkipped == 1 ? "" : "s")} were skipped. Passwords are recorded in full in the password column and shown in Keys & Secrets; the helper's raw lines are saved with the evidence. " +
            (keys.Malformed > 0 ? $"{keys.Malformed:N0} helper line{(keys.Malformed == 1 ? "" : "s")} were not understood. " : "");
    }

    private async Task<string?> RunFallbackAsync(AdbClient adb, string artifact, AgentStreamParser fallback,
        TimeZoneInfo? zone, TimeSpan? offset, CancellationToken ct)
    {
        try
        {
            switch (artifact)
            {
                case "accounts":
                    return FeedOrNote(fallback, await adb.ShellAsync("Accounts", ct, "dumpsys", "account"), AdbFallback.AccountsToAgentLines);
                case "bluetooth":
                    return FeedOrNote(fallback, await adb.ShellAsync("Bluetooth Devices", ct, "dumpsys", "bluetooth_manager"), AdbFallback.BluetoothToAgentLines);
                case "apps":
                {
                    var packages = await adb.ShellAsync("Installed Applications", ct, "dumpsys", "package", "packages");
                    if (packages is null)
                        return "dumpsys package was refused";
                    var launcher = await adb.ShellAsync("Installed Applications", ct, "cmd", "package", "query-activities", "--brief",
                        "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER");
                    var systemList = await adb.ShellAsync("Installed Applications", ct, "pm", "list", "packages", "-s");
                    var userList = await adb.ShellAsync("Installed Applications", ct, "pm", "list", "packages", "-3");
                    var parsed = AdbSystemCollectors.ParsePackages(packages);
                    var rejected = 0;
                    var checkedNote = "";
                    if (systemList is not null && userList is not null)
                    {
                        parsed = AdbSystemCollectors.Reconcile(parsed, AdbSystemCollectors.ParsePmList(systemList), AdbSystemCollectors.ParsePmList(userList), out rejected);
                        checkedNote = "system/user status from 'pm list packages -s/-3'" + (rejected > 0
                            ? $"; {rejected:N0} dumpsys block{(rejected == 1 ? "" : "s")} REJECTED (a package pm does not list, or listed twice — the sign of a versionName " +
                              "that imitates dumpsys's own lines); each user app among them is kept with its name only; "
                            : "; ");
                    }
                    else
                        checkedNote = "'pm list packages' was refused, so system/user status comes from dumpsys's flags, which an app's own " +
                                      "versionName can imitate; ";
                    foreach (var line in AdbSystemCollectors.PackagesToAgentLines(parsed,
                                 launcher is null ? null : AdbSystemCollectors.ParseLauncherPackages(launcher), zone, offset))
                        fallback.Accept(line);
                    return checkedNote + (launcher is null ? "launcher list unavailable, so every preinstalled app was KEPT rather than filtered; " : "") +
                           "labels are package names (ADB cannot read app labels)" +
                           (zone is null ? "; install times converted with the phone's current UTC offset" : "");
                }
                default:
                {
                    var (uri, projection) = AdbFallback.Queries[artifact];
                    var reader = new ContentQueryParser.Streaming(projection);
                    var exit = await adb.ShellStreamAsync(artifact, reader.Add, ContentQueryTimeout, ct,
                        "content", "query", "--uri", uri, "--projection", string.Join(':', projection));
                    var rows = reader.Finish();
                    if (exit != 0)
                        return "the phone refused this provider to the adb shell user";
                    if (reader.Ambiguous)
                        return "Not collected: adb's row numbering broke sequence, which means a stored value (an SMS body, a name) " +
                               "contains a line that imitates a new row. The output cannot be split without risking a fabricated row, " +
                               "so none of it was used. This artifact needs the Collector app";
                    foreach (var line in AdbFallback.ToAgentLines(artifact, rows))
                        fallback.Accept(line);
                    return rows.Count == 0 && reader.NoResult ? "the provider returned no rows" : null;
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return $"failed — {ex.GetType().Name}: {ex.Message}";
        }
    }

    /// <summary>The data category (<see cref="PhoneDataCategories"/>) a PROTOCOL.md artifact belongs to.</summary>
    internal static string CategoryOf(string artifact) => artifact switch
    {
        "sms" or "mms" or "calls" or "contacts" or "calendar" => PhoneDataCategories.Comms,
        "media" => PhoneDataCategories.Photos,
        "apps" or "accounts" or "bluetooth" or "usage" => PhoneDataCategories.Os,
        _ => throw new ArgumentOutOfRangeException(nameof(artifact), artifact, "no data category"), // a new artifact must pick one
    };

    /// <summary>The PROTOCOL.md artifact a fact came from (sms vs mms share the Messages sub-artifact).</summary>
    private static string? ArtifactOf(Fact f) => f.SubArtifact switch
    {
        PhoneFacts.Messages => f.Fields.GetValueOrDefault("app") == "MMS" ? "mms" : "sms",
        PhoneFacts.CallLog => "calls",
        PhoneFacts.Contacts => "contacts",
        PhoneFacts.Calendar => "calendar",
        PhoneFacts.InstalledApplications => "apps",
        PhoneFacts.Accounts => "accounts",
        PhoneFacts.BluetoothDevices => "bluetooth",
        PhoneFacts.AppUsage => "usage",
        PhoneFacts.Media => "media",
        _ => null,
    };

    private static string? FeedOrNote(AgentStreamParser parser, string? text, Func<string, IEnumerable<string>> toLines)
    {
        if (text is null)
            return "dumpsys was refused";
        foreach (var line in toLines(text))
            parser.Accept(line);
        return null;
    }

    /// <summary>Installed Applications: keep user installs and preinstalled apps a person can launch; drop the
    /// rest (§2b ported). App Usage: drop launcher, System UI and keyboard foreground slices (machinery).</summary>
    private List<Fact> ApplyNoiseRules(CollectionContext context, List<Fact> facts, IEnumerable<AgentStreamParser.AppRecord> apps)
    {
        var systemPackages = apps.Where(a => a.System).Select(a => a.Package).ToHashSet(StringComparer.Ordinal);
        int appsDropped = 0, usageDropped = 0, appsTotal = 0, usageTotal = 0, ownRows = 0;
        var kept = new List<Fact>(facts.Count);
        foreach (var f in facts)
        {
            // ForenSight's own Collector app is on the phone only because this scan put it there: its install and
            // usage rows describe the examiner, not the owner.
            if (f.SubArtifact is PhoneFacts.InstalledApplications or PhoneFacts.AppUsage
                && f.Fields.GetValueOrDefault("package") == CollectorSession.Package)
            {
                ownRows++;
                continue;
            }
            if (f.SubArtifact == PhoneFacts.InstalledApplications)
            {
                appsTotal++;
                if (f.Fields.GetValueOrDefault("install_type")?.StartsWith("preinstalled", StringComparison.Ordinal) == true
                    && f.Fields.GetValueOrDefault("launchable") == "false") // unknown (launcher query refused) is kept
                {
                    appsDropped++;
                    continue;
                }
            }
            else if (f.SubArtifact == PhoneFacts.AppUsage)
            {
                usageTotal++;
                if (AndroidApps.IsMachineryForeground(f.Fields.GetValueOrDefault("package"), systemPackages))
                {
                    usageDropped++;
                    continue;
                }
            }
            kept.Add(f);
        }
        Disclose(context, $"Android Phone system-activity exclusions: Installed Applications — {appsDropped:N0} of {appsTotal:N0} package{(appsTotal == 1 ? "" : "s")} removed " +
            "as preinstalled system packages with no launcher entry (libraries, services, overlays: nothing a person opens); user-installed apps and " +
            $"launchable preinstalled apps are all kept. App Usage — {usageDropped:N0} of {usageTotal:N0} foreground slice{(usageTotal == 1 ? "" : "s")} removed as the " +
            "firmware's own home screen, System ui or keyboard coming to the front between real app switches (named packages that the phone " +
            "also reports as system; an installed app is never removed for its name). Messages, calls and contacts are never filtered." +
            (ownRows > 0 ? $" {ownRows:N0} row{(ownRows == 1 ? "" : "s")} about ForenSight's own Collector app ({CollectorSession.Package}), present only because this scan installed it, were removed." : ""));
        return kept;
    }

    private void DiscloseAgent(CollectionContext context, AgentStreamParser agent)
    {
        if (agent.Errors.Count > 0)
            Disclose(context, "Android Phone: the Collector app reported reader errors — " +
                string.Join("; ", agent.Errors.Select(e => $"{e.Key}: {e.Value}")) + ". Those artifacts take the ADB fallback where one exists.");
        if (agent.MalformedLines > 0 || agent.UnknownTypes.Count > 0)
            Disclose(context, $"Android Phone: {agent.MalformedLines:N0} malformed line{(agent.MalformedLines == 1 ? "" : "s")} and {agent.UnknownTypes.Values.Sum():N0} record(s) of an unknown type " +
                $"({string.Join(", ", agent.UnknownTypes.Keys)}) in the app's stream were not turned into artifacts; they remain in the saved raw stream.");
    }

    private async Task<(int ExitCode, string StdOut, string StdErr)?> TryAsync(CollectionContext context, string step,
        Func<Task<(int ExitCode, string StdOut, string StdErr)>> run, CancellationToken ct)
    {
        try { return await run(); }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            Disclose(context, $"Android Phone: '{step}' failed — {ex.GetType().Name}: {ex.Message}.");
            return null;
        }
    }

    private async Task<string?> TryShellAsync(CollectionContext context, AdbClient adb, CancellationToken ct, params string[] tokens)
    {
        try { return await adb.ShellAsync("Device", ct, tokens); }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            Disclose(context, $"Android Phone: 'adb shell {string.Join(' ', tokens)}' failed — {ex.GetType().Name}: {ex.Message}. Its device fields are empty.");
            return null;
        }
    }

    private void Disclose(CollectionContext context, string detail) => context.Footprint.Record(FootprintKind.Other, Id, detail);
}
