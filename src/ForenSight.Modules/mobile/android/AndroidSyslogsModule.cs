using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using ForenSight.Core;

namespace ForenSight.Modules.Mobile.Android;

/// <summary>
/// Gateways #26/#27 Phase 5: the Android bugreport as its own collector, ON by default beside "Android Phone" (operator decision 2026-10-31).
/// <c>adb bugreport</c> (minutes, shows a notification on the phone) plus the live <c>logcat -d</c> raw capture, then crash history, permission use,
/// trusted ADB keys, curated log events and running processes parsed in-process from the zip.
/// BulkOutput, so ScanRunner never runs it beside Android Phone (one adb at a time; the zip lands in --output).
/// VERIFIED ON HARDWARE on one Samsung Galaxy M21 (SM-M215F), Android 12 (2026-10-31, live bugreport and logcat); other makers and Android versions are not verified.
/// </summary>
public sealed class AndroidSyslogsModule : ICollectorModule
{
    public const string ModuleId = "mobile.android.syslogs";
    internal const string ManifestFile = "syslogs-evidence-manifest.csv";
    private static readonly TimeSpan BugreportTimeout = TimeSpan.FromMinutes(10);

    public string Id => ModuleId;
    public string DisplayName => "Syslogs";
    public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };
    public TargetKind TargetKind => TargetKind.AndroidDevice;
    public ModuleLoad LoadFor(CollectionContext context) => ModuleLoad.None; // runs beside its Android sibling: the phone, not this disk, sets the pace, and the adb server is shared (PhoneRun)

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        if (context.Device is not { Kind: TargetKind.AndroidDevice } device)
        {
            Disclose(context, "Syslogs: this run's target is not an Android phone, so nothing was collected.");
            return Array.Empty<Fact>();
        }
        if (!PhoneDataCategories.Selected(context.PhoneCategories, PhoneDataCategories.Os))
        {
            Disclose(context, "Syslogs: not selected by the operator (OS Artifacts), so no bugreport was requested from the phone and nothing was collected.");
            return Array.Empty<Fact>();
        }
        Disclose(context, "Syslogs: verified on hardware on one Samsung Galaxy M21 (sm-M215F), Android 12 (2026-10-31; live bugreport, logcat and parsing). Other makers and Android versions have not been verified yet; treat an empty or partial result from them with that in mind. " +
            "Changes made to the phone (disclosed by design): 'adb bugreport' asks the phone's dumpstate service for a bugreport; it takes several minutes, shows a notification on the phone, " +
            "and writes the bugreport zip on the phone (under the shell app's bugreports folder) as well as copying it here. ForenSight does not delete that zip; Android removes old ones itself. " +
            "'logcat -d' only reads the log buffer and does not clear it. Everything collected is copied into this case folder; nothing else is written to the phone.");

        var adb = AdbClient.Create(context.SidecarBaseDirectory, device.Identifier, context.Footprint, Id);
        if (adb is null)
        {
            Disclose(context, "Syslogs: " + MobileTools.Missing("adb", MobileTools.AdbFolder));
            return Array.Empty<Fact>();
        }
        Disclose(context, $"Syslogs: using adb at '{adb.AdbPath}' (from {adb.Origin}).");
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
                Disclose(context, "Syslogs: the adb server was left running for the other Android module still collecting; it stops the server when it finishes.");
        }
    }

    private async Task<IReadOnlyList<Fact>> CollectFromAsync(CollectionContext context, DeviceTarget device, AdbClient adb, CancellationToken ct)
    {
        try
        {
            var (stateExit, state, _) = await adb.GetStateAsync(ct);
            if (stateExit != 0 || state.Trim() != "device")
            {
                Disclose(context, $"Syslogs: {device} is not ready (adb get-state: '{state.Trim()}'). Unlock it and accept the USB debugging prompt. Nothing was collected.");
                return Array.Empty<Fact>();
            }
            var (listExit, listing, _) = await adb.RunAsync("Device", new[] { "devices", "-l" }, ct, TimeSpan.FromSeconds(30));
            var line = listExit == 0 ? AdbText.ParseDevices(listing).FirstOrDefault(l => l.Serial == device.Identifier) : null;
            if (line is null || AdbText.Transport(line, OperatingSystem.IsWindows()) != AdbText.AdbTransport.Usb)
            {
                Disclose(context, line is null
                    ? $"Syslogs: {device} is not in 'adb devices -l', so whether it is on a USB cable cannot be confirmed. Nothing was collected."
                    : $"Syslogs: {device} — {AdbText.NetworkRefusal}. Nothing was collected.");
                return Array.Empty<Fact>();
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Disclose(context, $"Syslogs: the phone could not be checked — {ex.GetType().Name}: {ex.Message}. Nothing was collected.");
            return Array.Empty<Fact>();
        }

        var phoneFolder = Path.Combine(context.OutputDirectory, "phone");
        var folder = Path.Combine(phoneFolder, "syslogs");
        Directory.CreateDirectory(folder);
        var evidence = new PhoneEvidenceManifest(context.OutputDirectory, ManifestFile);

        // 1. The live log buffer FIRST, kept raw: taking a bugreport itself floods the ring buffer, so this is the only copy of what was in it before.
        context.Progress.SetActivity("Android: saving logcat");
        await CaptureLogcatAsync(context, adb, folder, evidence, ct);

        // 2. The bugreport. adb names the zip itself when given a folder.
        context.Progress.SetActivity("Android: asking the phone for a bugreport (several minutes)");
        var linksNoted = false;
        List<string> Zips() // regular files only: a symlink in the folder adb wrote is never opened, hashed or parsed
        {
            var found = PhoneFiles.Regular(folder, n => n.EndsWith(".zip", StringComparison.OrdinalIgnoreCase), recurse: false, out var links);
            if (links > 0 && !linksNoted) { linksNoted = true; Disclose(context, "Syslogs: " + PhoneFiles.LinkNote(links)); }
            return found;
        }
        var before = Zips().ToHashSet(StringComparer.Ordinal);
        string? NewZip() => Zips().Where(p => !before.Contains(p)).OrderByDescending(p => new FileInfo(p).Length).FirstOrDefault();
        string? zipPath = null, partial = null;
        string? failure = null;
        try
        {
            var (exit, _, err) = await adb.RunAsync("Bugreport", new[] { "bugreport", folder + Path.DirectorySeparatorChar }, ct, BugreportTimeout,
                stdoutLineSink: l => { if (l.Contains('%')) context.Progress.SetActivity("Android bugreport: " + (MobileTools.ProgressText(l) ?? MobileTools.Trim(l))); });
            if (exit == 0 && NewZip() is { } good) zipPath = good;
            else failure = $"'adb bugreport' exited {exit} and {(NewZip() is null ? "saved no zip" : "saved a zip")}: {MobileTools.Trim(err)}";
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            failure = $"'adb bugreport' failed — {ex.GetType().Name}: {ex.Message}";
        }
        if (failure is not null)
        {
            // A zip adb left behind is kept evidence even when the run did not finish: hash it, say it may be incomplete, do not parse it.
            partial = NewZip();
            if (partial is not null)
            {
                try
                {
                    using var fs = new FileStream(partial, FileMode.Open, FileAccess.Read, FileShare.Read);
                    evidence.Add("bugreport zip (adb bugreport) — incomplete?", "the partial zip exactly as adb left it", Convert.ToHexString(await SHA256.HashDataAsync(fs, ct)).ToLowerInvariant(),
                        fs.Length, evidence.StoredAs(partial), "kept only; not parsed because the bugreport did not finish");
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    failure += $" (the leftover zip could not be hashed: {ex.GetType().Name})";
                }
            }
            Disclose(context, $"Syslogs: {failure}. " + (partial is null ? "" : $"A zip '{Path.GetFileName(partial)}' was left in the case folder; it may be incomplete and was hashed but not parsed. ") +
                "Crash history, permission use, trusted ADB keys, log events and running processes were not checked (the phone may have refused, or the 10-minute limit passed).");
        }

        TimeSpan? offset = null;
        if (zipPath is not null)
            try { offset = AdbSystemCollectors.ParseOffset(await adb.ShellAsync("Device", ct, "date", "+%z")); }
            catch (Exception ex) when (ex is not OperationCanceledException) { /* only a fallback for a zone this computer cannot resolve */ }
        var facts = zipPath is null
            ? new List<Fact>()
            : await ParseAsync(context, zipPath, evidence, ct, offset);
        evidence.Write(context, Id, phoneFolder);
        context.Progress.ReportItems(facts.Count);
        return facts;
    }

    /// <summary>The parse entry point (also used to re-parse a kept bugreport): every sub-artifact under this module's id.</summary>
    internal static Task<List<Fact>> ParseAsync(CollectionContext context, string zipPath, PhoneEvidenceManifest evidence, CancellationToken ct, TimeSpan? phoneOffset = null) =>
        AndroidSyslogs.RunAsync(ModuleId, zipPath, evidence, context.Footprint, phoneOffset, ct);

    private async Task CaptureLogcatAsync(CollectionContext context, AdbClient adb, string folder, PhoneEvidenceManifest evidence, CancellationToken ct)
    {
        try
        {
            var path = Path.Combine(folder, "logcat.txt");
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            long lines = 0, total = 0;
            var span = new AndroidSyslogsParsers.LogSpan();
            await using (var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read))
            {
                var (exit, _, stderr) = await adb.RunAsync("System Log", new[] { "logcat", "-d", "-v", "threadtime", "-v", "UTC", "-v", "year" }, ct, TimeSpan.FromMinutes(2),
                    stdoutLineSink: line =>
                    {
                        var bytes = Encoding.UTF8.GetBytes(line + "\n");
                        sha.AppendData(bytes);
                        file.Write(bytes);
                        lines++;
                        if (line.Length >= 19 && DateTime.TryParseExact(line.AsSpan(0, 19), "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var lt)) span.Add(lt);
                        total += bytes.Length;
                    });
                if (exit != 0)
                    Disclose(context, $"Syslogs: logcat exited {exit}: {MobileTools.Trim(stderr)}");
            }
            var logSha = Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant();
            evidence.Add("logcat buffer (adb logcat -d)", "log text as this computer saved it (re-encoded line by line)", logSha, total, evidence.StoredAs(path), "kept as a raw capture; not parsed (the bugreport's log sections are parsed instead)");
            Disclose(context, "Syslogs: " + span.Describe("live logcat capture (UTC)") + ". The phone keeps only the most recent hours in this ring buffer, so older log lines no longer exist on the phone.");
            Disclose(context, $"Syslogs: the phone's current log buffer (logcat -d, read-only, the buffer is not cleared) was saved to '{path}' " +
                $"({lines.ToString("N0", CultureInfo.InvariantCulture)} line(s), SHA-256 {logSha}). It is a raw capture only: it is the same buffer as the bugreport's system log, so parsing both would count one act twice.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Disclose(context, $"Syslogs: logcat could not be saved — {ex.GetType().Name}: {ex.Message}.");
        }
    }

    private static void Disclose(CollectionContext context, string detail) => context.Footprint.Record(FootprintKind.Other, ModuleId, detail);
}
