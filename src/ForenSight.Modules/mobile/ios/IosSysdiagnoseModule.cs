using ForenSight.Core;

namespace ForenSight.Modules.Mobile.Ios;

/// <summary>
/// Gateway #27 Phase 5: the compromise check on a sysdiagnose, as its own collector so the operator can run it without the backup.
/// Runs before the iPhone backup: the iPhone module holds the backup until the copy is on disk, and both await the run's ONE crash-report copy (PhoneRun), so the folder is never written twice.
/// UNVERIFIED ON HARDWARE as a standalone module until the live check; the parsers were verified against one real iOS 26.3.1 bundle.
/// </summary>
public sealed class IosSysdiagnoseModule : ICollectorModule
{
    public const string ModuleId = "mobile.ios.sysdiagnose";
    internal const string ManifestFile = "sysdiagnose-evidence-manifest.csv";

    public string Id => ModuleId;
    public string DisplayName => "Sysdiagnose";
    public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };
    public TargetKind TargetKind => TargetKind.IosDevice;
    public ModuleLoad LoadFor(CollectionContext context) => ModuleLoad.None; // the copy finishes before the backup starts (IosPhoneModule.SysdiagnoseFirstAsync); the log decode is CPU and may overlap the backup

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        if (context.Device is not { Kind: TargetKind.IosDevice } device)
        {
            Disclose(context, "Sysdiagnose: this run's target is not an iPhone, so nothing was collected.");
            return Array.Empty<Fact>();
        }
        if (!PhoneDataCategories.Selected(context.PhoneCategories, PhoneDataCategories.Os))
        {
            Disclose(context, "Sysdiagnose: not selected by the operator (OS Artifacts), so nothing was read and no crash-report copy was started by this module.");
            return Array.Empty<Fact>();
        }
        Disclose(context, "Sysdiagnose: unverified on hardware as a standalone module (the parsers were checked against one real iPhone 15 Pro, iOS 26.3.1 bundle). " +
            "It checks a sysdiagnose the person at the phone creates (press both volume buttons and the side button together for about 1 second, the phone buzzes, then wait about 10 minutes); " +
            "ForenSight never triggers it. In a run that includes the iPhone module the sysdiagnose is copied off the phone before the backup starts (copied with -k, never moved or deleted on the phone). It reads the archive's shutdown log, process list, app install journal, activation log, power log and unified log. The unified log is decoded only on a Mac host " +
            "(it needs 'log show'); on Windows and Linux the archive is kept and hashed, not decoded. Writes go only to the case folder.");

        var phoneFolder = Path.Combine(context.OutputDirectory, "phone");
        Directory.CreateDirectory(phoneFolder);
        var evidence = new PhoneEvidenceManifest(context.OutputDirectory, ManifestFile);
        var idevice = IdeviceClient.Create(context.SidecarBaseDirectory, device.Identifier, context.Footprint, Id);

        string? iosVersion = null;
        if (idevice is not null && idevice.Tool("ideviceinfo") is not null)
            try
            {
                var (exit, stdout, _) = await idevice.RunAsync("ideviceinfo", "Device", Array.Empty<string>(), cancellationToken);
                if (exit == 0 && IdeviceText.ParseInfo(stdout).GetValueOrDefault("ProductVersion") is { Length: > 0 } v)
                    iosVersion = "iOS " + v;
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { /* the version only labels disclosures */ }

        var crashFolder = Path.Combine(phoneFolder, "crash-reports");
        if (context.ModuleIdsInRun.Contains(IosPhoneModule.ModuleId) && idevice is not null && idevice.Tool("idevicecrashreport") is not null)
        {
            // Beside the iPhone module: ONE crash-report copy for both (PhoneRun), started by whichever module gets there first.
            context.Progress.SetActivity("iPhone sysdiagnose: waiting for the crash-report copy");
            var pull = PhoneRun.CrashPull(context, () => IosPhoneModule.PullAllCrashReportsAsync(context, idevice, crashFolder, context.Progress.SetActivity, cancellationToken), out var started);
            var (exit, _, err) = await pull;
            if (exit != 0)
                Disclose(context, $"Sysdiagnose: idevicecrashreport exited {exit}: {MobileTools.Trim(err)}");
            Disclose(context, started
                ? "Sysdiagnose: this module started the run's one crash-report copy (phone/crash-reports); the iPhone module reuses it."
                : "Sysdiagnose: reused the crash-report copy the iPhone module pulled (phone/crash-reports); no second transfer from the phone.");
        }
        else if (Directory.Exists(crashFolder) && IosSysdiagnose.FindArchives(crashFolder).Count > 0)
            Disclose(context, "Sysdiagnose: reused the copy the iPhone module pulled (phone/crash-reports); no second transfer from the phone.");
        else
        {
            crashFolder = Path.Combine(phoneFolder, "sysdiagnose-pull");
            if (idevice is null)
            {
                Disclose(context, "Sysdiagnose: " + MobileTools.Missing("idevice_id", MobileTools.LibimobiledeviceFolder));
                return Array.Empty<Fact>();
            }
            if (idevice.Tool("idevicecrashreport") is null)
            {
                Disclose(context, "Sysdiagnose: " + MobileTools.Missing("idevicecrashreport", MobileTools.LibimobiledeviceFolder));
                return Array.Empty<Fact>();
            }
            Disclose(context, IdeviceClient.HostFootprint());
            Directory.CreateDirectory(crashFolder);
            context.Progress.SetActivity("iPhone: copying the sysdiagnose");
            // -k KEEPS it on the phone (the default MOVES it off, deleting evidence); -f limits the copy to sysdiagnose files.
            (int ExitCode, string StdOut, string StdErr) run;
            using (MobileTools.ReportGrowth(crashFolder, "iPhone sysdiagnose", context.Progress.SetActivity))
                run = await idevice.RunAsync("idevicecrashreport", "Sysdiagnose", PullArgs(crashFolder), cancellationToken, TimeSpan.FromMinutes(15));
            var (exit, _, err) = run;
            if (exit != 0)
                Disclose(context, $"Sysdiagnose: idevicecrashreport exited {exit}: {MobileTools.Trim(err)}");
            Disclose(context, "Sysdiagnose: the iPhone module is not in this run, so the sysdiagnose was pulled by this module (sysdiagnose files only) into phone/sysdiagnose-pull.");
        }

        var facts = await ParseAsync(context, crashFolder, phoneFolder, evidence, iosVersion, cancellationToken);
        evidence.Write(context, Id, phoneFolder);
        context.Progress.ReportItems(facts.Count);
        return facts;
    }

    /// <summary>The parse entry point (also used to re-parse a kept case): every sub-artifact under this module's id.</summary>
    internal static Task<List<Fact>> ParseAsync(CollectionContext context, string crashFolder, string phoneFolder, PhoneEvidenceManifest evidence, string? iosVersion, CancellationToken ct) =>
        IosSysdiagnose.RunAsync(ModuleId, crashFolder, phoneFolder, evidence, context.Footprint, context.HostOs, iosVersion, context.Workers, ct);

    /// <summary>Pinned by a test: <c>-k</c> must always be present.</summary>
    internal static string[] PullArgs(string folder) => new[] { "-k", "-f", "sysdiagnose", folder };

    private static void Disclose(CollectionContext context, string detail) => context.Footprint.Record(FootprintKind.Other, ModuleId, detail);
}
