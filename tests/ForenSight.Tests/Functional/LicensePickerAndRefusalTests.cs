using Avalonia;
using Avalonia.Headless;
using Avalonia.Threading;
using ForenSight.Core;
using ForenSight.Gui.Models;
using ForenSight.Gui.ViewModels;
using ForenSight.Tests.ForensicIntegrity;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Runs after the parallel tests: beside them the UI thread is starved and its waits time out on slow machines.</summary>
[CollectionDefinition("HeadlessAvalonia", DisableParallelization = true)]
public sealed class HeadlessAvaloniaCollection;

internal static class HeadlessAvaloniaBoot
{
    private static readonly object Gate = new();
    private static bool _started;

    /// <summary>Set if the headless dispatcher loop ever exits — after that every UI-thread wait in
    /// this file is doomed, and saying so beats timing out with no explanation.</summary>
    internal static volatile bool LoopExited;

    internal static Exception? LoopFailure;

    /// <summary>Never set in-suite — the pump thread is IsBackground and dies with the host. It
    /// exists so the pump loop has a termination condition rather than being a bare while(true).</summary>
    internal static volatile bool Stop;

    internal static void Ensure()
    {
        lock (Gate)
        {
            if (_started)
                return;
            _started = true;

            var ready = new ManualResetEventSlim();
            Exception? failure = null;

            var thread = new Thread(() =>
            {
                try
                {
                    // ForenSight.Gui.App, not a bare Application: only App loads Theme.axaml, and a
                    // test that RENDERS a real view needs the app's styles and its embedded fonts.
                    // App.OnFrameworkInitializationCompleted is inert here — SetupWithoutStarting
                    // installs no desktop lifetime, so it never opens the splash or MainWindow.
                    //
                    // Skia with headless drawing OFF, for the same reason: the pure-headless drawing
                    // backend has no font manager, so laying out any TextBlock throws "Could not
                    // create glyphTypeface".
                    //
                    // ONE Avalonia setup per process — a second call throws, so every UI test in the
                    // suite goes through this one boot even when it passes in isolation without it.
                    AppBuilder.Configure<ForenSight.Gui.App>()
                        .UseSkia()
                        .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
                        .SetupWithoutStarting();
                }
                catch (Exception ex)
                {
                    failure = ex;
                    ready.Set();
                    return;
                }
                ready.Set();
                // Do NOT call Dispatcher.UIThread.MainLoop() here. It is unsupported on the headless
                // platform and throws PlatformNotSupportedException — on BOTH Windows and macOS, not
                // Windows-only as first recorded. The loop then died immediately, so every UI-thread
                // wait in this file failed as collateral: 6 tests red in roughly half of full-suite
                // runs while all 8 passed in isolation, on both hosts. Pumping the queue directly is
                // the supported headless equivalent, and it runs on the dispatcher's OWN thread,
                // which is the only thread allowed to drain it.
                try
                {
                    while (!Stop)
                    {
                        Dispatcher.UIThread.RunJobs();
                        Thread.Sleep(5);
                    }
                }
                catch (Exception ex) { LoopFailure = ex; }
                LoopExited = true;
            })
            { IsBackground = true };
            thread.Start();

            if (!ready.Wait(TimeSpan.FromSeconds(15)))
                throw new TimeoutException("Headless Avalonia setup did not complete within 15s.");
            if (failure is not null)
                throw new InvalidOperationException("Headless Avalonia setup failed.", failure);
        }
    }
}

// Needs a licence bound to THIS host's storage-controller serial (§15). A VM publishes none,
// so these are excluded on CI and run on real hardware before a tag. See release.yml "Test".
[Trait("RequiresBoundMedia", "true")]
[Collection("HeadlessAvalonia")] // one shared headless UI thread: parallel GUI classes starve each other's dispatcher work on slow runners
public sealed class LicensePickerAndRefusalTests
{
    private sealed class FastCollectorModule : ICollectorModule
    {
        public string Id => "crossplatform.osmetrics";
        public string DisplayName => "OS Artifacts";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<Fact>>(new List<Fact>
            {
                new(Id, "Marker", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?> { ["marker"] = "1" }),
            });
    }

    public LicensePickerAndRefusalTests() => HeadlessAvaloniaBoot.Ensure();

    // 60s, not 8s. What is being waited on is a scan start whose licence gate SPAWNS A CHILD
    // PROCESS to read the device fingerprint. In isolation that returns in milliseconds; inside the
    // full suite, competing with fixtures that each spawn their own `dotnet triage scan`, it
    // routinely blew past 8s — a varying 1-to-6 of these eight failed every full-suite run while all
    // eight passed alone, which is the worst possible signal to leave in a suite whose whole job is
    // to be believed. The deadline is a hang guard, not a performance assertion; a met condition
    // still returns immediately.
    private static void PumpUntil(Func<bool> condition, int timeoutMs = 60_000)
    {
        var deadline = Environment.TickCount64 + timeoutMs;
        while (!condition())
        {
            if (HeadlessAvaloniaBoot.LoopExited)
                throw new InvalidOperationException(
                    "the headless Avalonia dispatcher loop has exited, so no UI-thread work can complete " +
                    "in this process any more — this test and every later UI test are collateral, not the " +
                    "cause. Underlying failure: " + (HeadlessAvaloniaBoot.LoopFailure?.ToString() ?? "loop returned cleanly"));
            if (Environment.TickCount64 > deadline)
                throw new TimeoutException($"condition was not met within {timeoutMs}ms");
            Thread.Sleep(10);
        }
    }

    private static ScanSession NewSession(string targetDir, string outputDir) => new()
    {
        SelectedModules = new ICollectorModule[] { new FastCollectorModule() },
        TargetPath = targetDir,
        OutputDirectory = outputDir,
    };

    [Fact]
    public void SetLicensePath_is_read_identically_by_the_licensing_tab_and_the_scan_gate()
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        Directory.CreateDirectory(target);
        var session = NewSession(target, Path.Combine(scratch.Path, "output"));
        var licensing = new LicensingViewModel(session);
        var liveScan = new LiveScanViewModel(session);
        var chosen = Path.Combine(scratch.Path, "chosen.forensight");

        licensing.SetLicensePath(chosen);

        Assert.Equal(chosen, licensing.LicensePath);
        Assert.Equal(chosen, session.EffectiveLicensePath);

        liveScan.Start();
        PumpUntil(() => liveScan.LicenceRefused);

        Assert.Contains($"checked '{chosen}'", liveScan.LicenceRefusalDetail);
        Assert.Equal(session.EffectiveLicensePath, chosen);
        Assert.Equal(licensing.LicensePath, chosen);
    }

    [Fact]
    public void No_path_chosen_falls_back_to_the_default_path_exactly()
    {
        var session = new ScanSession();

        Assert.Null(session.LicensePath);
        Assert.Equal(ScanSession.DefaultLicensePath, session.EffectiveLicensePath);
        Assert.Equal(Path.Combine(AppContext.BaseDirectory, "license.forensight"), ScanSession.DefaultLicensePath);

        var licensing = new LicensingViewModel(session);
        Assert.Equal(ScanSession.DefaultLicensePath, licensing.LicensePath);
    }

    [Fact]
    public void No_licence_refuses_with_the_missing_headline_and_leaves_the_general_error_unset()
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        Directory.CreateDirectory(target);
        var session = NewSession(target, Path.Combine(scratch.Path, "output"));
        session.SetLicensePath(Path.Combine(scratch.Path, "does-not-exist.forensight"));
        var liveScan = new LiveScanViewModel(session);

        liveScan.Start();
        PumpUntil(() => liveScan.LicenceRefused);

        Assert.True(liveScan.LicenceRefused);
        Assert.Equal("No License Found", liveScan.LicenceRefusalHeadline);
        Assert.False(liveScan.IsRunning);
        Assert.Null(liveScan.ErrorMessage);
        Assert.Equal("No License Found", liveScan.StatusHeadline);
    }

    [Fact]
    public async Task Retry_with_a_valid_licence_clears_the_refusal_and_the_scan_completes()
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        Directory.CreateDirectory(target);
        var session = NewSession(target, Path.Combine(scratch.Path, "output"));
        session.SetLicensePath(Path.Combine(scratch.Path, "does-not-exist.forensight"));
        var liveScan = new LiveScanViewModel(session);

        liveScan.Start();
        PumpUntil(() => liveScan.LicenceRefused);
        Assert.True(liveScan.LicenceRefused);

        var validLicenseDir = Path.Combine(scratch.Path, "license");
        Directory.CreateDirectory(validLicenseDir);
        var validPath = await DevLicense.IssueAsync(Path.Combine(validLicenseDir, "valid.forensight"));

        liveScan.RetryWithLicensePath(validPath);
        PumpUntil(() => liveScan.IsComplete || liveScan.ErrorMessage is not null || liveScan.LicenceRefused);

        Assert.False(liveScan.LicenceRefused);
        Assert.Null(liveScan.ErrorMessage);
        Assert.True(liveScan.IsComplete);
        Assert.NotNull(session.Result);
        Assert.True(File.Exists(session.Result!.ReportPath));
    }

    [Fact]
    public void Retry_with_a_second_invalid_licence_updates_the_detail_to_the_new_reason()
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        Directory.CreateDirectory(target);
        var session = NewSession(target, Path.Combine(scratch.Path, "output"));
        session.SetLicensePath(Path.Combine(scratch.Path, "does-not-exist.forensight"));
        var liveScan = new LiveScanViewModel(session);

        liveScan.Start();
        PumpUntil(() => liveScan.LicenceRefused);
        var firstDetail = liveScan.LicenceRefusalDetail;
        var firstHeadline = liveScan.LicenceRefusalHeadline;
        Assert.Contains("Missing", firstDetail);
        Assert.Equal("No License Found", firstHeadline);

        var malformedPath = Path.Combine(scratch.Path, "malformed.forensight");
        File.WriteAllText(malformedPath, "not a licence file");

        liveScan.RetryWithLicensePath(malformedPath);
        PumpUntil(() => liveScan.LicenceRefused && liveScan.LicenceRefusalDetail != firstDetail);

        Assert.NotEqual(firstDetail, liveScan.LicenceRefusalDetail);
        Assert.Contains("Malformed", liveScan.LicenceRefusalDetail);
        Assert.DoesNotContain("Missing", liveScan.LicenceRefusalDetail);
        Assert.Equal("License Refused", liveScan.LicenceRefusalHeadline);
        Assert.NotEqual(firstHeadline, liveScan.LicenceRefusalHeadline);
    }

    [Fact]
    public async Task A_non_licence_failure_sets_the_general_error_and_never_the_refusal_banner()
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        Directory.CreateDirectory(target);
        var conflictingOutputPath = Path.Combine(scratch.Path, "output-is-a-file");
        File.WriteAllText(conflictingOutputPath, "x");
        var session = NewSession(target, conflictingOutputPath);

        var licenseDir = Path.Combine(scratch.Path, "license");
        Directory.CreateDirectory(licenseDir);
        session.SetLicensePath(await DevLicense.IssueAsync(Path.Combine(licenseDir, "valid.forensight")));

        var liveScan = new LiveScanViewModel(session);
        liveScan.Start();
        PumpUntil(() => liveScan.ErrorMessage is not null || liveScan.LicenceRefused || liveScan.IsComplete);

        Assert.NotNull(liveScan.ErrorMessage);
        Assert.False(liveScan.LicenceRefused);
        Assert.False(liveScan.IsComplete);
        Assert.Equal("Scan Failed", liveScan.StatusHeadline);
    }

    [Fact]
    public void SetLicensePath_and_RetryWithLicensePath_never_read_or_write_under_the_scan_target()
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        Directory.CreateDirectory(target);
        var markerPath = Path.Combine(target, "evidence.txt");
        File.WriteAllText(markerPath, "synthetic evidence, not real case data");
        var before = new FileInfo(markerPath);
        var beforeSnapshot = (before.Length, File.GetLastWriteTimeUtc(markerPath),
            File.GetLastAccessTimeUtc(markerPath), File.GetCreationTimeUtc(markerPath));

        var aPath = Path.Combine(scratch.Path, "a.forensight");
        var bPath = Path.Combine(scratch.Path, "b.forensight");
        var session = NewSession(target, Path.Combine(scratch.Path, "output"));
        var licensing = new LicensingViewModel(session);
        licensing.SetLicensePath(aPath);
        var liveScan = new LiveScanViewModel(session);
        liveScan.RetryWithLicensePath(bPath);
        PumpUntil(() => liveScan.LicenceRefused);

        Assert.Equal(bPath, session.EffectiveLicensePath);
        Assert.Equal(bPath, licensing.LicensePath);

        var after = new FileInfo(markerPath);
        var afterSnapshot = (after.Length, File.GetLastWriteTimeUtc(markerPath),
            File.GetLastAccessTimeUtc(markerPath), File.GetCreationTimeUtc(markerPath));
        Assert.Equal(beforeSnapshot, afterSnapshot);
    }

    [Fact]
    public void SetLicensePath_completes_synchronously_without_needing_a_dispatcher_pump()
    {
        var session = new ScanSession();
        var licensing = new LicensingViewModel(session);
        var chosen = Path.Combine(Path.GetTempPath(), "sync-check.forensight");

        licensing.SetLicensePath(chosen);

        Assert.Equal(chosen, licensing.LicensePath);
    }

    // Ship plan §2.2 L1/L5 — the request card must never re-read the device serial: it has to show
    // exactly what the status card already read, or the card could show one medium while the request
    // that gets emailed binds to another. Both fields come from the SAME LoadAsync call.
    [Fact]
    public void Request_card_fields_come_from_the_same_device_read_as_the_status_card()
    {
        var session = new ScanSession();
        var licensing = new LicensingViewModel(session);

        PumpUntil(() => licensing.DeviceFingerprint != "Reading device serial…");

        Assert.NotEqual("Reading device…", licensing.RequestMedium);
        Assert.NotEqual("—", licensing.RequestFingerprint);
        Assert.Equal(licensing.RequestRefusalReason is null, licensing.CanGenerateRequest);
        if (licensing.CanGenerateRequest)
            Assert.Equal(licensing.DeviceFingerprint, licensing.RequestFingerprint);
        else
            Assert.Contains("Request not generated", licensing.RequestRefusalReason);
    }

    // The REAL guard against a placeholder-bound request is this one: CanGenerateRequest (Button.IsEnabled
    // in the view) defaults to bool's own false and only flips true once LoadAsync's device-serial read
    // has actually landed with a real fingerprint. GenerateRequestAsync's own `_lastMedium?.Fingerprint is
    // null` early return is belt-and-braces on top of that — LicenseService.BuildRequestJson already
    // throws on a null/blank fingerprint — so it is this default-false state, not the button click path,
    // that is load-bearing and worth pinning: nothing can be generated before a real read has happened.
    [Fact]
    public void CanGenerateRequest_defaults_false_until_a_real_fingerprint_is_read()
    {
        var session = new ScanSession();
        var licensing = new LicensingViewModel(session);

        // Asserted BEFORE any dispatcher pump — LoadAsync's async device-serial read cannot have
        // landed yet, so this is the button's state the instant the tab opens.
        Assert.False(licensing.CanGenerateRequest);

        PumpUntil(() => licensing.DeviceFingerprint != "Reading device serial…");
        Assert.Equal(licensing.RequestRefusalReason is null, licensing.CanGenerateRequest);
    }
}
