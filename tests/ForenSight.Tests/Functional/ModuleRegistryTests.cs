using System.Reflection;
using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The registry is the single OS-filtering seam (Planning.md §2.4/§5) — nothing downstream
/// (CLI, GUI) is supposed to hardcode an OS check. These tests prove ForHost() actually
/// filters, and that a collector asked to run on the wrong OS returns empty rather than
/// throwing (§4 runtime OS gating), using the real per-OS sub-collectors via reflection
/// since they are `internal` to ForenSight.Modules and not exposed as separate registry
/// entries (see the "internal stub collectors aren't directly testable" note reported
/// alongside this test suite).
/// </summary>
// On Windows these build the real volume's full $MFT index; run in parallel on a multi-million-file
// CI disk they starve each other past the hang detector. One at a time, still on the real volume.
[Collection("RealWindowsVolume")]
public sealed class ModuleRegistryTests
{
    [Fact]
    public void ForHost_exposes_only_modules_that_support_the_requested_OS()
    {
        var registry = new ModuleRegistry()
            .Register(new OsMetricsModule())      // supports Windows, MacOS, Linux
            .Register(new FakeWindowsOnlyModule()); // supports Windows only

        var forMac = registry.ForHost(HostOs.MacOS);
        var forWindows = registry.ForHost(HostOs.Windows);

        Assert.Contains(forMac, m => m.Id == "crossplatform.osmetrics");
        Assert.DoesNotContain(forMac, m => m.Id == "test.windows-only");

        Assert.Contains(forWindows, m => m.Id == "crossplatform.osmetrics");
        Assert.Contains(forWindows, m => m.Id == "test.windows-only");
    }

    [Fact]
    public void ForHost_with_no_argument_defaults_to_the_detected_host_OS()
    {
        var registry = new ModuleRegistry().Register(new FakeWindowsOnlyModule());

        var defaulted = registry.ForHost();
        var explicitCurrent = registry.ForHost(HostOsDetector.Current);

        Assert.Equal(explicitCurrent.Select(m => m.Id), defaulted.Select(m => m.Id));
    }

    [Fact]
    public void Duplicate_module_id_is_rejected()
    {
        var registry = new ModuleRegistry().Register(new OsMetricsModule());
        Assert.Throws<ArgumentException>(() => registry.Register(new OsMetricsModule()));
    }

    // ---- Q6 licence tier gate (docs/gateways/licensing.md §7): the registry is the single ----
    // authority ForHost(os, entitlement) is asked to consult — never a second ad-hoc gate.

    [Fact]
    public void ForHost_with_an_entitlement_withholds_modules_the_licence_does_not_allow()
    {
        var registry = new ModuleRegistry()
            .Register(new OsMetricsModule())        // "crossplatform.osmetrics"
            .Register(new FakeWindowsOnlyModule());  // "test.windows-only"

        var downgraded = new FakeEntitlement(new HashSet<string> { "crossplatform.osmetrics" });
        var withheld = registry.ForHost(HostOs.Windows, downgraded);

        Assert.Contains(withheld, m => m.Id == "crossplatform.osmetrics");
        Assert.DoesNotContain(withheld, m => m.Id == "test.windows-only");
    }

    [Fact]
    public void ForHost_with_a_full_entitlement_returns_every_OS_applicable_module()
    {
        var registry = new ModuleRegistry()
            .Register(new OsMetricsModule())
            .Register(new FakeWindowsOnlyModule());

        var full = new FakeEntitlement(new HashSet<string> { "crossplatform.osmetrics", "test.windows-only" });
        var allowed = registry.ForHost(HostOs.Windows, full);

        Assert.Contains(allowed, m => m.Id == "crossplatform.osmetrics");
        Assert.Contains(allowed, m => m.Id == "test.windows-only");
    }

    [Fact]
    public void ForHost_with_the_explicit_unenforced_sentinel_applies_no_licence_filtering()
    {
        // The in-process test harness opts OUT of filtering explicitly with the greppable sentinel
        // (its Allows() returns true) — every SHIPPED entry point always passes a real entitlement.
        var registry = new ModuleRegistry().Register(new OsMetricsModule()).Register(new FakeWindowsOnlyModule());
        var unfiltered = registry.ForHost(HostOs.Windows, UnenforcedLicenseGate.Instance);
        Assert.Equal(registry.ForHost(HostOs.Windows).Select(m => m.Id), unfiltered.Select(m => m.Id));
    }

    [Fact]
    public void ForHost_with_a_null_entitlement_fails_closed_never_silently_unfiltered()
    {
        // M2 fail-closed (docs/gateways/licensing.md §7): a forgotten entitlement must NOT mean "no
        // enforcement" — it throws, so no caller is one missing argument away from exposing everything.
        var registry = new ModuleRegistry().Register(new OsMetricsModule());
        Assert.Throws<ArgumentNullException>(() => registry.ForHost(HostOs.Windows, entitlement: null!));
    }

    private sealed record FakeEntitlement(HashSet<string> Allowed) : IModuleEntitlement
    {
        public bool Allows(string moduleId) => Allowed.Contains(moduleId);
        public bool LeVerified => false;
    }

    [Fact]
    public void OsMetricsModule_display_name_matches_v2_3_sidebar_label()
    {
        // v2.3 redesign renamed the sidebar/GUI label from "OS Metrics" to "OS Artifacts"
        // (UI.md v2.3); the registry/CLI/GUI all render whatever this property says, so a
        // silent revert here would desync the shipped label from the design doc.
        Assert.Equal("OS Artifacts", new OsMetricsModule().DisplayName);
    }

    // ---- wrong-platform collectors return empty, never throw -----------------------------
    // WindowsOsMetricsCollector / LinuxOsMetricsCollector are `internal static` and are never
    // registered as their own registry entries (OsMetricsModule routes to exactly one of them
    // based on the real detected host OS). To exercise the stub collectors' own OS gate on
    // this macOS dev host — proving "return empty, never throw" for real, not just by
    // inspection — we invoke them directly via reflection (BindingFlags bypass accessibility,
    // no InternalsVisibleTo needed, no product code touched).
    [Theory]
    [InlineData("ForenSight.Modules.Windows.WindowsOsMetricsCollector")]
    [InlineData("ForenSight.Modules.Linux.LinuxOsMetricsCollector")]
    public async Task Stub_collector_for_a_non_host_OS_returns_empty_without_throwing(string typeName)
    {
        // Sanity check the premise: these tests only prove something on a non-Windows,
        // non-Linux host. Skip cleanly elsewhere rather than asserting the wrong thing.
        if (HostOsDetector.Current is HostOs.Windows or HostOs.Linux)
            return;

        var facts = await InvokeStubCollectorAsync(typeName);

        Assert.Empty(facts);
    }

    private static async Task<IReadOnlyList<Fact>> InvokeStubCollectorAsync(string typeName)
    {
        var assembly = typeof(OsMetricsModule).Assembly;
        var type = assembly.GetType(typeName, throwOnError: true)!;
        var method = type.GetMethod("CollectAsync", BindingFlags.Public | BindingFlags.Static)!;

        using var tempDir = new TempDirectory();
        var context = new CollectionContext
        {
            TargetPath = tempDir.Path,
            OutputDirectory = tempDir.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
        };

        dynamic task = method.Invoke(null, new object?[] { "test.module", context, CancellationToken.None })!;
        return await task;
    }
}
