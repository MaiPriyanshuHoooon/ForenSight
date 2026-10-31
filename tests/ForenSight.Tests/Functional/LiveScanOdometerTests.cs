using ForenSight.Gui.Models;
using ForenSight.Gui.ViewModels;
using ForenSight.Tests.ForensicIntegrity;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The fact counter is pulled at 2.5Hz, so the real count arrives in blocks and the screen used to
/// teleport (20,000 -> 24,800). The odometer walks the displayed number toward the real one.
///
/// The property that matters forensically is the CLAMP: the screen must never show a count the
/// scanner has not actually reached. Everything else here is presentation.
/// </summary>
[Collection("CliIntegrity")]
public sealed class LiveScanOdometerTests
{
    public LiveScanOdometerTests() => HeadlessAvaloniaBoot.Ensure();

    // The odometer is pure display state — it never runs a scan, so an empty session is enough.
    private static LiveScanViewModel Vm() => new(new ScanSession { CaseNumber = "2026-CF-0001" });

    [Fact]
    public void A_burst_eases_toward_the_real_count_without_ever_passing_it()
    {
        var vm = Vm();
        vm.ItemsProcessed = 20_000;

        long previous = 0;
        for (var frame = 0; frame < 60; frame++) // ~1s at 60fps
        {
            vm.TickOdometerForTest();
            Assert.True(vm.DisplayedItemsProcessed <= vm.ItemsProcessed,
                $"frame {frame} showed {vm.DisplayedItemsProcessed}, ahead of the real {vm.ItemsProcessed}");
            Assert.True(vm.DisplayedItemsProcessed >= previous, "the counter went backwards");
            previous = vm.DisplayedItemsProcessed;
        }

        Assert.Equal(20_000, vm.DisplayedItemsProcessed);
    }

    [Fact]
    public void A_burst_moves_immediately_rather_than_waiting()
    {
        var vm = Vm();
        vm.ItemsProcessed = 20_000;
        vm.TickOdometerForTest();
        Assert.True(vm.DisplayedItemsProcessed > 0, "the first frame of a burst did not move");
    }

    // A slow scan is the case the operator asked about: each collected fact should visibly tick,
    // not slide past in a block.
    [Fact]
    public void A_trickle_steps_one_fact_at_a_time()
    {
        var vm = Vm();
        vm.ItemsProcessed = 5;

        var seen = new List<long>();
        var last = vm.DisplayedItemsProcessed;
        for (var frame = 0; frame < 20; frame++)
        {
            vm.TickOdometerForTest();
            if (vm.DisplayedItemsProcessed != last) seen.Add(vm.DisplayedItemsProcessed);
            last = vm.DisplayedItemsProcessed;
        }

        Assert.Equal(new long[] { 1, 2, 3, 4, 5 }, seen);
    }

    [Fact]
    public void A_reset_is_not_animated()
    {
        var vm = Vm();
        vm.ItemsProcessed = 500;
        for (var i = 0; i < 100; i++) vm.TickOdometerForTest();
        Assert.Equal(500, vm.DisplayedItemsProcessed);

        vm.ItemsProcessed = 0; // a new run
        vm.TickOdometerForTest();
        Assert.Equal(0, vm.DisplayedItemsProcessed);
    }

    [Fact]
    public void An_idle_counter_does_not_drift()
    {
        var vm = Vm();
        vm.ItemsProcessed = 42;
        for (var i = 0; i < 200; i++) vm.TickOdometerForTest(); // reach it (trickle: 2 frames/fact)
        Assert.Equal(42, vm.DisplayedItemsProcessed);

        for (var i = 0; i < 200; i++) vm.TickOdometerForTest(); // and then stay put
        Assert.Equal(42, vm.DisplayedItemsProcessed);
    }

    // RAM capture produces no facts, so the ring shows gigabytes written — rolled, not jumped.
    [Fact]
    public void The_ram_ring_rolls_toward_the_gigabytes_written()
    {
        var vm = Vm();
        var ram = new Dictionary<string, string> { ["crossplatform.ramacquisition"] = "0.30 GiB written to the memory image" };
        vm.UpdateRamRing(ram);
        Assert.Equal("MEMORY WRITTEN", vm.RingLabel);

        vm.TickOdometerForTest();
        Assert.NotEqual("0.30 GiB", vm.RingValue); // mid-roll
        for (var i = 0; i < 200; i++) vm.TickOdometerForTest();
        Assert.Equal($"{0.30:0.00} GiB", vm.RingValue);

        ram["crossplatform.ramacquisition"] = "0.05 GiB hashed of 0.30 GiB (SHA-256 + MD5)";
        vm.UpdateRamRing(ram);
        vm.TickOdometerForTest();
        Assert.Equal(("MEMORY HASHED", $"{0.05:0.00} GiB"), (vm.RingLabel, vm.RingValue)); // a new phase snaps
    }

    // A phone backup produces no facts until parsed, so the ring shows its progress instead of "0 artifacts".
    [Fact]
    public void Ring_shows_phone_acquisition_progress_instead_of_zero_artifacts()
    {
        var vm = Vm();
        // Before the backup reports anything, the ring names the stage — never "0 artifacts".
        vm.UpdatePhoneRing(new Dictionary<string, string> { ["mobile.ios"] = "iPhone: reading device identity" });
        Assert.Equal(("0%", "STARTING BACKUP"), (vm.RingValue, vm.RingLabel));
        // The backup percentage rolls up from the stage's 0% rather than jumping.
        vm.UpdatePhoneRing(new Dictionary<string, string> { ["mobile.ios"] = "iPhone backup: 21% · 523.4 MB copied · 1,204 files" });
        Assert.Equal("IPHONE BACKUP", vm.RingLabel);
        vm.TickOdometerForTest();
        vm.TickOdometerForTest();
        Assert.NotEqual("21%", vm.RingValue);
        for (var i = 0; i < 200; i++) vm.TickOdometerForTest();
        Assert.Equal("21%", vm.RingValue);

        vm.UpdatePhoneRing(new Dictionary<string, string> { ["mobile.ios.sysdiagnose"] = "iPhone sysdiagnose: 120.4 MB copied · 12 files" });
        for (var i = 0; i < 200; i++) vm.TickOdometerForTest();
        Assert.Equal(("120.4 MB", "IPHONE SYSDIAGNOSE"), (vm.RingValue, vm.RingLabel));

        vm.UpdatePhoneRing(new Dictionary<string, string> { ["mobile.android"] = "Android: checking the phone" });
        vm.TickOdometerForTest();
        Assert.Equal(("0 KB", "STARTING COLLECTOR"), (vm.RingValue, vm.RingLabel));
    }
}
