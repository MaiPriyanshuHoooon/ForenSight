using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using ForenSight.Core;
using ForenSight.Modules.Licensing;

namespace ForenSight.Gui.ViewModels;

/// <summary>
/// UI.md §9.5 licensing tab (Planning.md §15 / docs/gateways/licensing.md §7). Now WIRED to the real
/// launch-time gate via <see cref="LicenseService"/> — the SAME code path the CLI's `license status`
/// and the scan launch gate use (Planning.md §19, no divergent GUI logic). It reads this host's live
/// tool-media fingerprint and, if a licence file is present at the default sidecar location, shows the
/// verified status / tier / expiry / bound fingerprint. Read-only display; it never mutates licence
/// state and never runs a scan.
/// </summary>
public sealed partial class LicensingViewModel : ViewModelBase
{
    // Default licence sidecar location on the tool media (the USB). Resolved from the running binary's
    // own directory — never a hardcoded absolute path (§3).
    private static readonly string DefaultLicensePath = System.IO.Path.Combine(AppContext.BaseDirectory, "license.forensight");

    [ObservableProperty] private bool _isActive;
    [ObservableProperty] private string _statusLabel = "Checking licence…";
    [ObservableProperty] private string _tier = "—";
    [ObservableProperty] private string _expiryLabel = "—";
    [ObservableProperty] private string _deviceFingerprint = "reading device serial…";
    [ObservableProperty] private string _boundFingerprint = "—";
    [ObservableProperty] private bool _leVerified;
    [ObservableProperty] private string _gateNotice =
        "USB-bound offline licence (Planning.md §15). Place a signed licence at 'license.forensight' beside the " +
        "tool binary. Verification is fully offline against the embedded public key.";

    public LicensingViewModel()
    {
        // Serial read spawns system tools (async) — never block the UI thread. Load off-thread, then
        // marshal the results back onto the UI thread for the bindings.
        _ = LoadAsync();
    }

    private async Task LoadAsync()
    {
        var footprint = new FootprintLog();
        string statusLabel, tier = "—", expiry = "—", deviceFp, boundFp = "—";
        bool isActive = false, le = false;

        try
        {
            var (fp, source, _) = await LicenseService.ReadFingerprintAsync(footprint, CancellationToken.None);
            deviceFp = fp ?? $"UNREADABLE (via {source})";

            if (!System.IO.File.Exists(DefaultLicensePath))
            {
                statusLabel = "Unlicensed — no licence file found";
            }
            else
            {
                var gate = await LicenseService.CreateGateAsync(DefaultLicensePath, footprint, CancellationToken.None);
                var d = gate.Decision;
                isActive = d.IsValid;
                statusLabel = d.IsValid
                    ? "Licensed" + (d.ClockRollbackSuspected ? " (clock rollback suspected)" : "")
                    : $"Refused — {d.Status}: {d.FailureReason}";
                tier = d.Tier ?? "—";
                expiry = d.ExpiryUtc?.ToString("u") ?? "—";
                boundFp = d.BoundFingerprint ?? "—";
                le = d.LeVerified;
            }
        }
        catch (Exception ex)
        {
            statusLabel = $"Licence check error: {ex.GetType().Name}";
            deviceFp = "unavailable";
        }

        Dispatcher.UIThread.Post(() =>
        {
            IsActive = isActive;
            StatusLabel = statusLabel;
            Tier = tier;
            ExpiryLabel = expiry;
            DeviceFingerprint = deviceFp;
            BoundFingerprint = boundFp;
            LeVerified = le;
        });
    }
}
