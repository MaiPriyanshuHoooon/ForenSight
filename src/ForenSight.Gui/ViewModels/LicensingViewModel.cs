using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using ForenSight.Core;
using ForenSight.Gui.Models;
using ForenSight.Modules.Licensing;

namespace ForenSight.Gui.ViewModels;

/// <summary>
/// Licensing tab, wired to the real launch-time gate via <see cref="LicenseService"/> — the SAME code
/// path the CLI's `license status` and the scan launch gate use, so there is no divergent GUI logic.
/// It reads this host's live tool-media fingerprint and, using whichever licence path <see cref="ScanSession"/>
/// currently holds (the default sidecar location, or a path picked here or from the Live Scan retry banner),
/// shows the verified status / tier / expiry / bound fingerprint. Read-only display; it never mutates
/// licence state and never runs a scan.
/// </summary>
public sealed partial class LicensingViewModel : ViewModelBase
{
    private readonly ScanSession _session;

    [ObservableProperty] private bool _isActive;
    [ObservableProperty] private string _statusLabel = "Checking licence…";
    [ObservableProperty] private string _tier = "—";
    [ObservableProperty] private string _expiryLabel = "—";
    [ObservableProperty] private string _deviceFingerprint = "reading device serial…";
    [ObservableProperty] private string _boundFingerprint = "—";
    [ObservableProperty] private bool _leVerified;
    [ObservableProperty] private string _licensePath;
    [ObservableProperty] private string _gateNotice =
        "Your licence is tied to the USB drive this tool runs from. Keep the file named 'license.forensight' " +
        "next to the program, or browse to it from anywhere on this computer. It is checked entirely locally — " +
        "no internet connection is needed at any point.";

    public LicensingViewModel(ScanSession session)
    {
        _session = session;
        _licensePath = _session.EffectiveLicensePath;
        _session.LicensePathChanged += OnSessionLicensePathChanged;
        _ = LoadAsync();
    }

    public void SetLicensePath(string path) => _session.SetLicensePath(path);

    private void OnSessionLicensePathChanged()
    {
        LicensePath = _session.EffectiveLicensePath;
        _ = LoadAsync();
    }

    private async Task LoadAsync()
    {
        var licensePath = _session.EffectiveLicensePath;
        var footprint = new FootprintLog();
        string statusLabel, tier = "—", expiry = "—", deviceFp, boundFp = "—";
        bool isActive = false, le = false;

        try
        {
            var (fp, source, _) = await LicenseService.ReadFingerprintAsync(footprint, CancellationToken.None);
            deviceFp = fp ?? $"UNREADABLE (via {source})";

            if (!System.IO.File.Exists(licensePath))
            {
                // Name the directory and the accepted names. "No licence file found" on its own sent
                // an operator hunting for a fault in a licence that was valid and present, just not
                // under the one name this screen used to look for.
                statusLabel = "Unlicensed — no licence file found in " + AppContext.BaseDirectory +
                              " (expected 'license.forensight', or a single '*.lic' beside the program). " +
                              "Use Browse… to pick one from anywhere on this computer.";
            }
            else
            {
                var gate = await LicenseService.CreateGateAsync(licensePath, footprint, CancellationToken.None);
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
