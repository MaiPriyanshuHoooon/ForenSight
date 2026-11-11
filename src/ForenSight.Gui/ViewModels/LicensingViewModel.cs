using System.Diagnostics;
using System.Runtime.InteropServices;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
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
///
/// Also drives ship plan §2.2 L1/L5: writing a licence request for THIS medium (mirrors `license
/// request`'s CLI wording verbatim — the wrong-medium warning is the single largest support-ticket
/// risk in the product, per that plan) and importing a vendor-issued licence beside the binary.
/// </summary>
public sealed partial class LicensingViewModel : ViewModelBase
{
    private readonly ScanSession _session;
    // Captured once per LoadAsync so the request card never re-reads the device serial a second time.
    private LicenseService.MediumIdentity? _lastMedium;

    [ObservableProperty] private bool _isActive;
    [ObservableProperty] private string _statusLabel = "Checking licence…";
    [ObservableProperty] [NotifyPropertyChangedFor(nameof(TierShort))] private string _tier = "—";
    /// <summary>"LAB (Live Triage and Lab modes both available)" shown as "LAB" on compact cards.</summary>
    public string TierShort => Tier.Split(" (")[0];
    [ObservableProperty] private string _daysRemaining = "—";
    // Mockup-layout fields, all straight off the verified decision.
    [ObservableProperty] private string _licensee = "";
    [ObservableProperty] private string _issuedShort = "—";
    [ObservableProperty] private string _expiryShort = "—";
    [ObservableProperty] private double _lifeUsed;
    [ObservableProperty] private bool _clockOk = true;
    [ObservableProperty] private string _failureReason = "";
    public bool HasLicensee => Licensee.Length > 0;
    public bool HasFailure => FailureReason.Length > 0;
    partial void OnLicenseeChanged(string value) => OnPropertyChanged(nameof(HasLicensee));
    partial void OnFailureReasonChanged(string value) => OnPropertyChanged(nameof(HasFailure));

    [ObservableProperty] private string _expiryLabel = "—";
    [ObservableProperty] private string _deviceFingerprint = "reading device serial…";
    [ObservableProperty] private string _boundFingerprint = "—";
    [ObservableProperty] private string _licensePath;
    [ObservableProperty] private string _gateNotice =
        "Your licence is tied to the drive this tool runs from. Use Import licence… to pick the file from this " +
        "computer or a USB drive; ForenSight keeps its own copy as 'license.forensight'. It is checked entirely locally — " +
        "no internet connection is needed at any point.";

    // ---- Generate a request (ship plan §2.2 L1) ----------------------------------------------
    public string RequestBinaryLocation => ToolBundle.Root;
    [ObservableProperty] private string _requestMedium = "reading device…";
    [ObservableProperty] private string _requestMediumSource = "";
    [ObservableProperty] private string? _requestMediumNote;
    [ObservableProperty] private string _requestFingerprint = "—";
    [ObservableProperty] private bool _canGenerateRequest;
    // Set when the serial is unreadable — the button stays disabled and this explains why, never a placeholder.
    [ObservableProperty] private string? _requestRefusalReason;
    [ObservableProperty] private string? _requestStatusMessage;

    // ---- Import a licence (ship plan §2.2 L5) -------------------------------------------------
    [ObservableProperty] private string? _importStatusMessage;
    private string? _importedFrom; // the file the operator picked; the canonical copy is only where it is kept

    public LicensingViewModel(ScanSession session)
    {
        _session = session;
        _licensePath = _session.EffectiveLicensePath;
        _session.LicensePathChanged += OnSessionLicensePathChanged;
        _ = Task.Run(LoadAsync);
    }

    public void SetLicensePath(string path) => _session.SetLicensePath(path);

    // Copies a picked licence (from this computer or any drive) into the licence home (docs/manual/
    // 09-licensing.md §9.6), then points the session at it so status re-reads automatically.
    public async Task ImportLicenseAsync(string sourcePath)
    {
        var dest = ScanSession.CanonicalLicensePath;
        try
        {
            var createdHome = false;
            if (!string.Equals(Path.GetFullPath(sourcePath), Path.GetFullPath(dest), StringComparison.Ordinal))
                createdHome = await Task.Run(() =>
                {
                    var existed = Directory.Exists(ScanSession.LicenseHome);
                    Directory.CreateDirectory(ScanSession.LicenseHome);
                    File.Copy(sourcePath, dest, overwrite: true);
                    return !existed;
                });
            _importedFrom = Path.GetFullPath(sourcePath);
            // No bundle found means LicenseHome is ~/ForenSight on the machine running the GUI: say so when we just made it.
            ImportStatusMessage = createdHome
                ? $"Created {ScanSession.LicenseHome} on THIS computer to hold the licence. Don't do this on a machine " +
                  "under examination; run ForenSight from its drive instead."
                : null;
            SetLicensePath(dest);
        }
        catch (Exception ex)
        {
            // Copy failed (read-only media, permissions) — still show status from where it sits.
            ImportStatusMessage = $"Could not copy licence into {ScanSession.LicenseHome} ({ex.Message}); showing status from {sourcePath} instead.";
            _importedFrom = null;
            SetLicensePath(sourcePath);
        }
    }

    [RelayCommand]
    private async Task GenerateRequestAsync()
    {
        // Belt-and-braces: the button is disabled whenever this is true, so a request is never written
        // for an unreadable serial — no fallback to another disk's serial or a placeholder (§2.1a).
        if (_lastMedium?.Fingerprint is null)
            return;

        try
        {
            var json = LicenseService.BuildRequestJson(
                _lastMedium, $"{RuntimeInformation.OSDescription} {RuntimeInformation.OSArchitecture}", BuildInfo.ToolVersion);
            // Beside where the issued licence must end up, so the operator never has to hunt for it.
            var outPath = Path.Combine(
                ToolBundle.Found ? ToolBundle.Root : OperatorPaths.Desktop, "forensight-request.json");
            await File.WriteAllTextAsync(outPath, json);
            RequestStatusMessage = $"Request written to {outPath} — email it to your vendor.";
            OpenInFileManager(Path.GetDirectoryName(outPath) ?? outPath);
        }
        catch (Exception ex)
        {
            RequestStatusMessage = $"Could not write request: {ex.Message}";
        }
    }

    // Same SUDO_USER dance as ResultHandoffViewModel.OpenAsOperator — an elevated shell-execute open
    // resolves ROOT's file-manager association, not the invoking operator's.
    private static void OpenInFileManager(string path)
    {
        var sudoUser = Environment.GetEnvironmentVariable("SUDO_USER");
        var opener = OperatingSystem.IsMacOS() ? "/usr/bin/open"
            : OperatingSystem.IsLinux() ? "/usr/bin/xdg-open"
            : null;

        if (!Environment.IsPrivilegedProcess || string.IsNullOrWhiteSpace(sudoUser)
            || sudoUser == "root" || opener is null || !File.Exists(opener))
        {
            Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
            return;
        }

        var start = new ProcessStartInfo("/usr/bin/sudo") { UseShellExecute = false };
        foreach (var argument in new[] { "-u", sudoUser, opener, path })
            start.ArgumentList.Add(argument);
        Process.Start(start);
    }

    // Raised on the UI thread by Import/retry: the serial read (a PowerShell spawn on Windows) and the gate
    // run on the pool, never on the UI thread, so a slow or stuck child can never freeze the window.
    // Operator's local time WITH its offset: a bare "…Z" read as local put a 24 Sep issue on 25 Sep in IST.
    internal static string LocalWithOffset(DateTimeOffset t, TimeZoneInfo zone)
    {
        var local = TimeZoneInfo.ConvertTime(t, zone);
        return $"{local:yyyy-MM-dd HH:mm} (UTC{local:zzz})";
    }

    private void OnSessionLicensePathChanged()
    {
        LicensePath = DisplayPath(_session.EffectiveLicensePath, _importedFrom, ScanSession.CanonicalLicensePath);
        _ = Task.Run(LoadAsync);
    }

    // Show exactly the file the operator picked; the internal copy is an implementation detail.
    internal static string DisplayPath(string effective, string? importedFrom, string canonical) =>
        importedFrom is not null && effective == canonical ? importedFrom : effective;

    private async Task LoadAsync()
    {
        var licensePath = _session.EffectiveLicensePath;
        var footprint = new FootprintLog();
        string statusLabel, tier = "—", expiry = "—", daysLeft = "—", deviceFp, boundFp = "—";
        LicenseDecision? decision = null;
        bool isActive = false;
        LicenseService.MediumIdentity? medium = null;

        try
        {
            // One read serves both the device-fingerprint card below AND the request card — the serial
            // read happens once per load, never twice for the same screen.
            medium = await LicenseService.ReadMediumAsync(footprint, CancellationToken.None);
            deviceFp = medium.Fingerprint ?? $"UNREADABLE (via {medium.Source})";

            if (!System.IO.File.Exists(licensePath))
            {
                // Name the directory and the accepted names. "No licence file found" on its own sent
                // an operator hunting for a fault in a licence that was valid and present, just not
                // under the one name this screen used to look for.
                statusLabel = "Unlicensed — no licence file found in " + ScanSession.LicenseHome +
                              " (expected 'license.forensight', or a single '*.lic' there). " +
                              "Use Import licence… to pick it from this computer or a USB drive.";
            }
            else
            {
                var gate = await LicenseService.CreateGateAsync(licensePath, footprint, CancellationToken.None);
                var d = gate.Decision;
                decision = d;
                isActive = d.IsValid;
                statusLabel = d.IsValid
                    ? "Licensed" + (d.ClockRollbackSuspected ? " (clock rollback suspected)" : "")
                    : $"Refused — {d.Status}: {d.FailureReason}";
                tier = LicenseService.TierLabel(d.Tier);
                expiry = d.ExpiryUtc is { } e ? LocalWithOffset(e, TimeZoneInfo.Local) : "—";
                daysLeft = LicenseService.DaysRemainingLabel(d.ExpiryUtc, DateTimeOffset.UtcNow);
                boundFp = d.BoundFingerprint ?? "—";
            }
        }
        catch (Exception ex)
        {
            statusLabel = $"Licence check error: {ex.GetType().Name}";
            deviceFp = "unavailable";
        }

        _lastMedium = medium;

        Dispatcher.UIThread.Post(() =>
        {
            IsActive = isActive;
            StatusLabel = statusLabel;
            Tier = tier;
            ExpiryLabel = expiry;
            DaysRemaining = daysLeft;
            BoundFingerprint = boundFp;
            Licensee = decision?.Licensee ?? "";
            IssuedShort = decision?.IssueUtc is { } iu ? iu.ToLocalTime().ToString("d MMM yyyy") : "—";
            ExpiryShort = decision?.ExpiryUtc is { } eu ? eu.ToLocalTime().ToString("d MMM yyyy") : "—";
            LifeUsed = decision is { IssueUtc: { } a, ExpiryUtc: { } b } && b > a ? Math.Clamp((DateTimeOffset.UtcNow - a) / (b - a), 0, 1) : 0;
            ClockOk = decision?.ClockRollbackSuspected != true;
            FailureReason = decision is { IsValid: false } ? decision.FailureReason : "";

            RequestMedium = medium?.Medium ?? "not reported by this device";
            RequestMediumSource = medium?.Source ?? "unavailable";
            RequestMediumNote = medium?.Note;
            RequestFingerprint = medium?.Fingerprint ?? "—";
            CanGenerateRequest = medium?.Fingerprint is not null;
            RequestRefusalReason = medium?.Fingerprint is not null
                ? null
                : "REFUSING TO GENERATE — this device's controller serial could not be read. A licence binds " +
                  "to the factory serial of the storage medium the tool runs from; without it there is nothing " +
                  "to bind to, and ForenSight will not invent a substitute — binding to another disk's serial " +
                  "or a placeholder mints a licence for the wrong device, and that exact fallback shipped twice " +
                  "before. Move ForenSight onto a different USB stick or external SSD and try again; some cheap " +
                  "flash controllers and USB bridges do not publish a serial at all, and such a device cannot " +
                  "be licensed.";
            // Assigned LAST: it is the "load finished" sentinel, so a reader off the UI thread never sees it set with the request card still on placeholders.
            DeviceFingerprint = deviceFp;
        });
    }
}
