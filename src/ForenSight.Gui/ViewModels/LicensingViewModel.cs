using CommunityToolkit.Mvvm.ComponentModel;

namespace ForenSight.Gui.ViewModels;

/// <summary>
/// UI.md §9.5 licensing tab — INERT PLACEHOLDER ONLY. Planning.md §15 (USB-bound offline
/// licensing: device fingerprint, RSA-4096/Ed25519 signature verification, binary
/// self-integrity check) is its own gated module requiring a separate approved Gateway
/// Review before any of that logic is written. Every value on this screen is a static,
/// obviously-placeholder display value — there is no fingerprint computation, no signature
/// check, no file I/O, and the activation button does nothing but is intentionally
/// disabled/inert rather than removed, so the shell renders the full §9.5 layout ahead of
/// the licensing gateway landing.
/// </summary>
public sealed partial class LicensingViewModel : ViewModelBase
{
    public bool IsActive { get; } = false;
    public string StatusLabel { get; } = "Unlicensed — Development Build";
    public string Tier { get; } = "—";
    public string ExpiryLabel { get; } = "—";

    /// <summary>Obviously-fake placeholder, not a computed fingerprint (Planning.md §15 gate).</summary>
    public string DeviceFingerprintPlaceholder { get; } = "0000-0000-0000-0000-0000-0000-0000-0000";

    public string GateNotice { get; } =
        "Licensing (Planning.md §15) is behind its own Gateway Review and is not implemented. " +
        "This screen is a static layout placeholder only.";
}
