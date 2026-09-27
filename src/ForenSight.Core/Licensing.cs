namespace ForenSight.Core;

/// <summary>
/// Outcome class of a launch-time licence evaluation (docs/gateways/licensing.md §7). Anything
/// other than <see cref="Valid"/> is a TOTAL rejection under Q7 (user-confirmed strict): no
/// degraded free tier, no module runs. The distinct values exist only so the report/CLI can tell
/// the operator WHY it refused — they are all equally fatal to the run.
/// </summary>
public enum LicenseStatus
{
    /// <summary>Signature valid, fingerprint bound, not expired, entitlements decrypted. The only runnable state.</summary>
    Valid = 0,

    /// <summary>No licence file supplied / found. Q7: nothing runs.</summary>
    Missing,

    /// <summary>Ed25519 signature did not verify against the embedded public key (forged/tampered licence).</summary>
    InvalidSignature,

    /// <summary>Licence file present but structurally unreadable/corrupt.</summary>
    Malformed,

    /// <summary>System clock is past <c>expiry_utc</c> (soft-expiry Q4 → still a hard fail under strict Q7).</summary>
    Expired,

    /// <summary>Live device fingerprint does not equal the licence's bound fingerprint — a cloned licence
    /// on a different stick, or a different machine's media (Q5 hard, disclosed failure).</summary>
    SerialMismatch,

    /// <summary>The storage-media controller serial could not be read at all (VM / cheap-flash / USB bridge /
    /// wrong OS). Q5: hard, disclosed failure — never a silent degrade to a weaker anchor.</summary>
    SerialUnreadable,

    /// <summary>Signature + fingerprint checked out, but the AES-256-GCM entitlement blob failed to
    /// authenticate/decrypt (wrong key material, wrong serial-derived key, or a swapped blob). Q8: the
    /// crypto-load-bearing gate — there is no plaintext entitlement set to fall through to.</summary>
    EntitlementDecryptFailed,

    /// <summary>Licence file exists but the OS refused to read it (permissions, macOS privacy consent) —
    /// says nothing about the licence itself, so it must never be reported as <see cref="Malformed"/>.</summary>
    Unreadable,

    /// <summary>The system clock reads earlier than the moment the licence was signed (beyond a skew
    /// allowance) — a certain clock rollback, so it refuses rather than merely flagging.</summary>
    ClockBeforeIssue,
}

/// <summary>What the Module Registry consults to decide which modules are enabled (Q6, LOCKED).
/// The single authority — an LE-only module set is gated by <see cref="LeVerified"/> here, never a
/// second ad-hoc check. Implemented by <see cref="LicenseDecision"/>.</summary>
public interface IModuleEntitlement
{
    /// <summary>True iff the verified licence entitles this exact module id to run.</summary>
    bool Allows(string moduleId);

    /// <summary>The LE-verified flag from the signed entitlement (Q6). It unlocks the sealed
    /// le_only_modules set, which currently names nothing — the flag is part of the signed licence
    /// wire format and stays regardless.</summary>
    bool LeVerified { get; }
}

/// <summary>
/// The immutable result of a licence evaluation, handed to the CLI/GUI/registry. Pure data (Core has
/// no crypto) — the actual serial read + Ed25519 verify + HKDF/AES-GCM entitlement decryption live in
/// ForenSight.Modules behind <see cref="ILicenseGate"/>.
/// </summary>
public sealed record LicenseDecision(
    LicenseStatus Status,
    string? Licensee,
    string? Tier,
    bool LeVerified,
    DateTimeOffset? IssueUtc,
    DateTimeOffset? ExpiryUtc,
    string? BoundFingerprint,
    IReadOnlySet<string> AllowedModuleIds,
    bool ClockRollbackSuspected,
    string FailureReason,
    IReadOnlyList<string> Disclosures) : IModuleEntitlement
{
    /// <summary>The one runnable state (Q7). Every other <see cref="LicenseStatus"/> ⇒ nothing runs.</summary>
    public bool IsValid => Status == LicenseStatus.Valid;

    public bool Allows(string moduleId) =>
        IsValid && AllowedModuleIds.Contains(moduleId);

    /// <summary>A fatal decision carrying only a status + reason (no entitlements).</summary>
    public static LicenseDecision Fail(LicenseStatus status, string reason, IReadOnlyList<string>? disclosures = null) =>
        new(status, null, null, false, null, null, null,
            new HashSet<string>(), ClockRollbackSuspected: false, reason,
            disclosures ?? Array.Empty<string>());
}

/// <summary>
/// The launch-time licence gate (docs/gateways/licensing.md §7). Implemented in ForenSight.Modules
/// (crypto + per-OS serial read); Core holds only this seam so <see cref="ScanRunner"/> and the CLI
/// can enforce Q7 without Core depending on the crypto library.
///
/// Q8 anti-patch discipline: <see cref="ReVerifyEntitled"/> is NOT a cached boolean — every call
/// re-derives the entitlement from the licence key material + live fingerprint and re-runs the
/// AES-256-GCM decryption, so there is no single verify-then-branch site a jump-patch can skip.
/// </summary>
public interface ILicenseGate
{
    /// <summary>The launch-time decision (serial read + signature + fingerprint + expiry + entitlement
    /// decrypt), computed once. Q7: if this is not <see cref="LicenseDecision.IsValid"/>, no module runs.</summary>
    LicenseDecision Decision { get; }

    /// <summary>Q8 redundant re-verification at module dispatch: re-runs the crypto entitlement check
    /// for <paramref name="moduleId"/> from scratch (re-derive key, re-decrypt the GCM blob, test
    /// membership). Returns false if the licence is invalid OR the module is not entitled OR the
    /// re-decryption fails now (tamper detected between launch and dispatch).</summary>
    bool ReVerifyEntitled(string moduleId);
}

/// <summary>
/// The EXPLICIT, deliberately-named "no licence enforcement" sentinel (docs/gateways/licensing.md §7
/// M2 fail-closed fix). It exists ONLY so the in-process legacy test harness can run the shared
/// <see cref="ScanRunner"/>/<see cref="ModuleRegistry"/> core without a real licence, by passing this
/// value ON PURPOSE. The field code path NEVER constructs it: <see cref="ScanRunner"/> and
/// <see cref="ModuleRegistry.ForHost(HostOs?, IModuleEntitlement)"/> now treat a <c>null</c> gate/
/// entitlement as a HARD FAIL (refuse), so a caller that simply forgets the argument fails CLOSED
/// (nothing runs) instead of silently running everything unlicensed. Choosing "no enforcement" is a
/// visible, greppable act, never an accidental default.
/// </summary>
public sealed class UnenforcedLicenseGate : ILicenseGate, IModuleEntitlement
{
    public static readonly UnenforcedLicenseGate Instance = new();

    private UnenforcedLicenseGate() { }

    public LicenseDecision Decision { get; } = new(
        LicenseStatus.Valid, "UNENFORCED (in-process test harness)", "UNENFORCED", LeVerified: true,
        IssueUtc: null, ExpiryUtc: null, BoundFingerprint: null, new HashSet<string>(),
        ClockRollbackSuspected: false, FailureReason: "",
        new[] { "LICENCE ENFORCEMENT DISABLED — explicit in-process test-harness sentinel, never a field path." });

    public bool ReVerifyEntitled(string moduleId) => true;
    public bool Allows(string moduleId) => true;
    public bool LeVerified => true;
}
