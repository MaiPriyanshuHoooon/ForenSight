namespace ForenSight.Core;

// Test-only: the shipped assemblies hold no "allow everything" gate (docs/decisions/licensing.md).
public sealed class UnenforcedLicenseGate : ILicenseGate, IModuleEntitlement
{
    public static readonly UnenforcedLicenseGate Instance = new();

    private UnenforcedLicenseGate() { }

    public LicenseDecision Decision { get; } = new(
        LicenseStatus.Valid, "UNENFORCED (in-process test harness)", "UNENFORCED",
        IssueUtc: null, ExpiryUtc: null, BoundFingerprint: null, new HashSet<string>(),
        ClockRollbackSuspected: false, FailureReason: "",
        new[] { "LICENCE ENFORCEMENT DISABLED — explicit in-process test-harness sentinel, never a field path." });

    public bool ReVerifyEntitled(string moduleId) => true;
    public bool Allows(string moduleId) => true;
}
