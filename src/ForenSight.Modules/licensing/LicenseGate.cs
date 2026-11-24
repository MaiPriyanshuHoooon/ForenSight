using System.Reflection;
using ForenSight.Core;

namespace ForenSight.Modules.Licensing;

/// <summary>The trust anchor baked into the field binary at §17 packaging: the Ed25519 PUBLIC key that
/// verifies licences, and the AES-256-GCM-sealed entitlement table. Injectable so
/// tests can supply their own anchor (ephemeral dev keypair + a freshly-sealed table) without any
/// committed private key.</summary>
internal sealed record LicenseAnchor(byte[] PublicKey, byte[] EntitlementsBlob)
{
    public const string PublicKeyResource = "ForenSight.Modules.Resources.license-pubkey.bin";
    public const string EntitlementsResource = "ForenSight.Modules.Resources.entitlements.bin";
    // §17.0(a) D1 SPLIT: a separate anchor for release artifacts (update bundles + the acquirer manifest).
    public const string ReleasePublicKeyResource = "ForenSight.Modules.Resources.release-pubkey.bin";

    /// <summary>The embedded RELEASE public key, or null if the build has none (⇒ refuse, never pass).</summary>
    public static byte[]? EmbeddedReleaseKey() => ReadResource(Assembly.GetExecutingAssembly(), ReleasePublicKeyResource);

    /// <summary>Load the embedded (committed DEV placeholder) anchor. Returns null if either resource is
    /// absent — the field binary treats that as an unverifiable build (hard fail upstream), never a pass.</summary>
    public static LicenseAnchor? Embedded()
    {
        var asm = Assembly.GetExecutingAssembly();
        var pub = ReadResource(asm, PublicKeyResource);
        var ent = ReadResource(asm, EntitlementsResource);
        return pub is null || ent is null ? null : new LicenseAnchor(pub, ent);
    }

    private static byte[]? ReadResource(Assembly asm, string name)
    {
        using var s = asm.GetManifestResourceStream(name);
        if (s is null)
            return null;
        using var ms = new MemoryStream();
        s.CopyTo(ms);
        return ms.ToArray();
    }
}

/// <summary>
/// The launch-time licence gate (docs/decisions/licensing.md §7, LOCKED). Reads the tool-media
/// controller serial, verifies the Ed25519 signature against the embedded public key, checks the bound
/// fingerprint + expiry + clock-rollback high-water-mark, and (Q8) decrypts the crypto-load-bearing
/// entitlement table. Any failure ⇒ a non-Valid <see cref="Decision"/> ⇒ Q7 total rejection upstream.
///
/// Constructed via <see cref="CreateAsync"/> (the serial read is async). The fingerprint is read ONCE
/// (a per-module re-read would spawn system_profiler each dispatch — the disclosed perf ceiling); the
/// entitlement DECRYPTION is re-run per module in <see cref="ReVerifyEntitled"/> (Q8 anti-patch: no
/// cached entitled-boolean to jump-patch).
/// </summary>
internal sealed class LicenseGate : ILicenseGate
{
    private const string HighWaterMarkFile = ".forensight-hwm";

    // Vendor and customer clocks disagree, and a wrong time-zone setting can shift UTC by up to ~14 h.
    internal static readonly TimeSpan IssueClockSkewAllowance = TimeSpan.FromHours(48);

    public LicenseDecision Decision { get; }

    // Cached raw inputs for the Q8 per-dispatch re-decryption (NOT a cached entitled set).
    private readonly LicenseAnchor? _anchor;
    private readonly LicensePayload? _payload;
    private readonly byte[]? _fingerprintBytes;

    private LicenseGate(LicenseDecision decision, LicenseAnchor? anchor, LicensePayload? payload, byte[]? fingerprintBytes)
    {
        Decision = decision;
        _anchor = anchor;
        _payload = payload;
        _fingerprintBytes = fingerprintBytes;
    }

    // A denied read is the OS talking, not the licence — say which knob to turn instead of "corrupt".
    internal static string UnreadableReason(string licensePath, Exception ex)
    {
        var reason = $"Licence file '{licensePath}' exists but could not be read ({ex.GetType().Name}: {ex.Message}). " +
                     "The licence itself was not checked.";
        if (OperatingSystem.IsMacOS() && ex is UnauthorizedAccessException)
            reason += " macOS privacy protection blocked access to this drive. Use Import licence… to pick the licence " +
                      "(choosing it grants access), or allow it in System Settings → Privacy & Security → Files & " +
                      "Folders → ForenSight → Removable Volumes. If that switch is already on, an earlier ForenSight " +
                      "build holds the permission: run 'tccutil reset SystemPolicyRemovableVolumes dev.forensight.gui' " +
                      "in Terminal and relaunch.";
        return reason;
    }

    public static async Task<LicenseGate> CreateAsync(
        string? licensePath, FootprintLog footprint, LicenseAnchor? anchor, CancellationToken ct,
        Func<Task<SerialReadResult>>? serialReader = null, string? scanTargetPath = null)
    {
        // Serial read is injectable so tests are deterministic without spawning system_profiler;
        // production passes null → the real per-OS controller-serial reader.
        serialReader ??= () => DeviceFingerprint.ReadToolMediaSerialAsync(footprint, ct);
        var disclosures = new List<string>();

        anchor ??= LicenseAnchor.Embedded();
        if (anchor is null)
            return Fatal(LicenseStatus.Malformed,
                "The build has no embedded licence trust anchor (public key / entitlement blob missing) — " +
                "this is an unverifiable build, refusing to run (packaging must embed the anchor).", disclosures);

        if (string.IsNullOrWhiteSpace(licensePath) || !File.Exists(licensePath))
            return Fatal(LicenseStatus.Missing,
                "No licence file supplied or found. A forensic tool refuses to run unlicensed: nothing runs, " +
                "no degraded free tier.", disclosures);

        string licenseText;
        try
        {
            licenseText = await File.ReadAllTextAsync(licensePath, ct);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Fatal(LicenseStatus.Unreadable, UnreadableReason(licensePath, ex), disclosures);
        }

        var file = LicenseCodec.TryParseFile(licenseText);
        if (file is null)
            return Fatal(LicenseStatus.Malformed, $"Licence file '{licensePath}' is not valid ForenSight licence JSON.", disclosures);

        byte[] payloadBytes, signature;
        try
        {
            payloadBytes = Convert.FromBase64String(file.PayloadB64);
            signature = Convert.FromBase64String(file.SignatureB64);
        }
        catch (FormatException)
        {
            return Fatal(LicenseStatus.Malformed, "Licence file base64 fields are corrupt.", disclosures);
        }

        // (1) Authenticity FIRST — a bad signature means nothing in the payload can be trusted (Q2).
        if (!Ed25519Signing.Verify(anchor.PublicKey, payloadBytes, signature))
            return Fatal(LicenseStatus.InvalidSignature,
                "Licence Ed25519 signature did not verify against the embedded public key — forged or tampered " +
                "licence (total rejection).", disclosures);

        LicensePayload payload;
        try { payload = LicenseCodec.ParsePayload(payloadBytes); }
        catch (Exception) { return Fatal(LicenseStatus.Malformed, "Signed licence payload is structurally invalid.", disclosures); }

        // (2) Read the tool-media controller serial → fingerprint (Q1). Unreadable = hard fail (Q5).
        var serial = await serialReader();
        footprint.Record(FootprintKind.Other, "licensing",
            $"Read the device serial number to check the licence. It was read via {serial.Source} and is {(serial.Readable ? "readable (hashed to a salted SHA-256 fingerprint; the raw serial is never stored or logged)" : "not readable")}." +
            (serial.Note is null ? "" : $" Note: {serial.Note}"));
        if (serial.Note is not null)
            disclosures.Add($"Serial read: {serial.Note}");
        if (!serial.Readable)
            return Fatal(LicenseStatus.SerialUnreadable,
                "The storage-media controller serial could not be read (VM / cheap flash / USB bridge / wrong OS). " +
                "This is a hard, disclosed failure — never a silent degrade to a weaker anchor.", disclosures);

        var fingerprint = DeviceFingerprint.Compute(serial.Serial!);
        var fingerprintBytes = DeviceFingerprint.ComputeBytes(serial.Serial!);

        // (3) Bound-fingerprint check (Q5): a cloned licence on a different stick fails here. The payload
        // is carried into the failure so the operator can SEE which fingerprint it was bound to — the
        // signature verified above, so it is authentic; a blank row here reads as a corrupt licence.
        if (!string.Equals(fingerprint, payload.BoundFingerprint, StringComparison.OrdinalIgnoreCase))
            return Fatal(LicenseStatus.SerialMismatch,
                "This licence is bound to a different device fingerprint than the tool media it is running from " +
                "(a copied stick, or the wrong USB). A hard, disclosed failure. " +
                // Names the anchor that WAS read (never the raw serial) so "wrong stick" can be told apart
                // from "right stick, read by a different reader" (e.g. a licence minted by an older build).
                $"This run read {serial.Medium ?? "an unnamed medium"} via {serial.Source}; the licence expects " +
                $"fingerprint {payload.BoundFingerprint[..Math.Min(12, payload.BoundFingerprint.Length)]}…, this medium " +
                $"gives {fingerprint[..12]}…. If this IS the stick the licence was issued for, request a new licence " +
                "from this medium.", disclosures, payload, fingerprintBytes);

        // (4) Clock-rollback detection (Q4, detect-not-prevent). High-water-mark rides the USB, off-target.
        var rollback = CheckAndAdvanceHighWaterMark(licensePath, footprint, disclosures, scanTargetPath);

        // (5) Soft-expiry (Q4) → hard fail under strict Q7.
        var now = DateTimeOffset.UtcNow;

        // (5a) A clock before the signing moment cannot be honest: the only rollback this offline scheme
        // can PROVE without stored state, so it is refused, not just flagged (operator decision 2026-09-27).
        if (now < payload.IssueUtc - IssueClockSkewAllowance)
            return Fatal(LicenseStatus.ClockBeforeIssue,
                $"The system clock ({now:u}) is earlier than the moment this licence was issued ({payload.IssueUtc:u}). " +
                "Set this computer's date and time correctly and try again.", disclosures, payload, fingerprintBytes, rollback);
        if (now > payload.ExpiryUtc)
            return Fatal(LicenseStatus.Expired,
                $"Licence expired {payload.ExpiryUtc:u} (now {now:u}). Annual lab renewal issues a freshly-signed " +
                "licence; an expired licence does not run.", disclosures, payload, fingerprintBytes, rollback);

        // (6) Q8 crypto-load-bearing entitlement decryption. No plaintext module set exists without this.
        var allowed = DecryptEntitlements(payload, fingerprintBytes, anchor, out var reason);
        if (allowed is null)
            return Fatal(LicenseStatus.EntitlementDecryptFailed,
                $"Entitlement decryption failed ({reason}). The tier→module map is AES-256-GCM-sealed and only a " +
                "genuine licence's serial-derived key opens it — a patched check finds nothing to fall through to.",
                disclosures, payload, fingerprintBytes, rollback);

        disclosures.Add(
            "Residual threat, stated honestly: a LICENSED attacker can memory-dump their own valid install; clock " +
            "rollback to before the issue date is refused, but rollback within the licence term is only detected, not prevented — and not even detected if .forensight-hwm is deleted; a serial spoofed with a known-legit value remains possible. This " +
            "scheme stops casual copying, licence reuse across devices, and running a swapped acquirer — not a " +
            "determined reverse-engineer. Never marketed as tamper-proof.");

        var decision = new LicenseDecision(
            LicenseStatus.Valid, payload.Licensee, payload.FeatureTier,
            payload.IssueUtc, payload.ExpiryUtc, payload.BoundFingerprint, allowed,
            rollback, FailureReason: "", disclosures);
        return new LicenseGate(decision, anchor, payload, fingerprintBytes);
    }

    /// <summary>Q8 per-dispatch re-verification — re-derive the key, re-open the GCM entitlement blob,
    /// re-resolve the allowed set, test membership. Never consults a cached decision boolean.</summary>
    public bool ReVerifyEntitled(string moduleId)
    {
        if (!Decision.IsValid || _payload is null || _fingerprintBytes is null || _anchor is null)
            return false;
        var allowed = DecryptEntitlements(_payload, _fingerprintBytes, _anchor, out _);
        return allowed is not null && allowed.Contains(moduleId);
    }

    /// <summary>Gateway #10 (docs/decisions/content-search-index.md §6 Q7) licence-bound index key.
    /// Only derivable from a VALID licence — returns null otherwise — so a caller cannot get a key for a
    /// forged/expired/cloned licence. Re-derives from the same cached fingerprint + licence key material
    /// used for the entitlement KEK, via the key-separated <see cref="LicenseCrypto.DeriveIndexKey"/>.</summary>
    internal byte[]? DeriveContentIndexKey()
    {
        if (!Decision.IsValid || _payload is null || _fingerprintBytes is null)
            return null;
        byte[] keyMaterial;
        try { keyMaterial = Convert.FromBase64String(_payload.KeyMaterialB64); }
        catch (FormatException) { return null; }
        return LicenseCrypto.DeriveIndexKey(_fingerprintBytes, keyMaterial);
    }

    private static HashSet<string>? DecryptEntitlements(
        LicensePayload payload, byte[] fingerprintBytes, LicenseAnchor anchor, out string reason)
    {
        byte[] keyMaterial, wrapped;
        try
        {
            keyMaterial = Convert.FromBase64String(payload.KeyMaterialB64);
            wrapped = Convert.FromBase64String(payload.WrappedContentKeyB64);
        }
        catch (FormatException)
        {
            reason = "licence key-material fields are not valid base64";
            return null;
        }

        var kek = LicenseCrypto.DeriveKek(fingerprintBytes, keyMaterial);
        var contentKey = LicenseCrypto.Open(kek, wrapped);
        if (contentKey is null)
        {
            reason = "wrapped content key failed GCM auth (wrong serial-derived key)";
            return null;
        }

        var tableBytes = LicenseCrypto.Open(contentKey, anchor.EntitlementsBlob);
        if (tableBytes is null)
        {
            reason = "embedded entitlement blob failed GCM auth (swapped blob or wrong content key)";
            return null;
        }

        try
        {
            var table = System.Text.Json.JsonSerializer.Deserialize(tableBytes, LicensingJsonContext.Default.EntitlementTable);
            if (table is null)
            {
                reason = "decrypted entitlement table deserialised to null";
                return null;
            }
            reason = "";
            return table.Resolve(payload.FeatureTier);
        }
        catch (System.Text.Json.JsonException)
        {
            reason = "decrypted entitlement table is not valid JSON";
            return null;
        }
    }

    /// <summary>Reads the last-run high-water-mark from the USB (the licence file's directory, off-target),
    /// flags a suspected rollback if the clock reads earlier, and advances the mark to max(now, mark).
    /// Best-effort: an unwritable USB disables detection but never fails the run or touches the target.</summary>
    private static bool CheckAndAdvanceHighWaterMark(
        string licensePath, FootprintLog footprint, List<string> disclosures, string? scanTargetPath)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(licensePath));
        if (dir is null)
            return false;
        var hwmPath = Path.Combine(dir, HighWaterMarkFile);
        var now = DateTimeOffset.UtcNow;
        var rollback = false;
        try
        {
            if (File.Exists(hwmPath) &&
                DateTimeOffset.TryParse(File.ReadAllText(hwmPath).Trim(), out var mark) &&
                now < mark)
            {
                rollback = true;
                disclosures.Add(
                    $"CLOCK ROLLBACK SUSPECTED: system clock ({now:u}) is earlier than the last-run high-water-mark " +
                    $"({mark:u}) stored on the tool media. Detected, not prevented — lacking a dongle's secure " +
                    "clock, an operator can set the clock back; this flag is the honest disclosure.");
                footprint.Record(FootprintKind.Other, "licensing",
                    $"The system clock is earlier than the last recorded run, so it may have been set back. Now {now:u}, last-run mark {mark:u}. This is detected, not prevented.");
            }

            // A1 read-only-pillar guard (§3): if the licence dir resolves UNDER the scan target, the
            // high-water-mark write would land on the TARGET disk (input-driven breach). Detection
            // above is a read (allowed); the WRITE is skipped + disclosed. The licence belongs on the
            // tool USB, never the target — this refuses to be tricked into writing there.
            if (IsUnder(dir, scanTargetPath))
            {
                var msg = "The last-run time mark was not written, because the licence file is inside the scan target. The licence file resolves under the scan " +
                    "target path, and writing there would breach the read-only-target pillar. The licence " +
                    "belongs on the tool media; place it off-target to enable rollback detection.";
                disclosures.Add(msg);
                footprint.Record(FootprintKind.Other, "licensing", msg);
                return rollback;
            }

            // Advance the mark ONLY on a real scan (scanTargetPath present) and only on a normal
            // (non-rollback) run. H1 root cause (§3 read-only pillar): the passive `license status`
            // command + the GUI licensing tab build the gate with NO scan context, so they must NEVER
            // write — otherwise `status --license /Volumes/EVIDENCE/…` would drop `.forensight-hwm`
            // onto seized media. Rollback DETECTION (the read above) still runs everywhere; only the
            // WRITE is gated to a scan. Combined with the under-target guard above, no status/tab call
            // and no under-target scan ever writes to the target.
            if (!rollback && !string.IsNullOrWhiteSpace(scanTargetPath))
            {
                File.WriteAllText(hwmPath, now.ToString("u"));
                footprint.Record(FootprintKind.Other, "licensing",
                    $"Saved the last-run time mark for licence checks to '{hwmPath}' (the tool media / licence-sidecar " +
                    "location, off-target — never the target disk, read-only pillar).");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            disclosures.Add("Clock-rollback high-water-mark could not be written (read-only tool media?) — rollback " +
                "detection is disabled for this run; the target disk is never touched regardless.");
        }
        return rollback;
    }

    /// <summary>True if <paramref name="dir"/> is the same as, or nested under, <paramref name="target"/>
    /// (full-path, case-insensitive to match the platforms' typical FS semantics). Null/blank target ⇒
    /// false (no scan target context, e.g. `license status`).</summary>
    private static bool IsUnder(string dir, string? target)
    {
        if (string.IsNullOrWhiteSpace(target))
            return false;
        try
        {
            var d = Path.TrimEndingDirectorySeparator(Path.GetFullPath(dir));
            var t = Path.TrimEndingDirectorySeparator(Path.GetFullPath(target));
            return d.Equals(t, StringComparison.OrdinalIgnoreCase) ||
                   d.StartsWith(t + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is ArgumentException or PathTooLongException)
        {
            return false;
        }
    }

    private static LicenseGate Fatal(
        LicenseStatus status, string reason, List<string> disclosures,
        LicensePayload? payload = null, byte[]? fingerprintBytes = null, bool rollback = false)
    {
        var decision = payload is null
            ? LicenseDecision.Fail(status, reason, disclosures)
            : new LicenseDecision(status, payload.Licensee, payload.FeatureTier,
                payload.IssueUtc, payload.ExpiryUtc, payload.BoundFingerprint, new HashSet<string>(),
                rollback, reason, disclosures);
        return new LicenseGate(decision, null, null, null);
    }
}
