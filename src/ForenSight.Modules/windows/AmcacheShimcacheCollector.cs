using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Amcache + Shimcache — the two program/file-execution-evidence sub-collectors of Gateway #15
/// phase-1a (docs/gateways/filesystem-system-artifacts.md §6.5). Grouped in one file because both
/// are "what ran" evidence, but they are two independently fault-isolated RunTier entries in
/// <see cref="WindowsArtifactsModule"/> — a corrupt Amcache.hve must not take Shimcache down.
///
/// Amcache.hve IS a registry hive (parsed via the read-only <c>Registry</c> library surface,
/// <see cref="WindowsHiveAccess.TryOpenHive"/>). AppCompatCache is a versioned BINARY BLOB inside
/// the SYSTEM hive value (not a sub-key tree) and is hand-parsed by <see cref="ShimcacheParser"/>.
/// </summary>
internal static class AmcacheShimcacheCollector
{
    private const string AmcacheSub = "Amcache";
    private const string ShimcacheSub = "Shimcache";
    private const int FactCap = 100_000; // defensive; a 256MB hive/blob cannot legitimately exceed this

    // ---- Amcache -----------------------------------------------------------------------------

    public static IReadOnlyList<Fact> CollectAmcache(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Windows)
            return Array.Empty<Fact>();

        var amcachePath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows), "AppCompat", "Programs", "Amcache.hve");
        var hive = WindowsHiveAccess.TryOpenHive(moduleId, context, raw, amcachePath, AmcacheSub);
        if (hive is null)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();

        // Modern unified-inventory format (Windows 10 1803+): Root\InventoryApplicationFile\<key>,
        // NAMED values — unambiguous, high-confidence field mapping (verified against Eric
        // Zimmerman's AmcacheNew.cs + plaso's amcache.py).
        var inventoryRoot = hive.GetKey(@"Root\InventoryApplicationFile");
        if (inventoryRoot is not null)
        {
            AuthenticodeVerifier.Prewarm(inventoryRoot.SubKeys.Take(FactCap).Select(e =>
                e.Values.FirstOrDefault(v => v.ValueName.Equals("LowerCaseLongPath", StringComparison.OrdinalIgnoreCase))?.ValueData), context.CapWorkers(Environment.ProcessorCount), ct);
            foreach (var entry in inventoryRoot.SubKeys)
            {
                ct.ThrowIfCancellationRequested();
                if (facts.Count >= FactCap)
                    break;
                var values = entry.Values.ToDictionary(v => v.ValueName, v => v.ValueData, StringComparer.OrdinalIgnoreCase);
                var path = Get(values, "LowerCaseLongPath");
                var sig = SignatureFieldsFor(path);
                facts.Add(new Fact(moduleId, AmcacheSub, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["schema"] = "modern (Root\\InventoryApplicationFile)",
                        ["key"] = entry.KeyName,
                        ["path"] = path,
                        ["product_name"] = Get(values, "ProductName"),
                        ["publisher"] = Get(values, "Publisher"),
                        ["version"] = Get(values, "Version"),
                        ["file_version"] = Get(values, "BinFileVersion"),
                        ["sha1"] = StripSha1Prefix(Get(values, "FileId")),
                        ["link_date"] = Get(values, "LinkDate"),
                        ["size_bytes"] = Get(values, "Size"),
                        ["program_id"] = Get(values, "ProgramId"),
                        ["key_last_write_utc"] = entry.LastWriteTime?.UtcDateTime.ToString("o"),
                        // Measurement prerequisite (CLAUDE.md §1, docs/ANALYSIS-WINDOWS-NOISE-R2.md §4):
                        // FIELDS ONLY, no filtering this round — a signer rule needs this measured first.
                        ["signature_status"] = sig.Status,
                        ["signature_signer"] = sig.Signer,
                        ["risk_indicator"] = sig.Risk,
                    }));
            }
        }

        // Legacy format (Windows 8/8.1/early Win10): Root\File\{VolumeGuid}\{numbered value-ID key}.
        // Only the WELL-ESTABLISHED numbered-value IDs (repeated identically across Mandiant's
        // original writeup, TZWorks, and plaso) are decoded; every other numbered ID is
        // version-dependent and NOT safe to hardcode — fail closed on those rather than mislabel a
        // field, matching the Shimcache "unrecognized signature -> empty, not a guess" posture.
        var fileRoot = hive.GetKey(@"Root\File");
        if (fileRoot is not null)
        {
            var legacyBefore = facts.Count;
            foreach (var volumeKey in fileRoot.SubKeys)
            {
                foreach (var entry in volumeKey.SubKeys)
                {
                    ct.ThrowIfCancellationRequested();
                    if (facts.Count >= FactCap)
                        break;
                    var values = entry.Values.ToDictionary(v => v.ValueName, v => v.ValueData, StringComparer.OrdinalIgnoreCase);
                    var path = Get(values, "15");
                    var sig = SignatureFieldsFor(path);
                    facts.Add(new Fact(moduleId, AmcacheSub, FactClassification.SystemContextMetric,
                        new Dictionary<string, string?>
                        {
                            ["schema"] = "legacy (Root\\File, high-confidence numbered fields only)",
                            ["key"] = $"{volumeKey.KeyName}\\{entry.KeyName}",
                            ["product_name"] = Get(values, "0"),
                            ["company_name"] = Get(values, "1"),
                            ["size_bytes"] = Get(values, "6"),
                            ["path"] = path,
                            ["program_id"] = Get(values, "100"),
                            ["sha1"] = StripSha1Prefix(Get(values, "101")),
                            ["key_last_write_utc"] = entry.LastWriteTime?.UtcDateTime.ToString("o"),
                            ["signature_status"] = sig.Status,
                            ["signature_signer"] = sig.Signer,
                            ["risk_indicator"] = sig.Risk,
                        }));
                }
            }

            if (facts.Count > legacyBefore)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{AmcacheSub}: {facts.Count - legacyBefore:N0} entries came from the older Amcache format. They came from the legacy Root\\File " +
                    "schema, whose fields are numbered rather than named. Only the IDs verified across builds " +
                    "(0/1/6/15/100/101) are decoded; the rest vary by Windows build and are left " +
                    "alone — fail closed rather than guess at an unverified mapping. This sentence used to be " +
                    "repeated verbatim in a 'ceiling' column on every row.");
        }

        if (inventoryRoot is null && fileRoot is null)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{AmcacheSub}: no program entries were found in this Amcache file. Neither 'Root\\InventoryApplicationFile' (modern) nor 'Root\\File' (legacy) " +
                "was found under this hive's Root key — this Amcache.hve may be a schema this collector does " +
                "not recognize. Empty result, not a guess.");

        return facts;
    }

    private static string? Get(Dictionary<string, string> values, string key) =>
        values.TryGetValue(key, out var v) ? v : null;

    /// <summary>Authenticode fields for a row whose path resolves (CLAUDE.md §1, docs/ANALYSIS-
    /// WINDOWS-NOISE-R2.md §4) — FIELDS ONLY this round, no filtering; the measurement prerequisite
    /// for a future signer-based noise rule. Exactly the same call <c>RunKeysCollector.cs:127-147</c>
    /// already makes (<see cref="AuthenticodeVerifier.Verify"/> /
    /// <see cref="AuthenticodeVerifier.RiskIndicator"/>), reused rather than duplicated. Null for a
    /// row with no path (Shimcache's packaged MSIX/APPX rows, an Amcache entry the hive left blank) —
    /// there is nothing to verify, and a "no binary path to check" status would misreport that as a
    /// finding about the row rather than an absence of the field it never had.</summary>
    /// <summary>internal (not private) so the pure field-mapping logic is unit-testable without a
    /// live Windows host or a synthetic registry hive.</summary>
    internal static (string? Status, string? Signer, string? Risk) SignatureFieldsFor(string? path)
    {
        if (path is null)
            return (null, null, null);
        var sig = AuthenticodeVerifier.Verify(path);
        return (sig.Status.ToString(), sig.Signer, AuthenticodeVerifier.RiskIndicator(path, sig.Status));
    }

    /// <summary>Amcache SHA1 fields are conventionally a "0000"-prefixed 40-hex-char SHA1 (44 chars
    /// total) — strip the prefix so the fact carries a plain hash. Anything shorter/unprefixed is
    /// passed through as-is rather than mangled.</summary>
    private static string? StripSha1Prefix(string? raw) =>
        raw is { Length: >= 44 } && raw.StartsWith("0000", StringComparison.Ordinal) ? raw[4..] : raw;

    // ---- Shimcache -----------------------------------------------------------------------------

    public static IReadOnlyList<Fact> CollectShimcache(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Windows)
            return Array.Empty<Fact>();

        var systemPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "config", "SYSTEM");
        var hive = WindowsHiveAccess.TryOpenHive(moduleId, context, raw, systemPath, ShimcacheSub);
        if (hive is null)
            return Array.Empty<Fact>();

        var controlSet = WindowsHiveAccess.ResolveCurrentControlSet(hive, moduleId, context);
        var key = hive.GetKey($@"{controlSet}\Control\Session Manager\AppCompatCache");
        var value = key?.Values.FirstOrDefault(v => v.ValueName.Equals("AppCompatCache", StringComparison.OrdinalIgnoreCase));
        if (value is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{ShimcacheSub}: no Shimcache data was found in the SYSTEM registry file. '{controlSet}\\Control\\Session Manager\\AppCompatCache' value not found in " +
                "this SYSTEM hive — skipped. Empty result, not a guess.");
            return Array.Empty<Fact>();
        }

        // ShimcacheParser is documented as pure/fail-closed, but this is attacker-controlled seized-
        // device data (§4.3) — the same "inner construction-site catch + outer RunTier net" double
        // isolation WindowsHiveAccess.TryOpenHive already applies to hive parsing, applied here too
        // so a still-unforeseen parser exception degrades to an empty Shimcache result (prior
        // entries from THIS tier's own emitted facts are kept — nothing has been added to `facts`
        // yet at this point in the call, so there is nothing to lose) rather than only being caught
        // one level up at the whole-tier boundary.
        IReadOnlyList<ShimcacheParser.Entry>? entries;
        try
        {
            entries = ShimcacheParser.Parse(value.ValueDataRaw);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{ShimcacheSub}: the Shimcache data could not be read. The AppCompatCache blob failed to parse ({ex.GetType().Name}) — " +
                "failed closed: empty result rather than a partially-decoded or crashed tier.");
            return Array.Empty<Fact>();
        }
        if (entries is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{ShimcacheSub}: the Shimcache data is in a format this scan does not read. The AppCompatCache blob header signature was not recognised as Windows 10 — " +
                "XP/Vista/7/8/8.1 use different entry layouts this v1 parser does not attempt. Failed closed: " +
                "empty result rather than a guessed decode.");
            return Array.Empty<Fact>();
        }

        var facts = new List<Fact>(Math.Min(entries.Count, FactCap));
        AuthenticodeVerifier.Prewarm(entries.Take(FactCap).Select(e => e.Path), context.CapWorkers(Environment.ProcessorCount), ct);
        foreach (var entry in entries.Take(FactCap))
        {
            ct.ThrowIfCancellationRequested();
            var sig = SignatureFieldsFor(entry.Path);
            facts.Add(new Fact(moduleId, ShimcacheSub, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["path"] = entry.Path,
                    // A PACKAGED (MSIX/APPX) app has no path in this artifact — Windows writes a package
                    // descriptor into the same slot. Those fields are decoded into their own columns
                    // (CLAUDE.md §4A) instead of being dumped into `path`, which is what 194 of this
                    // host's 442 rows used to do. The raw descriptor is carried verbatim so 100% of the
                    // evidentiary record survives the decode.
                    ["package_name"] = entry.Package?.PackageFamilyName,
                    ["package_version"] = entry.Package?.PackageVersion,
                    ["package_publisher_id"] = entry.Package?.PublisherId,
                    ["architecture"] = entry.Package?.Architecture,
                    ["target_os_version"] = entry.Package?.TargetOsVersion,
                    ["raw_entry"] = entry.Package?.RawDescriptor,
                    ["last_modified_utc"] = entry.LastModifiedUtc?.UtcDateTime.ToString("o"),
                    ["executed_heuristic"] = entry.ExecutedHeuristic?.ToString(),
                    ["signature_status"] = sig.Status,
                    ["signature_signer"] = sig.Signer,
                    ["risk_indicator"] = sig.Risk,
                }));
        }

        var packaged = entries.Take(FactCap).Count(e => e.Package is not null);
        if (packaged > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{ShimcacheSub}: {packaged:N0} of {facts.Count:N0} entries are Store-style app packages, not files. They describe a packaged (MSIX/APPX) " +
                "application rather than a file on disk. Windows writes a tab-separated package descriptor " +
                "into the same slot it otherwise uses for a path, so those rows carry no path — they report " +
                "package_name, package_version, package_publisher_id, architecture and target_os_version " +
                "instead, with the descriptor kept verbatim in raw_entry. Until this build those rows printed " +
                "the undecoded descriptor in the path column, which read as a corrupt path rather than as the " +
                "package identity it is; nothing was lost then and nothing is added now beyond the decode.");

        // R3-2 (2026-09-21). A RECOGNISED but EMPTY cache used to produce zero rows and zero words,
        // which is the one shape this codebase's own real-host gate says must never be silent: it is
        // indistinguishable from a broken collector. It is also evidence in its own right. Verified on
        // the real host: `AppCompatCache` read `34000000` followed by 48 zero bytes — a valid Windows 10
        // 1809+ header with NOT ONE entry behind it. Windows only flushes this cache to the hive at
        // SHUTDOWN, so an empty one means the execution history it held has been discarded since the
        // last clean shutdown — ordinarily by a reboot, and this is also exactly what clearing it looks
        // like. An examiner shown nothing would conclude the artifact was never read.
        //
        // This is the answer to "R3-2 measured 0 against a projected 64" (W18): the signer rule did not
        // fail and was never reached. W11 read 1,024 entries off a SYSTEM hive written before a reboot;
        // by W18 that hive had been rewritten with an empty cache. Nothing was wrong with the rule.
        if (facts.Count == 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{ShimcacheSub}: the Shimcache data is present but holds no entries. The AppCompatCache value exists and its header parsed without error, but it " +
                $"contains zero entries ({value.ValueDataRaw.Length:N0} byte(s) of blob). This is a real, " +
                "reportable state, not a failed read and not an unsupported format — both of those are " +
                "disclosed separately above. Windows flushes this cache to the hive at shutdown, so an " +
                "empty one means every execution record it held has been discarded since the last normal " +
                "shutdown. The ordinary cause is a reboot; deliberate clearing of execution history looks " +
                "the same from here, and this artifact cannot tell the two apart. Absence of Shimcache " +
                "rows in this report means the cache was empty, not that nothing was executed.");

        if (facts.Count > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{ShimcacheSub}: the 'executed' marker is an estimate on all {facts.Count:N0} entries. executed_heuristic is a heuristic — Windows 10 " +
                "signals execution with the last 4 bytes of the opaque trailing data == 1, not a real bitfield " +
                "like Windows 8.x's InsertFlags. Treat it as supporting evidence only, per Mandiant/EZ. This " +
                "sentence used to be repeated verbatim in a 'ceiling' column on every row; a limitation of the " +
                "artifact belongs in this log, which is the chain-of-custody record, not in the evidence table.");
        return facts;
    }
}
