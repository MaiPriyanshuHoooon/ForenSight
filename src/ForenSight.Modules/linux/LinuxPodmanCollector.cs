using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Common;
using Microsoft.Data.Sqlite;

namespace ForenSight.Modules.Linux;

// Gateway #21 §10.2: podman's containers.json `layer` field IS the container->layer join, no
// database needed. Shared between Live (metadata + upper-layer inventory) and Lab (full layer walk).
internal readonly record struct PodmanContainerRecord(string Id, string Names, string Image, string Layer, string Created);

// Measured on the real VM: db.sql's ContainerState.State/ExitCode SUMMARY columns stay 0 even for
// a container that exited 42 — only the embedded JSON blob carries the real exited/exitCode/times.
internal readonly record struct PodmanStateInfo(bool? Exited, int? ExitCode, string? StartedAt, string? FinishedAt, int? Pid);

internal static class LinuxPodmanCollector
{
    internal const string SubContainer = "Podman Container";
    internal const string SubLog = "Podman Container Log";
    internal const string SubUpperLayer = "Podman Upper Layer";
    internal const string SubVolume = "Podman Volume";
    private const int MaxContainers = 5_000;
    // Same posture as Docker's: the read window is a work bound, ContainerLogRules is what decides
    // what gets collected (Gateway #21 amendment, 2026-09-02).
    internal const int LogScanLines = ContainerLogRules.MaxLinesScannedPerContainer;
    private const int MaxUpperLayerEntries = 100_000;

    public static bool RootExists(string storageRoot) => Directory.Exists(storageRoot);

    /// <summary>The module whose Lab-tier layer walk (<c>LinuxPodmanLabCollector</c>) separates a
    /// container's upper-layer changes from its image baseline and its deletions (whiteouts). When
    /// it is in the run, this Live-tier upper-layer inventory stands down — see the delegation note
    /// in <see cref="CollectLiveAsync"/>.</summary>
    internal const string ContainersLabOwnerModule = "linux.containers.lab";

    public static async Task<IReadOnlyList<Fact>> CollectLiveAsync(
        string moduleId, string storageRoot, bool rootless, string scratchDir, CollectionContext context, CancellationToken ct)
    {
        var facts = new List<Fact>();
        var records = ListContainers(moduleId, storageRoot, context);
        var states = await QueryContainerStatesAsync(moduleId, storageRoot, scratchDir, context, ct);

        // One artifact, one module. Measured on the real host: this Live-tier walk and the Lab
        // tier's own upper-layer walk (Podman Container Changes + Podman Deleted File (Whiteout))
        // report the IDENTICAL diff directory of the IDENTICAL upper layer — a 100% overlap in both
        // directions, with the Lab tier's split classification (separating whiteouts) strictly
        // richer. Conditional on the run's composition, never unconditional: an operator who selects
        // ONLY linux.containers (no --lab) still gets the full upper-layer inventory, just from this
        // thinner source — this is the ONLY invocation shape where it has anything to report.
        //
        // Safe against the Lab tier's own layers.json dependency: LinuxPodmanLabCollector unions
        // each container's upper layer into the set it walks regardless of whether layers.json
        // parsed, so "the Lab module is in this run" and "the Lab module covers every upper layer"
        // cannot come apart the way they could for a module whose coverage depended on a second,
        // independently-fragile file.
        var delegateToLab = context.ModuleIdsInRun.Contains(ContainersLabOwnerModule);
        if (delegateToLab && records.Count > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubUpperLayer}: NOT collected here this run — '{ContainersLabOwnerModule}' is also in this " +
                "scan and reports the identical upper-layer content, split into 'Podman Container Changes' (what " +
                "the container wrote) and 'Podman Deleted File (Whiteout)' (what it deleted) rather than one " +
                "undifferentiated list. On a measured host both surfaces returned an identical set of entries. " +
                $"Run this module WITHOUT '{ContainersLabOwnerModule}' (Live Triage without --lab) and the " +
                "upper-layer surface is collected here instead — nothing is lost, only de-duplicated.");

        foreach (var rec in records)
        {
            states.TryGetValue(rec.Id, out var state);
            facts.Add(BuildContainerFact(moduleId, rec, storageRoot, rootless, state, context));

            var logPath = Path.Combine(storageRoot, "overlay-containers", rec.Id, "userdata", "ctr.log");
            facts.AddRange(ReadCriLog(moduleId, context, logPath, rec.Id, LogScanLines));

            if (!delegateToLab)
            {
                var diffDir = Path.Combine(storageRoot, "overlay", rec.Layer, "diff");
                facts.AddRange(InventoryUpperLayer(moduleId, context, diffDir, rec.Id, rec.Layer));
            }
        }

        facts.AddRange(CollectVolumesInventory(moduleId, storageRoot, context));
        DiscloseStateDb(moduleId, storageRoot, states.Count, context);
        return facts;
    }

    // db.sql (SQLite, podman >= 5 — already in the approved v1 JSON+SQLite scope, §6.4) carries the
    // ONLY source of running/exit-code state; containers.json/images.json/layers.json do not.
    internal static async Task<Dictionary<string, PodmanStateInfo>> QueryContainerStatesAsync(
        string moduleId, string storageRoot, string scratchDir, CollectionContext context, CancellationToken ct)
    {
        var result = new Dictionary<string, PodmanStateInfo>(StringComparer.Ordinal);
        var dbPath = Path.Combine(storageRoot, "db.sql");
        using var conn = await BrowserSqliteAcquisition.OpenAsync(dbPath, scratchDir, moduleId, SubContainer, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode));
        if (conn is null)
            return result;

        try
        {
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT ID, JSON FROM ContainerState LIMIT 5000;";
            using var reader = await cmd.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                var id = reader.GetString(0);
                try
                {
                    using var doc = JsonDocument.Parse(reader.GetString(1));
                    var root = doc.RootElement;
                    var pid = root.TryGetProperty("pid", out var p) && p.ValueKind == JsonValueKind.Number ? p.GetInt32() : (int?)null;
                    var exitCode = root.TryGetProperty("exitCode", out var ec) && ec.ValueKind == JsonValueKind.Number ? ec.GetInt32() : (int?)null;
                    result[id] = new PodmanStateInfo(JsonHelpers.GetBool(root, "exited"), exitCode,
                        JsonHelpers.GetString(root, "startedTime"), JsonHelpers.GetString(root, "finishedTime"), pid);
                }
                catch (JsonException) { } // one malformed state blob — isolate, keep other containers' state
            }
        }
        catch (SqliteException ex) when (!ct.IsCancellationRequested && ex.SqliteErrorCode is not (9 or 23))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubContainer}: querying ContainerState in '{dbPath}' failed ({ex.GetType().Name}) — " +
                "running/exit-code state omitted, identity facts unaffected.");
        }
        catch (SqliteException ex) when (!ct.IsCancellationRequested && SubArtifactRunner.HostileReason(ex) is { } why)
        {
            // Not under a SubArtifactRunner: disclose this store's stop here so the rest of the tier survives.
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{SubContainer}: '{dbPath}' skipped — {why}");
        }
        return result;
    }

    internal static List<PodmanContainerRecord> ListContainers(string moduleId, string storageRoot, CollectionContext context)
    {
        var path = Path.Combine(storageRoot, "overlay-containers", "containers.json");
        if (!File.Exists(path))
            return new List<PodmanContainerRecord>();

        try
        {
            using var stream = File.OpenRead(path);
            using var doc = JsonDocument.Parse(BoundedFileReader.ReadAllBytesCapped(stream));
            var records = new List<PodmanContainerRecord>();
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
                return records;

            foreach (var item in doc.RootElement.EnumerateArray().Take(MaxContainers))
            {
                var id = JsonHelpers.GetString(item, "id");
                var layer = JsonHelpers.GetString(item, "layer");
                if (id is null || layer is null) continue;

                var names = item.TryGetProperty("names", out var namesArr) && namesArr.ValueKind == JsonValueKind.Array
                    ? string.Join(",", namesArr.EnumerateArray().Select(n => n.GetString()))
                    : "";
                records.Add(new PodmanContainerRecord(id, names, JsonHelpers.GetString(item, "image") ?? "", layer, JsonHelpers.GetString(item, "created") ?? ""));
            }
            return records;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubContainer}: '{path}' unreadable/malformed ({ex.GetType().Name}) — skipped.");
            return new List<PodmanContainerRecord>();
        }
    }

    private static Fact BuildContainerFact(
        string moduleId, PodmanContainerRecord rec, string storageRoot, bool rootless, PodmanStateInfo state, CollectionContext context)
    {
        var fields = new Dictionary<string, string?>
        {
            ["container_id"] = rec.Id,
            ["names"] = rec.Names,
            ["image"] = rec.Image,
            ["layer"] = rec.Layer,
            ["created"] = rec.Created,
            ["rootless"] = rootless.ToString(),
            ["storage_root"] = storageRoot,
            // From db.sql's ContainerState.JSON (§10.2 amendment) — the outer State/ExitCode SUMMARY
            // columns were measured to stay 0 even for an exited-42 container, so only the embedded
            // JSON blob is trustworthy here.
            ["running"] = state.Exited is { } exited ? (!exited).ToString() : null,
            ["exit_code"] = state.ExitCode?.ToString(),
            ["started_at"] = state.StartedAt,
            ["finished_at"] = state.FinishedAt,
            ["pid"] = state.Pid?.ToString(),
        };
        MergeOciSpec(fields, storageRoot, rec.Id, moduleId, context);
        return new Fact(moduleId, SubContainer, FactClassification.SystemContextMetric, fields);
    }

    private static void MergeOciSpec(Dictionary<string, string?> fields, string storageRoot, string id, string moduleId, CollectionContext context)
    {
        var specPath = Path.Combine(storageRoot, "overlay-containers", id, "userdata", "config.json");
        if (!File.Exists(specPath))
            return;
        try
        {
            using var stream = File.OpenRead(specPath);
            using var doc = JsonDocument.Parse(BoundedFileReader.ReadAllBytesCapped(stream));
            var root = doc.RootElement;
            var process = root.TryGetProperty("process", out var p) ? p : default;

            fields["process_args"] = process.ValueKind == JsonValueKind.Object && process.TryGetProperty("args", out var args) && args.ValueKind == JsonValueKind.Array
                ? string.Join(" ", args.EnumerateArray().Select(a => JsonHelpers.SafeScalar(a, "process_args", moduleId, context.Footprint)))
                : null;
            fields["process_env_key_names"] = process.ValueKind == JsonValueKind.Object && process.TryGetProperty("env", out var env) && env.ValueKind == JsonValueKind.Array
                ? string.Join(",", env.EnumerateArray().Select(e => e.GetString()?.Split('=', 2)[0]))
                : null; // Q5: key names only, never values
            fields["cwd"] = JsonHelpers.GetString(process, "cwd");

            fields["mounts_summary"] = root.TryGetProperty("mounts", out var mounts) && mounts.ValueKind == JsonValueKind.Array
                ? string.Join(" | ", mounts.EnumerateArray().Take(50)
                    .Select(m => $"{JsonHelpers.GetString(m, "destination")}<-{JsonHelpers.GetString(m, "source")}"))
                : null;

            fields["namespaces"] = root.TryGetProperty("linux", out var linux) && linux.ValueKind == JsonValueKind.Object &&
                                    linux.TryGetProperty("namespaces", out var ns) && ns.ValueKind == JsonValueKind.Array
                ? string.Join(",", ns.EnumerateArray().Select(n => JsonHelpers.GetString(n, "type")))
                : null;
            fields["oci_spec_source_file"] = specPath;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubContainer}: OCI spec '{specPath}' unreadable/malformed ({ex.GetType().Name}) — process/mounts fields omitted.");
        }
    }

    /// <summary>The message inside one CRI <c>k8s-file</c> line
    /// ("&lt;RFC3339Nano&gt; stdout|stderr F|P &lt;message&gt;"), so the rules see what the container
    /// printed rather than the timestamp/stream envelope. A line that does not split into the expected
    /// four parts is handed over whole — the safe direction, since it can only make a line more likely
    /// to match a rule, never less.</summary>
    private static string? CriMessageOf(string raw)
    {
        var parts = raw.Split(' ', 4);
        return parts.Length > 3 ? parts[3] : raw;
    }

    internal static IReadOnlyList<Fact> ReadCriLog(string moduleId, CollectionContext context, string logPath, string containerId, int maxLines)
    {
        var lines = LinuxTextLogReader.ReadLinesCapped(
            moduleId, context, logPath, SubLog, maxLines, out var fileBytes, out var totalLines);
        if (lines is null)
            return Array.Empty<Fact>();

        var rulesApplied = !context.AllContainerLogsOptIn;
        var tally = new ContainerLogRules.Tally();
        var kept = ContainerLogRules.Apply(lines, CriMessageOf, rulesApplied, tally);

        var facts = new List<Fact>();
        foreach (var (raw, matchedRule) in kept)
        {
            // CRI k8s-file format: "<RFC3339Nano> stdout|stderr F|P <message>"
            var parts = raw.Split(' ', 4);
            facts.Add(new Fact(moduleId, SubLog, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["container_id"] = containerId,
                ["time"] = parts.Length > 0 ? parts[0] : null,
                ["stream"] = parts.Length > 1 ? parts[1] : null,
                ["log"] = EncryptionScan.Sanitize(parts.Length > 3 ? parts[3] : raw),
                ["matched_rule"] = matchedRule,
                ["source_file"] = logPath,
            }));
        }

        var readTruncated = totalLines > maxLines;
        facts.Add(ContainerLogRules.BuildSummaryFact(
            moduleId, "podman", containerId, logPath, fileBytes, totalLines, readTruncated, tally, rulesApplied));
        if (rulesApplied && tally.Scanned > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                tally.DescribeFile(SubLog, containerId, logPath, fileBytes, readTruncated));
        return facts;
    }

    internal static IReadOnlyList<Fact> InventoryUpperLayer(string moduleId, CollectionContext context, string diffDir, string containerId, string layerId)
    {
        if (!Directory.Exists(diffDir))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        try
        {
            var options = new EnumerationOptions { IgnoreInaccessible = true, RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
            foreach (var path in Directory.EnumerateFileSystemEntries(diffDir, "*", options).Take(MaxUpperLayerEntries))
            {
                var isDir = false;
                long size = 0;
                string? mtime = null;
                try
                {
                    isDir = File.GetAttributes(path).HasFlag(FileAttributes.Directory);
                    if (!isDir) size = new FileInfo(path).Length;
                    mtime = File.GetLastWriteTimeUtc(path).ToString("O");
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

                facts.Add(new Fact(moduleId, SubUpperLayer, FactClassification.SystemContextMetric, new Dictionary<string, string?>
                {
                    ["container_id"] = containerId,
                    ["layer_id"] = layerId,
                    ["path"] = path,
                    ["entry_kind"] = isDir ? "directory" : "file",
                    ["size_bytes"] = isDir ? null : size.ToString(),
                    ["mtime_utc"] = mtime,
                }));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubUpperLayer}: walking '{diffDir}' failed ({ex.GetType().Name}) — skipped.");
        }
        return facts;
    }

    private static IReadOnlyList<Fact> CollectVolumesInventory(string moduleId, string storageRoot, CollectionContext context)
    {
        var volumesDir = Path.Combine(storageRoot, "volumes");
        if (!Directory.Exists(volumesDir))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        try
        {
            foreach (var volDir in Directory.EnumerateDirectories(volumesDir).Take(2_000))
            {
                var dataDir = Path.Combine(volDir, "_data");
                var (count, totalBytes) = LinuxDockerCollector.InventorySummary(dataDir);
                facts.Add(new Fact(moduleId, SubVolume, FactClassification.SystemContextMetric, new Dictionary<string, string?>
                {
                    ["name"] = Path.GetFileName(volDir),
                    ["path"] = dataDir,
                    ["entry_count"] = count.ToString(),
                    ["total_size_bytes"] = totalBytes.ToString(),
                }));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubVolume}: listing '{volumesDir}' failed ({ex.GetType().Name}) — skipped.");
        }
        return facts;
    }

    private static void DiscloseStateDb(string moduleId, string storageRoot, int statesFound, CollectionContext context)
    {
        var sqlPath = Path.Combine(storageRoot, "db.sql");
        var boltPath = Path.Combine(storageRoot, "libpod", "bolt_state.db");
        if (File.Exists(sqlPath))
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Podman state DB: '{sqlPath}' is SQLite (podman >= 5) — queried for {statesFound} container(s)' " +
                "running/exit-code/started/finished state (ContainerState.JSON). containers.json carries " +
                "identity only; state genuinely lives nowhere else.");
        else if (File.Exists(boltPath))
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Podman state DB: '{boltPath}' is BoltDB (podman <= 4) — a Go B+tree format this build does " +
                "not parse (Gateway #21 §6.4 disclosed ceiling). containers.json/images.json/layers.json " +
                "still carry the container/image/layer facts this module collects.");
    }
}
