using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Linux;

// Gateway #21 §4.1/§10.1: Docker 29 is containerd-backed — config.v2.json/hostconfig.json/logs are
// plain JSON, but layer contents sit behind a containerd BoltDB this build does not parse (disclosed, never silent).
internal static class LinuxDockerCollector
{
    private const string SubContainer = "Docker Container";
    private const string SubLog = "Docker Container Log";
    private const string SubVolume = "Docker Volume";
    private const string SubSocket = "Docker Daemon Socket";
    private const int MaxContainers = 5_000;
    // ONE log pass, in the Live tier. The Gateway #21 amendment removed the Live-tail/Lab-full split:
    // with an indicator ruleset the tier no longer changes what a log can yield, and LinuxTextLogReader
    // reads the whole file either way (its bound is bytes, not lines), so a second Lab pass cost a
    // second classification of the same bytes and emitted a SECOND, identical Container Log Summary
    // per container — measured on the real host as 10 summaries for 5 logs.
    private const int LogScanLines = ContainerLogRules.MaxLinesScannedPerContainer;

    public static bool RootExists(string dockerRoot) => Directory.Exists(dockerRoot);

    public static IReadOnlyList<Fact> CollectLive(string moduleId, string dockerRoot, CollectionContext context)
    {
        var facts = new List<Fact>();
        if (!context.AllContainerLogsOptIn)
            ContainerLogRules.DiscloseRuleset(moduleId, SubLog, context);
        facts.AddRange(CollectContainers(moduleId, dockerRoot, context, LogScanLines));
        facts.AddRange(CollectVolumesInventory(moduleId, dockerRoot, context));
        facts.Add(CollectSocketPresence(moduleId, context));
        DiscloseLayerCeiling(moduleId, dockerRoot, context);
        return facts;
    }

    /// <summary>Lab no longer re-reads container logs. Its former job — "the full log parse" — was
    /// Gateway #21 §7 Q1, which the 2026-09-02 amendment superseded; the Live tier now reads the same
    /// bytes under the same ruleset, so this pass only duplicated every Container Log Summary. Lab
    /// keeps its real differentiators: the full lower+upper layer walk, whiteouts and hashing.</summary>
    public static void DiscloseLabLogsCoveredByLiveTier(string moduleId, string dockerRoot, CollectionContext context)
    {
        if (!EnumerateContainerDirs(moduleId, dockerRoot, context).Any())
            return;
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{SubLog}: not re-read by the Lab tier. Since the Gateway #21 amendment (2026-09-02) container " +
            "logs are collected once, by the Live 'Containers' module, under the security-indicator ruleset — " +
            "the Lab tier's former 'full log parse' was Q1, which that amendment superseded, and repeating it " +
            "here produced a second identical 'Container Log Summary' for every container. If this scan " +
            "selected only the Lab module, re-run including 'linux.containers' to collect log lines.");
    }

    private static IEnumerable<string> EnumerateContainerDirs(string moduleId, string dockerRoot, CollectionContext context)
    {
        var containersDir = Path.Combine(dockerRoot, "containers");
        if (!Directory.Exists(containersDir))
            return Array.Empty<string>();
        try
        {
            return Directory.EnumerateDirectories(containersDir).Take(MaxContainers).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"{SubContainer}: listing '{containersDir}' failed ({ex.GetType().Name}) — skipped.");
            return Array.Empty<string>();
        }
    }

    private static IReadOnlyList<Fact> CollectContainers(string moduleId, string dockerRoot, CollectionContext context, int logTailLines)
    {
        var facts = new List<Fact>();
        foreach (var containerDir in EnumerateContainerDirs(moduleId, dockerRoot, context))
        {
            var id = Path.GetFileName(containerDir);
            var configPath = Path.Combine(containerDir, "config.v2.json");
            var hostconfigPath = Path.Combine(containerDir, "hostconfig.json");

            var configFact = TryParseContainer(moduleId, id, configPath, hostconfigPath, context);
            if (configFact is not null)
                facts.Add(configFact);

            var logPath = Path.Combine(containerDir, $"{id}-json.log");
            facts.AddRange(ReadJsonLog(moduleId, context, logPath, id, logTailLines));
        }
        return facts;
    }

    /// <summary>The message inside one Docker json-file line. The rules must see what the container
    /// actually printed, not the JSON envelope around it — otherwise every line would carry the
    /// literal words "log", "stream" and "time" and the ruleset would be matching our own wrapper.
    /// A line that will not parse is handed over whole, which is the safe direction: it can only make
    /// a line MORE likely to match a rule, never less.</summary>
    private static string? MessageOf(string rawJsonLine)
    {
        try
        {
            using var doc = JsonDocument.Parse(rawJsonLine);
            return JsonHelpers.GetString(doc.RootElement, "log") ?? rawJsonLine;
        }
        catch (JsonException) { return rawJsonLine; }
    }

    private static Fact? TryParseContainer(string moduleId, string id, string configPath, string hostconfigPath, CollectionContext context)
    {
        if (!File.Exists(configPath))
            return null;

        JsonDocument config;
        try
        {
            using var stream = File.OpenRead(configPath);
            config = JsonDocument.Parse(BoundedFileReader.ReadAllBytesCapped(stream));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubContainer}: '{configPath}' unreadable/malformed ({ex.GetType().Name}) — skipped.");
            return null;
        }
        using var _ = config;
        var root = config.RootElement;
        var state = root.TryGetProperty("State", out var s) ? s : default;
        var cfg = root.TryGetProperty("Config", out var c) ? c : default;

        var envKeys = cfg.ValueKind == JsonValueKind.Object && cfg.TryGetProperty("Env", out var envArr) && envArr.ValueKind == JsonValueKind.Array
            ? string.Join(",", envArr.EnumerateArray()
                .Select(e => e.GetString())
                .Where(e => e is not null)
                .Select(e => e!.Split('=', 2)[0]))
            : null;

        var fields = new Dictionary<string, string?>
        {
            ["container_id"] = id,
            ["name"] = JsonHelpers.GetString(root, "Name"),
            ["image_digest"] = JsonHelpers.GetString(root, "Image"),
            ["image_ref"] = JsonHelpers.GetString(cfg, "Image"),
            ["created"] = JsonHelpers.GetString(root, "Created"),
            ["state_running"] = JsonHelpers.GetBool(state, "Running")?.ToString(),
            ["state_exit_code"] = state.ValueKind == JsonValueKind.Object && state.TryGetProperty("ExitCode", out var ec) ? ec.GetRawText() : null,
            ["state_pid"] = state.ValueKind == JsonValueKind.Object && state.TryGetProperty("Pid", out var pid) ? pid.GetRawText() : null,
            ["state_started_at"] = JsonHelpers.GetString(state, "StartedAt"),
            ["state_finished_at"] = JsonHelpers.GetString(state, "FinishedAt"),
            ["log_path"] = JsonHelpers.GetString(root, "LogPath"),
            ["env_key_names"] = envKeys, // Q5: presence + key names only, never values
            ["config_source_file"] = configPath,
        };

        MergeHostConfig(fields, hostconfigPath, moduleId, context);

        return new Fact(moduleId, SubContainer, FactClassification.SystemContextMetric, fields);
    }

    private static void MergeHostConfig(Dictionary<string, string?> fields, string hostconfigPath, string moduleId, CollectionContext context)
    {
        if (!File.Exists(hostconfigPath))
            return;
        try
        {
            using var stream = File.OpenRead(hostconfigPath);
            using var doc = JsonDocument.Parse(BoundedFileReader.ReadAllBytesCapped(stream));
            var root = doc.RootElement;
            fields["privileged"] = JsonHelpers.GetBool(root, "Privileged")?.ToString();
            fields["network_mode"] = JsonHelpers.GetString(root, "NetworkMode");
            fields["pid_mode"] = JsonHelpers.GetString(root, "PidMode");
            fields["readonly_rootfs"] = JsonHelpers.GetBool(root, "ReadonlyRootfs")?.ToString();
            fields["binds"] = root.TryGetProperty("Binds", out var binds) && binds.ValueKind == JsonValueKind.Array
                ? string.Join(" | ", binds.EnumerateArray().Select(b => JsonHelpers.SafeScalar(b, "binds", moduleId, context.Footprint)))
                : null;
            fields["cap_add"] = root.TryGetProperty("CapAdd", out var capAdd) && capAdd.ValueKind == JsonValueKind.Array
                ? string.Join(",", capAdd.EnumerateArray().Select(c => c.GetString()))
                : null;
            fields["hostconfig_source_file"] = hostconfigPath;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubContainer}: '{hostconfigPath}' unreadable/malformed ({ex.GetType().Name}) — Binds/Privileged/etc. omitted.");
        }
    }

    private static IReadOnlyList<Fact> ReadJsonLog(string moduleId, CollectionContext context, string logPath, string containerId, int maxLines)
    {
        var lines = LinuxTextLogReader.ReadLinesCapped(
            moduleId, context, logPath, SubLog, maxLines, out var fileBytes, out var totalLines);
        if (lines is null)
            return Array.Empty<Fact>();

        var rulesApplied = !context.AllContainerLogsOptIn;
        var tally = new ContainerLogRules.Tally();
        var kept = ContainerLogRules.Apply(lines, MessageOf, rulesApplied, tally);

        var facts = new List<Fact>();
        foreach (var (raw, matchedRule) in kept)
        {
            string? logMsg = null, stream = null, time = null;
            try
            {
                using var doc = JsonDocument.Parse(raw);
                logMsg = JsonHelpers.GetString(doc.RootElement, "log");
                stream = JsonHelpers.GetString(doc.RootElement, "stream");
                time = JsonHelpers.GetString(doc.RootElement, "time");
            }
            catch (JsonException) { logMsg = EncryptionScan.Sanitize(raw); }

            facts.Add(new Fact(moduleId, SubLog, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["container_id"] = containerId,
                ["stream"] = stream,
                ["time"] = time,
                ["log"] = EncryptionScan.Sanitize(logMsg),
                // Which enumerated rule admitted this line. An examiner can re-run that one rule
                // against the original file and reproduce this exact fact.
                ["matched_rule"] = matchedRule,
                ["source_file"] = logPath,
            }));
        }

        var readTruncated = totalLines > maxLines;
        facts.Add(ContainerLogRules.BuildSummaryFact(
            moduleId, "docker", containerId, logPath, fileBytes, totalLines, readTruncated, tally, rulesApplied));
        if (rulesApplied && tally.Scanned > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                tally.DescribeFile(SubLog, containerId, logPath, fileBytes, readTruncated));
        return facts;
    }

    private static IReadOnlyList<Fact> CollectVolumesInventory(string moduleId, string dockerRoot, CollectionContext context)
    {
        var volumesDir = Path.Combine(dockerRoot, "volumes");
        if (!Directory.Exists(volumesDir))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        try
        {
            foreach (var volDir in Directory.EnumerateDirectories(volumesDir).Take(2_000))
            {
                var dataDir = Path.Combine(volDir, "_data");
                var (count, totalBytes) = InventorySummary(dataDir);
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

    internal static (int Count, long TotalBytes) InventorySummary(string dir)
    {
        if (!Directory.Exists(dir))
            return (0, 0);
        var count = 0;
        long total = 0;
        try
        {
            var options = new EnumerationOptions { IgnoreInaccessible = true, RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
            foreach (var f in Directory.EnumerateFiles(dir, "*", options).Take(200_000))
            {
                count++;
                try { total += new FileInfo(f).Length; } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return (count, total);
    }

    private static Fact CollectSocketPresence(string moduleId, CollectionContext context)
    {
        const string sockPath = "/var/run/docker.sock";
        var exists = File.Exists(sockPath);
        string? mode = null, mtime = null;
        if (exists && OperatingSystem.IsLinux())
        {
            try
            {
                mode = File.GetUnixFileMode(sockPath).ToString();
                mtime = File.GetLastWriteTimeUtc(sockPath).ToString("O");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }

        // §5.3 hard no: existence/mode/mtime only via stat() — this socket is NEVER opened/connected to.
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{SubSocket}: checked presence of '{sockPath}' via stat() only — never opened or connected to " +
            "(Gateway #21 §5.3: a live daemon call would be an unbounded write-by-proxy on the evidence host " +
            "and requires trusting attacker-controlled code on a compromised target).");

        return new Fact(moduleId, SubSocket, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["path"] = sockPath,
            ["exists"] = exists.ToString(),
            ["mode"] = mode,
            ["mtime_utc"] = mtime,
        });
    }

    // Q5: presence + registry hostnames only — the base64 auth blob/identity token is never read.
    public static Fact? CollectRegistryCreds(string moduleId, string home, CollectionContext context)
    {
        var path = Path.Combine(home, ".docker", "config.json");
        if (!File.Exists(path))
            return null;
        try
        {
            using var stream = File.OpenRead(path);
            using var doc = JsonDocument.Parse(BoundedFileReader.ReadAllBytesCapped(stream, 1024 * 1024));
            var registries = doc.RootElement.TryGetProperty("auths", out var auths) && auths.ValueKind == JsonValueKind.Object
                ? string.Join(",", auths.EnumerateObject().Select(p => p.Name))
                : null;
            return new Fact(moduleId, "Docker Registry Credentials", FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["source_file"] = path,
                ["registries"] = registries,
                ["note"] = "Credential values (base64 auth blob, identity token) are never read — presence and registry hostnames only.",
            });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Docker Registry Credentials: '{path}' unreadable/malformed ({ex.GetType().Name}) — skipped.");
            return null;
        }
    }

    private static void DiscloseLayerCeiling(string moduleId, string dockerRoot, CollectionContext context)
    {
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Docker layer ceiling: '{dockerRoot}' is containerd-backed (storage driver 'overlayfs', no " +
            "'image/overlay2/layerdb' present) — image and layer metadata live in containerd's " +
            "'/var/lib/containerd/io.containerd.metadata.v1.bolt/meta.db', a Go BoltDB B+tree this build does " +
            "not parse (Gateway #21 §10.1/§10.3). Container IDENTITY (name, image ref/digest, state, exit " +
            "code, mounts, env key names) is collected in full from config.v2.json/hostconfig.json. Layer " +
            "CONTENTS — the writable layer's dropped files — are NOT reachable through this module on this " +
            "host. '/var/lib/docker/rootfs/overlayfs/<id>' is the live MERGED mount for a running container " +
            "and is never walked (Gateway #21 §5.4 forbids walking merged/). This is a disclosed v1 ceiling, " +
            "not a silent empty: a Docker host must not read as 'no dropped files' when the truth is 'we " +
            "could not look'.");
    }
}
