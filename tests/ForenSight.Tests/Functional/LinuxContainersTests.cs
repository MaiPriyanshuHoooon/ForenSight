using ForenSight.Core;
using ForenSight.Modules.Linux;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #21 (docs/gateways/linux-container-artifacts.md), Option B. Synthetic on-disk fixtures
/// only — never real case data, no real container runtime needed.
/// </summary>
public sealed class LinuxContainersTests
{
    private static CollectionContext Ctx(FootprintLog? footprint = null, bool allContainerLogs = false) => new()
    {
        TargetPath = "/tmp",
        OutputDirectory = Path.GetTempPath(),
        Progress = new ProgressBroadcaster(),
        Footprint = footprint ?? new FootprintLog(),
        HostOs = HostOs.Linux,
        AllContainerLogsOptIn = allContainerLogs,
    };

    // ---- containers.json container->layer join (§10.2) ---------------------------------------------

    [Fact]
    public void ListContainers_joins_id_names_image_and_layer_from_containers_json()
    {
        using var dir = new TempDirectory();
        var containersDir = Path.Combine(dir.Path, "overlay-containers");
        Directory.CreateDirectory(containersDir);
        File.WriteAllText(Path.Combine(containersDir, "containers.json"), """
            [
              {"id":"abc123","names":["fs-running"],"image":"busybox:latest","layer":"layer-abc","created":"2026-08-22T00:00:00Z","flags":{}},
              {"id":"def456","names":["fs-stopped"],"image":"busybox:latest","layer":"layer-def","created":"2026-08-22T00:00:01Z"}
            ]
            """);

        var records = LinuxPodmanCollector.ListContainers("linux.containers", dir.Path, Ctx());

        Assert.Equal(2, records.Count);
        Assert.Equal("layer-abc", records[0].Layer);
        Assert.Equal("fs-running", records[0].Names);
        Assert.Equal("busybox:latest", records[0].Image);
        Assert.Equal("def456", records[1].Id);
    }

    [Fact]
    public void ListContainers_skips_a_record_missing_id_or_layer_without_throwing()
    {
        using var dir = new TempDirectory();
        var containersDir = Path.Combine(dir.Path, "overlay-containers");
        Directory.CreateDirectory(containersDir);
        File.WriteAllText(Path.Combine(containersDir, "containers.json"), """
            [ {"id":"abc123","names":["x"],"image":"y"} ]
            """); // no "layer" field

        var records = LinuxPodmanCollector.ListContainers("linux.containers", dir.Path, Ctx());

        Assert.Empty(records);
    }

    [Fact]
    public void ListContainers_returns_empty_when_containers_json_is_absent()
    {
        using var dir = new TempDirectory();

        var records = LinuxPodmanCollector.ListContainers("linux.containers", dir.Path, Ctx());

        Assert.Empty(records);
    }

    // ---- log TAIL cap (podman CRI log + docker json-log), not head ---------------------------------

    [Fact]
    public void ReadCriLog_keeps_the_newest_lines_not_the_oldest()
    {
        using var dir = new TempDirectory();
        var logPath = Path.Combine(dir.Path, "ctr.log");
        // Every line carries an indicator, so the read cap is what is under test here rather than the
        // ruleset (Gateway #21 amendment: an unmatched line is not collected at all — see below).
        var lines = Enumerable.Range(0, 100).Select(i => $"2026-08-22T00:00:{i:D2}Z stdout F ERROR line-{i}")
            .Append("2026-08-22T00:01:40Z stdout F ERROR FORENSIGHT-LOG-TAIL-MARKER");
        File.WriteAllText(logPath, string.Join('\n', lines)); // no trailing newline — avoids a spurious empty final "line"

        var facts = LinuxPodmanCollector.ReadCriLog("linux.containers", Ctx(), logPath, "c1", maxLines: 5);
        var logs = facts.Where(f => f.SubArtifact == LinuxPodmanCollector.SubLog).ToList();

        Assert.Equal(5, logs.Count);
        Assert.Contains(logs, f => f.Fields["log"]!.Contains("FORENSIGHT-LOG-TAIL-MARKER"));
        Assert.DoesNotContain(logs, f => f.Fields["log"]!.Contains("line-0 "));
    }

    /// <summary>Gateway #21 amendment (operator decision 2026-09-02), which formally supersedes §7
    /// Q1's "Lab = full logs": a container log line is collected only when an enumerated security
    /// indicator matches it. Ordinary application output contributes nothing but the summary fact
    /// that says so and names where the full log lives on the target.</summary>
    [Fact]
    public void ReadCriLog_collects_only_lines_matching_a_security_indicator()
    {
        using var dir = new TempDirectory();
        var logPath = Path.Combine(dir.Path, "ctr.log");
        File.WriteAllText(logPath, string.Join('\n', new[]
        {
            "2026-08-22T00:00:00Z stdout F heartbeat",
            "2026-08-22T00:00:01Z stdout F Listening on port 8080",
            "2026-08-22T00:00:02Z stderr F sudo: appuser : COMMAND=/bin/sh",
        }));

        var facts = LinuxPodmanCollector.ReadCriLog("linux.containers", Ctx(), logPath, "c1", maxLines: 500);

        var log = Assert.Single(facts, f => f.SubArtifact == LinuxPodmanCollector.SubLog);
        Assert.Equal("sudo: appuser : COMMAND=/bin/sh", log.Fields["log"]);
        Assert.Equal("privilege-escalation", log.Fields["matched_rule"]);

        var summary = Assert.Single(facts, f => f.SubArtifact == ContainerLogRules.SummarySub);
        Assert.Equal(logPath, summary.Fields["source_file"]);   // where the FULL log still is
        Assert.Equal("3", summary.Fields["total_lines"]);
        Assert.Equal("1", summary.Fields["lines_collected"]);
        Assert.Equal("1", summary.Fields["dropped_operational_noise"]); // heartbeat
        Assert.Equal("1", summary.Fields["dropped_no_indicator"]);      // the port line
        Assert.Equal("true", summary.Fields["truncated"]);
    }

    [Fact]
    public void The_opt_out_collects_every_container_log_line()
    {
        using var dir = new TempDirectory();
        var logPath = Path.Combine(dir.Path, "ctr.log");
        File.WriteAllText(logPath, string.Join('\n', new[]
        {
            "2026-08-22T00:00:00Z stdout F heartbeat",
            "2026-08-22T00:00:01Z stdout F Listening on port 8080",
        }));

        var facts = LinuxPodmanCollector.ReadCriLog(
            "linux.containers", Ctx(allContainerLogs: true), logPath, "c1", maxLines: 500);

        Assert.Equal(2, facts.Count(f => f.SubArtifact == LinuxPodmanCollector.SubLog));
        Assert.All(facts.Where(f => f.SubArtifact == LinuxPodmanCollector.SubLog),
            f => Assert.Null(f.Fields["matched_rule"]));
    }

    [Fact]
    public void ReadCriLog_splits_time_stream_and_message_from_the_CRI_k8s_file_format()
    {
        using var dir = new TempDirectory();
        var logPath = Path.Combine(dir.Path, "ctr.log");
        // Carries an indicator so the ruleset admits it — this test is about the CRI field split.
        File.WriteAllText(logPath, "2026-08-22T00:00:00.000000000Z stdout F ERROR hello world\n");

        var facts = LinuxPodmanCollector.ReadCriLog("linux.containers", Ctx(), logPath, "c1", maxLines: 500);

        var f = Assert.Single(facts, x => x.SubArtifact == LinuxPodmanCollector.SubLog);
        Assert.Equal("2026-08-22T00:00:00.000000000Z", f.Fields["time"]);
        Assert.Equal("stdout", f.Fields["stream"]);
        Assert.Equal("ERROR hello world", f.Fields["log"]);
    }

    // ---- Q3 whiteout heuristic — the negative space we CAN prove without root/mknod ----------------
    // Real char-device 0/0 whiteouts are only verifiable on the seeded VM (needs root to mknod);
    // this proves the heuristic does NOT false-positive on ordinary filesystem entries.

    [Fact]
    public void LooksLikeWhiteout_is_false_for_an_ordinary_empty_regular_file()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "empty.txt");
        File.WriteAllBytes(path, Array.Empty<byte>());

        Assert.False(LinuxWhiteoutDetector.LooksLikeWhiteout(path));
    }

    [Fact]
    public void LooksLikeWhiteout_is_false_for_a_non_empty_file()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "data.bin");
        File.WriteAllBytes(path, new byte[] { 1, 2, 3 });

        Assert.False(LinuxWhiteoutDetector.LooksLikeWhiteout(path));
    }

    [Fact]
    public void LooksLikeWhiteout_is_false_for_a_directory()
    {
        using var dir = new TempDirectory();
        var sub = Path.Combine(dir.Path, "subdir");
        Directory.CreateDirectory(sub);

        Assert.False(LinuxWhiteoutDetector.LooksLikeWhiteout(sub));
    }

    // ---- multi-home rootless podman root resolution (§6.2) ------------------------------------------

    [Fact]
    public void ResolvePodmanRootlessRoot_defaults_to_dot_local_share_containers_storage_under_the_given_home()
    {
        using var home = new TempDirectory();

        var root = LinuxContainerPaths.ResolvePodmanRootlessRoot(home.Path, "linux.containers", Ctx());

        Assert.Equal(Path.Combine(home.Path, ".local", "share", "containers", "storage"), root);
    }

    [Fact]
    public void ResolvePodmanRootlessRoot_honors_a_per_user_graphroot_override()
    {
        using var home = new TempDirectory();
        var confDir = Path.Combine(home.Path, ".config", "containers");
        Directory.CreateDirectory(confDir);
        var customRoot = Path.Combine(home.Path, "custom-storage");
        File.WriteAllText(Path.Combine(confDir, "storage.conf"), $"[storage]\ngraphroot = \"{customRoot}\"\n");

        var root = LinuxContainerPaths.ResolvePodmanRootlessRoot(home.Path, "linux.containers", Ctx());

        Assert.Equal(customRoot, root);
    }

    [Fact]
    public void Two_different_homes_resolve_to_two_different_rootless_roots()
    {
        using var home1 = new TempDirectory();
        using var home2 = new TempDirectory();

        var root1 = LinuxContainerPaths.ResolvePodmanRootlessRoot(home1.Path, "linux.containers", Ctx());
        var root2 = LinuxContainerPaths.ResolvePodmanRootlessRoot(home2.Path, "linux.containers", Ctx());

        Assert.NotEqual(root1, root2);
        Assert.StartsWith(home1.Path, root1);
        Assert.StartsWith(home2.Path, root2);
    }

    // ---- Q5 secret redaction: presence + key names only, never values ------------------------------

    [Fact]
    public void Docker_container_fact_carries_env_key_names_but_never_env_values()
    {
        using var dir = new TempDirectory();
        var containerId = "abc123";
        var containerDir = Path.Combine(dir.Path, "containers", containerId);
        Directory.CreateDirectory(containerDir);
        File.WriteAllText(Path.Combine(containerDir, "config.v2.json"), """
            {"Name":"/fs-running","Image":"sha256:deadbeef","Created":"2026-08-22T00:00:00Z",
             "State":{"Running":true,"ExitCode":0},
             "Config":{"Image":"busybox:latest","Env":["PATH=/usr/bin","API_TOKEN=super-secret-value"]}}
            """);

        var facts = LinuxDockerCollector.CollectLive("linux.containers", dir.Path, Ctx());

        var container = Assert.Single(facts, f => f.SubArtifact == "Docker Container");
        Assert.Equal("PATH,API_TOKEN", container.Fields["env_key_names"]);
        Assert.DoesNotContain(facts, f => f.Fields.Values.Any(v => v is not null && v.Contains("super-secret-value")));
    }

    [Fact]
    public void Docker_registry_creds_fact_carries_registry_hostnames_but_never_the_auth_blob()
    {
        using var home = new TempDirectory();
        var dockerDir = Path.Combine(home.Path, ".docker");
        Directory.CreateDirectory(dockerDir);
        File.WriteAllText(Path.Combine(dockerDir, "config.json"), """
            {"auths":{"registry.example.com":{"auth":"dXNlcjpodW5nZS1zZWNyZXQ="}}}
            """);

        var fact = LinuxDockerCollector.CollectRegistryCreds("linux.containers", home.Path, Ctx());

        Assert.NotNull(fact);
        Assert.Equal("registry.example.com", fact!.Fields["registries"]);
        Assert.DoesNotContain(fact.Fields.Values, v => v is not null && v.Contains("dXNlcjpodW5nZS1zZWNyZXQ="));
    }

    [Fact]
    public void ListContainers_returns_no_fact_field_leaking_metadata_values_beyond_the_documented_join_fields()
    {
        // metadata is a Podman field that can carry arbitrary attacker-supplied labels; this
        // collector only ever reads id/names/image/layer/created — metadata itself is never echoed.
        using var dir = new TempDirectory();
        var containersDir = Path.Combine(dir.Path, "overlay-containers");
        Directory.CreateDirectory(containersDir);
        File.WriteAllText(Path.Combine(containersDir, "containers.json"), """
            [{"id":"abc123","names":["x"],"image":"y","layer":"z","metadata":"{\"secret\":\"leak-me\"}"}]
            """);

        var records = LinuxPodmanCollector.ListContainers("linux.containers", dir.Path, Ctx());

        var record = Assert.Single(records);
        Assert.DoesNotContain("leak-me", record.ToString());
    }

    // ---- ExitCode / running-state facts (real-host verification target b) --------------------------

    [Fact]
    public void Docker_container_fact_carries_exit_code_and_running_state()
    {
        using var dir = new TempDirectory();
        var containerDir = Path.Combine(dir.Path, "containers", "stopped1");
        Directory.CreateDirectory(containerDir);
        File.WriteAllText(Path.Combine(containerDir, "config.v2.json"), """
            {"Name":"/fs-stopped","Image":"sha256:deadbeef","Created":"2026-08-22T00:00:00Z",
             "State":{"Running":false,"ExitCode":42,"FinishedAt":"2026-08-22T00:05:00Z"},
             "Config":{"Image":"busybox:latest"}}
            """);

        var facts = LinuxDockerCollector.CollectLive("linux.containers", dir.Path, Ctx());

        var container = Assert.Single(facts, f => f.SubArtifact == "Docker Container");
        Assert.Equal("False", container.Fields["state_running"]);
        Assert.Equal("42", container.Fields["state_exit_code"]);
        Assert.Equal("2026-08-22T00:05:00Z", container.Fields["state_finished_at"]);
    }

    // ---- podman upper-layer inventory finds a dropped payload ---------------------------------------

    [Fact]
    public void InventoryUpperLayer_finds_a_file_dropped_into_the_diff_directory()
    {
        using var dir = new TempDirectory();
        var diffDir = Path.Combine(dir.Path, "overlay", "layer-abc", "diff", "tmp");
        Directory.CreateDirectory(diffDir);
        File.WriteAllText(Path.Combine(diffDir, "evil.sh"), "#!/bin/sh\necho pwned\n");

        var facts = LinuxPodmanCollector.InventoryUpperLayer(
            "linux.containers", Ctx(), Path.Combine(dir.Path, "overlay", "layer-abc", "diff"), "c1", "layer-abc");

        Assert.Contains(facts, f => f.Fields["path"]!.EndsWith(Path.Combine("tmp", "evil.sh")));
    }

    // ---- Live-tier Upper Layer delegates to the Lab tier when it also ran (step 6, 2026-09-06) ------

    [Fact]
    public async Task Upper_layer_inventory_stands_down_when_the_lab_tier_also_ran()
    {
        using var dir = new TempDirectory();
        File.WriteAllText(Path.Combine(EnsureDir(dir.Path, "overlay-containers"), "containers.json"), """
            [ {"id":"c1","names":["x"],"image":"y","layer":"layer-abc","created":"2026-08-22T00:00:00Z"} ]
            """);
        var diffDir = EnsureDir(dir.Path, "overlay", "layer-abc", "diff");
        File.WriteAllText(Path.Combine(diffDir, "evil.sh"), "#!/bin/sh\necho pwned\n");

        var footprint = new FootprintLog();
        var ctx = new CollectionContext
        {
            TargetPath = "/tmp",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            HostOs = HostOs.Linux,
            ModuleIdsInRun = new HashSet<string> { "linux.containers", "linux.containers.lab" },
        };

        var facts = await LinuxPodmanCollector.CollectLiveAsync("linux.containers", dir.Path, rootless: false, dir.Path, ctx, CancellationToken.None);

        Assert.DoesNotContain(facts, f => f.SubArtifact == LinuxPodmanCollector.SubUpperLayer);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains(LinuxPodmanCollector.SubUpperLayer)
            && e.Detail.Contains("linux.containers.lab"));
    }

    /// <summary>The fallback is ALWAYS "emit the full set", never "emit nothing" -- a Live-Triage-only
    /// scan (no --lab) is the common on-scene case and must not lose upper-layer evidence.</summary>
    [Fact]
    public async Task Upper_layer_inventory_is_collected_in_full_when_the_lab_tier_did_not_run()
    {
        using var dir = new TempDirectory();
        File.WriteAllText(Path.Combine(EnsureDir(dir.Path, "overlay-containers"), "containers.json"), """
            [ {"id":"c1","names":["x"],"image":"y","layer":"layer-abc","created":"2026-08-22T00:00:00Z"} ]
            """);
        var diffDir = EnsureDir(dir.Path, "overlay", "layer-abc", "diff");
        File.WriteAllText(Path.Combine(diffDir, "evil.sh"), "#!/bin/sh\necho pwned\n");

        var ctx = new CollectionContext
        {
            TargetPath = "/tmp",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Linux,
            ModuleIdsInRun = new HashSet<string> { "linux.containers" }, // no .lab sibling this run
        };

        var facts = await LinuxPodmanCollector.CollectLiveAsync("linux.containers", dir.Path, rootless: false, dir.Path, ctx, CancellationToken.None);

        Assert.Contains(facts, f => f.SubArtifact == LinuxPodmanCollector.SubUpperLayer
            && f.Fields["path"]!.EndsWith("evil.sh"));
    }

    // ---- no-runtime-present disclosure ---------------------------------------------------------------

    [Fact]
    public async Task Module_discloses_no_container_runtime_found_when_no_storage_root_exists()
    {
        // This asserts the empty-runtime branch using the host's own real-path resolution, so it
        // needs a host with no container runtime. CI runners ship Docker, which makes the premise
        // false rather than the product wrong — skip instead of asserting against a real install.
        if (Directory.Exists("/var/lib/docker") || Directory.Exists("/var/lib/containers/storage"))
            return;
        var footprint = new FootprintLog();
        var module = new LinuxContainersModule();

        var facts = await module.CollectAsync(Ctx(footprint), CancellationToken.None);

        Assert.Empty(facts);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("no container runtime found"));
    }

    [Fact]
    public async Task Module_returns_empty_on_non_linux_host()
    {
        var module = new LinuxContainersModule();
        var ctx = new CollectionContext
        {
            TargetPath = "/tmp",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.MacOS,
        };

        var facts = await module.CollectAsync(ctx, CancellationToken.None);

        Assert.Empty(facts);
    }

    [Fact]
    public async Task Lab_module_skips_cleanly_when_lab_mode_is_off()
    {
        var footprint = new FootprintLog();
        var module = new LinuxContainersLabModule();

        var facts = await module.CollectAsync(Ctx(footprint), CancellationToken.None);

        Assert.Empty(facts);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("Lab Mode is off"));
    }

    // ---- podman db.sql ContainerState: the outer State/ExitCode columns lie, only the JSON blob is real ----
    // Measured on the real VM: a container that exited 42 still shows ExitCode=0 in ContainerState's own
    // summary columns; only the embedded JSON ("exited":true,"exitCode":42) carries the true value.

    [Fact]
    public async Task QueryContainerStatesAsync_reads_exit_code_from_the_embedded_JSON_not_the_summary_column()
    {
        using var dir = new TempDirectory();
        await using (var conn = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={Path.Combine(dir.Path, "db.sql")}"))
        {
            await conn.OpenAsync();
            await using var create = conn.CreateCommand();
            create.CommandText = "CREATE TABLE ContainerState(ID TEXT PRIMARY KEY, State INTEGER, ExitCode INTEGER, JSON TEXT);";
            await create.ExecuteNonQueryAsync();
            await using var insert = conn.CreateCommand();
            // Outer ExitCode column deliberately 0 (as measured) while the JSON blob says 42 — the real shape.
            insert.CommandText = "INSERT INTO ContainerState VALUES ('c-stopped', 1, 0, " +
                "'{\"exited\":true,\"exitCode\":42,\"startedTime\":\"2026-08-22T00:00:00Z\",\"finishedTime\":\"2026-08-22T00:05:00Z\",\"pid\":1234}');";
            await insert.ExecuteNonQueryAsync();
        }

        var states = await LinuxPodmanCollector.QueryContainerStatesAsync("linux.containers", dir.Path, dir.Path, Ctx(), CancellationToken.None);

        var state = Assert.Single(states);
        Assert.Equal("c-stopped", state.Key);
        Assert.Equal(42, state.Value.ExitCode);
        Assert.True(state.Value.Exited);
        Assert.Equal(1234, state.Value.Pid);
    }

    // ---- Lab tier: Podman Image Baseline hard-exclude (CLAUDE.md §2a, 2026-09-06) -------------------
    // overlayfs's lower (image) layer is kernel-enforced read-only to the running container, so its
    // per-file display Fact is dropped. L5-R3 (2026-09-13, measured: 1,233 of 1,341 'File Hash' rows
    // were one BusyBox binary re-hashed once per applet symlink, all inside one image layer) extended
    // the SAME test to the hashing candidate pool, so a lower-layer entry no longer surfaces as a
    // 'File Hash' fact either — a deliberate trade-off against poisoned-base-image detection, disclosed
    // in the 'File Hash' footprint entry.

    [Fact]
    public async Task Lab_tier_hard_excludes_the_image_baseline_layer_from_both_display_and_hashing()
    {
        using var storage = new TempDirectory();
        using var sidecar = new TempDirectory();

        File.WriteAllText(Path.Combine(EnsureDir(storage.Path, "overlay-containers"), "containers.json"), """
            [ {"id":"c1","names":["evidence"],"image":"debian:latest","layer":"layer-upper","created":"2026-08-22T00:00:00Z"} ]
            """);
        File.WriteAllText(Path.Combine(EnsureDir(storage.Path, "overlay-layers"), "layers.json"), """
            [ {"id":"layer-upper"}, {"id":"layer-lower"} ]
            """);

        var upperDiff = EnsureDir(storage.Path, "overlay", "layer-upper", "diff");
        File.WriteAllText(Path.Combine(upperDiff, "dropped.sh"), "#!/bin/sh\necho pwned\n");

        var lowerDiff = EnsureDir(storage.Path, "overlay", "layer-lower", "diff", "etc", "network", "if-up.d");
        var maliciousContent = "vendor-shipped-but-actually-malware";
        File.WriteAllText(Path.Combine(lowerDiff, "base-file"), maliciousContent);
        var knownBadHash = Convert.ToHexString(
            System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(maliciousContent)));
        File.WriteAllText(Path.Combine(EnsureDir(sidecar.Path, "hashsets", "known-bad"), "watchlist.txt"), knownBadHash + "\n");

        var footprint = new FootprintLog();
        var ctx = new CollectionContext
        {
            TargetPath = "/tmp",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            HostOs = HostOs.Linux,
            SidecarBaseDirectory = sidecar.Path,
        };

        var facts = await LinuxPodmanLabCollector.CollectAsync("linux.containers.lab", storage.Path, ctx, CancellationToken.None);

        // Hard-excluded: the vendor's own file tree is never re-typed into the exhibit.
        Assert.DoesNotContain(facts, f => f.SubArtifact == "Podman Image Baseline");
        // Untouched: the container's OWN change is still reported in full.
        Assert.Contains(facts, f => f.SubArtifact == "Podman Container Changes"
            && f.Fields["path"]!.EndsWith("dropped.sh"));
        // L5-R3: the SAME exclusion now also applies to hashing — a known-bad hash inside the excluded
        // (lower/image) layer no longer surfaces as its own 'File Hash' fact.
        Assert.DoesNotContain(facts, f => f.SubArtifact == "File Hash"
            && f.Fields["path"]!.EndsWith(Path.Combine("if-up.d", "base-file")));
        // Every hard-exclude is disclosed and counted (CLAUDE.md: "An undisclosed hard-exclude is not
        // acceptable"), naming the layer it came from.
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("Podman Image Baseline")
            && e.Detail.Contains("layer-lower") && e.Detail.Contains("NOT reported"));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.StartsWith("File Hash:")
            && e.Detail.Contains("1") && e.Detail.Contains("lower-layer"));
    }

    // ---- L-PODMAN-SCAFFOLD: bind-mount destinations named in the container's own OCI spec are not
    // the container's own act -- a real write to /etc/passwd still gets its own row. ---------------

    [Fact]
    public async Task Lab_tier_drops_bind_mount_scaffold_but_keeps_a_real_write()
    {
        using var storage = new TempDirectory();
        File.WriteAllText(Path.Combine(EnsureDir(storage.Path, "overlay-containers"), "containers.json"), """
            [ {"id":"c1","names":["evidence"],"image":"debian:latest","layer":"layer-upper","created":"2026-08-22T00:00:00Z"} ]
            """);
        File.WriteAllText(Path.Combine(EnsureDir(storage.Path, "overlay-containers", "c1", "userdata"), "config.json"), """
            { "mounts": [
                {"destination":"/etc/hosts","source":"/var/lib/containers/.../hosts"},
                {"destination":"/etc/resolv.conf","source":"/var/lib/containers/.../resolv.conf"},
                {"destination":"/run/.containerenv","source":"/var/lib/containers/.../.containerenv"}
              ] }
            """);

        var upperDiff = EnsureDir(storage.Path, "overlay", "layer-upper", "diff");
        Directory.CreateDirectory(Path.Combine(upperDiff, "etc"));
        Directory.CreateDirectory(Path.Combine(upperDiff, "run"));
        File.WriteAllText(Path.Combine(upperDiff, "etc", "hosts"), "");            // scaffold: exact destination
        File.WriteAllText(Path.Combine(upperDiff, "run", ".containerenv"), "");    // scaffold: exact destination
        File.WriteAllText(Path.Combine(upperDiff, "etc", "passwd"), "root:x:0:0:root:/root:/bin/bash\n"); // real write

        var footprint = new FootprintLog();
        var ctx = Ctx(footprint);
        var facts = await LinuxPodmanLabCollector.CollectAsync("linux.containers.lab", storage.Path, ctx, CancellationToken.None);

        // Scaffold entries -- and the /etc, /run ancestor DIRECTORIES that are ancestors of a
        // destination -- are not reported as the container's own change.
        Assert.DoesNotContain(facts, f => f.SubArtifact == "Podman Container Changes" && f.Fields["path"]!.EndsWith(Path.Combine("etc", "hosts")));
        Assert.DoesNotContain(facts, f => f.SubArtifact == "Podman Container Changes" && f.Fields["path"]!.EndsWith(Path.Combine("run", ".containerenv")));
        Assert.DoesNotContain(facts, f => f.SubArtifact == "Podman Container Changes" && f.Fields["entry_kind"] == "directory" && f.Fields["path"]!.EndsWith($"{Path.DirectorySeparatorChar}etc"));
        // A real write to a NON-mounted path in the same layer keeps its own row.
        Assert.Contains(facts, f => f.SubArtifact == "Podman Container Changes" && f.Fields["path"]!.EndsWith("passwd"));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("bind-mount scaffold destination") && e.Detail.Contains("NOT reported"));
    }

    [Fact]
    public async Task Lab_tier_drops_nothing_when_a_containers_config_json_is_unreadable()
    {
        using var storage = new TempDirectory();
        File.WriteAllText(Path.Combine(EnsureDir(storage.Path, "overlay-containers"), "containers.json"), """
            [ {"id":"c1","names":["evidence"],"image":"debian:latest","layer":"layer-upper","created":"2026-08-22T00:00:00Z"} ]
            """);
        // No userdata/config.json written for c1 at all.
        var upperDiff = EnsureDir(storage.Path, "overlay", "layer-upper", "diff", "etc");
        File.WriteAllText(Path.Combine(upperDiff, "hosts"), "");

        var facts = await LinuxPodmanLabCollector.CollectAsync("linux.containers.lab", storage.Path, Ctx(), CancellationToken.None);

        // No readable spec => never fall back to a name list -- the entry survives.
        Assert.Contains(facts, f => f.SubArtifact == "Podman Container Changes" && f.Fields["path"]!.EndsWith("hosts"));
    }

    [Theory]
    [InlineData("etc/hosts", false, true)]   // exact destination match, any entry kind
    [InlineData("etc", true, true)]          // directory ancestor of a destination
    [InlineData("etc", false, false)]        // a FILE named "etc" is not an ancestor of anything
    [InlineData("etc/passwd", false, false)] // real file, not a destination or ancestor
    public void IsMountScaffoldEntry_matches_exact_destination_or_directory_ancestor(string relPath, bool isDir, bool expected)
    {
        var destinations = new HashSet<string> { "etc/hosts", "etc/resolv.conf" };
        Assert.Equal(expected, LinuxPodmanLabCollector.IsMountScaffoldEntry(relPath, isDir, destinations));
    }

    [Fact]
    public void LoadMountDestinations_returns_null_when_config_json_is_missing()
    {
        using var storage = new TempDirectory();
        Assert.Null(LinuxPodmanLabCollector.LoadMountDestinations(storage.Path, "missing-container"));
    }

    [Fact]
    public void LoadMountDestinations_reads_destinations_relative_with_leading_slash_trimmed()
    {
        using var storage = new TempDirectory();
        File.WriteAllText(Path.Combine(EnsureDir(storage.Path, "overlay-containers", "c1", "userdata"), "config.json"), """
            { "mounts": [ {"destination":"/etc/hosts","source":"x"}, {"destination":"/sys","source":"y"} ] }
            """);

        var destinations = LinuxPodmanLabCollector.LoadMountDestinations(storage.Path, "c1");

        Assert.NotNull(destinations);
        Assert.Contains("etc/hosts", destinations);
        Assert.Contains("sys", destinations);
    }

    /// <summary>Premise check for step 6's delegation: the Lab tier's OWN coverage of a container's
    /// upper layer must not depend on overlay-layers/layers.json parsing, because the Live tier
    /// stands down whenever the Lab tier is merely SCHEDULED, not proven to have covered anything.
    /// Before this fix, a missing/malformed layers.json (a separate file from containers.json, which
    /// resolves fine here) made ListLayerIds return empty, silently dropping Podman Container Changes
    /// and Podman Deleted File (Whiteout) for every container even though nothing else failed.</summary>
    [Fact]
    public async Task Lab_tier_still_walks_the_upper_layer_when_layers_json_is_missing()
    {
        using var storage = new TempDirectory();
        File.WriteAllText(Path.Combine(EnsureDir(storage.Path, "overlay-containers"), "containers.json"), """
            [ {"id":"c1","names":["evidence"],"image":"debian:latest","layer":"layer-upper","created":"2026-08-22T00:00:00Z"} ]
            """);
        // overlay-layers/layers.json deliberately NOT written.
        var upperDiff = EnsureDir(storage.Path, "overlay", "layer-upper", "diff");
        File.WriteAllText(Path.Combine(upperDiff, "dropped.sh"), "#!/bin/sh\necho pwned\n");

        var facts = await LinuxPodmanLabCollector.CollectAsync("linux.containers.lab", storage.Path, Ctx(), CancellationToken.None);

        Assert.Contains(facts, f => f.SubArtifact == "Podman Container Changes"
            && f.Fields["path"]!.EndsWith("dropped.sh"));
    }

    // ---- L5-R3: File Hash reuses the lower-layer test and additionally drops empty files -----------

    [Theory]
    [InlineData(false, null, true, true, false)]   // lower layer — hashing skipped regardless of size
    [InlineData(false, 0L, true, true, false)]      // lower layer AND empty — still the lower-layer reason
    [InlineData(true, 0L, false, false, true)]      // upper layer, empty — hash can never match anything
    [InlineData(true, 100L, false, false, false)]   // upper layer, real content — kept
    [InlineData(true, null, false, false, false)]   // upper layer, unknown size — kept (not provably empty)
    public void ClassifyFileEntry_reuses_the_lower_layer_signal_and_adds_the_empty_file_test(
        bool isUpper, long? size, bool expectImageBaselineSuppressed, bool expectFileHashSkippedLowerLayer, bool expectFileHashSkippedEmpty)
    {
        var r = LinuxPodmanLabCollector.ClassifyFileEntry(isUpper, size);
        Assert.Equal(expectImageBaselineSuppressed, r.ImageBaselineSuppressed);
        Assert.Equal(expectFileHashSkippedLowerLayer, r.FileHashSkippedLowerLayer);
        Assert.Equal(expectFileHashSkippedEmpty, r.FileHashSkippedEmpty);
    }

    /// <summary>End to end: an empty file in the container's OWN (upper) layer never reaches 'File Hash' —
    /// its hash is the fixed empty-file constant and can never match a known-bad set — while a non-empty
    /// file in the same layer is still hashed exactly as before.</summary>
    [Fact]
    public async Task Lab_tier_drops_empty_files_from_File_Hash_but_keeps_non_empty_upper_layer_content()
    {
        using var storage = new TempDirectory();
        using var sidecar = new TempDirectory();

        File.WriteAllText(Path.Combine(EnsureDir(storage.Path, "overlay-containers"), "containers.json"), """
            [ {"id":"c1","names":["evidence"],"image":"debian:latest","layer":"layer-upper","created":"2026-08-22T00:00:00Z"} ]
            """);

        // No extension (as the existing lower-layer test's "base-file" also uses) — a .txt/.log/etc.
        // extension is Stage-1 INERT (InertFormatFilter) and is skipped before hashing for an unrelated
        // reason, which would make this test about that filter rather than about L5-R3.
        var upperDiff = EnsureDir(storage.Path, "overlay", "layer-upper", "diff");
        File.WriteAllBytes(Path.Combine(upperDiff, "empty-file"), Array.Empty<byte>());
        var realContent = "not-empty-and-not-known-bad";
        File.WriteAllText(Path.Combine(upperDiff, "real-file"), realContent);
        var knownBadHash = Convert.ToHexString(
            System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(realContent)));
        // A size-less known-bad set forces every surviving candidate to be hashed (HashCandidates'
        // sizeless-fallback path), independent of whether this particular hash matches anything.
        File.WriteAllText(Path.Combine(EnsureDir(sidecar.Path, "hashsets", "known-bad"), "watchlist.txt"), knownBadHash + "\n");

        var footprint = new FootprintLog();
        var ctx = new CollectionContext
        {
            TargetPath = "/tmp",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            HostOs = HostOs.Linux,
            SidecarBaseDirectory = sidecar.Path,
        };

        var facts = await LinuxPodmanLabCollector.CollectAsync("linux.containers.lab", storage.Path, ctx, CancellationToken.None);

        Assert.Contains(facts, f => f.SubArtifact == "File Hash" && f.Fields["path"]!.EndsWith("real-file"));
        Assert.DoesNotContain(facts, f => f.SubArtifact == "File Hash" && f.Fields["path"]!.EndsWith("empty-file"));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.StartsWith("File Hash:") && e.Detail.Contains("1")
            && e.Detail.Contains("empty file"));
    }

    private static string EnsureDir(params string[] segments)
    {
        var path = Path.Combine(segments);
        Directory.CreateDirectory(path);
        return path;
    }
}
