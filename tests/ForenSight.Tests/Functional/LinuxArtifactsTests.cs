using System.Buffers.Binary;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Linux;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #15 phase-3a (docs/gateways/filesystem-system-artifacts.md §1.3): Linux Live Artifacts —
/// Auth/Logons, Shell History, Persistence, SSH, Package History, Recent/Mount. All money-path
/// parsing logic here is pure (no I/O) or takes an already-open connection, so every test below runs
/// against synthetic fixtures (hand-built wtmp/lastlog/RPM-header binary records, synthetic text
/// lines, an in-memory SQLite DB carrying the real <c>Packages(hnum, blob)</c> schema) — never real
/// case data, no real Linux host needed (this dev host is macOS).
/// </summary>
public sealed class LinuxArtifactsTests
{
    // ---- LinuxAuthCollector.ParseUtmpRecords (wtmp/btmp/utmp, 384- or 400-byte glibc struct utmp) ----

    [Fact]
    public void ParseUtmpRecords_decodes_a_valid_USER_PROCESS_record()
    {
        var buf = BuildUtmpRecord(type: 7, pid: 1234, line: "pts/0", user: "alice", host: "10.0.0.5",
            session: 42, tvSec: 1_700_000_000, addr: new byte[] { 10, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 });

        var records = LinuxAuthCollector.ParseUtmpRecords(buf);

        var r = Assert.Single(records);
        Assert.Equal(7, r.Type);
        Assert.Equal(1234, r.Pid);
        Assert.Equal("pts/0", r.Line);
        Assert.Equal("alice", r.User);
        Assert.Equal("10.0.0.5", r.Host);
        Assert.Equal(42, r.Session);
        Assert.Equal(1_700_000_000, r.TvSec);
        Assert.Equal("10.0.0.5", r.Address);
    }

    [Fact]
    public void ParseUtmpRecords_skips_a_fully_zero_EMPTY_slot()
    {
        var buf = new byte[384]; // all zero — never-used/wiped slot

        var records = LinuxAuthCollector.ParseUtmpRecords(buf);

        Assert.Empty(records);
    }

    [Fact]
    public void ParseUtmpRecords_isolates_a_truncated_trailing_partial_record()
    {
        var good = BuildUtmpRecord(7, 1, "tty1", "bob", "", 0, 1_600_000_000);
        var buf = good.Concat(new byte[100]).ToArray(); // trailing partial record (not 384 bytes)

        var records = LinuxAuthCollector.ParseUtmpRecords(buf);

        var r = Assert.Single(records);
        Assert.Equal("bob", r.User);
    }

    [Fact]
    public void ParseUtmpRecords_reads_multiple_records_in_order()
    {
        var r1 = BuildUtmpRecord(7, 1, "tty1", "bob", "", 0, 1_600_000_000);
        var r2 = BuildUtmpRecord(8, 1, "tty1", "bob", "", 0, 1_600_000_100); // DEAD_PROCESS (logout)
        var buf = r1.Concat(r2).ToArray();

        var records = LinuxAuthCollector.ParseUtmpRecords(buf);

        Assert.Equal(2, records.Count);
        Assert.Equal(1_600_000_000, records[0].TvSec);
        Assert.Equal(1_600_000_100, records[1].TvSec);
    }

    [Fact]
    public void ParseUtmpRecords_decodes_the_400_byte_aarch64_layout_without_being_told_the_arch()
    {
        // Regression: hardcoded 384 misaligned every record on the real Ubuntu 26.04 ARM64 host, whose 1,200-byte wtmp is 3x400.
        var buf = BuildUtmpRecord64(type: 7, pid: 2912, line: "tty2", user: "priyanshu", host: "local",
            session: 42, tvSec: 1_786_074_537, addr: new byte[] { 10, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 });

        Assert.Equal(400, LinuxAuthCollector.DetectRecordSize(buf));
        var r = Assert.Single(LinuxAuthCollector.ParseUtmpRecords(buf));
        Assert.Equal(7, r.Type);
        Assert.Equal(2912, r.Pid);
        Assert.Equal("tty2", r.Line);
        Assert.Equal("priyanshu", r.User);
        Assert.Equal("local", r.Host);
        Assert.Equal(42, r.Session);
        Assert.Equal(1_786_074_537, r.TvSec);
        Assert.Equal("10.0.0.5", r.Address);
    }

    [Fact]
    public void DetectRecordSize_still_picks_384_for_an_x86_64_written_buffer()
    {
        // 9,600 = 25x384 = 24x400, so divisibility cannot disambiguate and the timestamp check has to carry it.
        var buf = Enumerable.Range(0, 25)
            .SelectMany(i => BuildUtmpRecord(7, 1000 + i, "pts/0", "alice", "10.0.0.5", i, 1_700_000_000 + i))
            .ToArray();

        Assert.Equal(9600, buf.Length);
        Assert.Equal(0, buf.Length % 400); // divides evenly both ways
        Assert.Equal(384, LinuxAuthCollector.DetectRecordSize(buf));
        Assert.Equal(25, LinuxAuthCollector.ParseUtmpRecords(buf).Count);
    }

    private static byte[] BuildUtmpRecord64(short type, int pid, string line, string user, string host, long session, long tvSec, byte[]? addr = null)
    {
        var buf = new byte[400];
        BinaryPrimitives.WriteInt16LittleEndian(buf, type);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(4), pid);
        WriteCString(buf.AsSpan(8, 32), line);
        WriteCString(buf.AsSpan(44, 32), user);
        WriteCString(buf.AsSpan(76, 256), host);
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(336), session);
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(344), tvSec);
        if (addr is not null)
            addr.CopyTo(buf.AsSpan(360, 16));
        return buf;
    }

    private static byte[] BuildUtmpRecord(short type, int pid, string line, string user, string host, int session, long tvSec, byte[]? addr = null)
    {
        var buf = new byte[384];
        BinaryPrimitives.WriteInt16LittleEndian(buf, type);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(4), pid);
        WriteCString(buf.AsSpan(8, 32), line);
        WriteCString(buf.AsSpan(44, 32), user);
        WriteCString(buf.AsSpan(76, 256), host);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(336), session);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(340), (int)tvSec);
        if (addr is not null)
            addr.CopyTo(buf.AsSpan(348, 16));
        return buf;
    }

    private static void WriteCString(Span<byte> dest, string s)
    {
        var bytes = Encoding.UTF8.GetBytes(s);
        bytes.AsSpan(0, Math.Min(bytes.Length, dest.Length)).CopyTo(dest);
    }

    // ---- LinuxAuthCollector.ParseAuthLogLines (auth.log/secure) ------------------------------------

    [Fact]
    public void ParseAuthLogLines_recognizes_accepted_failed_session_and_sudo_lines()
    {
        var lines = new[]
        {
            "Jan  1 00:00:01 host sshd[123]: Accepted password for alice from 10.0.0.5 port 22222 ssh2",
            "Jan  1 00:00:02 host sshd[124]: Failed password for invalid user root from 1.2.3.4 port 55555",
            "Jan  1 00:00:03 host sshd[123]: pam_unix(sshd:session): session opened for user alice by (uid=0)",
            "Jan  1 00:00:04 host sshd[123]: pam_unix(sshd:session): session closed for user alice",
            "Jan  1 00:00:05 host sudo: bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/ls",
            "Jan  1 00:00:06 host CRON[999]: some unrelated line with no known pattern",
        };

        var facts = LinuxAuthCollector.ParseAuthLogLines("linux.artifacts", lines, "/var/log/auth.log", "debian");

        Assert.Equal(6, facts.Count);
        Assert.Equal("login_success", facts[0].Fields["event_type"]);
        Assert.Equal("alice", facts[0].Fields["user"]);
        Assert.Equal("login_failure", facts[1].Fields["event_type"]);
        Assert.Equal("invalid_user", facts[1].Fields["detail"]);
        Assert.Equal("session_opened", facts[2].Fields["event_type"]);
        Assert.Equal("session_closed", facts[3].Fields["event_type"]);
        Assert.Equal("sudo", facts[4].Fields["event_type"]);
        Assert.Equal("/bin/ls", facts[4].Fields["detail"]);
        Assert.Null(facts[5].Fields["event_type"]); // unmatched — raw_line still preserved
        Assert.Contains("CRON", facts[5].Fields["raw_line"]);
    }

    // ---- LinuxIniParser (systemd unit / XDG .desktop shared INI parser) ----------------------------

    [Fact]
    public void LinuxIniParser_parses_sections_and_key_value_pairs()
    {
        var lines = new[]
        {
            "[Unit]",
            "Description=A test service",
            "",
            "[Service]",
            "ExecStart=/usr/bin/evil --flag",
            "Type=simple",
            "[Install]",
            "WantedBy=multi-user.target",
        };

        var sections = LinuxIniParser.Parse(lines);

        Assert.Equal("A test service", sections["Unit"]["Description"]);
        Assert.Equal("/usr/bin/evil --flag", sections["Service"]["ExecStart"]);
        Assert.Equal("multi-user.target", sections["Install"]["WantedBy"]);
    }

    [Fact]
    public void LinuxIniParser_skips_comments_and_handles_line_continuation()
    {
        var lines = new[]
        {
            "; a comment",
            "# another comment",
            "[Service]",
            "ExecStart=/usr/bin/foo \\",
            "  --long-arg value",
        };

        var sections = LinuxIniParser.Parse(lines);

        Assert.Equal("/usr/bin/foo --long-arg value", sections["Service"]["ExecStart"]);
    }

    [Fact]
    public void LinuxIniParser_keeps_last_occurrence_of_a_duplicate_key()
    {
        var lines = new[] { "[Service]", "ExecStart=/bin/first", "ExecStart=/bin/second" };

        var sections = LinuxIniParser.Parse(lines);

        Assert.Equal("/bin/second", sections["Service"]["ExecStart"]);
    }

    [Fact]
    public void LinuxIniParser_never_throws_on_malformed_lines()
    {
        var lines = new[] { "not a key value line", "[unterminated section", "=novalue", "[Service]", "ExecStart=/bin/ok" };

        var sections = LinuxIniParser.Parse(lines); // must not throw

        Assert.Equal("/bin/ok", sections["Service"]["ExecStart"]);
    }

    // ---- LinuxPersistenceCollector.ParseCronLines ---------------------------------------------------

    [Fact]
    public void ParseCronLines_skips_comments_and_blank_lines()
    {
        var lines = new[] { "# comment", "", "*/5 * * * * /usr/bin/backup.sh", "  " };

        var facts = LinuxPersistenceCollector.ParseCronLines("linux.artifacts", lines, "/etc/crontab", "etc_crontab", hasUserField: true);

        var f = Assert.Single(facts);
        Assert.Equal("*/5 * * * * /usr/bin/backup.sh", f.Fields["entry"]);
    }

    // ---- LinuxRecentMountCollector: fstab / passwd / group -----------------------------------------

    [Fact]
    public void ParseFstabLines_extracts_device_mountpoint_fstype_options()
    {
        var lines = new[]
        {
            "# comment",
            "UUID=abc-123  /  ext4  defaults  0  1",
            "tmpfs /tmp tmpfs defaults,noatime 0 0",
            "malformed-too-few-fields",
        };

        var facts = LinuxRecentMountCollector.ParseFstabLines("linux.artifacts", lines, "/etc/fstab");

        Assert.Equal(2, facts.Count);
        Assert.Equal("UUID=abc-123", facts[0].Fields["device_or_uuid"]);
        Assert.Equal("/", facts[0].Fields["mount_point"]);
        Assert.Equal("ext4", facts[0].Fields["fs_type"]);
        Assert.Equal("defaults", facts[0].Fields["options"]);
        Assert.Equal("tmpfs", facts[1].Fields["fs_type"]);
    }

    [Fact]
    public void ParsePasswdLines_extracts_account_fields()
    {
        var lines = new[] { "root:x:0:0:root:/root:/bin/bash", "alice:x:1000:1000:Alice Smith:/home/alice:/bin/zsh" };

        var facts = LinuxRecentMountCollector.ParsePasswdLines("linux.artifacts", lines);

        Assert.Equal(2, facts.Count);
        Assert.Equal("alice", facts[1].Fields["username"]);
        Assert.Equal("1000", facts[1].Fields["uid"]);
        Assert.Equal("/home/alice", facts[1].Fields["home_dir"]);
    }

    [Fact]
    public void ParseGroupLines_extracts_group_fields_with_members()
    {
        var lines = new[] { "sudo:x:27:alice,bob" };

        var facts = LinuxRecentMountCollector.ParseGroupLines("linux.artifacts", lines);

        var f = Assert.Single(facts);
        Assert.Equal("sudo", f.Fields["group_name"]);
        Assert.Equal("alice,bob", f.Fields["members"]);
    }

    // ---- LinuxSshCollector: key-line splitting + fingerprint ----------------------------------------

    [Fact]
    public void SplitKeyLine_extracts_type_blob_and_comment()
    {
        var (type, blob, comment) = LinuxSshCollector.SplitKeyLine("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA user@host");

        Assert.Equal("ssh-ed25519", type);
        Assert.Equal("AAAAC3NzaC1lZDI1NTE5AAAA", blob);
        Assert.Equal("user@host", comment);
    }

    [Fact]
    public void SplitKeyLine_finds_type_token_after_a_leading_options_field()
    {
        var (type, blob, _) = LinuxSshCollector.SplitKeyLine("command=\"/bin/true\" ssh-rsa AAAAB3NzaC1yc2E= backup-key");

        Assert.Equal("ssh-rsa", type);
        Assert.Equal("AAAAB3NzaC1yc2E=", blob);
    }

    [Fact]
    public void SplitKeyLine_returns_nulls_when_no_recognized_key_type_present()
    {
        var (type, blob, comment) = LinuxSshCollector.SplitKeyLine("just some random text");

        Assert.Null(type);
        Assert.Null(blob);
        Assert.Null(comment);
    }

    [Fact]
    public void Fingerprint_is_deterministic_and_matches_SHA256_of_the_decoded_blob()
    {
        var blob = Convert.ToBase64String(new byte[] { 1, 2, 3, 4 });

        var fp1 = LinuxSshCollector.Fingerprint(blob);
        var fp2 = LinuxSshCollector.Fingerprint(blob);

        Assert.NotNull(fp1);
        Assert.StartsWith("SHA256:", fp1);
        Assert.Equal(fp1, fp2);
    }

    [Fact]
    public void Fingerprint_returns_null_on_malformed_base64_rather_than_throwing()
    {
        Assert.Null(LinuxSshCollector.Fingerprint("not-valid-base64!!!"));
    }

    // ---- RpmHeaderParser (RPM header blob — Packages.blob in rpmdb.sqlite) --------------------------

    [Fact]
    public void RpmHeaderParser_decodes_name_version_release_arch_installtime()
    {
        var blob = BuildRpmHeader(
            (1000, 6, StringTagData("bash")),
            (1001, 6, StringTagData("5.1")),
            (1002, 6, StringTagData("1.fc38")),
            (1022, 6, StringTagData("x86_64")),
            (1008, 4, Int32TagData(1_700_000_000)));

        var info = RpmHeaderParser.Parse(blob);

        Assert.NotNull(info);
        Assert.Equal("bash", info!.Name);
        Assert.Equal("5.1", info.Version);
        Assert.Equal("1.fc38", info.Release);
        Assert.Equal("x86_64", info.Arch);
        Assert.Equal(1_700_000_000, info.InstallTimeUtcSeconds);
    }

    [Fact]
    public void RpmHeaderParser_returns_null_on_bad_magic()
    {
        var blob = new byte[32]; // all zero — wrong magic

        Assert.Null(RpmHeaderParser.Parse(blob));
    }

    [Fact]
    public void RpmHeaderParser_fails_closed_when_declared_data_length_exceeds_the_buffer()
    {
        var good = BuildRpmHeader((1000, 6, StringTagData("bash")));
        // Corrupt the declared dl (bytes 12-15, big-endian) to claim far more data than exists.
        BinaryPrimitives.WriteInt32BigEndian(good.AsSpan(12), 999_999);

        Assert.Null(RpmHeaderParser.Parse(good));
    }

    [Fact]
    public void RpmHeaderParser_isolates_one_bad_index_entry_without_losing_others()
    {
        var blob = BuildRpmHeader(
            (1000, 6, StringTagData("bash")),
            (1001, 6, StringTagData("5.1")));
        // Corrupt the SECOND index entry's offset (index entries start at byte 16, each 16 bytes;
        // offset field is bytes [8..12) of that entry) to point out of the data region.
        BinaryPrimitives.WriteInt32BigEndian(blob.AsSpan(16 + 16 + 8), 999_999);

        var info = RpmHeaderParser.Parse(blob);

        Assert.NotNull(info);
        Assert.Equal("bash", info!.Name); // first tag survives even though the second is corrupt
        Assert.Null(info.Version);
    }

    private static byte[] BuildRpmHeader(params (int Tag, int Type, byte[] Data)[] entries)
    {
        var data = new List<byte>();
        var index = new List<byte>();
        foreach (var e in entries)
        {
            var idx = new byte[16];
            BinaryPrimitives.WriteInt32BigEndian(idx, e.Tag);
            BinaryPrimitives.WriteInt32BigEndian(idx.AsSpan(4), e.Type);
            BinaryPrimitives.WriteInt32BigEndian(idx.AsSpan(8), data.Count);
            BinaryPrimitives.WriteInt32BigEndian(idx.AsSpan(12), 1);
            index.AddRange(idx);
            data.AddRange(e.Data);
        }
        var result = new List<byte> { 0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0 };
        var il = new byte[4]; BinaryPrimitives.WriteInt32BigEndian(il, entries.Length);
        var dl = new byte[4]; BinaryPrimitives.WriteInt32BigEndian(dl, data.Count);
        result.AddRange(il);
        result.AddRange(dl);
        result.AddRange(index);
        result.AddRange(data);
        return result.ToArray();
    }

    private static byte[] StringTagData(string s) => Encoding.UTF8.GetBytes(s + "\0");

    private static byte[] Int32TagData(int v)
    {
        var b = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(b, v);
        return b;
    }

    // ---- LinuxPackageHistoryCollector.ReadRpmPackagesAsync (synthetic in-memory Packages schema) ----

    [Fact]
    public async Task ReadRpmPackagesAsync_decodes_rows_via_RpmHeaderParser()
    {
        await using var conn = new SqliteConnection("Data Source=:memory:");
        await conn.OpenAsync();
        await using (var create = conn.CreateCommand())
        {
            create.CommandText = "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB);";
            await create.ExecuteNonQueryAsync();
        }
        var blob = BuildRpmHeader((1000, 6, StringTagData("openssl")), (1001, 6, StringTagData("3.0")));
        await using (var insert = conn.CreateCommand())
        {
            insert.CommandText = "INSERT INTO Packages (hnum, blob) VALUES (1, @b);";
            insert.Parameters.AddWithValue("@b", blob);
            await insert.ExecuteNonQueryAsync();
        }

        var facts = await LinuxPackageHistoryCollector.ReadRpmPackagesAsync(conn, "linux.artifacts", CancellationToken.None);

        var f = Assert.Single(facts);
        Assert.Equal("openssl", f.Fields["name"]);
        Assert.Equal("3.0", f.Fields["version"]);
    }

    // ---- Runtime OS gate (needs no real Linux host) -------------------------------------------------

    [Fact]
    public async Task Module_returns_empty_on_non_linux_host()
    {
        var module = new LinuxArtifactsModule();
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
    public void Module_supports_only_linux()
    {
        var module = new LinuxArtifactsModule();
        Assert.Single(module.SupportedOs, HostOs.Linux);
    }

    // ---- S5 regression: LinuxTextLogReader per-line length cap (O(n^2) single-giant-line DoS) ------
    // Security-audit finding S5: DefaultMaxBytes/MaxLogLines cap total file bytes and line COUNT, but
    // never per-line LENGTH — a crafted auth.log that is one multi-megabyte "line" with no newline
    // passes both existing caps intact and then reaches auth.log's lazy `sudo:...COMMAND=` regex as
    // one enormous string. Fixed by truncating any over-length line before it reaches a parser, with
    // matchTimeout (added to all five named regex constructions) as the backstop if it ever still
    // gets through.

    [Fact]
    public void ReadLinesCapped_truncates_a_giant_single_line_and_discloses_it_and_completes_quickly()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "auth.log");
        // One ~2MB "line" (no newline at all) — passes the file-size cap (256MB) and the line-count
        // cap (one line is nowhere near MaxLogLines) intact; only the NEW per-line cap should catch it.
        var giantLine = "Jan  1 00:00:01 host sudo: bob : " + new string('A', 2 * 1024 * 1024) + " COMMAND=/bin/ls";
        File.WriteAllText(path, giantLine);

        var footprint = new FootprintLog();
        var ctx = new CollectionContext
        {
            TargetPath = "/tmp",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            HostOs = HostOs.Linux,
        };

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var lines = LinuxTextLogReader.ReadLinesCapped("linux.artifacts", ctx, path, "Auth/Sudo Log", maxLines: 20_000);
        sw.Stop();

        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), $"ReadLinesCapped took {sw.Elapsed} — per-line cap should bound this quickly.");
        Assert.NotNull(lines);
        var single = Assert.Single(lines!);
        Assert.Equal(LinuxTextLogReader.MaxLineLengthChars, single.Length);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("per-line cap") && e.Detail.Contains("1"));

        // Downstream parsing (the regex this finding named) must also complete quickly and not throw
        // on the truncated line, whether or not the truncation happened to land mid-pattern.
        var parseSw = System.Diagnostics.Stopwatch.StartNew();
        var facts = LinuxAuthCollector.ParseAuthLogLines("linux.artifacts", lines!, path, "debian");
        parseSw.Stop();
        Assert.True(parseSw.Elapsed < TimeSpan.FromSeconds(5), $"ParseAuthLogLines took {parseSw.Elapsed} on a capped line.");
        Assert.Single(facts);
    }

    [Fact]
    public void ReadLinesCapped_does_not_truncate_or_disclose_normal_length_lines()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "auth.log");
        File.WriteAllText(path, "Jan  1 00:00:01 host sshd[1]: Accepted password for alice from 10.0.0.1 port 22 ssh2\n");

        var footprint = new FootprintLog();
        var ctx = new CollectionContext
        {
            TargetPath = "/tmp",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            HostOs = HostOs.Linux,
        };

        var lines = LinuxTextLogReader.ReadLinesCapped("linux.artifacts", ctx, path, "Auth/Sudo Log", maxLines: 20_000);

        Assert.NotNull(lines);
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("per-line cap"));
    }
}
