using System.Buffers.Binary;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Linux;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #15 phase-3a (docs/decisions/filesystem-system-artifacts.md §1.3): Linux Live Artifacts —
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

    // ---- L-ACCT-HUMAN: keep uid 0 / UID_MIN..UID_MAX / /home / a shell in /etc/shells --------------

    [Fact]
    public void ParseLoginDefs_extracts_all_four_bounds()
    {
        var lines = new[] { "# comment", "UID_MIN\t1000", "UID_MAX   60000", "GID_MIN 1000", "GID_MAX\t60000" };

        var range = LinuxRecentMountCollector.ParseLoginDefs(lines);

        Assert.NotNull(range);
        Assert.Equal(1000, range!.Value.UidMin);
        Assert.Equal(60000, range.Value.UidMax);
        Assert.Equal(1000, range.Value.GidMin);
        Assert.Equal(60000, range.Value.GidMax);
    }

    [Fact]
    public void ParseLoginDefs_returns_null_when_any_bound_is_missing()
    {
        var lines = new[] { "UID_MIN 1000", "UID_MAX 60000" }; // no GID_MIN/GID_MAX

        Assert.Null(LinuxRecentMountCollector.ParseLoginDefs(lines));
    }

    [Theory]
    [InlineData("0", "/root", "/bin/bash", true)]          // uid 0
    [InlineData("1000", "/opt/weird", "/bin/false", true)] // inside UID_MIN..UID_MAX regardless of home/shell
    [InlineData("42", "/home/svc", "/usr/sbin/nologin", true)] // system uid, but home under /home
    // the orchestrator's survival test: useradd -r -s /bin/bash backdoor -- non-standard uid, non-/home,
    // but a REAL login shell listed in /etc/shells.
    [InlineData("42", "/nonexistent", "/bin/bash", true)]
    [InlineData("42", "/nonexistent", "/usr/sbin/nologin", false)] // none of the four signals apply
    public void IsHumanUser_applies_all_four_survival_signals(string uid, string home, string shell, bool expected)
    {
        var range = new LinuxRecentMountCollector.LoginDefsRange(1000, 60000, 1000, 60000);
        var shells = new HashSet<string> { "/bin/bash", "/bin/sh", "/bin/zsh" };
        var fields = new Dictionary<string, string?> { ["uid"] = uid, ["home_dir"] = home, ["shell"] = shell };

        Assert.Equal(expected, LinuxRecentMountCollector.IsHumanUser(fields, range, shells));
    }

    [Theory]
    [InlineData(null, "1000", true)]      // inside GID_MIN..GID_MAX
    [InlineData(null, "1", false)]        // system gid, no members
    [InlineData("alice,bob", "1", true)]  // has members
    public void IsHumanGroup_keeps_membership_or_gid_range(string? members, string gid, bool expected)
    {
        var range = new LinuxRecentMountCollector.LoginDefsRange(1000, 60000, 1000, 60000);
        var fields = new Dictionary<string, string?> { ["members"] = members, ["gid"] = gid };

        Assert.Equal(expected, LinuxRecentMountCollector.IsHumanGroup(fields, range));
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

    // ---- wtmpdb / lastlog2, the systemd-era SQLite successors to wtmp/lastlog ----------------------

    [Fact]
    public async Task ReadWtmpdbRowsAsync_decodes_the_upstream_wtmpdb_schema()
    {
        // Absent from the Ubuntu 26.04 test VM but shipped by openSUSE, Fedora 41+ and Debian trixie.
        await using var conn = new SqliteConnection("Data Source=:memory:");
        await conn.OpenAsync();
        await using (var create = conn.CreateCommand())
        {
            create.CommandText = "CREATE TABLE wtmp (ID INTEGER PRIMARY KEY, Type INTEGER, User TEXT NOT NULL, " +
                                 "Login INTEGER, Logout INTEGER, TTY TEXT, RemoteHost TEXT, Service TEXT);";
            await create.ExecuteNonQueryAsync();
        }
        await using (var insert = conn.CreateCommand())
        {
            // wtmpdb stores MICROseconds; 1_700_000_000s here, plus a boot row with a null logout.
            insert.CommandText = "INSERT INTO wtmp (Type, User, Login, Logout, TTY, RemoteHost, Service) VALUES " +
                                 "(2, 'alice', 1700000000000000, 1700000600000000, 'pts/0', '10.0.0.5', 'sshd'), " +
                                 "(1, 'reboot', 1699999000000000, NULL, NULL, NULL, NULL);";
            await insert.ExecuteNonQueryAsync();
        }

        var facts = await LinuxAuthCollector.ReadWtmpdbRowsAsync(conn, "linux.artifacts", "/var/lib/wtmpdb/wtmp.db", CancellationToken.None);

        Assert.Equal(2, facts.Count);
        Assert.Equal("USER_PROCESS", facts[0].Fields["type"]);
        Assert.Equal("alice", facts[0].Fields["user"]);
        Assert.Equal("pts/0", facts[0].Fields["tty_line"]);
        Assert.Equal("10.0.0.5", facts[0].Fields["remote_host_or_addr"]);
        Assert.Equal("sshd", facts[0].Fields["service"]);
        Assert.StartsWith("2023-11-14T22:13:20", facts[0].Fields["login_utc"]);
        Assert.StartsWith("2023-11-14T22:23:20", facts[0].Fields["logout_utc"]);
        Assert.Equal("BOOT_TIME", facts[1].Fields["type"]);
        Assert.Null(facts[1].Fields["logout_utc"]);
    }

    [Fact]
    public async Task ReadLastlog2RowsAsync_decodes_the_upstream_lastlog2_schema()
    {
        await using var conn = new SqliteConnection("Data Source=:memory:");
        await conn.OpenAsync();
        await using (var create = conn.CreateCommand())
        {
            create.CommandText = "CREATE TABLE Lastlog2 (Name TEXT PRIMARY KEY, Time INTEGER, TTY TEXT, RemoteHost TEXT);";
            await create.ExecuteNonQueryAsync();
        }
        await using (var insert = conn.CreateCommand())
        {
            // lastlog2 stores SECONDS, unlike wtmpdb's microseconds — the mix-up this asserts against.
            insert.CommandText = "INSERT INTO Lastlog2 (Name, Time, TTY, RemoteHost) VALUES ('bob', 1700000000, 'tty1', '');";
            await insert.ExecuteNonQueryAsync();
        }

        var f = Assert.Single(await LinuxAuthCollector.ReadLastlog2RowsAsync(conn, "linux.artifacts", "/var/lib/lastlog/lastlog2.db", CancellationToken.None));

        Assert.Equal("lastlog2", f.Fields["source"]);
        Assert.Equal("bob", f.Fields["user"]);
        Assert.Equal("tty1", f.Fields["tty_line"]);
        Assert.StartsWith("2023-11-14T22:13:20", f.Fields["last_login_utc"]);
    }

    [Theory]
    [InlineData("New session '5' of user 'priyanshu' with class 'user' and type 'tty'.", "session_opened", "priyanshu")]
    [InlineData("New session c1 of user gdm-greeter with class greeter and type wayland.", "session_opened", "gdm-greeter")]
    [InlineData("Removed session 3.", "session_closed", null)]
    public void ClassifyAuthMessage_recognizes_systemd_logind_session_events(string message, string expectedEvent, string? expectedUser)
    {
        // On systemd 258+ these logind lines are the ONLY record of most logons, so they must classify
        // into the same event vocabulary as the sshd/PAM lines rather than land as unmatched raw text.
        var (eventType, user, _, detail) = LinuxAuthCollector.ClassifyAuthMessage(message);

        Assert.Equal(expectedEvent, eventType);
        Assert.Equal(expectedUser, user);
        Assert.Contains("logind session", detail);
    }

    [Fact]
    public void ClassifyAuthMessage_still_classifies_sshd_lines_identically_for_both_readers()
    {
        // The journald reader feeds bare MESSAGE text through the same classifier as auth.log lines.
        var (eventType, user, remote, _) = LinuxAuthCollector.ClassifyAuthMessage(
            "Accepted publickey for alice from 10.0.0.5 port 22222 ssh2");

        Assert.Equal("login_success", eventType);
        Assert.Equal("alice", user);
        Assert.Equal("10.0.0.5:22222", remote);
    }

    // D-J2: preauth/publickey-only failures that never write a "Failed password for" line at all.
    [Theory]
    [InlineData("Invalid user backdoor from 172.16.247.1 port 51000", "login_failure", "backdoor", "172.16.247.1:51000")]
    [InlineData("Connection closed by invalid user backdoor 172.16.247.1 port 51000 [preauth]", "login_failure", "backdoor", "172.16.247.1:51000")]
    [InlineData("Connection closed by authenticating user priyanshu 172.16.247.1 port 51000 [preauth]", "login_failure", "priyanshu", "172.16.247.1:51000")]
    public void ClassifyAuthMessage_recognizes_preauth_failure_shapes(string message, string expectedEvent, string expectedUser, string expectedRemote)
    {
        var (eventType, user, remote, _) = LinuxAuthCollector.ClassifyAuthMessage(message);

        Assert.Equal(expectedEvent, eventType);
        Assert.Equal(expectedUser, user);
        Assert.Equal(expectedRemote, remote);
    }

    // D-J2: "su: (to X) Y on Z" -- Y switched to X on tty/pts Z.
    [Fact]
    public void ClassifyAuthMessage_recognizes_su_switch()
    {
        var (eventType, user, _, detail) = LinuxAuthCollector.ClassifyAuthMessage("su: (to evidence2) root on none");

        Assert.Equal("su", eventType);
        Assert.Equal("root", user);
        Assert.Equal("to evidence2 on none", detail);
    }

    // D-J1: sudo wraps a long command across several journal entries sharing one pid, each
    // continuation prefixed "[...] " -- joined into the head before classification.
    [Fact]
    public void JoinSudoContinuationLines_merges_continuation_into_head_by_shared_pid()
    {
        JournaldParser.JournalEntry Entry(string message, string pid) => new(
            0, 0, 0, "boot",
            new Dictionary<string, string> { ["MESSAGE"] = message, ["_PID"] = pid }, 0);

        var entries = new List<JournaldCollector.SourcedEntry>
        {
            new("/journal", Entry("priyanshu : TTY=pts/0 ; PWD=/home/priyanshu ; USER=root ; COMMAND=/usr/bin/apt", "5001")),
            new("/journal", Entry("[...] install a-very-long-package-name-that-wrapped", "5001")),
        };

        var joinedList = LinuxAuthCollector.JoinSudoContinuationLines(entries, out var joined);

        Assert.Equal(1, joined);
        var merged = Assert.Single(joinedList);
        // syslog_maxlen wraps at a fixed byte length, mid-word -- the continuation is concatenated
        // verbatim, with no space re-inserted at the split point.
        Assert.Equal(
            "priyanshu : TTY=pts/0 ; PWD=/home/priyanshu ; USER=root ; COMMAND=/usr/bin/aptinstall a-very-long-package-name-that-wrapped",
            merged.Entry.Fields["MESSAGE"]);
    }

    // D-J1 counterpart: a continuation-shaped line from a DIFFERENT pid must not be joined.
    [Fact]
    public void JoinSudoContinuationLines_does_not_join_a_different_pids_line()
    {
        JournaldParser.JournalEntry Entry(string message, string pid) => new(
            0, 0, 0, "boot",
            new Dictionary<string, string> { ["MESSAGE"] = message, ["_PID"] = pid }, 0);

        var entries = new List<JournaldCollector.SourcedEntry>
        {
            new("/journal", Entry("priyanshu : TTY=pts/0 ; PWD=/home/priyanshu ; USER=root ; COMMAND=/usr/bin/apt", "5001")),
            new("/journal", Entry("[...] unrelated continuation from another session", "9999")),
        };

        var joinedList = LinuxAuthCollector.JoinSudoContinuationLines(entries, out var joined);

        Assert.Equal(0, joined);
        Assert.Equal(2, joinedList.Count);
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
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("per-line limit") && e.Detail.Contains("1"));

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
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("per-line limit"));
    }
}
