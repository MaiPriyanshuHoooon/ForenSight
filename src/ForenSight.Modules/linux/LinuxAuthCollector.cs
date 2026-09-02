using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Linux;

/// <summary>
/// Linux Auth/Logons sub-collector for Gateway #15 phase-3a
/// (docs/gateways/filesystem-system-artifacts.md §1.3 row "Auth / logons"):
/// <c>wtmp</c>/<c>btmp</c>/<c>utmp</c> (fixed-layout glibc <c>struct utmp</c> binary records),
/// <c>lastlog</c> (fixed-size binary-per-UID record), and <c>auth.log</c>/<c>secure</c>
/// (Debian-family vs. RHEL-family plain-text login+sudo logs — both checked, distro varies).
///
/// glibc's <c>struct utmp</c> is a fixed layout whose SIZE varies by architecture: 384 bytes where
/// <c>__WORDSIZE_TIME64_COMPAT32 == 1</c> (x86-64, ppc64, s390x) and 400 where it is 0 (aarch64,
/// riscv64, loongarch64), which widens <c>ut_session</c>/<c>ut_tv</c> to 64-bit and moves
/// <c>ut_tv</c>/<c>ut_addr_v6</c> — see glibc's <c>bits/utmp.h</c>. Both are handled, detected from
/// the data (<see cref="DetectRecordSize"/>) not from the host arch, since a Lab Mode wtmp may have
/// been written on a different machine than the one parsing it. Still a bounded, hand-rollable
/// format in the spirit of <c>UsnJrnl</c>/<c>ShimcacheParser</c> (fixed-size binary struct, no vetted-library
/// gap to fill). Every parser here is bounds-checked and isolates one corrupt/truncated record
/// without discarding records already parsed (§4.3 — this is attacker-controlled seized-device data).
/// wtmp and btmp share the identical on-disk record layout (btmp records failed logins with the same
/// struct), so one parser serves both plus the live <c>utmp</c> file.
/// </summary>
internal static class LinuxAuthCollector
{
    private const string SubUtmp = "Auth / Logons (wtmp/btmp/utmp)";
    private const string SubLastlog = "Last Login (lastlog)";
    private const string SubJournald = "Auth / Logons (journald)";
    private const string SubSqliteLogons = "Auth / Logons (wtmpdb/lastlog2)";
    private const string SubAuthLog = "Auth/Sudo Log";
    private const int RecordSize32 = 384; // glibc struct utmp where __WORDSIZE_TIME64_COMPAT32 == 1 (x86-64)
    private const int RecordSize64 = 400; // ... == 0 (aarch64/riscv64): 64-bit ut_session + ut_tv
    private const int LastlogRecordSize = 292; // int32 ll_time + char[32] ll_line + char[256] ll_host
    private const int MaxRecords = 200_000; // defensive cap; a real wtmp/btmp runs to low thousands
    private const int MaxLogLines = 20_000;

    // ut_type values (glibc utmp.h / login-utmp.h).
    private static readonly Dictionary<short, string> UtType = new()
    {
        [0] = "EMPTY", [1] = "RUN_LVL", [2] = "BOOT_TIME", [3] = "NEW_TIME", [4] = "OLD_TIME",
        [5] = "INIT_PROCESS", [6] = "LOGIN_PROCESS", [7] = "USER_PROCESS", [8] = "DEAD_PROCESS", [9] = "ACCOUNTING",
    };

    public static async Task<IReadOnlyList<Fact>> CollectAsync(
        string moduleId, string scratchDir, CollectionContext context, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Linux)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        facts.AddRange(CollectUtmpFile(moduleId, context, "/var/log/wtmp", "wtmp"));
        facts.AddRange(CollectUtmpFile(moduleId, context, "/var/log/btmp", "btmp"));

        var liveUtmp = new[] { "/var/run/utmp", "/run/utmp" }.FirstOrDefault(File.Exists);
        if (liveUtmp is not null)
            facts.AddRange(CollectUtmpFile(moduleId, context, liveUtmp, "utmp"));

        facts.AddRange(CollectLastlog(moduleId, context));

        foreach (var (path, kind) in WtmpdbPaths.Select(p => (p, "wtmpdb")).Concat(Lastlog2Paths.Select(p => (p, "lastlog2"))))
            facts.AddRange(await CollectSqliteLogonsAsync(moduleId, scratchDir, context, path, kind, ct));

        // journald FIRST, because it decides whether the text logs are read at all. On a systemd
        // host rsyslog writes /var/log/auth.log FROM the journal, so the two carry the same events
        // in two formats: 16,068 journald facts beside 6,084 auth.log facts on the measured host,
        // the same logons and sudo commands listed twice under two sub-artifact names.
        var journaldLogons = CollectJournaldLogons(moduleId, context);
        facts.AddRange(journaldLogons);

        if (journaldLogons.Count > 0)
        {
            DiscloseAuthLogSkipped(moduleId, context, journaldLogons.Count);
        }
        else
        {
            // No journal, or a journal that yielded nothing: the text logs are then the ONLY record
            // and are read in full. The fallback is what makes the skip above safe.
            facts.AddRange(CollectAuthLog(moduleId, context, "/var/log/auth.log", "debian"));
            facts.AddRange(CollectAuthLog(moduleId, context, "/var/log/secure", "rhel"));
        }
        DiscloseCoverage(moduleId, context, facts);
        return facts;
    }

    /// <summary>
    /// A session event that a PERSON caused, not the machine servicing itself.
    ///
    /// systemd opens and closes a PAM session for every timer, every cron job and every background
    /// logind bookkeeping unit, and each one produces an open/close pair identical in shape to a real
    /// login. Measured on a real Ubuntu 26.04 host: 8,690 of 16,068 journald auth facts were
    /// session_opened/session_closed, overwhelmingly machine-generated, burying the interactive
    /// logins an investigation is actually reading.
    ///
    /// Only the SESSION pair is judged. A login success/failure, a sudo command or an unclassified
    /// message from an auth producer is always kept — those are never routine, and an unrecognised
    /// line is exactly what an examiner must see for themselves.
    /// </summary>
    internal static bool IsInteractiveSession(string? eventType, string? producer, string message)
    {
        if (eventType is not ("session_opened" or "session_closed"))
            return true;

        // cron/atd/systemd's own service sessions: the job or unit is the evidence, and it is
        // recorded elsewhere (the cron CMD line, the unit's own record), not by this pair.
        if (message.Contains("pam_unix(cron:session)", StringComparison.Ordinal)
            || message.Contains("pam_unix(crond:session)", StringComparison.Ordinal)
            || message.Contains("pam_unix(atd:session)", StringComparison.Ordinal)
            || message.Contains("pam_unix(systemd-user:session)", StringComparison.Ordinal))
            return false;

        // logind's own class=manager / type=unspecified bookkeeping sessions are the machine
        // tracking itself. A real desktop or remote login carries class=user.
        if (message.Contains("class=manager", StringComparison.Ordinal)
            || message.Contains("class=background", StringComparison.Ordinal))
            return false;

        // sudo brackets every elevation with a PAM session pair around the COMMAND line, exactly as
        // cron does around its CMD line. The command is the evidence; the pair is implied by it.
        // 2,752 of these on the measured host against 1,371 real commands -- two records of noise
        // per record of evidence.
        if (string.Equals(producer, "sudo", StringComparison.Ordinal)
            || message.Contains("pam_unix(sudo:session)", StringComparison.Ordinal))
            return false;

        // What is left must come from a producer a human actually goes through.
        return InteractiveProducers.Contains(producer ?? "");
    }

    /// <summary>
    /// Session TEARDOWN and daemon lifecycle from an auth producer. These pass the interactive test
    /// because sshd and logind genuinely are interactive producers, but they record no act: the
    /// login is already carried by login_success + session_opened and its end by session_closed, so
    /// "Disconnected from user X" is a fourth record of one session. Measured on a real host: 4,387
    /// teardown records and ~120 daemon lifecycle lines out of 13,085, none of them an action.
    /// </summary>
    internal static bool IsOperationalAuthNoise(string message) =>
        message.StartsWith("Received disconnect from ", StringComparison.Ordinal)
        || message.StartsWith("Disconnected from ", StringComparison.Ordinal)
        || message.Contains("logged out. Waiting for processes to exit", StringComparison.Ordinal)
        || message.StartsWith("Server listening on ", StringComparison.Ordinal)
        || message.StartsWith("Watching system buttons on ", StringComparison.Ordinal)
        || message.StartsWith("New seat ", StringComparison.Ordinal)
        || message.StartsWith("Removed seat ", StringComparison.Ordinal)
        || message.StartsWith("Started polkitd version ", StringComparison.Ordinal)
        || message.StartsWith("Received signal ", StringComparison.Ordinal)
        || message.Contains("system will power off now", StringComparison.Ordinal)
        || message.Contains("System is powering down", StringComparison.Ordinal)
        || message.Contains("System is rebooting", StringComparison.Ordinal);

    /// <summary>Producers that mediate a human sitting at, or connecting to, the machine.</summary>
    private static readonly HashSet<string> InteractiveProducers = new(StringComparer.Ordinal)
    {
        "sshd", "sshd-session", "sudo", "su", "login", "polkitd", "pkexec",
        "gdm-password", "gdm-session-worker", "lightdm", "sddm",
    };

    private static void DiscloseAuthLogSkipped(string moduleId, CollectionContext context, int journaldCount)
    {
        var present = new[] { "/var/log/auth.log", "/var/log/secure" }.Where(File.Exists).ToList();
        if (present.Count == 0)
            return;

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{SubAuthLog}: NOT parsed this scan — {string.Join(", ", present)} exist(s) but was skipped because " +
            $"journald already yielded {journaldCount:N0} authentication event(s). On a systemd host rsyslog writes " +
            "these files FROM the journal, so they are the same events in a second format; parsing both listed every " +
            "logon and sudo command twice under two sub-artifact names. journald is preferred because it carries " +
            "structured fields the text line does not (uid, pid, executable path, systemd unit, boot id). If journald " +
            "yields NOTHING — no journal, or an unreadable one — these files are parsed in full instead, so a host " +
            "without a journal loses no coverage. Read the file directly to see the text form.");
    }

    /// <summary>systemd-era replacements for utmp/lastlog, shipped by openSUSE, Fedora 41+ and Debian
    /// trixie: SQLite databases rather than fixed-size binary records. Both legacy and successor are
    /// read on every host — a machine mid-migration can carry both, with different events in each.
    /// NOTE: absent from the Ubuntu 26.04 test VM, so these two readers are covered by synthetic
    /// fixtures only and remain UNVERIFIED against a real wtmpdb/lastlog2 host.</summary>
    private static readonly string[] WtmpdbPaths = { "/var/lib/wtmpdb/wtmp.db", "/var/lib/wtmpdb/wtmpdb.db" };
    private static readonly string[] Lastlog2Paths = { "/var/lib/lastlog/lastlog2.db", "/var/lib/lastlog2/lastlog2.db" };

    /// <summary>Records WHICH logon sources existed on this host and which did not. On a distro that
    /// has dropped utmp this is the difference between "no logons occurred" and "logons occurred but
    /// this source no longer records them" — the two look identical in the fact list otherwise.</summary>
    private static void DiscloseCoverage(string moduleId, CollectionContext context, List<Fact> facts)
    {
        var probed = new[]
        {
            "/var/log/wtmp", "/var/log/btmp", "/run/utmp", "/var/run/utmp", "/var/log/lastlog",
            "/var/log/auth.log", "/var/log/secure",
        }.Concat(WtmpdbPaths).Concat(Lastlog2Paths);

        var present = probed.Where(File.Exists).ToList();
        var absent = probed.Except(present).ToList();
        int journald = facts.Count(f => f.SubArtifact == SubJournald);

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{SubUtmp}: logon-source coverage — PRESENT: {(present.Count == 0 ? "none" : string.Join(", ", present))}. " +
            $"ABSENT: {(absent.Count == 0 ? "none" : string.Join(", ", absent))}. " +
            $"journald contributed {journald:N0} logon event(s). " +
            "systemd 258+ (Ubuntu 26.04+) drops utmp entirely and most distros no longer install the " +
            "'last'/'lastb' tools, so on such hosts wtmp/btmp are sparse or stale and journald plus " +
            "wtmpdb/lastlog2 carry the real record. An ABSENT source is a missing RECORDING mechanism, " +
            "NOT evidence that no logons happened.");
    }

    // ---- wtmp / btmp / utmp --------------------------------------------------------------------

    private static IReadOnlyList<Fact> CollectUtmpFile(string moduleId, CollectionContext context, string path, string sourceKind)
    {
        var bytes = TryReadBytes(moduleId, context, path, SubUtmp);
        if (bytes is null)
            return Array.Empty<Fact>();

        var recordSize = DetectRecordSize(bytes);
        var records = ParseUtmpRecords(bytes);
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{SubUtmp}: '{path}' parsed as the {recordSize}-byte glibc struct utmp layout " +
            $"({(recordSize == RecordSize64 ? "64-bit ut_session/ut_tv — aarch64/riscv64-class writer" : "32-bit ut_session/ut_tv — x86-64-class writer")}), " +
            $"detected from the record contents, not from this host's architecture.");
        if (bytes.Length % recordSize != 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubUtmp}: '{path}' length ({bytes.Length:N0} bytes) is not a multiple of the {recordSize}-byte " +
                "record size — trailing partial record, if any, was discarded rather than guessed at.");

        return records.Take(MaxRecords).Select(r => ToFact(moduleId, sourceKind, path, r)).ToList();
    }

    internal readonly record struct UtmpRecord(
        short Type, int Pid, string Line, string Id, string User, string Host,
        int Session, long TvSec, string? Address);

    /// <summary>Picks the <c>struct utmp</c> layout a buffer was actually written with. Both sizes
    /// share an identical 0..332 prefix, so the discriminator is <c>ut_tv.tv_sec</c> — read at the
    /// wrong offset it lands in <c>ut_host</c> padding or <c>ut_addr_v6</c> and yields an absurd
    /// epoch. Scores each candidate on records having a valid <c>ut_type</c> AND a sane timestamp.</summary>
    internal static int DetectRecordSize(ReadOnlySpan<byte> buf)
    {
        var native = NativeRecordSize();
        // Native first so it wins ties, e.g. an all-zero or single-record buffer.
        Span<int> candidates = stackalloc int[2] { native, native == RecordSize32 ? RecordSize64 : RecordSize32 };
        long floor = new DateTimeOffset(1990, 1, 1, 0, 0, 0, TimeSpan.Zero).ToUnixTimeSeconds();
        long ceiling = DateTimeOffset.UtcNow.AddYears(1).ToUnixTimeSeconds();

        int best = native, bestScore = -1;
        foreach (var size in candidates)
        {
            if (buf.Length < size)
                continue;
            int score = 0;
            for (int i = 0; i < buf.Length / size; i++)
            {
                var rec = buf.Slice(i * size, size);
                short type = BinaryPrimitives.ReadInt16LittleEndian(rec);
                long tvSec = ReadTvSec(rec, size);
                if (type >= 0 && type <= 9 && tvSec >= floor && tvSec <= ceiling)
                    score++;
            }
            // An exact fit corroborates, but counts for less than a single plausible timestamp.
            if (buf.Length % size == 0)
                score++;
            if (score > bestScore)
                (best, bestScore) = (size, score);
        }
        return best;
    }

    // .NET 8's Architecture enum has no RiscV64 member, so Arm64 is the only 400-byte case it names.
    private static int NativeRecordSize() =>
        RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? RecordSize64 : RecordSize32;

    // ut_tv.tv_sec: int32 at 340 in the 384-byte layout, int64 at 344 in the 400-byte one.
    private static long ReadTvSec(ReadOnlySpan<byte> rec, int recordSize) => recordSize == RecordSize64
        ? BinaryPrimitives.ReadInt64LittleEndian(rec[344..])
        : BinaryPrimitives.ReadInt32LittleEndian(rec[340..]);

    /// <summary>Pure, no-I/O parser over a raw wtmp/btmp/utmp byte buffer — unit-testable against
    /// synthetic records in either layout (valid, truncated-tail, and a corrupt record isolated
    /// between two valid ones). Never throws: a slot that can't be decoded is skipped and the walk
    /// continues at the next fixed-size boundary, isolated defensively per §4.3.</summary>
    internal static List<UtmpRecord> ParseUtmpRecords(ReadOnlySpan<byte> buf)
    {
        var result = new List<UtmpRecord>();
        int recordSize = DetectRecordSize(buf);
        int count = buf.Length / recordSize;
        for (int i = 0; i < count && result.Count < MaxRecords; i++)
        {
            var rec = buf.Slice(i * recordSize, recordSize);
            try
            {
                short type = BinaryPrimitives.ReadInt16LittleEndian(rec);
                int pid = BinaryPrimitives.ReadInt32LittleEndian(rec[4..]);
                string line = ReadCString(rec.Slice(8, 32));
                string id = ReadCString(rec.Slice(40, 4));
                string user = ReadCString(rec.Slice(44, 32));
                string host = ReadCString(rec.Slice(76, 256));
                // ut_session is int64@336 in the 400-byte layout, but little-endian makes its low half read identically.
                int session = BinaryPrimitives.ReadInt32LittleEndian(rec[336..]);
                long tvSec = ReadTvSec(rec, recordSize);
                var addrBytes = rec.Slice(recordSize == RecordSize64 ? 360 : 348, 16);
                string? address = FormatAddress(addrBytes);

                // A fully-zero slot (EMPTY type, no user/line/pid) is a never-used or wiped entry —
                // real forensic signal is "nothing recorded here", so skip rather than emit a blank fact.
                if (type == 0 && pid == 0 && line.Length == 0 && user.Length == 0 && tvSec == 0)
                    continue;

                result.Add(new UtmpRecord(type, pid, line, id, user, host, session, tvSec, address));
            }
            catch (Exception ex) when (ex is ArgumentOutOfRangeException or DecoderFallbackException)
            {
                // Isolate this one malformed slot; the fixed record size means we can still find the
                // next record correctly (unlike a variable-length format where this would desync).
            }
        }
        return result;
    }

    private static string? FormatAddress(ReadOnlySpan<byte> addr32x4)
    {
        // ut_addr_v6[4]: IPv4 uses only the first int32; all-zero after it. IPv6 uses all 16 bytes.
        // O4: build the IPAddress directly from the first 4 raw bytes — no need to round-trip
        // through ReadUInt32LittleEndian + BitConverter.GetBytes just to hand IPAddress a byte[] of
        // the exact same bytes it started as.
        bool ipv4 = addr32x4[4..].IndexOfAnyExcept((byte)0) < 0;
        if (ipv4)
        {
            var v4Bytes = addr32x4[..4];
            if (v4Bytes.IndexOfAnyExcept((byte)0) < 0)
                return null; // all-zero — no address recorded
            return new IPAddress(v4Bytes.ToArray()).ToString();
        }
        if (addr32x4.IndexOfAnyExcept((byte)0) < 0)
            return null;
        return new IPAddress(addr32x4.ToArray()).ToString();
    }

    private static string ReadCString(ReadOnlySpan<byte> field)
    {
        var nul = field.IndexOf((byte)0);
        var slice = nul < 0 ? field : field[..nul];
        return Encoding.UTF8.GetString(slice);
    }

    private static Fact ToFact(string moduleId, string sourceKind, string path, UtmpRecord r) =>
        new(moduleId, SubUtmp, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["source"] = sourceKind,
            ["type"] = UtType.TryGetValue(r.Type, out var t) ? t : $"UNKNOWN({r.Type})",
            ["pid"] = r.Pid.ToString(),
            ["tty_line"] = string.IsNullOrEmpty(r.Line) ? null : r.Line,
            ["user"] = string.IsNullOrEmpty(r.User) ? null : r.User,
            ["remote_host_or_addr"] = string.IsNullOrEmpty(r.Host) ? null : r.Host,
            ["remote_ip"] = r.Address,
            ["session_id"] = r.Session == 0 ? null : r.Session.ToString(),
            ["timestamp_utc"] = r.TvSec == 0 ? null : DateTimeOffset.FromUnixTimeSeconds(r.TvSec).ToString("O"),
            ["source_file"] = path,
        });

    // ---- journald logons (the only surviving source on utmp-deprecated distros) -----------------

    /// <summary>Selects logon-relevant entries out of the journal. Runs in the DEFAULT module, not
    /// Lab, because on systemd 258+ hosts sshd/logind write logons ONLY here — leaving this to Lab
    /// Mode would mean a live triage silently reports almost no logons at all. Reuses
    /// <see cref="JournaldCollector.ReadEntries"/> so there is one journald I/O path, not two.</summary>
    private static IReadOnlyList<Fact> CollectJournaldLogons(string moduleId, CollectionContext context)
    {
        var facts = new List<Fact>();
        var machineSessions = 0;
        foreach (var (file, e) in JournaldCollector.ReadEntries(moduleId, context, SubJournald))
        {
            e.Fields.TryGetValue("_COMM", out var comm);
            e.Fields.TryGetValue("SYSLOG_IDENTIFIER", out var ident);
            e.Fields.TryGetValue("_SYSTEMD_UNIT", out var unit);
            if (!AuthIdentifiers.Contains(comm ?? "") && !AuthIdentifiers.Contains(ident ?? "") && unit != LogindUnit)
                continue;

            e.Fields.TryGetValue("MESSAGE", out var message);
            var line = EncryptionScan.Sanitize(message ?? "");
            var (eventType, user, remote, detail) = ClassifyAuthMessage(line);

            if (!IsInteractiveSession(eventType, ident ?? comm, line) || IsOperationalAuthNoise(line))
            {
                machineSessions++;
                continue;
            }

            // Unmatched messages from these units are still kept: an sshd line this classifier does
            // not recognise is exactly the kind of thing an investigator needs to read for themselves.
            e.Fields.TryGetValue("_PID", out var pid);
            e.Fields.TryGetValue("_UID", out var uid);
            e.Fields.TryGetValue("_HOSTNAME", out var hostname);
            facts.Add(new Fact(moduleId, SubJournald, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["event_type"] = eventType,
                    ["user"] = user,
                    ["remote"] = remote,
                    ["detail"] = detail,
                    ["process"] = EncryptionScan.Sanitize(comm ?? ident),
                    ["systemd_unit"] = EncryptionScan.Sanitize(unit),
                    ["pid"] = pid,
                    ["uid"] = uid,
                    ["hostname"] = EncryptionScan.Sanitize(hostname),
                    ["timestamp_utc"] = JournaldCollector.RealtimeUsecToIso(e.RealtimeUsec),
                    ["raw_line"] = line,
                    ["source_file"] = file,
                }));
        }

        if (machineSessions > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubJournald}: {machineSessions:N0} machine-generated PAM session event(s) were NOT reported. " +
                "systemd opens and closes a session for every cron job, timer and logind bookkeeping unit, each " +
                "producing an open/close pair shaped exactly like a human login; on this host they buried the " +
                "interactive logins an investigation reads. Dropped only when the event is a session open/close AND " +
                "it is a cron/atd/systemd-user PAM session, a logind class=manager/background session, or comes " +
                "from a producer no person goes through. A login success or failure, a sudo command, and any " +
                "message this classifier did not recognise are ALWAYS kept, whatever produced them. The cron job " +
                "itself is still recorded by its CMD line in the journal.");

        return facts;
    }

    /// <summary>The producers whose journal records THIS sub-artifact reports, with the message
    /// classified into event_type/user/remote/detail. Internal because <see cref="JournaldCollector"/>
    /// reads it to avoid re-reporting the same records raw — the two already share one journald I/O
    /// path, and this keeps them sharing one definition of "this is an auth record" too.</summary>
    internal static readonly HashSet<string> AuthIdentifiers = new(StringComparer.Ordinal)
    {
        "sshd", "sudo", "su", "login", "systemd-logind", "gdm-password", "gdm-session-worker", "polkitd", "sshd-session",
    };

    /// <summary>The unit whose records are collected regardless of producer — kept beside
    /// <see cref="AuthIdentifiers"/> so the delegation test and the collection test cannot drift.</summary>
    internal const string LogindUnit = "systemd-logind.service";

    // ---- wtmpdb / lastlog2 (SQLite successors to wtmp/lastlog) ---------------------------------

    /// <summary>Reads a wtmpdb or lastlog2 database. Both are small, fixed-schema SQLite files, so
    /// one reader covers them via the schema-appropriate query. Opened through the same read-only
    /// snapshot path the browser/TCC collectors use — never opened in place on the target.</summary>
    private static async Task<IReadOnlyList<Fact>> CollectSqliteLogonsAsync(
        string moduleId, string scratchDir, CollectionContext context, string path, string kind, CancellationToken ct)
    {
        if (!File.Exists(path))
            return Array.Empty<Fact>();

        using var conn = await BrowserSqliteAcquisition.OpenAsync(path, scratchDir, moduleId, SubSqliteLogons, context.Footprint, ct);
        if (conn is null)
            return Array.Empty<Fact>();

        try
        {
            return kind == "wtmpdb"
                ? await ReadWtmpdbRowsAsync(conn, moduleId, path, ct)
                : await ReadLastlog2RowsAsync(conn, moduleId, path, ct);
        }
        catch (Microsoft.Data.Sqlite.SqliteException ex)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubSqliteLogons}: '{path}' query failed ({ex.GetType().Name}: {ex.Message}) — skipped. " +
                "Schema drift is possible; this reader targets the upstream wtmpdb/lastlog2 schemas.");
            return Array.Empty<Fact>();
        }
    }

    /// <summary>Pure query+mapping against an open connection — unit-testable against a synthetic
    /// in-memory DB carrying the real upstream <c>wtmp</c> schema.</summary>
    internal static async Task<IReadOnlyList<Fact>> ReadWtmpdbRowsAsync(
        Microsoft.Data.Sqlite.SqliteConnection conn, string moduleId, string path, CancellationToken ct)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT Type, User, Login, Logout, TTY, RemoteHost, Service FROM wtmp LIMIT " + MaxRecords;
        using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            facts.Add(new Fact(moduleId, SubSqliteLogons, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["source"] = "wtmpdb",
                    // wtmpdb Type: 1 = BOOT, 2 = USER (upstream lib/logger.h).
                    ["type"] = r.IsDBNull(0) ? null : r.GetInt64(0) switch { 1 => "BOOT_TIME", 2 => "USER_PROCESS", var v => $"UNKNOWN({v})" },
                    ["user"] = r.IsDBNull(1) ? null : EncryptionScan.Sanitize(r.GetString(1)),
                    ["login_utc"] = UsecToIso(r, 2),
                    ["logout_utc"] = UsecToIso(r, 3),
                    ["tty_line"] = r.IsDBNull(4) ? null : EncryptionScan.Sanitize(r.GetString(4)),
                    ["remote_host_or_addr"] = r.IsDBNull(5) ? null : EncryptionScan.Sanitize(r.GetString(5)),
                    ["service"] = r.IsDBNull(6) ? null : EncryptionScan.Sanitize(r.GetString(6)),
                    ["source_file"] = path,
                }));
        }
        return facts;
    }

    /// <summary>Pure query+mapping against an open connection — unit-testable against a synthetic
    /// in-memory DB carrying the real upstream <c>Lastlog2</c> schema.</summary>
    internal static async Task<IReadOnlyList<Fact>> ReadLastlog2RowsAsync(
        Microsoft.Data.Sqlite.SqliteConnection conn, string moduleId, string path, CancellationToken ct)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT Name, Time, TTY, RemoteHost FROM Lastlog2 LIMIT " + MaxRecords;
        using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            facts.Add(new Fact(moduleId, SubSqliteLogons, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["source"] = "lastlog2",
                    ["user"] = r.IsDBNull(0) ? null : EncryptionScan.Sanitize(r.GetString(0)),
                    // lastlog2 stores seconds, unlike wtmpdb's microseconds.
                    ["last_login_utc"] = r.IsDBNull(1) ? null : SecondsToIso(r.GetInt64(1)),
                    ["tty_line"] = r.IsDBNull(2) ? null : EncryptionScan.Sanitize(r.GetString(2)),
                    ["remote_host_or_addr"] = r.IsDBNull(3) ? null : EncryptionScan.Sanitize(r.GetString(3)),
                    ["source_file"] = path,
                }));
        }
        return facts;
    }

    // Bound before converting: these are values off a suspect-controlled DB, not trusted input.
    private static string? UsecToIso(Microsoft.Data.Sqlite.SqliteDataReader r, int ordinal) =>
        r.IsDBNull(ordinal) ? null : SecondsToIso(r.GetInt64(ordinal) / 1_000_000);

    private static string? SecondsToIso(long seconds) =>
        seconds is <= 0 or > 253_402_300_799 ? null : DateTimeOffset.FromUnixTimeSeconds(seconds).ToString("O");

    // ---- lastlog (per-UID indexed, sparse file) ------------------------------------------------

    private static IReadOnlyList<Fact> CollectLastlog(string moduleId, CollectionContext context)
    {
        const string path = "/var/log/lastlog";
        var bytes = TryReadBytes(moduleId, context, path, SubLastlog);
        if (bytes is null)
            return Array.Empty<Fact>();

        var passwd = TryReadPasswdUidMap(path: "/etc/passwd");
        var facts = new List<Fact>();
        int count = Math.Min(bytes.Length / LastlogRecordSize, MaxRecords);
        for (int uid = 0; uid < count; uid++)
        {
            var rec = bytes.AsSpan(uid * LastlogRecordSize, LastlogRecordSize);
            try
            {
                int time = BinaryPrimitives.ReadInt32LittleEndian(rec);
                if (time == 0)
                    continue; // never logged in — sparse hole, not a record
                string ttyLine = ReadCString(rec.Slice(4, 32));
                string host = ReadCString(rec.Slice(36, 256));
                passwd.TryGetValue(uid, out var username);
                facts.Add(new Fact(moduleId, SubLastlog, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["uid"] = uid.ToString(),
                        ["username"] = username,
                        ["tty_line"] = string.IsNullOrEmpty(ttyLine) ? null : ttyLine,
                        ["remote_host"] = string.IsNullOrEmpty(host) ? null : host,
                        ["last_login_utc"] = DateTimeOffset.FromUnixTimeSeconds(time).ToString("O"),
                        ["source_file"] = path,
                    }));
            }
            catch (ArgumentOutOfRangeException)
            {
                // Isolate this one UID slot; fixed record size means the walk stays aligned.
            }
        }
        return facts;
    }

    private static Dictionary<int, string> TryReadPasswdUidMap(string path)
    {
        var map = new Dictionary<int, string>();
        try
        {
            if (!File.Exists(path)) return map;
            foreach (var line in File.ReadLines(path))
            {
                var f = line.Split(':');
                if (f.Length >= 3 && int.TryParse(f[2], out var uid))
                    map.TryAdd(uid, f[0]);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* best-effort label only */ }
        return map;
    }

    // ---- auth.log / secure (plain text) ---------------------------------------------------------

    // S5 hardening: matchTimeout bounds worst-case regex time on an attacker-crafted line (defense in
    // depth alongside LinuxTextLogReader's per-line length cap — see that class for the actual O(n^2)
    // fix). Matches the existing MacOsVolatileStateParsers precedent's TimeSpan.FromSeconds(1).
    private static readonly Regex AcceptedRe = new(@"Accepted (password|publickey|keyboard-interactive/pam) for (\S+) from (\S+) port (\d+)", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex FailedRe = new(@"Failed password for (invalid user )?(\S+) from (\S+) port (\d+)", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex SessionOpenRe = new(@"session opened for user (\S+?)(\(uid=\d+\))?\s*(by\s*\S+)?$", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex SessionCloseRe = new(@"session closed for user (\S+)", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    // The "sudo:" prefix is present in auth.log's text line and ABSENT from the same event in
    // journald, where the identifier is its own field -- so journald's message reads
    // "priyanshu : TTY=/dev/pts/0 ; PWD=/home/priyanshu ; USER=root ; COMMAND=/usr/bin/apt install".
    // Requiring the prefix meant 4,133 sudo records on the measured host classified as NOTHING, and
    // sudo command lines are the highest-value user-intent evidence on a Linux box. The prefix is
    // optional, and the "<user> : ... COMMAND=" shape carries the match.
    private static readonly Regex SudoRe = new(@"(?:sudo:\s*)?(\S+)\s*:\s.*?COMMAND=(.*)$", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex LogindNewSessionRe = new(@"New session '?([\w-]+)'? of user '?([\w.$-]+)'? with class '?([\w-]+)'?(?: and type '?([\w-]+)'?)?", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex LogindRemovedSessionRe = new(@"Removed session '?([\w-]+)'?", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    private static IReadOnlyList<Fact> CollectAuthLog(string moduleId, CollectionContext context, string path, string distroFamily)
    {
        // O2: shared read+cap+disclose helper (see LinuxTextLogReader) — also carries the M2 (keep
        // newest lines, not oldest) and M3 (size-cap vs. permissions wording) fixes for every
        // text-log artifact in this tier, not just this one.
        var lines = LinuxTextLogReader.ReadLinesCapped(moduleId, context, path, SubAuthLog, MaxLogLines);
        return lines is null ? Array.Empty<Fact>() : ParseAuthLogLines(moduleId, lines, path, distroFamily);
    }

    /// <summary>Pure line-parsing logic (no I/O) — unit-testable against synthetic auth.log/secure
    /// text covering Accepted/Failed/session-opened/session-closed/sudo lines, and a line matching
    /// none of the known patterns (still preserved as a raw_line fact with a null event_type).</summary>
    internal static IReadOnlyList<Fact> ParseAuthLogLines(string moduleId, IEnumerable<string> lines, string path, string distroFamily)
    {
        var facts = new List<Fact>();
        foreach (var raw in lines)
        {
            if (raw.Length == 0) continue;
            var line = EncryptionScan.Sanitize(raw);

            var (eventType, user, remote, extra) = ClassifyAuthMessage(line);

            facts.Add(new Fact(moduleId, SubAuthLog, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["distro_family"] = distroFamily,
                    ["event_type"] = eventType, // null = "no known pattern matched"; raw_line still preserved
                    ["user"] = user,
                    ["remote"] = remote,
                    ["detail"] = extra,
                    ["raw_line"] = line,
                    ["source_file"] = path,
                }));
        }
        return facts;
    }

    /// <summary>The one sshd/PAM/sudo message classifier, shared by the auth.log text reader and the
    /// journald reader — the two carry the SAME sshd message text, so they must not drift apart.</summary>
    internal static (string? EventType, string? User, string? Remote, string? Detail) ClassifyAuthMessage(string line)
    {
        try
        {
            Match m;
            if ((m = AcceptedRe.Match(line)).Success) return ("login_success", m.Groups[2].Value, $"{m.Groups[3].Value}:{m.Groups[4].Value}", m.Groups[1].Value);
            if ((m = FailedRe.Match(line)).Success) return ("login_failure", m.Groups[2].Value, $"{m.Groups[3].Value}:{m.Groups[4].Value}", m.Groups[1].Success ? "invalid_user" : null);
            // Ahead of the session patterns: a sudo line names a user the same way, and losing the
            // executed command to a "session_opened" classification is the worse failure.
            if (line.Contains("COMMAND=", StringComparison.Ordinal) && (m = SudoRe.Match(line)).Success)
                return ("sudo", m.Groups[1].Value, null, m.Groups[2].Value.Trim());
            if ((m = SessionOpenRe.Match(line)).Success) return ("session_opened", m.Groups[1].Value, null, null);
            if ((m = SessionCloseRe.Match(line)).Success) return ("session_closed", m.Groups[1].Value, null, null);
            if ((m = LogindNewSessionRe.Match(line)).Success) return ("session_opened", m.Groups[2].Value, null, $"logind session {m.Groups[1].Value}, class={m.Groups[3].Value}, type={m.Groups[4].Value}");
            if ((m = LogindRemovedSessionRe.Match(line)).Success) return ("session_closed", null, null, $"logind session {m.Groups[1].Value}");
        }
        catch (RegexMatchTimeoutException)
        {
            // S5 backstop behind the per-line length cap: degrade to an unmatched line (raw_line is
            // still preserved by every caller) rather than discard every other already-parsed line.
        }
        return (null, null, null, null);
    }

    private static byte[]? TryReadBytes(string moduleId, CollectionContext context, string path, string sub)
    {
        if (!File.Exists(path))
            return null;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: read '{path}' via a standard file API — no Linux raw-volume-bypass route exists " +
                "in this codebase yet (same disclosed-fallback posture every macOS collector in this suite " +
                "already takes); may touch atime on a strictatime mount.");
            // M3: a generous explicit cap (matching LinuxTextLogReader's own text-log cap and
            // JournaldCollector's precedent for its artifact type) — a wtmp/lastlog on a long-lived,
            // heavily-used host can legitimately exceed BoundedFileReader's general 64MB default.
            return BoundedFileReader.ReadAllBytesCapped(stream, LinuxTextLogReader.DefaultMaxBytes);
        }
        catch (InvalidDataException ex)
        {
            // M3: this is a routine SIZE issue, not a permissions problem — the prior catch below
            // mislabelled BOTH failure modes identically ("likely permission-restricted"), which
            // sends an examiner chasing the wrong cause for a perfectly normal large log file.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: '{path}' exceeded the {LinuxTextLogReader.DefaultMaxBytes / (1024 * 1024):N0}MB " +
                $"read-size cap ({ex.Message}) — skipped; a large file on a long-lived host is a normal " +
                "size issue, not a permissions problem.");
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"{sub}: '{path}' unreadable ({ex.GetType().Name}) — likely permission-restricted. Skipped.");
            return null;
        }
    }
}
