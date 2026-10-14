using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.MacOS;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #15 phase-2a (docs/gateways/filesystem-system-artifacts.md §1.2): macOS Live Artifacts —
/// Persistence, Execution/Usage, TCC, Recent/MRU, Shell History, Install/Gatekeeper. All money-path
/// parsing logic here is pure (no I/O) or takes an already-open connection, so every test below runs
/// against synthetic fixtures (crafted plist bytes, synthetic history text, an in-memory SQLite DB
/// carrying each artifact's REAL verified schema) — never real case data, no real macOS host needed.
/// </summary>
public sealed class MacArtifactsTests
{
    // ---- PlistReader (binary + XML dispatch) --------------------------------------------------

    [Fact]
    public void PlistReader_parses_xml_dict_with_common_types()
    {
        var xml = """
                  <?xml version="1.0" encoding="UTF-8"?>
                  <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
                  <plist version="1.0">
                  <dict>
                      <key>Label</key>
                      <string>com.example.agent</string>
                      <key>RunAtLoad</key>
                      <true/>
                      <key>Disabled</key>
                      <false/>
                      <key>Count</key>
                      <integer>42</integer>
                      <key>ProgramArguments</key>
                      <array>
                          <string>/usr/bin/example</string>
                          <string>--flag</string>
                      </array>
                  </dict>
                  </plist>
                  """;

        var parsed = PlistReader.ParseAny(Encoding.UTF8.GetBytes(xml));

        var dict = Assert.IsType<Dictionary<string, object?>>(parsed);
        Assert.Equal("com.example.agent", dict["Label"]);
        Assert.Equal(true, dict["RunAtLoad"]);
        Assert.Equal(false, dict["Disabled"]);
        Assert.Equal(42L, dict["Count"]);
        var args = Assert.IsType<List<object?>>(dict["ProgramArguments"]);
        Assert.Equal(new object?[] { "/usr/bin/example", "--flag" }, args);
    }

    [Fact]
    public void PlistReader_dispatches_bplist_magic_to_BinaryPlist()
    {
        // A trivial well-formed bplist00 — reuse the real binary parser via the SAME bytes it's
        // already unit-tested against elsewhere is out of scope here; this just proves the magic
        // dispatch works by round-tripping through the real bplist trailer format for one string.
        var bytes = BuildMinimalBplistWithOneString("hello");

        var parsed = PlistReader.ParseAny(bytes);

        Assert.Equal("hello", parsed);
    }

    [Fact]
    public void PlistReader_xml_throws_on_pathologically_deep_nesting()
    {
        var sb = new StringBuilder("<plist version=\"1.0\">");
        for (var i = 0; i < 100; i++) sb.Append("<array>");
        sb.Append("<string>x</string>");
        for (var i = 0; i < 100; i++) sb.Append("</array>");
        sb.Append("</plist>");

        Assert.Throws<InvalidDataException>(() => PlistReader.ParseAny(Encoding.UTF8.GetBytes(sb.ToString())));
    }

    private static byte[] BuildMinimalBplistWithOneString(string value)
    {
        // bplist00 with a single top-level ASCII-string object (marker 0x5) — hand-built per
        // Apple's documented trailer layout (offsetIntSize=1, objectRefSize=1, numObjects=1).
        var strBytes = Encoding.ASCII.GetBytes(value);
        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms);
        w.Write(Encoding.ASCII.GetBytes("bplist00"));
        var objOffset = (byte)ms.Position;
        w.Write((byte)(0x50 | strBytes.Length)); // marker: ASCII string, length in low nibble
        w.Write(strBytes);
        var offsetTableOffset = (int)ms.Position;
        w.Write(objOffset); // offset table: one entry pointing at the string object
        // trailer: 6 unused + offsetIntSize(1) + objectRefSize(1) + numObjects(8 BE) + topObject(8 BE) + offsetTableOffset(8 BE)
        w.Write(new byte[6]);
        w.Write((byte)1); // offsetIntSize
        w.Write((byte)1); // objectRefSize
        WriteBigEndian(w, 1);                 // numObjects
        WriteBigEndian(w, 0);                 // topObject
        WriteBigEndian(w, offsetTableOffset);  // offsetTableOffset
        return ms.ToArray();
    }

    private static void WriteBigEndian(BinaryWriter w, long value)
    {
        var bytes = BitConverter.GetBytes(value);
        if (BitConverter.IsLittleEndian) Array.Reverse(bytes);
        w.Write(bytes);
    }

    // ---- MacPersistenceCollector.ExtractProgram -----------------------------------------------

    [Fact]
    public void ExtractProgram_prefers_explicit_Program_key()
    {
        var dict = new Dictionary<string, object?>
        {
            ["Program"] = "/usr/bin/real",
            ["ProgramArguments"] = new List<object?> { "/usr/bin/other", "--x" },
        };
        var (program, args) = MacPersistenceCollector.ExtractProgram(dict);
        Assert.Equal("/usr/bin/real", program);
        Assert.Equal("/usr/bin/other --x", args);
    }

    [Fact]
    public void ExtractProgram_falls_back_to_first_ProgramArguments_entry()
    {
        var dict = new Dictionary<string, object?>
        {
            ["ProgramArguments"] = new List<object?> { "/usr/bin/agent", "--flag", "value" },
        };
        var (program, args) = MacPersistenceCollector.ExtractProgram(dict);
        Assert.Equal("/usr/bin/agent", program);
        Assert.Equal("/usr/bin/agent --flag value", args);
    }

    [Fact]
    public void ExtractProgram_returns_nulls_when_neither_key_present()
    {
        var (program, args) = MacPersistenceCollector.ExtractProgram(new Dictionary<string, object?>());
        Assert.Null(program);
        Assert.Null(args);
    }

    // ---- MacPersistenceCollector.ExtractCandidateStrings (also used by MacRecentItemsCollector) -----

    [Fact]
    public void ExtractCandidateStrings_walks_nested_graph_and_dedupes()
    {
        object? root = new Dictionary<string, object?>
        {
            ["a"] = "/Users/x/Documents/report.docx",
            ["b"] = new List<object?> { "com.apple.finder", "/Users/x/Documents/report.docx" }, // dup
            ["c"] = new Dictionary<string, object?> { ["nested"] = "com.microsoft.excel" },
            ["d"] = 123L, // non-string — ignored
            ["e"] = "x",  // too short (<=1 char) — ignored
        };

        var strings = MacPersistenceCollector.ExtractCandidateStrings(root);

        Assert.Equal(3, strings.Count); // deduped: report.docx path once, finder, excel
        Assert.Contains("/Users/x/Documents/report.docx", strings);
        Assert.Contains("com.apple.finder", strings);
        Assert.Contains("com.microsoft.excel", strings);
    }

    [Fact]
    public void ExtractCandidateStrings_respects_cap()
    {
        var list = new List<object?>();
        for (var i = 0; i < 500; i++) list.Add($"unique-string-{i}");

        var strings = MacPersistenceCollector.ExtractCandidateStrings(list, cap: 10);

        Assert.Equal(10, strings.Count);
    }

    // ---- App Usage sessionisation / download provenance / TCC decode --------------------------

    private static MacExecutionUsageCollector.UsageRow Row(string value, string start, int seconds) =>
        new("/app/usage", value, DateTimeOffset.Parse(start), DateTimeOffset.Parse(start).AddSeconds(seconds));

    [Fact]
    public void Sessionise_merges_the_rapid_focus_flips_that_flooded_the_report()
    {
        // The real shape: macOS closes and reopens an interval on every focus change, so a user
        // alt-tabbing produces a new row every few seconds.
        var rows = new[]
        {
            Row("com.microsoft.VSCode", "2026-08-30T23:36:53Z", 3),
            Row("com.microsoft.VSCode", "2026-08-30T23:36:59Z", 5),
            Row("com.microsoft.VSCode", "2026-08-30T23:37:10Z", 20),
        };

        var session = Assert.Single(MacExecutionUsageCollector.Sessionise(rows));

        Assert.Equal(3, session.Segments);
        Assert.Equal(DateTimeOffset.Parse("2026-08-30T23:36:53Z"), session.Start);
        Assert.Equal(DateTimeOffset.Parse("2026-08-30T23:37:30Z"), session.End);
    }

    [Fact]
    public void Sessionise_keeps_a_real_gap_and_a_different_app_apart()
    {
        var rows = new[]
        {
            Row("com.microsoft.VSCode", "2026-08-30T10:00:00Z", 10),
            Row("com.microsoft.VSCode", "2026-08-30T14:00:00Z", 10), // hours later — a separate session
            Row("com.brave.Browser", "2026-08-30T10:00:05Z", 10),    // overlapping, but another app
        };

        Assert.Equal(3, MacExecutionUsageCollector.Sessionise(rows).Count);
    }

    [Fact]
    public void FileNameFromUrl_takes_the_path_and_ignores_a_dotted_query_string()
    {
        // Real host URL: the query string carries its own dots and must not become the extension.
        Assert.Equal("pdf2doc.zip", MacExecutionUsageCollector.FileNameFromUrl(
            "https://pdf2doc.com/all/oabp8tj1sq7412io/pdf2doc.zip?order=file_oci16rp7b61p9q1&rnd=0.188"));
        // Percent-escaped spaces are real in download URLs.
        Assert.Equal("Mayank 8.2.pdf", MacExecutionUsageCollector.FileNameFromUrl(
            "https://downloads3.sejda.com/api/tasks/GUD00CG4/download/Mayank%208.2.pdf?s=web&d=true"));
        // A path naming no file yields nothing rather than a fabricated name.
        Assert.Null(MacExecutionUsageCollector.FileNameFromUrl(
            "https://optimizationguide-pa.googleapis.com/downloads?name=2202232304"));
        Assert.Null(MacExecutionUsageCollector.FileNameFromUrl(""));
        Assert.Null(MacExecutionUsageCollector.FileNameFromUrl("not a url"));
    }

    [Fact]
    public void DomainOf_reduces_a_url_to_its_host_and_declines_anything_else()
    {
        Assert.Equal("splitcam.com", MacExecutionUsageCollector.DomainOf("https://splitcam.com/d/SplitCam.dmg"));
        Assert.Null(MacExecutionUsageCollector.DomainOf(null));
        Assert.Null(MacExecutionUsageCollector.DomainOf("file:///Users/x/a.dmg"));
    }

    [Fact]
    public void DownloadCategory_groups_by_kind_and_leaves_the_unknown_unclassified()
    {
        Assert.Equal("Disk Image", MacExecutionUsageCollector.DownloadCategory(".dmg"));
        Assert.Equal("Installer", MacExecutionUsageCollector.DownloadCategory(".pkg"));
        Assert.Equal("Script", MacExecutionUsageCollector.DownloadCategory(".sh"));
        Assert.Equal("Executable", MacExecutionUsageCollector.DownloadCategory(".app"));
        // Unknown stays null — an "Other" bucket would read as "classified and unremarkable".
        Assert.Null(MacExecutionUsageCollector.DownloadCategory(".qqq"));
        Assert.Null(MacExecutionUsageCollector.DownloadCategory(null));
    }

    [Fact]
    public void DecodeAuthValue_names_the_documented_enum_and_refuses_to_guess_past_it()
    {
        Assert.Equal("Denied", MacTccCollector.DecodeAuthValue(0));
        Assert.Equal("Allowed", MacTccCollector.DecodeAuthValue(2));
        Assert.Equal("Limited", MacTccCollector.DecodeAuthValue(3));
        // Values 4 and 5 are stored by the macOS 26.2 verification host and are in no published
        // enum — they must surface as unrecognised, carrying the number, never as a guess.
        Assert.Contains("Unrecognised value (4)", MacTccCollector.DecodeAuthValue(4));
        Assert.Contains("5", MacTccCollector.DecodeAuthValue(5));
    }

    // ---- NSKeyedArchiver string-table filtering + real-host shape tripwires -------------------

    [Fact]
    public void IsEvidenceShaped_rejects_the_archiver_vocabulary_that_used_to_fill_the_report()
    {
        // Every one of these was emitted as a "recovered login item" on a real host before the
        // bookmark decode landed — they are NSKeyedArchiver format vocabulary, not evidence.
        foreach (var plumbing in new[]
                 { "NSKeyedArchiver", "$null", "version", "backgroundItems", "NSUUID", "NSObject",
                   "Bookmark", "BackgroundLoginItem", "com.apple.LSSharedFileList.MaxAmount" })
            Assert.False(MacPersistenceCollector.IsEvidenceShaped(plumbing), plumbing);

        Assert.True(MacPersistenceCollector.IsEvidenceShaped("/Applications/Brave Browser.app"));
        Assert.True(MacPersistenceCollector.IsEvidenceShaped("com.brave.Browser"));
    }

    /// <summary>macOS-only tripwire (CLAUDE.md's Real-Host Verification Gate). The Recent Items
    /// collector originally globbed only "*.sfl2" and so skipped nearly the whole store on any
    /// modern macOS, returning a small non-empty result that looked legitimate. This fails if the
    /// shared-file-list store exists but holds no newer generation — i.e. if the assumption that
    /// made the original bug invisible ever becomes true again.</summary>
    [Fact]
    public void Shared_file_list_store_on_a_real_mac_carries_generations_beyond_sfl2()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        var sflDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            "Library", "Application Support", "com.apple.sharedfilelist");
        if (!Directory.Exists(sflDir))
            return; // legitimately absent (fresh account) — not a broken collector

        var byGeneration = Directory.EnumerateFiles(sflDir, "*.sfl*", SearchOption.AllDirectories)
            .Select(f => Path.GetExtension(f))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        Assert.True(byGeneration.Count > 0, $"'{sflDir}' exists but the '*.sfl*' glob matched nothing.");
        Assert.Contains(byGeneration, e => !e.Equals(".sfl2", StringComparison.OrdinalIgnoreCase));
    }

    // ---- MacShellHistoryCollector.ParseZshHistoryLines ----------------------------------------

    [Fact]
    public void ParseZshHistoryLines_parses_extended_history_line()
    {
        var lines = new[] { ": 1700000000:0;ls -la /tmp" };

        var facts = MacShellHistoryCollector.ParseZshHistoryLines("test.mac", lines, "/home/u/.zsh_history");

        var f = Assert.Single(facts);
        Assert.Equal("zsh", f.Fields["shell"]);
        Assert.Equal("ls -la /tmp", f.Fields["command"]);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1700000000).ToString("O"), f.Fields["timestamp_utc"]);
    }

    [Fact]
    public void ParseZshHistoryLines_falls_back_to_plain_text_without_EXTENDED_HISTORY()
    {
        var lines = new[] { "python3 forensics_tool.py" };

        var facts = MacShellHistoryCollector.ParseZshHistoryLines("test.mac", lines, "/home/u/.zsh_history");

        var f = Assert.Single(facts);
        Assert.Equal("python3 forensics_tool.py", f.Fields["command"]);
        // No entry in the file carried a clock, so the column is OMITTED rather than emitted null
        // on every row — an always-empty timestamp column reads as a failed extraction.
        Assert.False(f.Fields.ContainsKey("timestamp_utc"));
        // Order is still real evidence: the shell appends commands as they are accepted.
        Assert.Equal("1", f.Fields["sequence"]);
    }

    [Fact]
    public void ParseZshHistoryLines_skips_blank_lines()
    {
        var facts = MacShellHistoryCollector.ParseZshHistoryLines("test.mac", new[] { "", "echo hi", "" }, "/x");
        Assert.Single(facts);
    }

    [Fact]
    public void Unmetafy_reverses_zsh_high_bit_encoding()
    {
        // Real bytes observed in a live .zsh_history: E2 83 B5 83 B0 -> E2 95 90 = U+2550 "═".
        var raw = new byte[] { 0xE2, 0x83, 0xB5, 0x83, 0xB0 };

        var decoded = Encoding.UTF8.GetString(ShellHistoryFileReader.Unmetafy(raw));

        Assert.Equal("═", decoded);
    }

    [Fact]
    public void Unmetafy_leaves_plain_ascii_untouched_and_tolerates_a_trailing_marker()
    {
        Assert.Equal("ls -la"u8.ToArray(), ShellHistoryFileReader.Unmetafy("ls -la"u8.ToArray()));
        // Truncated file ending on a lone marker: emitted as-is, never dropped or read past the end.
        Assert.Equal(new byte[] { 0x61, 0x83 }, ShellHistoryFileReader.Unmetafy(new byte[] { 0x61, 0x83 }));
    }

    [Fact]
    public void ParseZshHistoryLines_rejoins_an_escaped_multi_line_command()
    {
        // zsh escapes a real newline inside a command as a trailing backslash before it.
        var lines = new[] { "cat << 'EOF'\\", "line one", "EOF", "ls" };

        var facts = MacShellHistoryCollector.ParseZshHistoryLines("test.mac", lines, "/home/u/.zsh_history");

        Assert.Equal(3, facts.Count);
        Assert.Equal("cat << 'EOF'\nline one", facts[0].Fields["command"]); // newline survives sanitization
        Assert.Equal("EOF", facts[1].Fields["command"]);
        Assert.Equal("ls", facts[2].Fields["command"]);
    }

    [Fact]
    public void ParseZshHistoryLines_treats_an_even_backslash_run_as_a_literal_not_a_continuation()
    {
        var facts = MacShellHistoryCollector.ParseZshHistoryLines(
            "test.mac", new[] { "echo a\\\\", "echo b" }, "/x");

        Assert.Equal(2, facts.Count); // not joined
    }

    // ---- MacShellHistoryCollector.ParseGenericHistoryLines (bash/python) -----------------------

    [Fact]
    public void ParseGenericHistoryLines_pairs_HISTTIMEFORMAT_comment_with_following_command()
    {
        var lines = new[] { "#1700000000", "rm -rf /tmp/x", "ls" };

        var facts = MacShellHistoryCollector.ParseGenericHistoryLines("test.mac", lines, "/home/u/.bash_history", "bash");

        Assert.Equal(2, facts.Count);
        Assert.Equal("rm -rf /tmp/x", facts[0].Fields["command"]);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1700000000).ToString("O"), facts[0].Fields["timestamp_utc"]);
        Assert.Equal("ls", facts[1].Fields["command"]);
        Assert.Null(facts[1].Fields["timestamp_utc"]); // timestamp does not leak onto the next command
    }

    [Fact]
    public void ParseGenericHistoryLines_plain_python_history_has_no_timestamps()
    {
        var lines = new[] { "import os", "print('hi')" };

        var facts = MacShellHistoryCollector.ParseGenericHistoryLines("test.mac", lines, "/home/u/.python_history", "python");

        Assert.Equal(2, facts.Count);
        Assert.All(facts, f => Assert.False(f.Fields.ContainsKey("timestamp_utc")));
        Assert.All(facts, f => Assert.Equal("python", f.Fields["shell"]));
        Assert.Equal(new[] { "1", "2" }, facts.Select(f => f.Fields["sequence"]));
    }

    [Fact]
    public void A_history_file_that_does_carry_timestamps_keeps_the_column_on_every_row()
    {
        // Mixed file: only the first command is dated. The column must stay for BOTH rows, so the
        // undated one is visibly undated rather than quietly missing.
        var facts = MacShellHistoryCollector.ParseGenericHistoryLines(
            "test.mac", new[] { "#1700000000", "rm -rf /tmp/x", "ls" }, "/home/u/.bash_history", "bash");

        Assert.All(facts, f => Assert.True(f.Fields.ContainsKey("timestamp_utc")));
        Assert.NotNull(facts[0].Fields["timestamp_utc"]);
        Assert.Null(facts[1].Fields["timestamp_utc"]);
    }

    // ---- MacInstallLogCollector.IsInstallOrRemoveAction (§10.5 content ruleset) ----------------

    [Theory]
    [InlineData("Preparing to install package com.example.foo", true)]
    [InlineData("PackageKit: Installing file:///tmp/Foo.pkg", true)]
    [InlineData("installd: Wrote receipt for 'com.example.foo' to /private/var/db/receipts", true)]
    [InlineData("Removing package com.example.old", true)]
    [InlineData("Extracted pkg receipt at /private/var/db/receipts/com.example.foo.plist", true)]
    [InlineData("Configuring volume at /Volumes/Macintosh HD", true)]
    // The exact real-host noise this rule exists to reject (§10.5): the single largest contributor
    // to the OLD 5,000-row window (840/5,000, 16.8%) was this literal error line, which contains the
    // word "install" but names no completed action.
    [InlineData("Package Authoring: error running install", false)]
    [InlineData("installd: Starting", false)]
    [InlineData("installd: uid=0, euid=0", false)]
    [InlineData("Failed to get bridge device", false)]
    [InlineData("SUOSULoginCredentialPolicy: some internal chatter", false)]
    public void IsInstallOrRemoveAction_matches_only_a_named_install_or_remove_verb(string message, bool expected) =>
        Assert.Equal(expected, MacInstallLogCollector.IsInstallOrRemoveAction(message));

    // ---- MacInstallLogCollector.DecodeTimestamp (§10.5) ------------------------------------------

    [Fact]
    public void DecodeTimestamp_parses_the_verified_real_host_format()
    {
        var decoded = MacInstallLogCollector.DecodeTimestamp("2026-07-30 15:51:52+05:30");

        Assert.NotNull(decoded);
        Assert.Equal(new DateTimeOffset(2026, 7, 30, 15, 51, 52, TimeSpan.FromHours(5.5)).ToUniversalTime().ToString("O"), decoded);
    }

    [Fact]
    public void DecodeTimestamp_returns_null_undecoded_on_anything_else() =>
        Assert.Null(MacInstallLogCollector.DecodeTimestamp("not a timestamp"));

    // ---- MacInstallLogCollector.ParseInstallLogLines --------------------------------------------

    /// <summary>A log grows at the end, so its cap has to bite at the START. Measured on a real Mac:
    /// the collector reported install history to 2026-07-17 while /var/log/install.log ran to
    /// 2026-09-02 — the most recent six and a half weeks of installs silently absent, because the
    /// walk stopped at the cap instead of keeping the newest entries. Uses verb-matching lines
    /// (§10.5 — a non-matching line like the old "entry N" fixture would never reach the cap at
    /// all now, since content classification runs first).</summary>
    [Fact]
    public void ParseInstallLogLines_keeps_the_newest_matches_when_it_hits_the_cap()
    {
        var lines = new List<string>();
        for (var i = 0; i < 5_200; i++)
            lines.Add($"2026-07-{(i % 28) + 1:00} 10:00:00+05:30 Mac installd[1]: Installing package entry {i}");

        var facts = MacInstallLogCollector.ParseInstallLogLines(
            "test.mac", lines, "/var/log/install.log", out var totalMatched, out var droppedOldest);

        Assert.Equal(5_200, totalMatched);
        Assert.Equal(5_000, facts.Count);
        Assert.Equal(200, droppedOldest);
        Assert.Equal("Installing package entry 5199", facts[^1].Fields["message"]); // the newest survives
        Assert.Equal("Installing package entry 200", facts[0].Fields["message"]);   // the oldest 200 fell off
    }

    [Fact]
    public void ParseInstallLogLines_parses_a_real_install_action_line_with_decoded_timestamp()
    {
        var lines = new List<string>
        {
            "2026-07-30 15:51:52+05:30 Priyanshus-MacBook-Air installd[36883]: Preparing to install package com.example.foo",
        };

        var facts = MacInstallLogCollector.ParseInstallLogLines("test.mac", lines, "/var/log/install.log");

        var f = Assert.Single(facts);
        Assert.Equal("installd", f.Fields["process"]);
        Assert.Equal("36883", f.Fields["pid"]);
        Assert.Equal("Preparing to install package com.example.foo", f.Fields["message"]);
        Assert.Equal("2026-07-30 15:51:52+05:30", f.Fields["timestamp_raw"]);
        Assert.NotNull(f.Fields["timestamp_utc"]);
    }

    /// <summary>Regression guard for the actual §10.5 defect: real background-service chatter that
    /// dominated the OLD recency-based cap (installd's own startup/debug lines, an install ERROR
    /// naming the word "install" without completing one) must never become a fact, regardless of
    /// how few lines are in the window.</summary>
    [Fact]
    public void ParseInstallLogLines_drops_structured_lines_that_name_no_install_or_remove_action()
    {
        var lines = new List<string>
        {
            "2026-07-30 15:51:52+05:30 Priyanshus-MacBook-Air installd[36883]: installd: Starting",
            "2026-07-30 15:51:52+05:30 Priyanshus-MacBook-Air system_installd[36881]: installd: uid=0, euid=0",
            "2026-07-30 15:51:53+05:30 Priyanshus-MacBook-Air installd[36883]: Package Authoring: error running install",
        };

        var facts = MacInstallLogCollector.ParseInstallLogLines("test.mac", lines, "/var/log/install.log");

        Assert.Empty(facts);
    }

    [Fact]
    public void ParseInstallLogLines_skips_unmatched_continuation_lines()
    {
        var lines = new List<string>
        {
            "2026-07-30 15:51:52+05:30 host proc[1]: Installing real entry",
            "   a wrapped continuation line with no header",
        };

        var facts = MacInstallLogCollector.ParseInstallLogLines("test.mac", lines, "/var/log/install.log");

        var f = Assert.Single(facts);
        Assert.Equal("Installing real entry", f.Fields["message"]);
    }

    [Fact]
    public void ParseInstallLogLines_empty_input_yields_no_facts()
    {
        var facts = MacInstallLogCollector.ParseInstallLogLines("test.mac", Array.Empty<string>(), "/var/log/install.log");
        Assert.Empty(facts);
    }

    // ---- SQLite money-path queries against synthetic in-memory DBs (real verified schemas) ------

    private static async Task<SqliteConnection> OpenMemoryDbAsync(string createTableSql)
    {
        var conn = new SqliteConnection("Data Source=:memory:");
        await conn.OpenAsync();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = createTableSql;
        await cmd.ExecuteNonQueryAsync();
        return conn;
    }

    [Fact]
    public async Task ReadKnowledgeCAsync_maps_ZOBJECT_rows_with_mac_absolute_epoch()
    {
        await using var conn = await OpenMemoryDbAsync(
            "CREATE TABLE ZOBJECT (ZSTREAMNAME VARCHAR, ZVALUESTRING VARCHAR, ZSTARTDATE TIMESTAMP, ZENDDATE TIMESTAMP);");
        using (var ins = conn.CreateCommand())
        {
            // Fractional seconds (.5) so SQLite's NUMERIC column affinity cannot losslessly coerce
            // these literals to INTEGER storage — unambiguously exercises the REAL/GetDouble path
            // ZSTARTDATE/ZENDDATE actually use in practice (Core Data timestamps carry fractional
            // seconds), rather than relying on incidental whole-number storage-class behavior.
            ins.CommandText = "INSERT INTO ZOBJECT VALUES ('/app/usage', 'com.apple.finder', 700000000.5, 700000060.5);";
            await ins.ExecuteNonQueryAsync();
        }

        var facts = await MacExecutionUsageCollector.ReadKnowledgeCAsync(conn, "test.mac", CancellationToken.None);

        var f = Assert.Single(facts);
        // §10.9: stream ("/app/usage", constant on every row) and value (raw bundle id, duplicating
        // app's own identity) are pruned — app/vendor are the promoted, deduplicated replacement.
        Assert.False(f.Fields.ContainsKey("stream"));
        Assert.False(f.Fields.ContainsKey("value"));
        Assert.Equal("Finder", f.Fields["app"]);
        Assert.Equal(BrowserSqliteAcquisition.FromMacAbsoluteTime(700000000.5)!.Value.ToString("O"), f.Fields["start_utc"]);
        Assert.Equal(BrowserSqliteAcquisition.FromMacAbsoluteTime(700000060.5)!.Value.ToString("O"), f.Fields["end_utc"]);
        // §10.9: duration_seconds kept (sortable numeric); duration (the "60s" string) dropped.
        Assert.Equal("60", f.Fields["duration_seconds"]);
        Assert.False(f.Fields.ContainsKey("duration"));
    }

    [Fact]
    public async Task ReadQuarantineAsync_maps_LSQuarantineEvent_rows()
    {
        await using var conn = await OpenMemoryDbAsync(
            """
            CREATE TABLE LSQuarantineEvent (
              LSQuarantineEventIdentifier TEXT PRIMARY KEY, LSQuarantineTimeStamp REAL,
              LSQuarantineAgentBundleIdentifier TEXT, LSQuarantineAgentName TEXT,
              LSQuarantineDataURLString TEXT, LSQuarantineSenderName TEXT,
              LSQuarantineSenderAddress TEXT, LSQuarantineTypeNumber INTEGER,
              LSQuarantineOriginTitle TEXT, LSQuarantineOriginURLString TEXT, LSQuarantineOriginAlias BLOB
            );
            """);
        using (var ins = conn.CreateCommand())
        {
            ins.CommandText =
                "INSERT INTO LSQuarantineEvent (LSQuarantineEventIdentifier, LSQuarantineTimeStamp, " +
                "LSQuarantineAgentBundleIdentifier, LSQuarantineDataURLString, LSQuarantineOriginURLString) " +
                "VALUES ('id-1', 700000000.5, 'com.apple.Safari', 'https://evil.example/payload.dmg', 'https://evil.example/');";
            await ins.ExecuteNonQueryAsync();
        }

        var facts = await MacExecutionUsageCollector.ReadQuarantineAsync(conn, "test.mac", CancellationToken.None);

        var f = Assert.Single(facts);
        Assert.Equal("com.apple.Safari", f.Fields["responsible_app_bundle_id"]);
        Assert.Equal("https://evil.example/payload.dmg", f.Fields["downloaded_from_url"]);
        Assert.Equal("https://evil.example/", f.Fields["origin_url"]);
        // §10.6: sender_name pruned — confirmed 100% null on two independent real hosts, a dead
        // column, not a defect. Every populated field above is untouched.
        Assert.False(f.Fields.ContainsKey("sender_name"));
    }

    [Fact]
    public async Task ReadAccessRowsAsync_maps_TCC_access_rows_with_unix_epoch()
    {
        await using var conn = await OpenMemoryDbAsync(
            "CREATE TABLE access (service TEXT, client TEXT, auth_value INTEGER, last_modified INTEGER);");
        using (var ins = conn.CreateCommand())
        {
            ins.CommandText = "INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.app', 2, 1700000000);";
            await ins.ExecuteNonQueryAsync();
        }

        var facts = await MacTccCollector.ReadAccessRowsAsync(conn, "test.mac", "user", "/x/TCC.db", CancellationToken.None);

        var f = Assert.Single(facts);
        Assert.Equal("user", f.Fields["scope"]);
        Assert.Equal("kTCCServiceCamera", f.Fields["service"]);
        Assert.Equal("com.example.app", f.Fields["client"]);
        Assert.Equal("2", f.Fields["auth_value_raw"]);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1700000000).ToString("O"), f.Fields["last_modified_utc"]);
    }

    /// <summary>
    /// D3 regression: TCC.db is suspect-controlled, and last_modified was converted with an unguarded
    /// DateTimeOffset.FromUnixTimeSeconds. One out-of-range row used to throw ArgumentOutOfRangeException
    /// out of the row loop, which SubArtifactRunner would catch at the sub-artifact level -- discarding
    /// every OTHER grant row in the database along with it. Asserted here at the same enforcement site
    /// as CookieTimestampFixTests: the row loop itself, not just the shared EpochTime helper in isolation.
    /// </summary>
    [Fact]
    public async Task ReadAccessRowsAsync_a_row_with_unconvertible_last_modified_still_yields_every_other_row()
    {
        await using var conn = await OpenMemoryDbAsync(
            "CREATE TABLE access (service TEXT, client TEXT, auth_value INTEGER, last_modified INTEGER);");
        using (var ins = conn.CreateCommand())
        {
            ins.CommandText =
                "INSERT INTO access VALUES ('kTCCServiceCamera', 'com.good1.app', 2, 1700000000);" +
                $"INSERT INTO access VALUES ('kTCCServiceMicrophone', 'com.bad.app', 2, {long.MaxValue});" +
                "INSERT INTO access VALUES ('kTCCServicePhotos', 'com.good2.app', 0, 1750000000);";
            await ins.ExecuteNonQueryAsync();
        }

        var facts = await MacTccCollector.ReadAccessRowsAsync(conn, "test.mac", "user", "/x/TCC.db", CancellationToken.None);

        Assert.Equal(3, facts.Count);
        var bad = Assert.Single(facts, f => f.Fields["client"] == "com.bad.app");
        Assert.Null(bad.Fields["last_modified_utc"]);
        foreach (var client in new[] { "com.good1.app", "com.good2.app" })
            Assert.NotNull(Assert.Single(facts, f => f.Fields["client"] == client).Fields["last_modified_utc"]);
    }

    [Fact]
    public async Task ReadAuthorityRowsAsync_maps_Gatekeeper_authority_rows()
    {
        await using var conn = await OpenMemoryDbAsync(
            "CREATE TABLE authority (label TEXT, requirement TEXT, allow INTEGER, timestamp INTEGER);");
        using (var ins = conn.CreateCommand())
        {
            ins.CommandText = "INSERT INTO authority VALUES ('Developer ID', 'anchor apple generic', 1, 1700000000);";
            await ins.ExecuteNonQueryAsync();
        }

        var facts = await MacInstallLogCollector.ReadAuthorityRowsAsync(conn, "test.mac", "/x/SystemPolicy", CancellationToken.None);

        var f = Assert.Single(facts);
        Assert.Equal("Developer ID", f.Fields["label"]);
        Assert.Equal("1", f.Fields["allow"]);
    }

    // ---- Runtime OS gate (module-level) --------------------------------------------------------

    [Fact]
    public async Task MacArtifactsModule_returns_empty_on_non_macos_host()
    {
        var module = new MacArtifactsModule();
        var ctx = new CollectionContext
        {
            TargetPath = "/tmp",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Windows,
        };

        var facts = await module.CollectAsync(ctx, CancellationToken.None);

        Assert.Empty(facts);
    }
}
