using System.Reflection;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Mobile;
using ForenSight.Modules.Mobile.Android;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Phone Documents (Gateway Review 30) on synthetic candidates (the iPhone backup glue) and a fake adb script (Android find, stat and pull).</summary>
[Collection("PhoneCopyLedger")]
public sealed class PhoneDocumentsTests
{
    private const string Phrase = "legal winner thank year wave sausage worth useful legal winner thank yellow";

    private static CollectionContext Ctx(string output, FootprintLog footprint, string? sidecar = null, bool lab = false) => new()
    {
        TargetPath = "phone", OutputDirectory = output, Progress = new ProgressBroadcaster(), Footprint = footprint, SidecarBaseDirectory = sidecar ?? "", LabMode = lab,
    };

    private static PhoneDocuments.Candidate Cand(string dir, string name, string path, byte[] bytes, bool app = false, long? size = null, string? modified = "2026-01-02T03:04:05Z", Action? onCopy = null)
    {
        var src = Path.Combine(dir, Guid.NewGuid().ToString("N"));
        File.WriteAllBytes(src, bytes);
        return new PhoneDocuments.Candidate(name, path, app ? "App documents: com.x" : "On My iPhone", "AppDomain/x", size ?? bytes.Length, modified, null, "iPhone backup (decrypted copy)", app,
            _ => { onCopy?.Invoke(); var local = Path.Combine(dir, "copy-" + Guid.NewGuid().ToString("N") + Path.GetExtension(name)); File.Copy(src, local); return Task.FromResult<string?>(local); });
    }

    [Fact]
    public async Task Candidates_become_rows_with_text_copy_rows_drops_and_live_caps()
    {
        PhoneCopyLedger.Clear();
        using var t = new TempDirectory();
        var calls = new List<string>();
        var text = Encoding.UTF8.GetBytes(Phrase);
        var items = new List<PhoneDocuments.Candidate>
        {
            Cand(t.Path, "wallet.txt", "On My iPhone/wallet.txt", text),
            Cand(t.Path, "wallet-copy.txt", "On My iPhone/Backup/wallet-copy.txt", text, modified: "2025-01-01T00:00:00Z"),
            Cand(t.Path, "scratch.dat", "On My iPhone/scratch.dat", Encoding.UTF8.GetBytes("plain text with an odd extension")),
            Cand(t.Path, "blob.dat", "On My iPhone/blob.dat", new byte[] { 0, 1, 2, 3, 0, 255 }),
            Cand(t.Path, "empty.txt", "On My iPhone/empty.txt", Array.Empty<byte>()),
            Cand(t.Path, "song.mp3", "On My iPhone/song.mp3", new byte[] { 1 }),
            Cand(t.Path, "state.json", "com.x/Documents/state.json", Encoding.UTF8.GetBytes("{}"), app: true),
            Cand(t.Path, "bad.txt", "On My iPhone/../etc/bad.txt", text),
            Cand(t.Path, "huge.txt", "On My iPhone/huge.txt", text, size: PhoneDocuments.LivePerFileBytes + 1, onCopy: () => calls.Add("huge")),
        };
        var footprint = new FootprintLog();

        var outcome = await PhoneDocuments.RunAsync("mobile.ios", "iPhone", Ctx(t.Path, footprint), items, "9 files listed", CancellationToken.None);

        string P(Fact f) => f.Fields["path"]!;
        var rows = outcome.Rows.ToDictionary(P);
        Assert.Contains(Phrase, rows["On My iPhone/Backup/wallet-copy.txt"].Fields["text_content"]);
        Assert.Equal("On My iPhone/Backup/wallet-copy.txt", rows["On My iPhone/wallet.txt"].Fields["same_content_as"]); // the first path in order is read, the other is a copy row
        Assert.Equal(rows["On My iPhone/wallet.txt"].Fields["sha256"], rows["On My iPhone/Backup/wallet-copy.txt"].Fields["sha256"]);
        Assert.Contains("odd extension", rows["On My iPhone/scratch.dat"].Fields["text_content"]); // Q6: unknown extension read when it is text
        Assert.StartsWith("format not read for text", rows["On My iPhone/blob.dat"].Fields["not_read_reason"]);
        Assert.StartsWith("not read: Live cap of 50 MB", rows["On My iPhone/huge.txt"].Fields["not_read_reason"]);
        Assert.Empty(calls); // a capped file is never copied
        Assert.DoesNotContain(outcome.Rows, f => P(f).Contains("empty.txt") || P(f).Contains("song.mp3") || P(f).Contains("state.json") || P(f).Contains(".."));
        Assert.All(outcome.Rows, f => Assert.Null(f.Severity));
        Assert.Contains("1 empty files", outcome.Line);
        Assert.Contains("1 audio or video files", outcome.Line);
        Assert.Contains("1 app state files", outcome.Line);
        Assert.Contains("1 with an unsafe name", outcome.Line);
        Assert.Contains("1 over the Live cap", outcome.Line);
        Assert.Contains("1 byte-identical copies", outcome.Line);
        // the read copies wait in the ledger for the retention step; the dropped ones are not there
        var ledger = PhoneCopyLedger.Snapshot();
        Assert.Contains("documents|" + rows["On My iPhone/Backup/wallet-copy.txt"].Fields["sha256"], ledger.Keys);
        Assert.DoesNotContain(ledger.Values, c => c.Name == "blob.dat");
        PhoneCopyLedger.Clear();
    }

    [Fact]
    public async Task App_document_folders_keep_only_document_formats()
    {
        PhoneCopyLedger.Clear();
        using var t = new TempDirectory();
        var items = new List<PhoneDocuments.Candidate>
        {
            Cand(t.Path, "plan.txt", "com.x/plan.txt", Encoding.UTF8.GetBytes("a plan"), app: true),
            Cand(t.Path, "cache.bin", "com.x/cache.bin", Encoding.UTF8.GetBytes("cache"), app: true),
            Cand(t.Path, "pic.png", "com.x/pic.png", new byte[] { 1, 2 }, app: true),
        };
        var outcome = await PhoneDocuments.RunAsync("mobile.ios", "iPhone", Ctx(t.Path, new FootprintLog(), lab: true), items, "3", CancellationToken.None);

        Assert.Equal(new[] { "com.x/plan.txt" }, outcome.Rows.Select(f => f.Fields["path"]).ToArray());
        Assert.Contains("1 non-document files in app folders", outcome.Line);
        PhoneCopyLedger.Clear();
    }

    [Theory]
    [InlineData("/storage/emulated/0/Download/a.txt", true)]
    [InlineData("/storage/emulated/0/Documents/sub/a.txt", true)]
    [InlineData("/storage/emulated/0/Download/../DCIM/a.jpg", false)]
    [InlineData("/storage/emulated/0/DCIM/a.jpg", false)]
    [InlineData("/storage/emulated/0/Download/a\u0001.txt", false)]
    public void Android_stat_lines_outside_the_two_folders_or_with_unsafe_names_are_refused(string path, bool ok) =>
        Assert.Equal(ok, AndroidPhoneModule.ParseStatLine("12:1700000000:" + path) is not null);

    [Fact]
    public void Android_stat_line_that_is_not_that_shape_is_refused()
    {
        Assert.Null(AndroidPhoneModule.ParseStatLine("abc:1700000000:/storage/emulated/0/Download/a.txt"));
        Assert.Null(AndroidPhoneModule.ParseStatLine("12:-5:/storage/emulated/0/Download/a.txt"));
        Assert.Equal((12L, 1700000000L, "/storage/emulated/0/Download/a:b.txt"), AndroidPhoneModule.ParseStatLine("12:1700000000:/storage/emulated/0/Download/a:b.txt")!.Value);
    }

    [Fact]
    public async Task Android_lists_with_find_and_stat_pulls_each_file_and_writes_nothing_to_the_phone()
    {
        if (OperatingSystem.IsWindows()) return; // the fake adb is a POSIX script
        PhoneCopyLedger.Clear();
        using var t = new TempDirectory();
        var phone = Directory.CreateDirectory(Path.Combine(t.Path, "phone-files")).FullName;
        File.WriteAllText(Path.Combine(phone, "notes.txt"), Phrase);
        File.WriteAllText(Path.Combine(phone, "notes-copy.txt"), Phrase);
        File.WriteAllText(Path.Combine(phone, ".trashed-1700-old.txt"), "deleted text");
        var statOut = string.Join("\n", new[]
        {
            $"{Phrase.Length}:1700000200:/storage/emulated/0/Download/notes.txt",
            $"{Phrase.Length}:1700000100:/storage/emulated/0/Documents/notes-copy.txt",
            "12:1700000300:/storage/emulated/0/Download/.trashed-1700-old.txt",
            "5:1700000400:/storage/emulated/0/Download/../DCIM/evil.txt",
            "garbage line",
        }) + "\n";
        var toolDir = Path.Combine(t.Path, "sidecar", "mobile", "adb", MobileTools.Rid);
        Directory.CreateDirectory(toolDir);
        var calls = Path.Combine(t.Path, "calls.log");
        var statFile = Path.Combine(t.Path, "stat.out");
        File.WriteAllText(statFile, statOut);
        var script = Path.Combine(toolDir, "adb");
        File.WriteAllText(script, "#!/bin/sh\n" +
            $"printf '%s\\n' \"$*\" >> '{calls}'\n" +
            "case \"$*\" in\n" +
            $"  *\" find /storage\"*) cat '{statFile}'; exit 0;;\n" +
            $"  *\" pull \"*) cp '{phone}'/\"$(basename \"$4\")\" \"$5\"; exit $?;;\n" +
            "  *) exit 0;;\nesac\n");
        File.SetUnixFileMode(script, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var footprint = new FootprintLog();
        var context = Ctx(Path.Combine(t.Path, "out"), footprint, Path.Combine(t.Path, "sidecar"));
        Directory.CreateDirectory(context.OutputDirectory);
        var adb = AdbClient.Create(context.SidecarBaseDirectory!, "R58N91XYZAB", footprint, "mobile.android")!;
        var module = new AndroidPhoneModule();
        var method = typeof(AndroidPhoneModule).GetMethod("ReadDocumentsAsync", BindingFlags.NonPublic | BindingFlags.Instance)!;

        var rows = await (Task<List<Fact>>)method.Invoke(module, new object[] { context, adb, CancellationToken.None })!;

        string P(Fact f) => f.Fields["path"]!;
        var byPath = rows.ToDictionary(P);
        Assert.Equal(3, rows.Count); // evil path and garbage line produce no row
        Assert.Contains(Phrase, byPath["/storage/emulated/0/Documents/notes-copy.txt"].Fields["text_content"]);
        Assert.Equal("/storage/emulated/0/Documents/notes-copy.txt", byPath["/storage/emulated/0/Download/notes.txt"].Fields["same_content_as"]);
        Assert.Equal("Download (trashed)", byPath["/storage/emulated/0/Download/.trashed-1700-old.txt"].Fields["location"]);
        Assert.All(rows, f => Assert.Equal("mobile.android", f.ModuleId));
        var log = File.ReadAllLines(calls);
        Assert.All(log, l => Assert.True(l.Contains(" find /storage") || l.Contains(" pull /storage"), l)); // only find (with stat) and pull: no write verbs
        Assert.Equal(3, log.Count(l => l.Contains(" pull ")));
        var fp = string.Join("\n", footprint.Snapshot().Select(e => e.Detail));
        Assert.Contains("3 files listed in Download and Documents (1 trashed), 2 lines refused as not a file record", fp);
        Assert.Contains("nothing is written to the phone", fp);
        Assert.Contains("keyboard app's private storage", fp);
        PhoneCopyLedger.Clear();
    }
}
