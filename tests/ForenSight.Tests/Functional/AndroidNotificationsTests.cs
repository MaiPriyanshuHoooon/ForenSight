using System.Text;
using ForenSight.Modules.Mobile.Android;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Android Notifications parsed from synthetic <c>dumpsys notification --noredact</c> text shaped like AOSP NotificationRecord.dump (android12: time from
/// <c>when=</c>; android14: <c>mCreationTimeMs</c> and <c>effectiveNotificationChannel</c>). Invented packages and text only; no phone was available, so the
/// shape follows the AOSP source, not a captured dump.
/// </summary>
public sealed class AndroidNotificationsTests
{
    private const string Mod = "mobile.android";

    private sealed record R(string Pkg, int Id, string Channel, string Category, string Flags, string Title, string? Text, string[]? Messages = null, string[]? Lines = null,
        long When = 1700000000000, long? Created = null, bool DuplicateTitleKey = false);

    // One NotificationRecord block at the indents the parser expects (record 4, fields 6, notification fields 12, extras keys 16).
    private static IEnumerable<string> Block(R r)
    {
        yield return $"    NotificationRecord(0x0a1b{r.Id:x4}: pkg={r.Pkg} user=UserHandle{{0}} id={r.Id} tag=null importance=3 key=0|{r.Pkg}|{r.Id}|null|10123: Notification(channel={r.Channel} shortcut=null contentView=null vibrate=null sound=null defaults=0x0 flags={r.Flags} color=0x00000000 category={r.Category} vis=PRIVATE))";
        yield return "      uid=10123 userId=0";
        yield return $"      opPkg={r.Pkg}";
        yield return $"      flags={r.Flags}";
        yield return "      pri=0";
        yield return $"      key=0|{r.Pkg}|{r.Id}|null|10123";
        if (r.Created is { } c)
        {
            yield return $"      mCreationTimeMs={c}";
            yield return $"      effectiveNotificationChannel=NotificationChannel{{mId='{r.Channel}', mName=Test channel, mImportance=3}}";
        }
        yield return "      notification=";
        yield return $"            when={r.When}";
        yield return "            tickerText=null";
        yield return "            extras={";
        yield return $"                android.title=String ({r.Title})";
        if (r.DuplicateTitleKey)
            yield return "                android.title=String (FORGED TITLE)";
        if (r.Text is not null)
            yield return $"                android.text=SpannableString ({r.Text})";
        if (r.Messages is not null)
        {
            yield return $"                android.messages=Parcelable[] ({r.Messages.Length})";
            for (var i = 0; i < r.Messages.Length; i++)
                yield return $"                    [{i}] Bundle[{{text={r.Messages[i]}, time={1700000000000 + i * 60000}, sender=Bob, type=null, extras=Bundle[{{}}], sender_person=Person{{...}}, uri=null}}]";
        }
        if (r.Lines is not null)
        {
            yield return $"                android.textLines=CharSequence[] ({r.Lines.Length})";
            for (var i = 0; i < r.Lines.Length; i++)
                yield return $"                    [{i}] {r.Lines[i]}";
        }
        yield return "                android.showWhen=Boolean (true)";
        yield return "            }";
        yield return "      publicNotification=";
        yield return "            extras={";
        yield return "                android.title=String (Public placeholder)";
        yield return "            }";
    }

    private static string Archive(params (string Pkg, string Channel, string Category)[] items) =>
        "  mArchive=" + items.Length + " notifications over 0h0m\n" + string.Join("\n", items.Select((a, i) =>
            $"    StatusBarNotification(pkg={a.Pkg} user=UserHandle{{0}} id={100 + i} tag=null key=0|{a.Pkg}|{100 + i}|null|10123: Notification(channel={a.Channel} shortcut=null contentView=null vibrate=null sound=null defaults=0x0 flags=0x0 color=0x0 category={a.Category} vis=PRIVATE))")) + "\n";

    private static string Dump(IEnumerable<R> records, string archive = "")
    {
        var sb = new StringBuilder("Current Notification Manager state:\n  Notification List:\n");
        foreach (var r in records)
            foreach (var l in Block(r))
                sb.Append(l).Append('\n');
        sb.Append("  \n").Append(archive).Append("  mListenerHints=0\n");
        return sb.ToString();
    }

    private static readonly R Chat = new("com.example.chat", 1, "msgs", "msg", "0x0", "Bob", "Bring the documents", Messages: new[] { "Are you coming tonight?", "Bring the documents" }, Created: 1700000005000);

    [Fact]
    public void Android14_shaped_dump_keeps_user_chat_text_and_user_foreground_service_and_drops_and_counts_noise()
    {
        var dump = Dump(new[]
        {
            Chat,
            Chat with { Id = 2 },                                                                                                  // exact duplicate (id is not part of the identity)
            new R("com.example.tracker", 3, "svc", "service", "0x62", "Sync running", "Background service", Created: 1700000009000),   // ongoing foreground service of a user app: kept
            new R("com.android.systemui", 4, "USB", "sys", "0x62", "USB debugging connected", null),                               // category sys: noise
            new R("com.android.settings", 5, "OTHER", "", "0x2", "Ongoing settings notice", null),                                 // ongoing from a system package: noise
            new R("com.android.systemui", 6, "BAT", "", "0x0", "Battery saver", null),                                             // system channel: noise
            new R("com.example.player", 7, "media", "transport", "0x62", "Now playing", "Song"),                                   // transport: noise
            new R("android", 8, "ALR", "", "0x0", "Alert", null),
        }, Archive(("com.example.chat", "msgs", "msg"), ("com.android.systemui", "BAT", "sys")));

        var r = AndroidNotifications.Parse(dump);

        Assert.Equal(8, r.Current);
        Assert.Equal(2, r.Archived);
        Assert.Equal(6, r.Dropped); // sys, settings ongoing, BAT, transport, android ALR, archived sys
        Assert.Equal(1, r.Merged);
        Assert.Equal(new[] { "com.example.chat", "com.example.tracker", "com.example.chat" }, r.Notes.Select(n => n.Package).ToArray());

        var chat = r.Notes[0];
        Assert.Equal(2, chat.Records);
        Assert.Equal("Bob", chat.Title);
        Assert.Equal("2023-11-14T22:13:25Z", chat.Posted); // mCreationTimeMs wins over when=
        Assert.True(chat.StillShowing);
        Assert.Equal("msgs", chat.Channel);
        Assert.True(r.Notes[1].Ongoing);
        Assert.False(r.Notes[2].StillShowing); // the archived line: package, channel and category only
        Assert.Equal("", r.Notes[2].Text);
    }

    [Fact]
    public void Android12_shaped_dump_takes_time_from_when_and_the_first_extras_key_wins()
    {
        var r = AndroidNotifications.Parse(Dump(new[] { new R("com.example.shop", 2, "promo", "promo", "0x0", "Sale", "Everything half price", DuplicateTitleKey: true) }));
        var n = Assert.Single(r.Notes);
        Assert.Equal("2023-11-14T22:13:20Z", n.Posted);
        Assert.Equal("Sale", n.Title); // a repeated extras key cannot overwrite the first
        Assert.Equal("Everything half price", n.Text);
        Assert.Equal("promo", n.Channel);
    }

    [Fact]
    public void Messaging_style_chat_text_is_read_from_the_messages_array_extra()
    {
        var chat = AndroidNotifications.Parse(Dump(new[] { Chat })).Notes.Single();
        Assert.Equal("Are you coming tonight? | Bring the documents", chat.Text);
    }

    // AOSP prints an array extra as "<SimpleName>[] (N)" then one "[j] value" line each (NotificationRecord.dumpNotification), so the type token contains "[]".
    [Fact]
    public void Inbox_style_lines_in_an_array_extra_are_read_and_do_not_bleed_into_the_previous_key()
    {
        var r = AndroidNotifications.Parse(Dump(new[] { new R("com.example.mail", 1, "mail", "email", "0x0", "3 new messages", "3 new messages", Lines: new[] { "Alice: invoice attached", "Carol: lunch?" }) }));
        Assert.Equal("Alice: invoice attached | Carol: lunch?", r.Notes.Single().Text);
    }

    [Fact]
    public void Public_version_extras_are_not_read_and_text_is_capped_and_cleaned()
    {
        var long_ = new string('x', 6000);
        var r = AndroidNotifications.Parse(Dump(new[] { new R("com.example.chat", 1, "msgs", "msg", "0x0", "T\u0007itle", long_) }));
        Assert.Equal("T?itle", r.Notes[0].Title);
        Assert.Equal(4000, r.Notes[0].Text.Length);
        Assert.NotEqual("Public placeholder", r.Notes[0].Title);
    }

    [Fact]
    public void A_record_header_without_its_uid_line_is_not_a_record_and_empty_input_is_safe()
    {
        var forged = "  Notification List:\n    NotificationRecord(0x0a1b0001: pkg=com.example.fake user=UserHandle{0} id=1 tag=null importance=3 key=k: Notification(channel=c category=msg))\n      opPkg=com.example.fake\n  \n";
        Assert.Empty(AndroidNotifications.Parse(forged).Notes);
        Assert.Empty(AndroidNotifications.Parse("").Notes);
        Assert.Empty(AndroidNotifications.Parse(null).Notes);
        Assert.Empty(AndroidNotifications.Parse("Permission Denial: can't dump notification").Notes);
    }

    [Fact]
    public void Facts_carry_decoded_fields_record_count_and_no_severity()
    {
        var note = AndroidNotifications.Parse(Dump(new[] { Chat, Chat with { Id = 2 } })).Notes.Single();
        var f = AndroidNotifications.ToFact(Mod, note, "Example Chat");
        Assert.Equal("Notifications", f.SubArtifact);
        Assert.Equal(("Example Chat", "com.example.chat", "2", "true", "msgs", "msg"),
            (f.Fields["application"], f.Fields["package"], f.Fields["record_count"], f.Fields["still_showing"], f.Fields["channel"], f.Fields["category"]));
        Assert.Null(f.Severity);
    }

    [Theory]
    [InlineData("sys", "com.example.a", "ANY", false, true)]
    [InlineData("status", "com.example.a", "ANY", false, true)]
    [InlineData("transport", "com.example.a", "ANY", true, true)]
    [InlineData("msg", "com.example.a", "ANY", true, false)]               // a user app's ongoing notice stays: it can be the only trace of an always-running app
    [InlineData("", "com.android.settings", "OTHER", true, true)]
    [InlineData("", "android", "DEVELOPER", false, true)]
    [InlineData("", "android", "OTHER", false, false)]                      // a system package's non-ongoing, non-system-channel notice stays
    [InlineData("msg", "com.android.systemui", "OTHER", false, false)]
    public void Noise_rule(string category, string pkg, string channel, bool ongoing, bool noise) =>
        Assert.Equal(noise, AndroidNotifications.IsNoise(new AndroidNotifications.Note { Category = category, Package = pkg, Channel = channel, Ongoing = ongoing }));
}
