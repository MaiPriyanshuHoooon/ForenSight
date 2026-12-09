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
            new R("com.example.player", 7, "media", "transport", "0x62", "Now playing", "Song"),                                   // a user app's transport notice is kept (only system apps drop the category)
            new R("android", 8, "ALR", "", "0x0", "Alert", null),
        }, Archive(("com.example.chat", "msgs", "msg"), ("com.android.systemui", "BAT", "sys")));

        var r = AndroidNotifications.Parse(dump);

        Assert.Equal(8, r.Current);
        Assert.Equal(2, r.Archived);
        Assert.Equal(5, r.Dropped); // systemui sys, settings ongoing, BAT, android ALR, archived systemui sys; the user app's transport notice stays
        Assert.Equal(1, r.Merged);
        Assert.Equal(new[] { "com.example.chat", "com.example.tracker", "com.example.player", "com.example.chat" }, r.Notes.Select(n => n.Package).ToArray());

        var chat = r.Notes[0];
        Assert.Equal(2, chat.Records);
        Assert.Equal("Bob", chat.Title);
        Assert.Equal("2023-11-14T22:13:25Z", chat.Posted); // mCreationTimeMs wins over when=
        Assert.True(chat.StillShowing);
        Assert.Equal("msgs", chat.Channel);
        Assert.True(r.Notes[1].Ongoing);
        Assert.False(r.Notes[3].StillShowing); // the archived line: package, channel and category only
        Assert.Equal("", r.Notes[3].Text);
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
    // category, package, channel, ongoing, listed as a system app by the phone's app list, expected noise
    [InlineData("sys", "com.example.a", "ANY", false, false, false)]            // a user app's sys/status/transport notice is kept
    [InlineData("status", "com.example.a", "ANY", false, false, false)]
    [InlineData("transport", "com.example.a", "ANY", true, false, false)]
    [InlineData("sys", "com.example.a", "ANY", false, true, true)]              // the same category from an app the phone lists as a system app is machinery
    [InlineData("transport", "com.example.a", "ANY", false, true, true)]
    [InlineData("sys", "com.android.systemui", "OTHER", false, false, true)]     // from a system package
    [InlineData("msg", "com.example.a", "ANY", true, false, false)]             // a user app's ongoing notice stays: it can be the only trace of an always-running app
    [InlineData("msg", "com.example.a", "ANY", true, true, false)]              // an app-list system app's ongoing notice stays too: only system packages drop it
    [InlineData("", "com.android.settings", "OTHER", true, false, true)]
    [InlineData("", "android", "DEVELOPER", false, false, true)]
    [InlineData("", "android", "OTHER", false, false, false)]
    [InlineData("msg", "com.android.systemui", "OTHER", false, false, false)]
    public void Noise_rule(string category, string pkg, string channel, bool ongoing, bool listedSystemApp, bool noise) =>
        Assert.Equal(noise, AndroidNotifications.IsNoise(new AndroidNotifications.Note { Category = category, Package = pkg, Channel = channel, Ongoing = ongoing },
            listedSystemApp ? new HashSet<string> { pkg } : null));

    [Fact]
    public void Parse_drops_a_user_app_status_category_only_when_the_app_list_flags_it_as_a_system_app()
    {
        var dump = Dump(new[] { new R("com.example.player", 7, "media", "transport", "0x0", "Now playing", "Song") });
        Assert.Single(AndroidNotifications.Parse(dump).Notes);
        var r = AndroidNotifications.Parse(dump, null, null, new HashSet<string> { "com.example.player" });
        Assert.Empty(r.Notes);
        Assert.Equal(1, r.Dropped);
    }

    // ---- forgery defence: Parse(dump, keys, packageUids, systemApps) ----

    private const string ChatKey = "0|com.example.chat|1|null|10123", MailKey = "0|com.example.mail|2|null|10123";
    private static readonly R Mail = new("com.example.mail", 2, "mail", "email", "0x0", "Hello", "Plain mail text", Created: 1700000007000);

    private static string Inject(string dump, string afterLineContaining, params string[] forged)
    {
        var lines = dump.Split('\n').ToList();
        lines.InsertRange(lines.FindIndex(l => l.Contains(afterLineContaining)) + 1, forged);
        return string.Join('\n', lines);
    }

    private static string FakeRecord(string pkg, int id, string key, int uid) =>
        $"    NotificationRecord(0x0a1bffff: pkg={pkg} user=UserHandle{{0}} id={id} tag=null importance=3 key={key}: Notification(channel=x category=msg))\n      uid={uid} userId=0\n      key={key}";

    [Fact]
    public void With_the_key_list_genuine_records_are_accepted_and_nothing_is_rejected_or_missing()
    {
        var r = AndroidNotifications.Parse(Dump(new[] { Chat, Mail }), new[] { ChatKey, MailKey });
        Assert.Equal(2, r.Notes.Count);
        Assert.Equal((0, 2, 0), (r.Rejected, r.Listed, r.Missing));
        Assert.Equal(-1, AndroidNotifications.Parse(Dump(new[] { Chat })).Listed); // no key list: nothing was checked
    }

    [Fact]
    public void A_record_forged_through_message_text_with_a_fake_header_and_uid_never_becomes_a_row()
    {
        var forged = Inject(Dump(new[] { Chat }), "android.text=", FakeRecord("com.evil", 9, "0|com.evil|9|null|10999", 10999).Split('\n'));
        var r = AndroidNotifications.Parse(forged, new[] { ChatKey });
        Assert.Equal("com.example.chat", Assert.Single(r.Notes).Package);
        Assert.DoesNotContain(r.Notes, n => n.Package == "com.evil");
        // the record-shaped block ends the genuine record, is counted as rejected and skipped
        Assert.Equal(1, r.Rejected);
    }

    [Fact]
    public void An_unlisted_record_shaped_block_after_a_genuine_record_cannot_add_title_or_text_to_it()
    {
        var bare = new R("com.example.chat", 1, "msgs", "msg", "0x0", "Bob", null);
        var forged = FakeRecord("com.evil", 9, "0|com.evil|9|null|10999", 10999).Split('\n').Concat(new[] { "                android.text=String (FORGED TEXT)", "                android.title=String (FORGED TITLE)" }).ToArray();
        var r = AndroidNotifications.Parse(Inject(Dump(new[] { bare }), "android.title=", forged), new[] { ChatKey });
        var note = Assert.Single(r.Notes);
        Assert.Equal("Bob", note.Title);
        Assert.DoesNotContain("FORGED", note.Text);
        Assert.Equal(1, r.Rejected);
    }

    [Fact]
    public void A_record_shaped_block_whose_key_android_never_listed_is_rejected_and_counted()
    {
        var r = AndroidNotifications.Parse(Dump(new[] { Mail, Chat }), new[] { ChatKey }); // the unlisted block comes first: one that follows a genuine record is read as part of it
        Assert.Equal("com.example.chat", Assert.Single(r.Notes).Package);
        Assert.Equal(1, r.Rejected);
    }

    [Fact]
    public void A_forged_record_that_copies_a_real_key_but_not_its_uid_or_package_is_rejected()
    {
        var wrongUid = Inject(Dump(new[] { Chat }), "android.text=", FakeRecord("com.example.chat", 1, ChatKey, 10999).Split('\n'));
        var r = AndroidNotifications.Parse(wrongUid, new[] { ChatKey });
        Assert.True(r.Rejected >= 1);
        Assert.DoesNotContain(r.Notes, n => n.Text.Contains("x"));

        var genuineButWrongInstalledUid = AndroidNotifications.Parse(Dump(new[] { Chat }), new[] { ChatKey }, new Dictionary<string, int> { ["com.example.chat"] = 10456 });
        Assert.Empty(genuineButWrongInstalledUid.Notes); // the key's uid is not the installed package's uid
        Assert.Equal(1, genuineButWrongInstalledUid.Rejected);
    }

    [Fact]
    public void A_key_claimed_twice_drops_both_claimants()
    {
        var twice = Inject(Dump(new[] { Chat }), "android.text=", FakeRecord("com.example.chat", 1, ChatKey, 10123).Split('\n'));
        var r = AndroidNotifications.Parse(twice, new[] { ChatKey });
        Assert.Empty(r.Notes);
        Assert.Equal(2, r.Rejected);
    }

    [Fact]
    public void A_lone_two_space_line_inside_message_text_does_not_end_the_section_when_the_key_list_is_known()
    {
        var dump = Inject(Dump(new[] { Chat, Mail }), "android.text=", "  ");
        Assert.Equal(2, AndroidNotifications.Parse(dump, new[] { ChatKey, MailKey }).Notes.Count);
        Assert.Single(AndroidNotifications.Parse(dump).Notes); // unchecked mode still stops at the first such line, which is why the key list matters
    }

    [Fact]
    public void A_listed_key_with_no_readable_record_is_counted_as_missing()
    {
        var r = AndroidNotifications.Parse(Dump(new[] { Chat }), new[] { ChatKey, "0|com.example.gone|5|null|10123" });
        Assert.Single(r.Notes);
        Assert.Equal((2, 1), (r.Listed, r.Missing));
    }
}
