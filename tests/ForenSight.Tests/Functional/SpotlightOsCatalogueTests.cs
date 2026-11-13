using ForenSight.Modules.MacOS;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// M2-4, measured on the whole-disk macOS sweep of 2026-09-22. The per-user CoreSpotlight index
/// (<c>~/Library/Metadata/CoreSpotlight</c>) contributed 1,870 rows the home-directory sweep had
/// never reached, and <b>100% of them carry a <c>com.apple.*</c> bundle id</b>.
///
/// That makes the obvious rule — drop on the bundle id — a trap, and the third time this programme
/// has walked into that shape. It would delete <b>353 contacts, 204 calendar events and 35
/// notes/shortcuts rows</b>: the user's own address book and diary, filed under Apple's name purely
/// because an Apple daemon (<c>contactsd</c>, <c>CalendarUI</c>) is what writes the index.
///
/// CLAUDE.md §1b in one line — <b>the bundle id names the WRITER, the content type names the
/// OBJECT</b>, and only the object can carry a filter. These tests pin both halves, and the KEEP
/// half is the important one.
/// </summary>
public sealed class SpotlightOsCatalogueTests
{
    // The OS listing things to itself. Measured: 715 and 598 rows respectively.
    [Theory]
    [InlineData("com.apple.systempreference.prefpane")]  // the stock System Settings pane catalogue
    [InlineData("public.item")]                          // duetexpertd's menu-item suggestions
    [InlineData("com.apple.help.topic")]                 // S11: Apple Help articles, 4,014 rows
    public void An_os_catalogue_content_type_is_excluded(string contentType)
    {
        Assert.Contains(contentType, MacSpotlightCollector.OsCatalogueContentTypes);
    }

    // THE SURVIVAL LIST. Every content type the real sweep produced that records something a person
    // has or did, with the count it appeared at. A rule that removed any of these would be the
    // bundle-id trap, arrived at by a different route.
    [Theory]
    [InlineData("public.contact", 353)]                        // the user's address book
    [InlineData("public.calendar-event", 204)]                 // the user's diary
    [InlineData("com.apple.notes.spotlightrecord", 17)]        // the user's notes
    [InlineData("com.apple.window-tab", 20)]                   // windows the user had open
    [InlineData("com.apple.shortcuts.contextual-action", 13)]
    [InlineData("com.apple.appintents.entity", 1)]
    [InlineData("com.apple.siri.interaction", 1)]
    [InlineData("public.to-do-item", 1)]                       // reminders
    public void A_user_record_is_never_excluded(string contentType, int measuredRows)
    {
        Assert.True(measuredRows > 0); // the count is the evidence this type really occurs
        Assert.DoesNotContain(contentType, MacSpotlightCollector.OsCatalogueContentTypes);
    }

    // public.item is a GENERIC UTI, and listing one is only safe because it was checked for
    // exclusivity first: all 598 rows belong to duetexpertd and none to any user-facing producer.
    // This asserts the set stays small and deliberate rather than growing by pattern-match.
    [Fact]
    public void The_exclusion_set_stays_deliberately_small()
    {
        Assert.Equal(3, MacSpotlightCollector.OsCatalogueContentTypes.Count);
    }

    // An absent content type must never be read as a match — guessing against the suspect is the one
    // direction this codebase never guesses (the sibling ownership rule states the same principle).
    [Theory]
    [InlineData("")]
    [InlineData("public.data")]
    [InlineData("PUBLIC.ITEM")]  // ordinal comparison: a case variant is not the same UTI
    public void An_unknown_or_absent_content_type_is_kept(string contentType)
    {
        Assert.DoesNotContain(contentType, MacSpotlightCollector.OsCatalogueContentTypes);
    }

    private static IReadOnlyList<ForenSight.Core.Fact> MergeTool(params (string Key, string Value)[] props)
    {
        var all = props.Append(("kMDItemContentType", MacSpotlightCollector.ToolkitToolType)).ToDictionary(p => p.Item1, p => p.Item2);
        var generations = new List<(string, IReadOnlyList<SpotlightStoreParser.SpotlightRecord>)>
        {
            ("store.db", new[] { new SpotlightStoreParser.SpotlightRecord(0x200, 0, 0, null, all) }),
        };
        return MacSpotlightCollector.MergeGenerationsIntoFacts("t", "/", "/s", generations);
    }

    // Counters are process-static and other classes merge in parallel, so these assert the output rows only.
    // S11 narrowed (operator 2026-11-14): Apple's stock action ids drop, measured 105 com.apple. + 79 is.workflow.
    [Theory]
    [InlineData("kMDItemIdentifier", "is.workflow.actions.splitpdf")]
    [InlineData("kMDItemIdentifier", "com.apple.reminders.CreateGroupAppIntent")]
    [InlineData("_kMDItemExternalID", "com.apple.shortcuts.SearchShortcutsAction")]
    public void A_stock_shortcuts_action_is_excluded(string key, string id)
    {
        Assert.Empty(MergeTool((key, id), ("_kMDItemBundleID", "com.apple.shortcuts")));
    }

    // A third-party app's App Intents row has the same type and the same Apple writer; only the id tells them apart.
    [Theory]
    [InlineData("com.example.app.SomeIntent")]
    [InlineData("com.applet.Fake")]  // prefix match is on "com.apple." with the dot
    public void A_third_party_app_intent_survives(string id)
    {
        var f = Assert.Single(MergeTool(("kMDItemIdentifier", id), ("_kMDItemBundleID", "com.apple.shortcuts")));
        Assert.Equal(MacSpotlightCollector.ToolkitToolType, f.Fields["content_type"]);
    }

    // No id at all is not evidence of Apple: kept.
    [Fact]
    public void A_toolkit_tool_without_an_id_is_kept()
    {
        Assert.Single(MergeTool(("kMDItemDisplayName", "Mystery")));
    }
}
