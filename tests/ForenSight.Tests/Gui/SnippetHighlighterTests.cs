using ForenSight.Gui.Models;
using Xunit;

namespace ForenSight.Tests.Gui;

/// <summary>
/// Gateway #10 GUI search screen: <see cref="SnippetHighlighter"/> splits a
/// ContentIndexSession.Search hit's snippet() text (highlight markers '[' ']', chosen in
/// ForenSight.Modules.Search.ContentIndexSearch) into plain/highlighted segments for the results
/// list. It touches no crypto/query logic — this is the one non-trivial piece of new GUI-side
/// logic worth a runnable check (the rest of ContentSearchViewModel is a thin marshal over the
/// already-tested ContentIndexSession core).
/// </summary>
public sealed class SnippetHighlighterTests
{
    [Fact]
    public void NoBrackets_IsOnePlainSegment()
    {
        var segments = SnippetHighlighter.Parse("no matches highlighted here");

        var s = Assert.Single(segments);
        Assert.Equal("no matches highlighted here", s.Text);
        Assert.False(s.Highlighted);
    }

    [Fact]
    public void OneHighlightedTerm_SplitsIntoThreeSegments()
    {
        var segments = SnippetHighlighter.Parse("…the [wire transfer] was flagged…");

        Assert.Equal(3, segments.Count);
        Assert.Equal("…the ", segments[0].Text);
        Assert.False(segments[0].Highlighted);
        Assert.Equal("wire transfer", segments[1].Text);
        Assert.True(segments[1].Highlighted);
        Assert.Equal(" was flagged…", segments[2].Text);
        Assert.False(segments[2].Highlighted);
    }

    [Fact]
    public void MultipleAdjacentHighlights_EachBecomesItsOwnSegment()
    {
        var segments = SnippetHighlighter.Parse("[Sokolov] met [Ivanova] at the port");

        Assert.Equal(4, segments.Count);
        Assert.Equal("Sokolov", segments[0].Text);
        Assert.True(segments[0].Highlighted);
        Assert.Equal(" met ", segments[1].Text);
        Assert.False(segments[1].Highlighted);
        Assert.Equal("Ivanova", segments[2].Text);
        Assert.True(segments[2].Highlighted);
        Assert.Equal(" at the port", segments[3].Text);
        Assert.False(segments[3].Highlighted);
    }

    [Fact]
    public void UnmatchedOpenBracket_FromUntrustedDocumentText_NeverThrows_TreatsRestAsPlain()
    {
        // A document can legitimately contain a literal '[' the FTS5 snippet() call didn't insert
        // as a highlight marker (e.g. "[REDACTED] see attached"). The parser must degrade safely,
        // never throw, on this untrusted-content edge case.
        var segments = SnippetHighlighter.Parse("see [REDACTED annex for details");

        Assert.Equal(2, segments.Count);
        Assert.Equal("see ", segments[0].Text);
        Assert.False(segments[0].Highlighted);
        Assert.Equal("[REDACTED annex for details", segments[1].Text);
        Assert.False(segments[1].Highlighted);
    }

    [Fact]
    public void EmptyOrNullSnippet_ReturnsNoSegments()
    {
        Assert.Empty(SnippetHighlighter.Parse(""));
        Assert.Empty(SnippetHighlighter.Parse(null));
    }
}
