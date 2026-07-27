namespace ForenSight.Gui.Models;

/// <summary>One chunk of a rendered snippet: either plain context text or a matched-term highlight.</summary>
public sealed record SnippetSegment(string Text, bool Highlighted);

/// <summary>
/// Splits a <c>ContentIndexSession.Search</c> hit's <c>snippet()</c> text into plain/highlighted
/// segments for the results list (Q5 — "highlighted snippet"). The core's FTS5 query
/// (ForenSight.Modules.Search.ContentIndexSearch) requests <c>snippet(content, 0, '[', ']', '…', 16)</c>
/// — matched terms are wrapped in literal <c>[</c>/<c>]</c> markers — so this is pure text splitting on
/// those markers, not a re-implementation of any ranking/query logic (thin shell only).
///
/// The snippet's PLAIN text comes from evidence content, which is untrusted: a document can legitimately
/// contain a literal '[' or ']' that FTS5 did not insert as a highlight marker. This parser is therefore
/// defensive — an unmatched '[' (no following ']') is emitted as trailing plain text, never thrown or
/// dropped, so a stray bracket in the source document can only under-highlight, never crash the GUI.
/// </summary>
public static class SnippetHighlighter
{
    public static IReadOnlyList<SnippetSegment> Parse(string? snippet)
    {
        var segments = new List<SnippetSegment>();
        if (string.IsNullOrEmpty(snippet))
            return segments;

        var i = 0;
        while (i < snippet.Length)
        {
            var open = snippet.IndexOf('[', i);
            if (open < 0)
            {
                segments.Add(new SnippetSegment(snippet[i..], false));
                break;
            }
            if (open > i)
                segments.Add(new SnippetSegment(snippet[i..open], false));

            var close = snippet.IndexOf(']', open + 1);
            if (close < 0)
            {
                // Unmatched '[' — treat the remainder as plain text rather than guessing.
                segments.Add(new SnippetSegment(snippet[open..], false));
                break;
            }

            segments.Add(new SnippetSegment(snippet[(open + 1)..close], true));
            i = close + 1;
        }

        return segments;
    }
}
