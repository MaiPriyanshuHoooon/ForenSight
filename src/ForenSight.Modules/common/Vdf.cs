namespace ForenSight.Modules.Common;

/// <summary>
/// Minimal reader for Valve's KeyValues (VDF) text format, as used by Steam's loginusers.vdf.
/// The format is quoted-string pairs and brace-delimited nesting, nothing more.
///
/// A suspect-controlled file, so this is defensive first: nesting is depth-capped, an unterminated
/// quote or brace raises <see cref="InvalidDataException"/> for the caller's skip-and-log path, and
/// nothing here writes or re-serialises.
/// </summary>
internal static class Vdf
{
    // loginusers.vdf, the only consumer, is two levels deep. 8 is generous headroom.
    private const int MaxDepth = 8;

    /// <summary>A parsed node: either a leaf value or a nested section, never both.</summary>
    internal sealed class Node
    {
        public string? Value { get; init; }
        public Dictionary<string, Node> Children { get; } = new(StringComparer.OrdinalIgnoreCase);

        public string? this[string key] =>
            Children.TryGetValue(key, out var child) ? child.Value : null;
    }

    public static Node Parse(string text)
    {
        int position = 0;
        var root = new Node();
        ParseInto(root, text, ref position, depth: 0, expectClosingBrace: false);
        return root;
    }

    private static void ParseInto(Node parent, string text, ref int position, int depth, bool expectClosingBrace)
    {
        if (depth > MaxDepth)
            throw new InvalidDataException($"VDF nesting exceeded {MaxDepth} levels — refusing to recurse further.");

        while (true)
        {
            SkipTrivia(text, ref position);
            if (position >= text.Length)
            {
                if (expectClosingBrace)
                    throw new InvalidDataException("VDF ended inside an unclosed section.");
                return;
            }

            if (text[position] == '}')
            {
                position++;
                if (!expectClosingBrace)
                    throw new InvalidDataException($"Unbalanced '}}' at offset {position - 1}.");
                return;
            }

            var key = ReadQuoted(text, ref position);
            SkipTrivia(text, ref position);
            if (position >= text.Length)
                throw new InvalidDataException($"VDF key '{key}' has no value.");

            if (text[position] == '{')
            {
                position++;
                var child = new Node();
                ParseInto(child, text, ref position, depth + 1, expectClosingBrace: true);
                parent.Children[key] = child;
            }
            else
            {
                parent.Children[key] = new Node { Value = ReadQuoted(text, ref position) };
            }
        }
    }

    private static void SkipTrivia(string text, ref int position)
    {
        while (position < text.Length)
        {
            if (char.IsWhiteSpace(text[position])) { position++; continue; }
            // "//" line comments are legal in KeyValues files.
            if (text[position] == '/' && position + 1 < text.Length && text[position + 1] == '/')
            {
                while (position < text.Length && text[position] != '\n') position++;
                continue;
            }
            return;
        }
    }

    private static string ReadQuoted(string text, ref int position)
    {
        if (text[position] != '"')
            throw new InvalidDataException($"Expected '\"' at offset {position} in VDF.");
        position++;

        var builder = new System.Text.StringBuilder();
        while (position < text.Length && text[position] != '"')
        {
            if (text[position] == '\\' && position + 1 < text.Length)
            {
                position++;
                builder.Append(text[position] switch { 'n' => '\n', 't' => '\t', var c => c });
            }
            else
            {
                builder.Append(text[position]);
            }
            position++;
        }

        if (position >= text.Length)
            throw new InvalidDataException("Unterminated quoted string in VDF.");
        position++; // closing quote
        return builder.ToString();
    }
}
