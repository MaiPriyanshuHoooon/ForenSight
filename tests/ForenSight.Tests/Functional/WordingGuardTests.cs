using System.Text;
using System.Text.RegularExpressions;
using Xunit;

namespace ForenSight.Tests.Functional;

// Guards docs/manual/23-writing-and-design-standard.md in C# string literals; "because/clean/safe/likely/supports" are left out as they occur in legitimate non-finding text.
public sealed class WordingGuardTests
{
    private static readonly Regex Banned = new(
        @"\b(suggests|indicates|consistent with|malicious|suspect|possessed|exfiltrated|deliberately|in order to|innocent|guilty|probability|criminal)\b"
        + @"|Gateway #|§|CLAUDE\.md|docs/gateways|\bfact\(s\)|\bentrie\(s\)|\bfacts\b(?!\.json)"
        + @"|\b[WP]\d\b(?=[^.]{0,20}\b(deferred|round)\b)|\b(deferred|round)\b[^.]{0,20}\b[WP]\d\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    // Allow-list: literals that are machine-read, code identifiers or technical vocabulary, each with its reason.
    private static readonly (string Needle, string Reason)[] Allow =
    {
        ("System-noise drop: ", "frozen machine-read footprint marker (WRITING-STANDARD s7)"),
        ("known-good suppression matched", "frozen machine-read marker read by malware.js"),
        ("YARA: ", "frozen machine-read footprint marker"),
        ("SELECT ", "SQL text"),
        ("INSERT ", "SQL text"),
        ("--", "CLI flag names in usage/help text"),
        ("rows in table 'facts'", "names the real SQLite table in case.sqlite"),
        ("suspect-writable", "describes a writable path bucket, not a person"),
    };

    private static string RepoRoot()
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d != null && !File.Exists(Path.Combine(d.FullName, "ForenSight.sln"))) d = d.Parent;
        return d?.FullName ?? throw new InvalidOperationException("ForenSight.sln not found above test base directory");
    }

    [Fact]
    public void Source_prose_literals_meet_the_writing_standard()
    {
        var root = RepoRoot();
        var offenders = new List<string>();
        foreach (var proj in new[] { "Core", "Modules", "Cli", "Gui" })
        {
            var dir = Path.Combine(root, "src", "ForenSight." + proj);
            foreach (var f in Directory.EnumerateFiles(dir, "*.*", SearchOption.AllDirectories))
            {
                if (f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}") || f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}")) continue;
                var text = File.ReadAllText(f);
                IEnumerable<(int Line, string Text)> lits =
                    f.EndsWith(".cs") ? Literals(text) :
                    f.EndsWith(".axaml") ? AxamlTexts(text) : Array.Empty<(int, string)>();
                foreach (var (line, s) in lits)
                    if (IsProse(s) && !IsAllowed(s) && Banned.Match(s) is { Success: true } m)
                        offenders.Add($"{Path.GetRelativePath(root, f)}:{line} [{m.Value}] {Trunc(s)}");
            }
        }
        Assert.True(offenders.Count == 0, "Wording standard offenders:\n" + string.Join("\n", offenders));
    }

    [Fact]
    public void Scanner_extracts_static_parts_and_skips_comments()
    {
        var src = "// \"facts here\"\nvar a = \"ok\"; var b = $\"{x} suggests {y}\"; var c = '\"'; /* \"malicious thing\" */ var d = @\"say \"\"criminal act\"\"\";";
        var got = Literals(src).Select(l => l.Text).ToList();
        Assert.Contains(got, s => s.Contains("suggests"));
        Assert.Contains(got, s => s.Contains("say \"criminal act\""));
        Assert.DoesNotContain(got, s => s.Contains("facts here") || s.Contains("malicious"));
        Assert.Matches(Banned, "the facts were found");
        Assert.DoesNotMatch(Banned, "written to facts.json");
    }

    private static bool IsProse(string s) => s.Contains(' ') && s.Count(char.IsLetter) >= 3
        && !Regex.IsMatch(s, @"^\s*(SELECT|INSERT|UPDATE|DELETE|WITH|PRAGMA|CREATE)\b", RegexOptions.IgnoreCase)
        && s.Count(c => "\\^$|[]()*+?{}".Contains(c)) * 6 < s.Length;

    private static bool IsAllowed(string s) => Allow.Any(a => s.Contains(a.Needle, StringComparison.Ordinal));

    private static string Trunc(string s) => (s.Length > 140 ? s[..140] + "..." : s).Replace("\n", "\\n");

    private static IEnumerable<(int Line, string Text)> AxamlTexts(string text)
    {
        foreach (Match m in Regex.Matches(text, "\\b(Text|Content|Header|Watermark|ToolTip\\.Tip)=\"([^\"]*)\""))
            yield return (text.Take(m.Index).Count(c => c == '\n') + 1, m.Groups[2].Value);
    }

    // Simple lexer: regular, verbatim, interpolated ($, $@, @$) and raw ("""...""") literals; comments and char literals skipped.
    private static IEnumerable<(int Line, string Text)> Literals(string s)
    {
        int i = 0, line = 1, n = s.Length;
        while (i < n)
        {
            char c = s[i];
            if (c == '\n') { line++; i++; continue; }
            if (c == '/' && i + 1 < n && s[i + 1] == '/') { while (i < n && s[i] != '\n') i++; continue; }
            if (c == '/' && i + 1 < n && s[i + 1] == '*')
            {
                i += 2;
                while (i + 1 < n && !(s[i] == '*' && s[i + 1] == '/')) { if (s[i] == '\n') line++; i++; }
                i += 2; continue;
            }
            if (c == '\'')
            {
                i++;
                while (i < n && s[i] != '\'' && s[i] != '\n') { if (s[i] == '\\') i++; i++; }
                i++; continue;
            }
            bool interp = false, verbatim = false; int j = i;
            while (j < n && (s[j] == '$' || s[j] == '@') && j - i < 3)
            { if (s[j] == '$') interp = true; else verbatim = true; j++; }
            if (j < n && s[j] == '"' && (j == i || i == 0 || !char.IsLetterOrDigit(s[i - 1])))
            {
                int start = line, q = 0;
                while (j + q < n && s[j + q] == '"') q++;
                var sb = new StringBuilder();
                if (q >= 3)
                {
                    j += q;
                    while (j < n && !(s[j] == '"' && j + q <= n && s.AsSpan(j, q).ToString() == new string('"', q))) { if (s[j] == '\n') line++; sb.Append(s[j]); j++; }
                    j += q;
                }
                else
                {
                    j++;
                    while (j < n)
                    {
                        char d = s[j];
                        if (d == '\n') line++;
                        if (verbatim && d == '"' && j + 1 < n && s[j + 1] == '"') { sb.Append('"'); j += 2; continue; }
                        if (d == '"') break;
                        if (!verbatim && d == '\\' && j + 1 < n) { sb.Append(' '); j += 2; continue; }
                        if (interp && d == '{' && j + 1 < n && s[j + 1] == '{') { sb.Append('{'); j += 2; continue; }
                        if (interp && d == '}' && j + 1 < n && s[j + 1] == '}') { sb.Append('}'); j += 2; continue; }
                        if (interp && d == '{')
                        {
                            int depth = 1; j++; sb.Append(' ');
                            while (j < n && depth > 0)
                            {
                                if (s[j] == '"') { j++; while (j < n && s[j] != '"') { if (s[j] == '\\') j++; j++; } }
                                else if (s[j] == '{') depth++;
                                else if (s[j] == '}') depth--;
                                else if (s[j] == '\n') line++;
                                j++;
                            }
                            continue;
                        }
                        sb.Append(d); j++;
                    }
                    j++;
                }
                yield return (start, sb.ToString());
                i = j; continue;
            }
            i++;
        }
    }
}
