using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// <see cref="NoiseClassifier.CompiledRule"/> replaces the backtracking glob matcher with two
/// substring tests for the <c>**/literal/**</c> shape every shipped rule uses. That is only safe
/// while the two agree on every rule for every path, which is what this holds down — including the
/// awkward cases the fast path could plausibly get wrong: the segment at the very start of the path
/// (the leading <c>**/</c> matching empty), as a suffix with no trailing separator, and as a
/// substring of a longer directory name.
/// </summary>
public sealed class NoiseGlobFastPathTests
{
    private static readonly string[] Paths =
    {
        "C:/Windows/WinSxS/amd64_something/file.dll",
        "Windows/WinSxS/x/y.dll",
        "C:/Users/x/AppData/Local/Temp/a/b.tmp",
        "C:/Users/x/AppData/Local/Temporary/a/b.tmp",
        "C:/Users/x/Documents/Case Files/note.txt",
        "/Users/x/Library/Caches/com.apple.thing/f",
        "Library/Caches",
        "/var/lib/docker/overlay2/abc/diff/usr/bin/x",
        "/home/x/.cache/pip/http/a/b",
        "C:/Windows/WinSxS",
        "",
        "/",
        "node_modules/pkg/index.js",
        "C:/proj/node_modules/pkg/index.js",
    };

    [Fact]
    public void Fast_path_agrees_with_the_general_glob_matcher_on_every_shipped_rule()
    {
        var (ruleSet, _) = NoiseClassifier.LoadRules(AppContext.BaseDirectory);
        Assert.NotEmpty(ruleSet.Rules);

        var compiledAny = false;
        foreach (var rule in ruleSet.Rules)
        {
            var compiled = NoiseClassifier.CompiledRule.Compile(rule);
            compiledAny |= compiled.Contains is not null;

            foreach (var path in Paths)
                Assert.True(
                    compiled.Matches(path) == NoiseClassifier.GlobMatches(rule.Glob, path),
                    $"glob '{rule.Glob}' vs path '{path}': fast path said {compiled.Matches(path)}");
        }

        // A refactor that silently stopped compiling ANY rule would leave the assertions above
        // trivially true (both sides would be the general matcher) and hide the regression.
        Assert.True(compiledAny, "no shipped rule took the fast path — the shape check has drifted.");
    }
}
