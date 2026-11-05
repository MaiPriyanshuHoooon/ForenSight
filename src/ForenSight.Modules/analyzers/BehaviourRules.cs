using System.Text.RegularExpressions;

namespace ForenSight.Modules.Analyzers;

/// <summary>One local behaviour rule: what class of behaviour it detects, how to describe the hit
/// to a reader, the pattern that fires it, and whether it is strong enough to stand alone.</summary>
internal readonly record struct BehaviourRule(string Category, string Description, Regex Pattern, bool StrongOnItsOwn);

/// <summary>
/// Local, offline behaviour heuristics over the command strings Live/IoC already collects —
/// persistence targets, cron entries, shell-profile hooks and process command lines. Four
/// behaviour classes, each chosen because it is something an attacker DOES rather than something
/// an attacker IS, so none of them depends on a sidecar indicator list being provisioned:
///
///  * <b>Hidden execution</b> — a payload decoded or evaluated at run time so the string stored on
///    disk never names what actually runs (base64 piped to a shell, <c>eval $(…)</c>,
///    <c>powershell -EncodedCommand</c>, a hidden window style).
///  * <b>Hidden download</b> — remote content fetched and executed in one step, or fetched by a
///    utility whose normal job is not fetching (<c>curl … | sh</c>, <c>certutil -urlcache</c>,
///    <c>DownloadString</c>).
///  * <b>Reverse shell</b> — an interactive shell wired to a socket (<c>/dev/tcp/</c>,
///    <c>nc -e</c>, <c>bash -i &gt;&amp;</c>, <c>socat … EXEC:</c>).
///  * <b>System-utility shadowing</b> — a hook redefining a utility the investigator or the OS
///    relies on (<c>alias sudo=</c>, <c>function ps()</c>), which is how a compromised profile
///    hides the rest of itself from the person looking at the machine.
///
/// Every rule is a pattern over text, so every finding is a HEURISTIC and is labelled one — a
/// legitimate admin or developer script can and does match several of these. A single rule fires
/// Medium; a rule marked strong, or two independent rules on the same subject, fires High. Nothing
/// here reaches Critical: that tier is reserved for a confirmed hash/indicator match.
/// </summary>
internal static class BehaviourRules
{
    // Multiline so the anchored shadowing rule matches per LINE of a multi-line profile snippet
    // rather than only at the start of the whole blob. NonBacktracking (linear time) where the automaton fits, plus a match timeout because every
    // input here is untrusted target-derived text (§4.3) and a pathological string must degrade, never hang.
    private const RegexOptions Opts =
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture | RegexOptions.Multiline;
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromMilliseconds(250);

    private static Regex R(string pattern)
    {
        try { return new(pattern, Opts | RegexOptions.NonBacktracking, MatchTimeout); }
        catch (NotSupportedException) { return new(pattern, Opts, MatchTimeout); }   // automaton over the engine's size limit: keep the timeout-bounded engine
    }

    // Utilities whose redefinition hides activity from whoever is looking at the machine.
    private const string ShadowableUtilities =
        "sudo|su|ls|ps|top|kill|netstat|ss|ifconfig|lsof|find|grep|cat|history|last|who|id|" +
        "docker|curl|wget|ssh|scp|passwd|dscl|launchctl|systemctl|crontab|defaults|codesign|spctl";

    public const string RecoveryDeletion = "recovery point deletion";

    public static readonly BehaviourRule[] All =
    {
        new(RecoveryDeletion,   // first, so a command that also matches another rule is named by this one
            "deletes shadow copies or backups, or turns off boot recovery, which removes the ways to restore files",
            R(@"vssadmin(\.exe)?\s+delete\s+shadows|wbadmin(\.exe)?\s+delete\s+(catalog|backup|systemstatebackup)|bcdedit(\.exe)?[^\r\n]*recoveryenabled\s+no|wmic(\.exe)?[^\r\n]*shadowcopy\s+delete"), true),
        new("hidden execution",
            "decodes its payload at run time and pipes it to a shell, so the string stored on disk does not name what actually runs",
            R(@"base64[^\r\n|;]*\s-{1,2}(d|decode|D)\b[^\r\n|;]*\||\|\s*base64[^\r\n|;]*\s-{1,2}(d|decode|D)\b"), true),
        new("hidden execution",
            "shell-evaluates a substituted command (eval) instead of naming the command directly",
            R(@"\beval\s+[""']?[$`]\((?!\s*(?:(?:/opt/homebrew/bin/|/usr/local/bin/|/home/linuxbrew/\.linuxbrew/bin/)?brew\s+shellenv|(?:/usr/bin/|/bin/|/usr/local/bin/|/opt/homebrew/bin/|(?:~|\$HOME|\$\{HOME\})/\.(?:pyenv|rbenv|nodenv|jenv)/bin/)?(?:pyenv\s+init|rbenv\s+init|nodenv\s+init|jenv\s+init|direnv\s+hook|starship\s+init|zoxide\s+init|fnm\s+env|mise\s+activate|ssh-agent|dircolors|gdircolors|lesspipe|opam\s+env|luarocks\s+path))(?:\s+[-\w./=]+)*\s*\))"), false),   // a stock shell-init generator is exempt only when it is the whole substitution and runs bare, from a stock install dir, or from its own ~/.<tool>/bin installer dir
        new("hidden execution",
            "PowerShell encoded command and/or a hidden window style",
            R(@"powershell(\.exe)?[^\r\n]*\s-{1,2}(e|ec|enc|encodedcommand)\b|-{1,2}w(indowstyle)?\s+hidden\b"), true),
        new("hidden execution",
            "inline interpreter one-liner (python/perl/ruby/php -c or -e) rather than a script file on disk",
            R(@"\b(python[\d.]*|perl|ruby|php)\b[^\r\n]*\s-{1,2}(c|e)\s+[""']"), false),

        new("hidden download",
            "fetches remote content and pipes it straight into a shell",
            R(@"\b(curl|wget|fetch)\b[^\r\n|;]*\|\s*(sudo\s+)?(ba|z|k|da)?sh\b"), true),
        new("hidden download",
            "downloads in silent mode to a chosen output path",
            R(@"\b(curl|wget)\b[^\r\n]*\s-{1,2}(s|q|silent|quiet)\b[^\r\n]*\s-{1,2}(o|O|output)\b"), false),
        new("hidden download",
            "downloads via a utility whose normal purpose is not fetching (living-off-the-land)",
            R(@"certutil(\.exe)?[^\r\n]*-urlcache|bitsadmin(\.exe)?[^\r\n]*/transfer|\bNet\.WebClient\b|\bDownloadString\b|\bDownloadFile\b|\b(Invoke-WebRequest|iwr|Invoke-RestMethod)\b"), true),

        new("reverse shell",
            "wires a shell to a raw socket via the bash /dev/tcp pseudo-device",
            R(@"/dev/(tcp|udp)/"), true),
        new("reverse shell",
            "netcat/socat executing a program on connect",
            R(@"\bn(et)?c(at)?(\.exe)?\b[^\r\n]*\s-{1,2}(e|c)\s|\bsocat\b[^\r\n]*\bexec:"), true),
        new("reverse shell",
            "interactive shell with its streams redirected to a network endpoint",
            R(@"\b(ba|z|k)?sh\b\s+-i\b[^\r\n]*>\s*&|\bmkfifo\b[^\r\n]*\|[^\r\n]*\bn(et)?c(at)?\b"), true),
        new("reverse shell",
            "inline interpreter opening a socket and handing it to a subprocess or a pty",
            R(@"\bsocket\.socket\b[^\r\n]*\bsubprocess\b|\bpty\.spawn\b"), true),

        new("utility shadowing",
            "redefines a system utility, which hides that utility's real output from anyone using this shell",
            R(@"^\s*(alias\s+(" + ShadowableUtilities + @")\s*=|(function\s+)?(" + ShadowableUtilities + @")\s*\(\s*\)\s*\{)"), false),
    };

    /// <summary>Every rule matching <paramref name="text"/>, deduped by category+description so one
    /// long snippet that repeats a pattern reports one signal, not twenty. Never throws — a regex
    /// that exceeds its match timeout on hostile input is treated as "did not match".</summary>
    public static IReadOnlyList<BehaviourRule> Match(string? text) => Match(text, out _);

    /// <summary>As <see cref="Match(string?)"/>, also counting the rules that timed out so a caller can disclose them.</summary>
    public static IReadOnlyList<BehaviourRule> Match(string? text, out int timeouts)
    {
        timeouts = 0;
        if (string.IsNullOrWhiteSpace(text))
            return Array.Empty<BehaviourRule>();

        List<BehaviourRule>? hits = null;
        foreach (var rule in All)
        {
            try
            {
                if (rule.Pattern.IsMatch(text) && !Has(hits, rule))
                    (hits ??= new()).Add(rule);
            }
            catch (RegexMatchTimeoutException)
            {
                timeouts++;
                // Pathological target-derived text — this one rule declines to answer for this one
                // value. Every other rule and every other fact is unaffected (§4.3 isolation).
            }
        }
        return hits ?? (IReadOnlyList<BehaviourRule>)Array.Empty<BehaviourRule>();
    }

    private static bool Has(List<BehaviourRule>? hits, BehaviourRule rule)
    {
        if (hits is null) return false;
        foreach (var h in hits) if (h.Category == rule.Category && h.Description == rule.Description) return true;
        return false;
    }
}
