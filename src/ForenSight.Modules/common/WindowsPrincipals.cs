namespace ForenSight.Modules.Common;

/// <summary>
/// Who a Windows security principal actually is — a person, or an account Windows created for its own
/// use. docs/PLAN-SYSTEM-NOISE-FILTERING.md §4 "SID / principal filtering", step 3 of its build order.
///
/// Built as CLASSIFY-AND-HIDE (CLAUDE.md §2a), never as a hard exclude: a service installed by an
/// ATTACKER also runs as SYSTEM, so an OS-created principal's records go behind the report's one-click
/// noise toggle and stay in facts.json in full. <see cref="Describe"/> is the human column, and it is
/// stamped for people too — "user account" next to "OS service account (Desktop Window Manager)" is
/// what makes the distinction legible in the table itself.
///
/// Everything here is a FIXED, documented Windows value — the well-known SIDs and the two
/// session-numbered built-in principals — not a denylist of names that rots.
///
/// MEASURED, real Windows 11 host, full-forensic-sweep-20260903T001118Z, 6,407 Logon Events rows:
/// 1,030 target S-1-5-111-* (per-connection sshd virtual accounts), 40 S-1-5-90-* (DWM), 37
/// S-1-5-96-* (UMFD), 6 the well-known service SIDs. Every one of the 1,035 logon-type-5 (service)
/// rows on that host was one of these; not one carried a human target account.
/// </summary>
public static class WindowsPrincipals
{
    // SID prefixes Windows mints for its own service principals. S-1-5-80 per-service accounts,
    // S-1-5-82 IIS app pools, S-1-5-83 Hyper-V VM accounts, S-1-5-90 Desktop Window Manager,
    // S-1-5-94 Windows Manager, S-1-5-96 user-mode font driver host, S-1-5-111 virtual accounts a
    // service creates per session (OpenSSH's sshd_<pid> is this one).
    private static readonly (string Prefix, string What)[] ServiceSidPrefixes =
    {
        ("S-1-5-80-", "OS service account (per-service SID)"),
        ("S-1-5-82-", "OS service account (IIS application pool)"),
        ("S-1-5-83-", "OS service account (Hyper-V virtual machine)"),
        ("S-1-5-90-", "OS service account (Desktop Window Manager)"),
        ("S-1-5-94-", "OS service account (Windows Manager)"),
        ("S-1-5-96-", "OS service account (user-mode font driver host)"),
        ("S-1-5-111-", "OS service account (virtual account, created per service session)"),
    };

    /// <summary>Plain-language account kind for the report (CLAUDE.md §4A), or null when the record
    /// names no principal at all. Never a judgement — a decoded fact about the account.</summary>
    public static string? Describe(string? sid, string? accountName)
    {
        var name = accountName?.Trim();

        switch (sid)
        {
            case "S-1-5-18": return "OS service account (LocalSystem)";
            case "S-1-5-19": return "OS service account (LocalService)";
            case "S-1-5-20": return "OS service account (NetworkService)";
            case "S-1-5-7": return "anonymous logon (no account authenticated)";
            case "S-1-0-0": return "no account (this record does not name one)";
        }

        if (sid is { Length: > 0 })
            foreach (var (prefix, what) in ServiceSidPrefixes)
                if (sid.StartsWith(prefix, StringComparison.Ordinal))
                    return what;

        // Name-only fallback, and ONLY when the record carries no SID — which is the entire reason it
        // exists (4648 explicit-credential records name the account and omit the SID). Gating it this
        // way also closes a hole: an attacker who names a REAL local account 'sshd_666' or 'DWM-9'
        // gets a S-1-5-21-* SID with it, and that SID must win, not the name they chose.
        if (string.IsNullOrEmpty(sid) && SessionPrincipalKind(name) is { } sessionKind)
            return sessionKind;

        // A trailing $ is how Windows names the COMPUTER itself as a principal, not a person.
        if (name is { Length: > 1 } && name.EndsWith('$'))
            return "computer account (this machine, not a person)";

        if (sid?.StartsWith("S-1-5-21-", StringComparison.Ordinal) == true || name is { Length: > 0 })
            return "user account";

        return null;
    }

    /// <summary>True when Windows created this principal for itself — the classify-and-hide test.
    /// A person's account, an unidentified one and an anonymous logon all return false: the last two
    /// are anomalies an examiner must see, not noise.</summary>
    public static bool IsOsCreated(string? sid, string? accountName) =>
        Describe(sid, accountName) is { } kind
        && (kind.StartsWith("OS service account", StringComparison.Ordinal)
            || kind.StartsWith("computer account", StringComparison.Ordinal));

    /// <summary>Windows' own principals whose name is a fixed prefix plus a number the OS generated —
    /// a session id or a process id — never a name a person chose. <c>DWM-1</c> the desktop compositor,
    /// <c>UMFD-0</c> the user-mode font driver host, <c>sshd_7936</c> the per-connection virtual
    /// account OpenSSH mints for each session. Null when the name is not one of them.
    ///
    /// WHY sshd_ HAD TO BE HERE. Its SID form (<c>S-1-5-111-*</c>) was already recognised above, but a
    /// 4648 explicit-credential record carries NO SID, so those rows fell through to "user account".
    /// Measured on full-forensic-sweep-20260905T225315Z: 508 of the 528 visible Logon Events rows were
    /// exactly this — the machine's own sshd authenticating to itself, reported as if a person had
    /// logged on 508 times, and burying the 20 rows that name the actual human. Same gap, same shape
    /// and same fix as DWM-/UMFD- already had; this artifact just had a third principal family.</summary>
    private static string? SessionPrincipalKind(string? name)
    {
        if (name is not { Length: > 4 }) return null;
        var split = name.IndexOfAny(new[] { '-', '_' });
        if (split < 0 || split == name.Length - 1) return null;
        foreach (var c in name[(split + 1)..])
            if (!char.IsAsciiDigit(c)) return null;

        // The separator is part of the identity: OpenSSH writes sshd_<pid>, Windows writes DWM-<session>.
        return (name[..split], name[split]) switch
        {
            ("DWM", '-') => "OS service account (Desktop Window Manager)",
            ("UMFD", '-') => "OS service account (user-mode font driver host)",
            ("sshd", '_') => "OS service account (OpenSSH per-connection virtual account)",
            _ => null,
        };
    }
}
