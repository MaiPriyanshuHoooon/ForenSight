using System.CommandLine;
using ForenSight.Core;
using ForenSight.Modules.Licensing;

namespace ForenSight.Cli;

/// <summary>
/// `triage update apply | rollback | status` — the OFFLINE update route (ship plan §1.2 Route B,
/// §1.6 U2/U3), a thin printer over <see cref="ToolUpdater"/>, which the GUI shares. Nothing here
/// opens a socket. `update check` (the HQ-only online route) is Phase 2 and deliberately absent.
/// </summary>
public static class UpdateCommand
{
    public static Command Create()
    {
        // A plain text file, not a symlink/junction: symlinks need elevation on Windows and do not
        // exist on exFAT, which is exactly what a cross-platform field medium is formatted as.
        var mediumOption = new Option<string?>("--medium")
        {
            Description = "Tool medium root — the directory holding versions/, the 'current' pointer, cases/ and " +
                          "sidecar/. Default: resolved from the binary's own location (never a hardcoded path).",
        };

        var command = new Command("update",
            "Install, roll back or inspect ForenSight versions on this tool medium. Offline only: these verbs " +
            "never open a socket. A bundle arrives by hand (email, portal, courier, USB) as three sibling files " +
            "— the .zip, its .manifest and the .manifest.sig — and `apply` verifies the signature and every file " +
            "hash before it writes anything.");

        command.Subcommands.Add(ApplyCommand(mediumOption));
        command.Subcommands.Add(RollbackCommand(mediumOption));
        command.Subcommands.Add(StatusCommand(mediumOption));
        return command;
    }

    private static Command ApplyCommand(Option<string?> mediumOption)
    {
        var bundleArgument = new Argument<string>("bundle")
        {
            Description = "Path to the release bundle .zip. Its .manifest and .manifest.sig must sit beside it.",
        };
        var apply = new Command("apply",
            "Verify and install a release bundle. Order is fixed and fails closed at every step: the manifest's " +
            "Ed25519 signature is checked against the embedded release public key FIRST, then every file's SHA-256 " +
            "and size, then the payload is extracted to versions/<bundle_version>/ and the 'current' pointer is " +
            "flipped. It NEVER touches the previously installed version, sidecar/, cases/ or license.forensight.");
        apply.Arguments.Add(bundleArgument);
        apply.Options.Add(mediumOption);
        apply.SetAction(parseResult => Apply(parseResult.GetValue(bundleArgument)!, Medium(parseResult, mediumOption)));
        return apply;
    }

    private static Command RollbackCommand(Option<string?> mediumOption)
    {
        var forceOption = new Option<bool>("--force-rollback")
        {
            Description = "Roll back BELOW the signed min_rollback_version floor. The floor exists because an " +
                          "old version can carry a known flaw, including one in the licence gate itself — but a lab " +
                          "legally required to re-run on a validated build outranks that. So this is a documented " +
                          "override, not a locked door: using it is written to the medium's update-disclosure log " +
                          "and surfaces in the footprint log of every subsequent scan.",
        };
        var toOption = new Option<string?>("--to")
        {
            Description = "Point at this installed version instead of the next one down. Also the way BACK: a lab " +
                          "that rolled back to re-run a validated build returns to the newer one with --to, since " +
                          "`apply` refuses to reinstall over a version folder that already exists.",
        };
        var rollback = new Command("rollback",
            "Flip the 'current' pointer back to the previously installed version (or to --to). Nothing is downloaded, " +
            "nothing is reconstructed and no version folder is deleted. It does NOT roll back sidecar/ — an examiner " +
            "returning to a validated build still wants current malware hashes — and it does not touch the licence.");
        rollback.Options.Add(toOption);
        rollback.Options.Add(forceOption);
        rollback.Options.Add(mediumOption);
        rollback.SetAction(parseResult => Rollback(Medium(parseResult, mediumOption),
            parseResult.GetValue(toOption), parseResult.GetValue(forceOption)));
        return rollback;
    }

    private static Command StatusCommand(Option<string?> mediumOption)
    {
        var status = new Command("status",
            "Show the medium root, every installed version, which one 'current' points at, the rollback floor the " +
            "current version's manifest declares, and any forced-rollback disclosures recorded on this medium.");
        status.Options.Add(mediumOption);
        status.SetAction(parseResult => Status(Medium(parseResult, mediumOption)));
        return status;
    }

    private static string Medium(ParseResult parseResult, Option<string?> mediumOption) =>
        parseResult.GetValue(mediumOption) is { Length: > 0 } explicitRoot ? explicitRoot : ToolUpdater.DefaultMedium();

    private static int Apply(string bundlePath, string medium) => Print(ToolUpdater.Apply(bundlePath, medium));

    private static int Rollback(string medium, string? to, bool force) => Print(ToolUpdater.Rollback(medium, to, force));

    // A refusal is always the outcome's last line and goes to stderr; everything before it to stdout.
    private static int Print(UpdateOutcome outcome)
    {
        for (var i = 0; i < outcome.Lines.Count; i++)
            (!outcome.Ok && i == outcome.Lines.Count - 1 ? Console.Error : Console.Out).WriteLine(outcome.Lines[i]);
        return outcome.Ok ? 0 : 1;
    }

    private static int Status(string medium)
    {
        var status = ToolUpdater.GetStatus(medium);
        var current = status.Current;

        Console.WriteLine($"Tool medium     : {medium}");
        Console.WriteLine($"Running build   : {status.RunningBuild}");
        Console.WriteLine($"Current pointer : {current ?? "(none — no 'current' file on this medium)"}");

        if (status.Installed.Count == 0)
            Console.WriteLine($"Installed       : (none — {Path.Combine(medium, ToolUpdater.VersionsDir)} holds no version folders)");
        else
            foreach (var version in status.Installed)
                Console.WriteLine($"  {(string.Equals(version, current, StringComparison.Ordinal) ? "*" : " ")} {version}" +
                                  $"  {Path.Combine(medium, ToolUpdater.VersionsDir, version)}");

        if (current is not null)
        {
            Console.WriteLine($"Rollback floor  : {status.Floor}  ({status.FloorSource})");
            Console.WriteLine($"Rollback target : {status.RollbackTarget ?? "(none — no older version is installed)"}" +
                              (status.RollbackTargetBelowFloor ? "  — below the floor, needs --force-rollback" : ""));
        }

        if (status.Disclosures.Count > 0)
        {
            Console.WriteLine($"Disclosures     : {status.Disclosures.Count} recorded on this medium " +
                              $"({ToolMedium.DisclosureFileName}) — each is repeated in the footprint log of every scan:");
            foreach (var line in status.Disclosures)
                Console.WriteLine($"  {line}");
        }
        return 0;
    }
}
