using System.CommandLine;
using ForenSight.Core;
using ForenSight.Modules.Licensing;

namespace ForenSight.Cli;

/// <summary>
/// `triage update apply | rollback | status`: the offline update route, a thin printer over <see cref="ToolUpdater"/>, which the GUI shares. Nothing here opens a socket.
/// </summary>
public static class UpdateCommand
{
    public static Command Create()
    {
        // The 'current' pointer is a plain text file: symbolic links need elevation on Windows and do not exist on exFAT.
        var mediumOption = new Option<string?>("--medium")
        {
            Description = "Root folder of the tool medium: the folder holding versions/, the 'current' pointer, cases/ and sidecar/. Default: found from the program's own location.",
        };

        var command = new Command("update",
            "Install, roll back or inspect ForenSight versions on this tool medium. Offline only: these commands " +
            "never open a network connection. A bundle arrives by hand (email, portal, courier or USB) as three files " +
            "side by side: the .zip, its .manifest and its .manifest.sig. 'apply' checks the signature and every file " +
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
            Description = "Path to the release bundle .zip. Its .manifest and .manifest.sig must be beside it.",
        };
        var apply = new Command("apply",
            "Verify and install a release bundle. The steps run in a fixed order and stop at the first failure: " +
            "the manifest's Ed25519 signature is checked against the embedded release public key, then the SHA-256 and size of every file, " +
            "then the files are extracted to versions/<bundle_version>/ and the 'current' pointer is changed. " +
            "The previously installed version, sidecar/, cases/ and license.forensight are never changed.");
        apply.Arguments.Add(bundleArgument);
        apply.Options.Add(mediumOption);
        apply.SetAction(parseResult => Apply(parseResult.GetValue(bundleArgument)!, Medium(parseResult, mediumOption)));
        return apply;
    }

    private static Command RollbackCommand(Option<string?> mediumOption)
    {
        var forceOption = new Option<bool>("--force-rollback")
        {
            Description = "Roll back below the signed min_rollback_version limit. The limit exists because an older version can carry a known flaw, " +
                          "including one in the license check. A laboratory that must re-run on a validated build can override it. " +
                          "Using this option is written to the medium's update-disclosure log and appears in the Scan Activity Log of every later scan.",
        };
        var toOption = new Option<string?>("--to")
        {
            Description = "Switch to this installed version instead of the next one down. It is also the way back: a laboratory that rolled back " +
                          "to re-run a validated build returns to the newer version with --to, because 'apply' will not reinstall over an existing version folder.",
        };
        var rollback = new Command("rollback",
            "Change the 'current' pointer back to the previously installed version, or to --to. Nothing is downloaded or rebuilt, " +
            "and no version folder is deleted. sidecar/ is not rolled back, because an examiner returning to a validated build still needs current " +
            "malware hashes. The license is not changed.");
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
            "Show the medium root, every installed version, the version 'current' points to, the rollback limit declared by the " +
            "current version's manifest, and any forced-rollback entries recorded on this medium.");
        status.Options.Add(mediumOption);
        status.SetAction(parseResult => Status(Medium(parseResult, mediumOption)));
        return status;
    }

    private static string Medium(ParseResult parseResult, Option<string?> mediumOption) =>
        parseResult.GetValue(mediumOption) is { Length: > 0 } explicitRoot ? explicitRoot : ToolUpdater.DefaultMedium();

    private static int Apply(string bundlePath, string medium) => Print(ToolUpdater.Apply(bundlePath, medium));

    private static int Rollback(string medium, string? to, bool force) => Print(ToolUpdater.Rollback(medium, to, force));

    // A refusal is the last line of the outcome and goes to stderr; earlier lines go to stdout.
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
        Console.WriteLine($"Current pointer : {current ?? "None (no 'current' file on this medium)"}");

        if (status.Installed.Count == 0)
            Console.WriteLine($"Installed       : None ({Path.Combine(medium, ToolUpdater.VersionsDir)} holds no version folders)");
        else
            foreach (var version in status.Installed)
                Console.WriteLine($"  {(string.Equals(version, current, StringComparison.Ordinal) ? "*" : " ")} {version}" +
                                  $"  {Path.Combine(medium, ToolUpdater.VersionsDir, version)}");

        if (current is not null)
        {
            Console.WriteLine($"Rollback limit  : {status.Floor}  ({status.FloorSource})");
            Console.WriteLine($"Rollback target : {status.RollbackTarget ?? "None (no older version is installed)"}" +
                              (status.RollbackTargetBelowFloor ? "  (below the limit; needs --force-rollback)" : ""));
        }

        if (status.Disclosures.Count > 0)
        {
            Console.WriteLine($"Disclosures     : {status.Disclosures.Count} recorded on this medium " +
                              $"({ToolMedium.DisclosureFileName}); each is repeated in the Scan Activity Log of every scan:");
            foreach (var line in status.Disclosures)
                Console.WriteLine($"  {line}");
        }
        return 0;
    }
}
