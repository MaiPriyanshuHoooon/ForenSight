using System.Xml.Linq;
using ForenSight.Core;

using ForenSight.Modules.Common;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Scheduled Tasks sub-collector for Gateway #15 phase-1b (docs/decisions/filesystem-system-artifacts.md
/// §6.5, table row "1b"): <c>%WINDIR%\System32\Tasks\*</c> (and <c>SysWOW64\Tasks</c> if present) —
/// plain Task Scheduler 1.x/2.0 XML files. This one needs no external parser: it's XML, so
/// <c>System.Xml.Linq</c> (stdlib) is the tool, not a §6.3 vetted-library concern.
///
/// Extracts task name (its path under the Tasks root, mirroring Task Scheduler's own display path),
/// a trigger summary, and every <c>&lt;Actions&gt;&lt;Exec&gt;</c> command/arguments — the
/// on-disk-persistence fact this sub-collector exists for. Deliberately does NOT decode
/// ComHandler/SendEmail/ShowMessage action types (not asked for) or Principals/full Settings beyond
/// Enabled — Exec is the evidentiary payload in scope.
/// </summary>
internal static class ScheduledTasksCollector
{
    private const string Sub = "Scheduled Tasks";
    private const int MaxFiles = 20_000; // defensive; a real Tasks tree runs to low thousands

    public static IReadOnlyList<Fact> Collect(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Windows)
            return Array.Empty<Fact>();

        var windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

        // S1 hardening: both Tasks roots below are enumerated from the HOST's own %WINDIR%, not
        // context.TargetPath — see WindowsHiveAccess.DiscloseHostRootedEnumeration's doc for why (no
        // raw target-volume directory-listing capability exists yet). No-op on a live boot-volume scan.
        WindowsHiveAccess.DiscloseHostRootedEnumeration(moduleId, context, Sub, windowsDir);

        var facts = new List<Fact>();

        facts.AddRange(CollectRoot(moduleId, context, raw, Path.Combine(windowsDir, "System32", "Tasks"), "native/x64", ct));
        facts.AddRange(CollectRoot(moduleId, context, raw, Path.Combine(windowsDir, "SysWOW64", "Tasks"), "WOW64", ct));

        return facts;
    }

    private static IReadOnlyList<Fact> CollectRoot(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, string root, string arch, CancellationToken ct)
    {
        if (!Directory.Exists(root))
        {
            // SysWOW64\Tasks is legitimately absent on a non-WOW64 install — not an error; System32
            // \Tasks missing would be unusual but is handled identically (disclosed, not thrown).
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: the scheduled-task folder was not found on this computer. '{root}' does not exist on this host; skipped.");
            return Array.Empty<Fact>();
        }

        IReadOnlyList<string> files;
        try
        {
            // Recursive but bounded to this ONE high-value tree — Task Scheduler mirrors its folder
            // structure 1:1 on disk. Targeted enumeration of a specific artifact directory, not a
            // sequential full-disk crawl.
            files = Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).Take(MaxFiles).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"{Sub}: the scheduled-task folder could not be listed (probably not elevated). Listing '{root}' failed ({ex.GetType().Name}); some task " +
                "definitions restrict listing to Administrators/SYSTEM. Skipped.");
            return Array.Empty<Fact>();
        }

        var facts = new List<Fact>();
        foreach (var file in files)
        {
            ct.ThrowIfCancellationRequested();

            var bytes = WindowsHiveAccess.TryReadFileBytes(moduleId, context, raw, file);
            if (bytes is null)
                continue; // already disclosed

            var taskName = "\\" + Path.GetRelativePath(root, file).Replace(Path.DirectorySeparatorChar, '\\');

            IReadOnlyList<Fact> taskFacts;
            try
            {
                taskFacts = ParseTaskXml(moduleId, bytes, file, taskName, arch);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Malformed/incomplete/hostile task XML (§4.3, every artifact here is attacker-
                // controlled seized-device data) — isolate this ONE file, keep going.
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: the task '{taskName}' could not be read and was skipped. It failed to parse ({ex.GetType().Name}); other tasks are unaffected.");
                continue;
            }
            facts.AddRange(taskFacts);
        }
        return facts;
    }

    /// <summary>Pure parsing (no I/O) — unit-testable against synthetic/malformed XML without a real
    /// Windows host. Emits one Fact per <c>&lt;Exec&gt;</c> action found under <c>&lt;Actions&gt;</c>;
    /// a task with zero Exec actions (e.g. ComHandler-only, or malformed enough to have none) still
    /// gets one Fact carrying the task-level metadata so its existence isn't silently dropped.</summary>
    internal static IReadOnlyList<Fact> ParseTaskXml(string moduleId, byte[] xmlBytes, string filePath, string taskName, string arch)
    {
        using var ms = new MemoryStream(xmlBytes);
        var doc = XDocument.Load(ms); // throws on malformed/incomplete XML — caller isolates per-file
        var root = doc.Root ?? throw new InvalidDataException("Task XML has no root element.");
        var ns = root.Name.Namespace;

        var author = root.Element(ns + "RegistrationInfo")?.Element(ns + "Author")?.Value;
        var registrationDate = root.Element(ns + "RegistrationInfo")?.Element(ns + "Date")?.Value;
        var description = root.Element(ns + "RegistrationInfo")?.Element(ns + "Description")?.Value;
        var enabled = root.Element(ns + "Settings")?.Element(ns + "Enabled")?.Value;

        var triggerSummary = string.Join("; ",
            (root.Element(ns + "Triggers")?.Elements() ?? Enumerable.Empty<XElement>())
            .Select(t => DescribeTrigger(ns, t)));

        var execActions = (root.Element(ns + "Actions")?.Elements(ns + "Exec") ?? Enumerable.Empty<XElement>()).ToList();

        var facts = new List<Fact>();
        if (execActions.Count == 0)
        {
            facts.Add(BuildFact(moduleId, filePath, taskName, arch, author, registrationDate, description, enabled,
                triggerSummary, command: null, arguments: null, workingDirectory: null));
        }
        else
        {
            foreach (var exec in execActions)
            {
                facts.Add(BuildFact(moduleId, filePath, taskName, arch, author, registrationDate, description, enabled,
                    triggerSummary,
                    command: exec.Element(ns + "Command")?.Value,
                    arguments: exec.Element(ns + "Arguments")?.Value,
                    workingDirectory: exec.Element(ns + "WorkingDirectory")?.Value));
            }
        }
        return facts;
    }

    private static string DescribeTrigger(XNamespace ns, XElement trigger)
    {
        var start = trigger.Element(ns + "StartBoundary")?.Value;
        var triggerEnabled = trigger.Element(ns + "Enabled")?.Value;
        return start is null ? trigger.Name.LocalName : $"{trigger.Name.LocalName}(start={start}, enabled={triggerEnabled ?? "true"})";
    }

    private static Fact BuildFact(
        string moduleId, string filePath, string taskName, string arch,
        string? author, string? registrationDate, string? description, string? enabled, string triggerSummary,
        string? command, string? arguments, string? workingDirectory)
    {
        var taskExe = AuthenticodeVerifier.ExtractExecutablePath(command);
        var taskSignature = AuthenticodeVerifier.Verify(taskExe);
        return new Fact(moduleId, Sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["task_name"] = taskName,
            ["task_file"] = filePath,
            ["arch"] = arch,
            ["author"] = author,
            ["registration_date"] = registrationDate,
            ["description"] = description,
            ["enabled"] = enabled,
            ["trigger_summary"] = string.IsNullOrEmpty(triggerSummary) ? null : triggerSummary,
            ["exec_command"] = command,
            // Same signal as the Run keys: an unsigned binary behind a scheduled task is a finding,
            // and a stock Windows one validates through its catalog rather than an embedded cert.
            ["executable"] = taskExe,
            ["signature_status"] = taskSignature.Status.ToString(),
            ["signature_signer"] = taskSignature.Signer,
            ["signature_detail"] = taskSignature.Detail,
            // Decoded risk indicator (§4B): a VALID signature is not the whole answer — a genuine signed
            // Microsoft binary copied into a user-writable path keeps its signature and is exactly what
            // masquerading looks like. Stated as a fact; scoring stays with the analyzers.
            ["risk_indicator"] = AuthenticodeVerifier.RiskIndicator(taskExe, taskSignature.Status),
            ["exec_arguments"] = arguments,
            ["exec_working_directory"] = workingDirectory,
        });
    }
}
