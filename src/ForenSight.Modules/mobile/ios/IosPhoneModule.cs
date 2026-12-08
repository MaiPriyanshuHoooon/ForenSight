using System.Security.Cryptography;
using ForenSight.Core;

namespace ForenSight.Modules.Mobile.Ios;

/// <summary>
/// Gateway #27 (APPROVED 2026-10-26): an unlocked, trusted iPhone over USB, read through an ENCRYPTED
/// backup — the only backup that carries call history and Safari history. When the phone has no backup
/// password, a temporary one is recorded in the case folder FIRST, set, and removed after the backup;
/// when the owner's password is known it is used and nothing on the phone changes.
///
/// Real-Host Verification Gate passed 2026-10-29 on an iPhone 15 Pro, iOS 26.3.1 (run 5,
/// operator-checked against the phone). Other models and iOS versions are not yet verified, and a scan says so.
/// </summary>
public sealed class IosPhoneModule : ICollectorModule
{
    public const string ModuleId = "mobile.ios";
    public const string TemporaryPasswordFile = "ios-temporary-backup-password.txt";

    /// <summary>What has been verified on real hardware (Gateway #27 §8), stated with its limits.</summary>
    internal const string VerificationNote = "iPhone: verified on hardware on one iPhone 15 Pro, iOS 26.3.1 (2026-10-29; device identity, apps, " +
        "encrypted backup, Messages, Call Log, Contacts, Safari history and crash reports checked against the phone). " +
        "Other iPhone models and iOS versions have not been verified.";

    public string Id => ModuleId;
    public string DisplayName => "iPhone";
    public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };
    public TargetKind TargetKind => TargetKind.IosDevice;
    public ModuleLoad LoadFor(CollectionContext context) => ModuleLoad.BulkOutput; // a full backup is gigabytes into --output

    /// <summary>How long one backup may run. Settable only as a test seam (a fake phone that never answers).</summary>
    internal static TimeSpan BackupTimeout { get; set; } = TimeSpan.FromHours(4);

    /// <summary>How long 'encryption off' keeps being retried after a failure, and the pause between tries. Test seams.</summary>
    internal static TimeSpan CleanupWindow { get; set; } = TimeSpan.FromMinutes(3);

    /// <summary>How long a refused backup start (passcode prompt still open) is retried, and the pause between tries. Test seams.</summary>
    internal static TimeSpan BackupStartWindow { get; set; } = TimeSpan.FromMinutes(3);
    internal static TimeSpan BackupStartRetryDelay { get; set; } = TimeSpan.FromSeconds(10);
    internal static TimeSpan CleanupRetryDelay { get; set; } = TimeSpan.FromSeconds(10);

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        if (context.Device is not { Kind: TargetKind.IosDevice } device)
        {
            Disclose(context, "iPhone: this run's target is not an iPhone, so nothing was collected.");
            return Array.Empty<Fact>();
        }
        PhoneCopyLedger.Clear(); // a copy left by an earlier or cancelled scan in this process is never this scan's to keep or delete
        Disclose(context, VerificationNote);

        var idevice = IdeviceClient.Create(context.SidecarBaseDirectory, device.Identifier, context.Footprint, Id);
        if (idevice is null)
        {
            Disclose(context, "iPhone: " + MobileTools.Missing("idevice_id", MobileTools.LibimobiledeviceFolder));
            return Array.Empty<Fact>();
        }
        Disclose(context, IdeviceClient.HostFootprint());

        var facts = new List<Fact>();
        var progress = context.Progress;
        var phoneFolder = Path.Combine(context.OutputDirectory, "phone");
        var evidence = new PhoneEvidenceManifest(context.OutputDirectory);
        Directory.CreateDirectory(phoneFolder);

        // 1. Identity (lockdown). Needs the phone to trust this computer.
        progress.SetActivity("iPhone: reading device identity");
        if (await TryRunAsync(context, "reading the device identity", () =>
                idevice.RunAsync("ideviceinfo", "Device", Array.Empty<string>(), cancellationToken), cancellationToken) is not var (infoExit, infoOut, infoErr))
            return Array.Empty<Fact>();
        if (infoExit != 0)
        {
            var (state, action) = IdeviceText.DescribeLockdownError(infoErr + infoOut);
            Disclose(context, $"iPhone: {device} is not ready ({state}). {action}, then scan again. Nothing was collected.");
            return Array.Empty<Fact>();
        }
        var info = IdeviceText.ParseInfo(infoOut);
        var deviceFact = DeviceFact(info, device);
        facts.Add(deviceFact);
        var posture = new Dictionary<string, string?>();
        var os = PhoneDataCategories.Selected(context.PhoneCategories, PhoneDataCategories.Os);
        if (context.PhoneCategories is { } chosen)
            Disclose(context, "iPhone: " + PhoneDataCategories.Describe(TargetKind.IosDevice, chosen));

        // 4 starts now: crash reports come over their own service (crashreportcopymobile), so they copy while the apps list runs; with the Sysdiagnose module in the run the backup waits for them.
        var crash = new CrashCopy();
        var crashPull = os ? StartCrashReports(context, idevice, phoneFolder, crash, cancellationToken) : null;

        // 2. Installed (user) apps — Apple's own apps are not listed by installation_proxy's user list (§7).
        if (!os)
            Disclose(context, "iPhone: OS Artifacts not selected by the operator — installed apps, crash logs, accounts, Wi-Fi networks and device posture were not read.");
        else if (idevice.Tool("ideviceinstaller") is not null)
        {
            progress.SetActivity("iPhone: listing apps");
            // 'list --user' is ideviceinstaller 1.2.0 (the pinned version); 1.1.x only knows '-l'.
            if (await TryRunAsync(context, "listing apps", async () =>
                    await idevice.RunAsync("ideviceinstaller", "Installed Applications", new[] { "list", "--user" }, cancellationToken) is { ExitCode: 0 } listed
                        ? listed
                        : await idevice.RunAsync("ideviceinstaller", "Installed Applications", new[] { "-l" }, cancellationToken), cancellationToken) is var (appsExit, appsOut, appsErr))
            {
                if (appsExit == 0)
                    facts.AddRange(IosParsers.InstalledApps(Id, appsOut));
                else
                    Disclose(context, $"iPhone: the installed apps list could not be read. 'ideviceinstaller list --user' and '-l' both failed (exit {appsExit}): {MobileTools.Trim(appsErr)}");
            }
        }
        else
            Disclose(context, "iPhone: " + MobileTools.Missing("ideviceinstaller", MobileTools.LibimobiledeviceFolder));

        // 3. The encrypted backup, then the databases inside it.
        // A timeout, an over-long output or a tool that would not start costs only that step: identity and apps
        // already collected survive, and the crash reports are still copied.
        BackupInventory? backupInventory = null;
        // Every category reads the backup (os: accounts, Wi-Fi, posture), so only an empty selection skips it.
        var needBackup = context.PhoneCategories is not { Count: 0 };
        if (!needBackup)
        {
            posture[BackupStatus] = BackupNotNeeded;
            Disclose(context, "iPhone: no backup taken — the operator selected no data category, so only the Device row was collected; " +
                "backup encryption was never turned on and nothing on the phone was changed by a backup.");
        }
        else
        {
            if (context.PhoneCategories is { } picked && picked.Count < PhoneDataCategories.For(TargetKind.IosDevice).Count)
                Disclose(context, "iPhone: the encrypted backup kept in the case folder still holds every category, not only the selected ones — selection limits what is parsed into the report, not what the backup file contains (check the warrant's scope before sharing the folder).");
            await SysdiagnoseFirstAsync(context, crashPull, crash, cancellationToken);
            try
            {
                var parsed = await BackupAndParseAsync(context, idevice, device, phoneFolder, posture, facts.Where(f => f.SubArtifact == PhoneFacts.InstalledApplications).Select(f => f.Fields.GetValueOrDefault("package") ?? "").ToList(), evidence, crash, cancellationToken);
                facts.AddRange(parsed.Facts);
                backupInventory = parsed.Inventory;
            }
            catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
            {
                Disclose(context, $"iPhone: the backup step failed — {ex.GetType().Name}: {ex.Message}. Messages, calls, contacts and Safari history were not collected.");
                posture[BackupStatus] = $"Not collected: the backup step failed ({ex.GetType().Name})";
            }
        }
        posture.TryAdd(BackupStatus, "Not collected: see the Scan Activity Log");

        // Posture comes from the backup only; without one the Device row says so instead of saying nothing.
        if (!os)
            posture["jailbreak_indicators"] = posture["mdm_profiles"] = posture["airplane_mode"] = "not selected by the operator (OS Artifacts)";
        else if (!posture.ContainsKey("jailbreak_indicators"))
        {
            var apps = facts.Where(f => f.SubArtifact == PhoneFacts.InstalledApplications).Select(f => f.Fields.GetValueOrDefault("package") ?? "");
            posture["jailbreak_indicators"] = IosPosture.Jailbreak(apps) ?? "No known jailbreak apps matched in the installed-app list (the backup was not read)";
            posture["mdm_profiles"] = "not reachable (needs the decrypted backup, which was not read)";
            posture["airplane_mode"] = "not reachable (needs the decrypted backup, which was not read)";
        }
        // a value the lockdown service gave stays; the backup only fills what it left empty
        var merged = new Dictionary<string, string?>(deviceFact.Fields);
        foreach (var (k, v) in posture)
            if (merged.GetValueOrDefault(k) is null)
                merged[k] = v;
        facts[facts.IndexOf(deviceFact)] = deviceFact with { Fields = merged };

        // 4. Crash and diagnostic reports, copied with -k so they stay on the phone; the copy started before the backup.
        crash.Solo = true;
        if (crashPull is not null)
        {
            if (crash.Line.Length > 0 && !crashPull.IsCompleted)
                progress.SetActivity(crash.Line);
            try { facts.AddRange(await CrashReportsAsync(context, crashPull, phoneFolder, evidence)); }
            catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
            {
                Disclose(context, $"iPhone: copying crash reports failed — {ex.GetType().Name}: {ex.Message}.");
            }
        }

        // Safety net: nothing from an unselected category leaves the module; the Device row always does.
        facts.RemoveAll(f => f.SubArtifact != PhoneFacts.Device && !PhoneDataCategories.SelectedFor(TargetKind.IosDevice, context.PhoneCategories, f.SubArtifact));
        evidence.Write(context, Id, phoneFolder);
        Disclose(context, PhoneCoverage.ApplyIos(facts, backupInventory, backupNotSelected: !needBackup));
        var named = PhoneFacts.NameCounterparts(facts, PhoneFacts.ContactIndex(facts.Where(f => f.SubArtifact == PhoneFacts.Contacts)));
        Disclose(context, $"iPhone: {facts.Count:N0} artifact{(facts.Count == 1 ? "" : "s")} collected. {named:N0} message or call row{(named == 1 ? "" : "s")} were given a contact name from the iPhone's address book.");
        progress.ReportItems(facts.Count);
        return facts;
    }

    /// <summary>Device-row field saying whether the backup (messages, calls, WhatsApp, Safari, photos, notes) was read, so the report shows why those tabs are empty.</summary>
    internal const string BackupStatus = "backup_status";

    /// <summary><see cref="BackupStatus"/> when the operator's selection needs nothing from the backup.</summary>
    internal const string BackupNotNeeded = "not taken — no selected category needs it";

    /// <summary>Footprint/coverage text for a backup database whose category the operator did not select.</summary>
    internal const string NotSelected = "not selected by the operator";

    private Fact DeviceFact(IReadOnlyDictionary<string, string> info, DeviceTarget device)
    {
        string? G(string k) => info.TryGetValue(k, out var v) && v.Length > 0 ? v : null;
        return PhoneFacts.Make(Id, PhoneFacts.Device, new Dictionary<string, string?>
        {
            ["model"] = IdeviceText.ModelName(G("ProductType")),
            ["manufacturer"] = "Apple",
            ["os_version"] = G("ProductVersion") is { } v ? "iOS " + v : null,
            ["build_version"] = G("BuildVersion"),
            ["product_type"] = G("ProductType"),
            ["serial"] = G("SerialNumber"),
            ["identifier"] = device.Identifier,
            ["device_name"] = G("DeviceName"),
            ["phone_number"] = G("PhoneNumber"),
            ["imei"] = G("InternationalMobileEquipmentIdentity"),
            ["timezone"] = G("TimeZone"),
            ["sim_state"] = IosSim.LockdownState(G("SIMStatus")),
            ["connected_via"] = "USB (encrypted backup)",
            ["extraction_type"] = "Logical",
            ["source"] = "lockdown",
        });
    }

    private async Task<BackupParse> BackupAndParseAsync(CollectionContext context, IdeviceClient idevice, DeviceTarget device, string phoneFolder, Dictionary<string, string?> posture, List<string> installedIds, PhoneEvidenceManifest evidence, CrashCopy crash, CancellationToken ct)
    {
        var facts = new List<Fact>();
        BackupInventory? inventory = null;
        if (idevice.Tool("idevicebackup2") is null)
        {
            Disclose(context, "iPhone: " + MobileTools.Missing("idevicebackup2", MobileTools.LibimobiledeviceFolder) + " Messages, calls, contacts and Safari history were not collected.");
            posture[BackupStatus] = "Not collected: idevicebackup2 is missing from the sidecar";
            return new BackupParse(facts, inventory);
        }

        var (weExit, willEncryptOut, weErr) = await idevice.RunAsync("ideviceinfo", "Backup", new[] { "-q", "com.apple.mobile.backup", "-k", "WillEncrypt" }, ct);
        if (ParseWillEncrypt(weExit, willEncryptOut) is not { } ownerHasPassword)
        {
            Disclose(context, $"iPhone: could not tell whether this iPhone already has a backup password ('ideviceinfo -q com.apple.mobile.backup " +
                $"-k WillEncrypt' exited {weExit}: {MobileTools.Trim(weErr.Length > 0 ? weErr : willEncryptOut)}). No backup was taken, so " +
                "messages, calls, contacts and Safari history were not collected; guessing \"no password\" could have set a temporary one over the owner's.");
            posture[BackupStatus] = "Not collected: could not tell whether the phone has a backup password";
            return new BackupParse(facts, inventory);
        }
        string password;
        var temporary = false;
        if (ownerHasPassword)
        {
            if (context.IosBackupPassword?.Value is not { Length: > 0 } owner)
            {
                Disclose(context, "iPhone: encrypted backup, password required — this iPhone already protects its backups with the owner's " +
                    "password, which was not supplied (--ios-backup-password-file). No backup was taken, so messages, calls, contacts and " +
                    "Safari history were not collected. Device identity, apps and crash reports were.");
                posture[BackupStatus] = "Not collected: the phone's backups need the owner's password (--ios-backup-password-file)";
                return new BackupParse(facts, inventory);
            }
            password = owner;
            Disclose(context, "iPhone: the phone already encrypts its backups; the owner's password supplied by the operator was used. " +
                "The phone's backup settings were not changed.");
        }
        else
        {
            password = NewPassword();
            temporary = true;
        }

        var pwPath = Path.Combine(phoneFolder, TemporaryPasswordFile);
        // maybeOn: 'encryption on' was STARTED. Set before the call, so a timeout or cancel in the middle of it
        // still runs 'encryption off' below — the phone may have accepted the password before the call returned.
        var maybeOn = false;
        var onRefused = false;
        try
        {
            if (temporary)
            {
                // Recorded BEFORE it is set (Gateway #27 §8): if anything below is interrupted, the case still holds it.
                await WritePrivateAsync(pwPath, password + "\n", ct);
                Disclose(context, $"iPhone: a temporary backup password was generated and written to '{pwPath}' (readable by this user only) before " +
                    "it was set on the phone. It also decrypts the backup kept in this case folder. (The password is not repeated in this log.)");
                Disclose(context, "iPhone: idevicebackup2 takes the backup password as a command-line argument, so while 'encryption on' and " +
                    "'encryption off' run (seconds), other users signed in to this computer could read it in the process list. Use a " +
                    "single-user examiner account.");
                maybeOn = true;
                var (onExit, onOut, onErr) = await idevice.RunAsync("idevicebackup2", "Backup", new[] { "encryption", "on", password }, ct,
                    TimeSpan.FromMinutes(5), secretArgIndexes: new HashSet<int> { 2 });
                if (onExit != 0)
                {
                    onRefused = true;
                    Disclose(context, $"iPhone: turning on backup encryption failed (exit {onExit}): {MobileTools.Trim(onErr.Length > 0 ? onErr : onOut)}. " +
                        "An unencrypted backup lacks calls and Safari history, so no backup was taken. The phone may have asked for its passcode.");
                    posture[BackupStatus] = "Not collected: the phone refused to turn on backup encryption (passcode not entered?)";
                    return new BackupParse(facts, inventory);
                }
                Disclose(context, "Changes made to this iPhone: backup encryption was turned on with the temporary password; " +
                    "it is turned off again at the end of the scan. The phone's backup service logs both.");
            }

            var backupRoot = Path.Combine(phoneFolder, "ios-backup");
            Directory.CreateDirectory(backupRoot);
            context.Progress.SetActivity("iPhone: encrypted backup (this can take a long time)");
            // idevicebackup2 reports its errors on STDOUT, so the last non-progress lines are kept for the disclosure.
            var lastLines = new Queue<string>();
            // Retried while the phone refuses the session: right after 'encryption on' it shows a passcode prompt, and until the
            // examiner types it the backup service fails the version exchange (seen on a real iPhone 15 Pro, iOS 26.3.1).
            var startUntil = DateTime.UtcNow + BackupStartWindow;
            var starts = 0;
            int bExit;
            string bErr;
            while (true)
            {
                starts++;
                lock (lastLines)
                    lastLines.Clear();
                (bExit, _, bErr) = await RunBackupAsync();
                bool refused;
                lock (lastLines)
                    refused = bExit != 0 && lastLines.Any(l => l.Contains("protocol version exchange", StringComparison.OrdinalIgnoreCase));
                if (!refused || DateTime.UtcNow >= startUntil)
                    break;
                context.Progress.SetActivity("iPhone: waiting for the phone — unlock it and enter its passcode if it asks");
                await Task.Delay(BackupStartRetryDelay, ct);
            }
            if (starts > 1)
                Disclose(context, $"iPhone: the backup service refused {starts - 1} start(s) (protocol version exchange) before " +
                    (bExit == 0 ? "accepting one" : "the retry window ended") + "; the phone was waiting for its passcode or still busy.");

            async Task<(int ExitCode, string StdOut, string StdErr)> RunBackupAsync()
            {
                // idevicebackup2 prints the WHOLE backup's progress as "[===] 45% Finished"; its "(1.2 MB/3.4 MB)" bars are one batch of files each.
                var overall = "0%";
                using var growth = MobileTools.ReportGrowth(backupRoot, "iPhone backup", context.Progress.SetActivity, () => overall + " · ", () => crash.Running ? " | " + crash.Line : "");
                return await idevice.RunAsync("idevicebackup2", "Backup", new[] { "backup", "--full", backupRoot }, ct, BackupTimeout,
                stdoutLineSink: line =>
                {
                    if (MobileTools.ProgressText(line) is { } shown)
                    {
                        if (line.Contains("Finished", StringComparison.Ordinal))
                            overall = shown;
                    }
                    else if (line.Trim().Length > 0)
                    {
                        lock (lastLines)
                        {
                            lastLines.Enqueue(line.Trim());
                            if (lastLines.Count > 5) lastLines.Dequeue();
                        }
                    }
                });
            }

            var backupDir = FindBackupDir(backupRoot, device.Identifier);
            if (bExit != 0 || backupDir is null)
            {
                string said;
                lock (lastLines)
                    said = string.Join(" | ", lastLines.Append(bErr.Trim()).Where(l => l.Length > 0));
                Disclose(context, $"iPhone: the backup did not complete (exit {bExit}): {MobileTools.Trim(said)}. Messages, calls, contacts and Safari history were not collected.");
                if (IsDiskFull(said))
                {
                    var why = await DiskFullTextAsync(idevice, backupRoot, ct);
                    Disclose(context, "iPhone: backup refused, not enough free space — " + why);
                    posture[BackupStatus] = "Not collected: not enough free space on the output drive. " + why;
                }
                else
                    posture[BackupStatus] = $"Not collected: the backup did not complete (exit {bExit}); see the Scan Activity Log";
                return new BackupParse(facts, inventory);
            }
            Disclose(context, $"iPhone: encrypted backup written to '{backupDir}' (kept in the case folder; encrypted at rest).");
            var parsed = ParseBackup(context, backupDir, password, posture, installedIds, evidence, ct);
            facts.AddRange(parsed.Facts);
            inventory = parsed.Inventory;
            posture[BackupStatus] = inventory is null ? "Not collected: the backup was taken but could not be opened; see the Scan Activity Log" : "collected (encrypted backup)";
        }
        finally
        {
            if (maybeOn)
            {
                // Retried: a phone that dropped off USB for a minute (seen on a real iPhone 15 Pro) must not keep the password.
                using var cleanup = new CancellationTokenSource(CleanupWindow + TimeSpan.FromMinutes(5));
                (int ExitCode, string StdOut, string StdErr)? off = null;
                var tries = 0;
                var until = DateTime.UtcNow + CleanupWindow;
                while (true)
                {
                    tries++;
                    try
                    {
                        off = await idevice.RunAsync("idevicebackup2", "Backup cleanup", new[] { "encryption", "off", password }, cleanup.Token,
                            TimeSpan.FromMinutes(5), secretArgIndexes: new HashSet<int> { 2 });
                    }
                    catch (Exception) { off = null; /* disclosed below */ }
                    if (off is { ExitCode: 0 } || onRefused || DateTime.UtcNow >= until || cleanup.IsCancellationRequested)
                        break;
                    try { await Task.Delay(CleanupRetryDelay, cleanup.Token); }
                    catch (OperationCanceledException) { break; }
                }
                if (tries > 1)
                    Disclose(context, $"iPhone: 'encryption off' took {tries} attempt{(tries == 1 ? "" : "s")}; the phone did not answer at first (it may have dropped off USB).");
                Disclose(context, off is { ExitCode: 0 }
                    ? "iPhone: backup encryption was turned off again; the temporary password is no longer set on the phone."
                    : onRefused
                        ? "iPhone: the phone refused 'encryption on', and 'encryption off' did not confirm either, so the temporary password is " +
                          $"not confirmed as set. If the phone's backups now ask for a password, it is the one recorded in '{pwPath}'."
                        : $"iPhone: temporary backup password still set — turning backup encryption off did not succeed. The phone still carries the " +
                          $"temporary password recorded in '{pwPath}'; the owner or lab can remove it in " +
                          "Finder/iTunes (uncheck \"Encrypt local backup\") or with 'idevicebackup2 encryption off <password>'.");
            }
        }
        return new BackupParse(facts, inventory);
    }

    /// <summary>The facts parsed from a backup, and what the backup held (null when it was not opened).</summary>
    internal sealed record BackupParse(List<Fact> Facts, BackupInventory? Inventory);

    /// <summary>Decrypts the backup into the run's scratch folder (purged at run end) and parses each database.</summary>
    internal BackupParse ParseBackup(CollectionContext context, string backupDir, string? password, Dictionary<string, string?>? posture = null, IReadOnlyList<string>? installedIds = null, PhoneEvidenceManifest? evidence = null, CancellationToken ct = default)
    {
        var facts = new List<Fact>();
        var scratch = context.NewScratchPath("ios-backup");
        IosBackup backup;
        try { backup = IosBackup.Open(backupDir, password, scratch, evidence); }
        catch (CryptographicException)
        {
            Disclose(context, "iPhone: the backup could not be decrypted — the password is wrong. Nothing inside it was parsed.");
            return new BackupParse(facts, null);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // The backup is evidence written by the phone: any malformed input degrades to a disclosure, never a lost module.
            Disclose(context, $"iPhone: the backup could not be opened — {ex.GetType().Name}: {ex.Message}");
            return new BackupParse(facts, null);
        }
        Disclose(context, $"iPhone: backup opened ({(backup.Encrypted ? "encrypted; decrypted copies of the databases below exist only in this run's scratch folder and are deleted when the run ends — " +
            "deleted, not overwritten, so until the space is reused they may be recoverable from this computer's disk" : "not encrypted")}).");

        Dictionary<string, int>? domainFiles = null;
        try { domainFiles = backup.DomainFileCounts(); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Disclose(context, $"iPhone: the backup's file list could not be counted — {ex.GetType().Name}: {ex.Message}. Per-app coverage says so.");
        }

        // Independent databases parse side by side; slots keep registry order so facts and the footprint read the same at any width.
        var registry = IosParsers.Registry;
        var rowsBySlot = new List<Fact>[registry.Count];
        var counts = new string[registry.Count];
        var coverage = new string[registry.Count];
        var workers = Math.Max(1, context.CapWorkers(Math.Min(registry.Count, Environment.ProcessorCount)));
        var waIdentity = new Lazy<IosParsers.WaIdentity>(() => IosParsers.WaIdentity.Load(backup, ct));
        var clock = System.Diagnostics.Stopwatch.StartNew();
        Parallel.For(0, registry.Count, new ParallelOptions { MaxDegreeOfParallelism = workers, CancellationToken = ct }, i =>
        {
            var parser = registry[i];
            var name = parser.Name;
            if (!PhoneDataCategories.SelectedFor(TargetKind.IosDevice, context.PhoneCategories, parser.SubArtifact))
            {
                counts[i] = coverage[i] = $"{name}: {NotSelected}";
                return;
            }
            SchemaGap? gap = null;
            try
            {
                var plain = backup.Extract(parser.Domain, parser.Path, parser.SubArtifact, applyWal: true, ct);
                if (plain is null)
                {
                    counts[i] = coverage[i] = $"{name}: not in the backup";
                    return;
                }
                gap = IosParsers.CheckSchema(plain, parser.Schema);
                if (gap is null)
                {
                    counts[i] = coverage[i] = $"{name}: not an SQLite database ({new FileInfo(plain).Length:N0} bytes); not parsed";
                    return;
                }
                if (gap.MissingTables.Count > 0)
                {
                    counts[i] = coverage[i] = $"{name}: {gap.Describe(false, parser.VerifiedOn)}";
                    return;
                }
                var (rows, rm) = parser.Parse(Id, plain, waIdentity, ct);
                rowsBySlot[i] = rows;
                var note = (gap.None ? "" : $" ({gap.Describe(true, parser.VerifiedOn)})") + (backup.WalNote(plain) is { } wal ? $" ({wal})" : "") + (backup.SizeNote(plain) is { } sz ? $" ({sz})" : "");
                var removed = rm is null ? "" : $" [{rm}]";
                counts[i] = $"{name}: {rows.Count:N0}" + removed + note;
                coverage[i] = $"parsed — {name} ({rows.Count:N0} rows{(gap.None ? "" : "; " + gap.Describe(true, parser.VerifiedOn))})";
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                counts[i] = coverage[i] = $"{name}: failed — {ex.GetType().Name}: {ex.Message}" + (gap is { None: false } ? $" ({gap.Describe(false, parser.VerifiedOn)})" : "");
            }
        });
        clock.Stop();
        foreach (var rows in rowsBySlot)
            if (rows is not null)
                facts.AddRange(rows);
        if (IosParsers.MergeWhatsAppCalls(facts, out var callConflicts) is var mergedCalls and > 0)
            Disclose(context, $"iPhone: {mergedCalls:N0} WhatsApp call{(mergedCalls == 1 ? "" : "s")} were in both the system call log and WhatsApp's own call history; each is one row (WhatsApp's, with record_count 2, both sources named and the system log's direction, counterpart and answered kept as system_* fields).");
        if (callConflicts > 0)
            Disclose(context, $"iPhone: {callConflicts:N0} WhatsApp call{(callConflicts == 1 ? "" : "s")} matched a system call-log row in time and duration but disagreed in direction or counterpart; both rows are kept, not merged.");
        facts.AddRange(ReadScreenshots(context, backup, facts, ct));
        facts.AddRange(ReadDocuments(context, backup, domainFiles ?? new Dictionary<string, int>(), ct));
        var os = PhoneDataCategories.Selected(context.PhoneCategories, PhoneDataCategories.Os);
        if (!os)
            Disclose(context, $"iPhone Wi-Fi networks: {NotSelected} (OS Artifacts).");
        else
        {
            try
            {
                var (wifi, line) = IosWifi.Read(backup, Id, ct);
                facts.AddRange(wifi);
                Disclose(context, line);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Disclose(context, $"iPhone Wi-Fi networks could not be read from the backup — {ex.GetType().Name}: {ex.Message}.");
            }
        }
        if (os)
            facts.AddRange(ReadOsExtras(context, backup, posture, ct));
        var results = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < registry.Count; i++)
        {
            // an app with several databases: one that is simply not in the backup says nothing, so the app falls back to its file counts when none was read
            var appId = registry[i].AppId;
            if (registry.Count(x => x.AppId == appId) > 1 && coverage[i].EndsWith(": not in the backup", StringComparison.Ordinal))
                continue;
            results[appId] = results.TryGetValue(appId, out var earlier) ? earlier + "; " + coverage[i] : coverage[i];
        }
        if (posture is not null && os)
        {
            try
            {
                foreach (var (k, v) in IosPosture.Read(backup, installedIds ?? Array.Empty<string>()))
                    posture[k] = v;
                Disclose(context, $"iPhone posture from the backup — jailbreak apps: {posture["jailbreak_indicators"]}; configuration profiles: {posture["mdm_profiles"]!.Split('\n')[0]}.");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                posture["jailbreak_indicators"] = posture["mdm_profiles"] = "could not be read from the backup (see footprint)";
                Disclose(context, $"iPhone: device posture could not be read from the backup — {ex.GetType().Name}: {ex.Message}.");
            }
        }
        Disclose(context, "iPhone backup contents were read: " + string.Join("; ", counts) + $". Databases were decrypted and read in {clock.ElapsedMilliseconds:N0} ms on {workers} worker{(workers == 1 ? "" : "s")}.");
        if (backup.SizeMismatchCount > 0) Disclose(context, $"iPhone: {backup.SizeMismatchCount:N0} backup file{(backup.SizeMismatchCount == 1 ? "" : "s")} had a stale recorded size or invalid padding when decrypted (the full decrypted bytes were kept); any that a parser read are noted beside its count.");
        return new BackupParse(facts, new BackupInventory(domainFiles, backup.BackedUpApplications, results));
    }

    /// <summary>The OS-category readers that are not one SQLite parser: each failure costs only itself and says so in the footprint.</summary>
    private List<Fact> ReadOsExtras(CollectionContext context, IosBackup backup, Dictionary<string, string?>? posture, CancellationToken ct)
    {
        var facts = new List<Fact>();
        try
        {
            var (sim, line, state) = IosSim.Read(backup, Id, ct);
            facts.AddRange(sim);
            Disclose(context, line);
            if (posture is not null)
                posture["sim_state"] = state is null ? "not recorded in the backup" : state + " (from the backup's active-SIM list; the phone's own report was not available)";
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Disclose(context, $"iPhone SIM cards could not be read from the backup — {ex.GetType().Name}: {ex.Message}.");
        }
        if (posture is not null)
        {
            var notes = new List<string>();
            var radios = IosOsFiles.Plist(backup, "SystemPreferencesDomain", "SystemConfiguration/com.apple.radios.plist", "airplane mode (radios.plist)", notes);
            posture["airplane_mode"] = radios?.GetValueOrDefault("AirplaneMode") is bool on ? PhoneFacts.Bool(on) : "not recorded in the backup";
            Disclose(context, $"iPhone airplane mode: {posture["airplane_mode"]} (com.apple.radios.plist, the state when the backup was taken)" + (notes.Count > 0 ? "; " + string.Join("; ", notes) : "") + ".");
        }
        try
        {
            var (setup, line) = IosSetupHistory.Read(backup, Id);
            facts.AddRange(setup);
            Disclose(context, line);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Disclose(context, $"iPhone setup and reset history could not be read from the backup — {ex.GetType().Name}: {ex.Message}.");
        }
        try
        {
            var (bt, line) = IosBluetooth.Read(backup, Id, ct);
            facts.AddRange(bt);
            Disclose(context, line);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Disclose(context, $"iPhone Bluetooth devices could not be read from the backup — {ex.GetType().Name}: {ex.Message}.");
        }
        return facts;
    }

    private const string LocalStorageDomain = "AppDomainGroup-group.com.apple.FileProvider.LocalStorage";

    /// <summary>Files saved on the iPhone ("On My iPhone" in the Files app; in Lab Mode also app Documents folders), read from the backup and searched for text; empty when the Files category is not selected.</summary>
    private List<Fact> ReadDocuments(CollectionContext context, IosBackup backup, IReadOnlyDictionary<string, int> domainFiles, CancellationToken ct)
    {
        if (!PhoneDataCategories.Selected(context.PhoneCategories, PhoneDataCategories.Files))
            return new List<Fact>();
        var items = new List<PhoneDocuments.Candidate>();
        int onPhone = 0, trashed = 0, inApps = 0;
        PhoneDocuments.Candidate Make(string domain, IosBackup.Entry e, string phonePath, string location, bool app) =>
            new(Path.GetFileName(e.RelativePath), phonePath, location, domain + "/" + e.RelativePath, e.Size, e.ModifiedUtc, e.CreatedUtc, "iPhone backup (decrypted copy)", app,
                token => Task.FromResult(backup.Extract(domain, e.RelativePath, "phone documents", ct: token)));
        try
        {
            const string root = "File Provider Storage/";
            foreach (var e in backup.ListEntries(LocalStorageDomain, root))
            {
                var rest = e.RelativePath[root.Length..];
                var isTrash = rest.StartsWith(".Trash/", StringComparison.Ordinal);
                if (isTrash) { trashed++; rest = "Recently Deleted/" + rest[".Trash/".Length..]; } else onPhone++;
                items.Add(Make(LocalStorageDomain, e, "On My iPhone/" + rest, isTrash ? "On My iPhone (Recently Deleted)" : "On My iPhone", false));
            }
            if (context.LabMode)
                foreach (var domain in domainFiles.Keys.Where(d => d.StartsWith("AppDomain-", StringComparison.Ordinal)).OrderBy(d => d, StringComparer.Ordinal))
                {
                    var bundle = domain["AppDomain-".Length..];
                    foreach (var e in backup.ListEntries(domain, "Documents/"))
                    {
                        inApps++;
                        items.Add(Make(domain, e, bundle + "/" + e.RelativePath, "App documents: " + bundle, true));
                    }
                }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Disclose(context, $"iPhone: Phone Documents — the backup's file list could not be read ({ex.GetType().Name}: {ex.Message}).");
            return new List<Fact>();
        }
        var note = $"{onPhone:N0} file{(onPhone == 1 ? "" : "s")} listed in On My iPhone ({trashed:N0} in Recently Deleted) and {inApps:N0} in app document folders" + (context.LabMode ? "" : " (app document folders are read only in Lab Mode)");
        // ponytail: ParseBackup is synchronous, so the async step is waited on here, as for screenshots.
        var outcome = Task.Run(() => PhoneDocuments.RunAsync(Id, "iPhone", context, items, note, ct), ct).GetAwaiter().GetResult();
        Disclose(context, outcome.Line);
        Disclose(context, "iPhone: iCloud Drive files that are stored only in iCloud are not in a backup and were not read.");
        Disclose(context, "iPhone: The keyboard's learned words are not included in an iPhone backup; they are read only from a full file system extraction, which this scan does not make.");
        return outcome.Rows;
    }

    /// <summary>The iPhone's screenshots (Photos rows typed Screenshot) decrypted from the backup into scratch and read with OCR; empty when the step is off.</summary>
    private List<Fact> ReadScreenshots(CollectionContext context, IosBackup backup, List<Fact> facts, CancellationToken ct)
    {
        var rows = new List<Fact>();
        if (!PhoneDataCategories.Selected(context.PhoneCategories, PhoneDataCategories.Photos))
            return rows;
        if (ScreenshotOcr.WhyOff(context) is { } why)
        {
            Disclose(context, $"iPhone: Screenshot Text — screenshots were not read for text: {why}.");
            return rows;
        }
        var shots = new List<ScreenshotOcr.Shot>();
        int notInBackup = 0, uncopied = 0;
        foreach (var f in facts.Where(f => f.SubArtifact == PhoneFacts.Photos && f.Fields.GetValueOrDefault("type") is { } t && t.StartsWith("Screenshot", StringComparison.Ordinal)
                     && f.Fields.GetValueOrDefault("kind") is null or "Photo"))
        {
            if (f.Fields.GetValueOrDefault("folder") is not { Length: > 0 } folder || f.Fields.GetValueOrDefault("file_name") is not { Length: > 0 } name)
            {
                notInBackup++;
                continue;
            }
            var relative = "Media/" + folder.Trim('/') + "/" + name;
            try
            {
                if (backup.Extract("CameraRollDomain", relative, "screenshot text (OCR)", ct: ct) is not { } plain)
                    notInBackup++;
                else
                    shots.Add(new ScreenshotOcr.Shot(plain, name, "CameraRollDomain/" + relative, f.Fields.GetValueOrDefault("taken_utc"), "iPhone backup (decrypted copy)"));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                uncopied++;
            }
        }
        // ponytail: ParseBackup is synchronous, so the async OCR is waited on here; the caller already blocks on the database parsers beside it.
        var (ocrRows, line) = Task.Run(() => ScreenshotOcr.RunAsync(Id, "iPhone", context, shots, notInBackup,
            "the picture is not in the backup (Photos keeps it in iCloud only, or the file was removed)", uncopied, ct), ct).GetAwaiter().GetResult();
        Disclose(context, line);
        return ocrRows;
    }

    /// <summary>With the Sysdiagnose module in the run, the backup starts only after the one crash-report copy (sysdiagnose archives included) is on disk; a failed copy is reported later by CrashReportsAsync.</summary>
    internal static async Task SysdiagnoseFirstAsync(CollectionContext context, Task<(int ExitCode, string StdOut, string StdErr)>? crashPull, CrashCopy crash, CancellationToken ct)
    {
        if (crashPull is null || !context.ModuleIdsInRun.Contains(IosSysdiagnoseModule.ModuleId))
            return;
        crash.Solo = true;
        if (crash.Line.Length > 0 && !crashPull.IsCompleted)
            context.Progress.SetActivity(crash.Line);
        context.Footprint.Record(FootprintKind.Other, ModuleId, "iPhone: the Sysdiagnose module is in this run, so the backup waits until the sysdiagnose and crash reports are copied off the phone (copied with -k, nothing is moved or deleted on the phone).");
        try { await crashPull.WaitAsync(ct); }
        catch (Exception ex) when (ex is not OperationCanceledException) { /* reported by CrashReportsAsync */ }
    }

    /// <summary>Where the crash-report copy has got to, so the backup's status line can carry it while both run.</summary>
    internal sealed class CrashCopy
    {
        public volatile string Line = "";
        public volatile bool Running;
        /// <summary>Set once the backup is over: from then on the copy reports on its own line.</summary>
        public volatile bool Solo;
    }

    /// <summary>Starts (or joins) the run's one crash-report copy — the Sysdiagnose module shares it (PhoneRun).</summary>
    private Task<(int ExitCode, string StdOut, string StdErr)> StartCrashReports(CollectionContext context, IdeviceClient idevice, string phoneFolder, CrashCopy crash, CancellationToken ct)
    {
        if (idevice.Tool("idevicecrashreport") is null)
            return Task.FromResult((-1, "", MobileTools.Missing("idevicecrashreport", MobileTools.LibimobiledeviceFolder)));
        var task = PhoneRun.CrashPull(context, () => PullAllCrashReportsAsync(context, idevice, Path.Combine(phoneFolder, "crash-reports"), line =>
        {
            crash.Line = line;
            if (crash.Solo)
                context.Progress.SetActivity(line);
        }, ct), out var started);
        if (started)
        {
            crash.Running = true;
            _ = task.ContinueWith(_ => crash.Running = false, TaskScheduler.Default);
        }
        else
            Disclose(context, "iPhone: the crash-report copy was already started by the Sysdiagnose module in this run; this module reuses it (one transfer from the phone).");
        return task;
    }

    /// <summary>Copies every crash and diagnostic report (sysdiagnose archives included) with -k, reporting size, file count and the file being copied.</summary>
    internal static async Task<(int ExitCode, string StdOut, string StdErr)> PullAllCrashReportsAsync(CollectionContext context, IdeviceClient idevice, string folder, Action<string> publish, CancellationToken ct)
    {
        Directory.CreateDirectory(folder);
        publish("iPhone: copying crash reports");
        // idevicecrashreport names each file as it copies it ("Copy: Analytics/JetsamEvent-….ips"); the phone gives no total, so no percentage exists.
        var current = "";
        using (MobileTools.ReportGrowth(folder, "iPhone crash reports", publish, tail: () => current))
            // -k KEEPS the reports on the phone (the default MOVES them off it, deleting evidence); -e extracts.
            return await idevice.RunAsync("idevicecrashreport", "Crash Logs", CrashReportArgs(folder), ct, TimeSpan.FromMinutes(10),
                stdoutLineSink: line => { if (line.StartsWith("Copy: ", StringComparison.Ordinal)) current = " · " + Path.GetFileName(line[6..].Trim()); });
    }

    private async Task<List<Fact>> CrashReportsAsync(CollectionContext context, Task<(int ExitCode, string StdOut, string StdErr)> pull, string phoneFolder, PhoneEvidenceManifest evidence)
    {
        var (exit, _, err) = await pull;
        var folder = Path.Combine(phoneFolder, "crash-reports");
        if (exit == -1 && !Directory.Exists(folder))
        {
            Disclose(context, "iPhone: " + err);
            return new List<Fact>();
        }
        if (exit != 0)
            Disclose(context, $"iPhone: idevicecrashreport exited {exit}: {MobileTools.Trim(err)}");
        return IosParsers.CrashLogs(Id, folder, evidence, n => Disclose(context, "iPhone: " + PhoneFiles.LinkNote(n)));
    }

    /// <summary>Writes a secret file that only this user can read (0600 on macOS/Linux; on Windows the case folder's ACL applies).</summary>
    internal static async Task WritePrivateAsync(string path, string text, CancellationToken ct)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        await using var file = new FileStream(path, options);
        await file.WriteAsync(System.Text.Encoding.UTF8.GetBytes(text), ct);
    }

    /// <summary>The folder idevicebackup2 actually wrote: the one named after the UDID (any case) that holds
    /// Manifest.plist, else the only sub-folder that does. Null when none or several candidates exist.</summary>
    internal static string? FindBackupDir(string backupRoot, string udid)
    {
        if (!Directory.Exists(backupRoot))
            return null;
        var withManifest = Directory.EnumerateDirectories(backupRoot)
            .Where(d => File.Exists(Path.Combine(d, "Manifest.plist")))
            .ToList();
        return withManifest.FirstOrDefault(d => Path.GetFileName(d) == udid)
               ?? withManifest.FirstOrDefault(d => string.Equals(Path.GetFileName(d), udid, StringComparison.OrdinalIgnoreCase))
               ?? (withManifest.Count == 1 ? withManifest[0] : null);
    }

    /// <summary>The WillEncrypt answer: true/false, or null when the query failed or printed something else. An empty answer on
    /// success means the key is unset, which idevicebackup2 itself reads as "not encrypted".</summary>
    internal static bool? ParseWillEncrypt(int exitCode, string stdout) => exitCode != 0 ? null : stdout.Trim().ToLowerInvariant() switch
    {
        "true" => true,
        "false" or "" => false,
        _ => null,
    };

    /// <summary>idevicebackup2's MBErrorDomain 105: the PHONE checks the computer's free space before sending a byte and refuses.</summary>
    internal static bool IsDiskFull(string said) => System.Text.RegularExpressions.Regex.IsMatch(said, @"MBErrorDomain/105\b|Error ?Code 105\b");

    /// <summary>"The drive has X free; the phone holds Y of data" — both best effort, so a failed query only drops its half.</summary>
    private static async Task<string> DiskFullTextAsync(IdeviceClient idevice, string backupRoot, CancellationToken ct)
    {
        string? free = null, used = null;
        try { free = Gb(new DriveInfo(Path.GetFullPath(backupRoot)).AvailableFreeSpace); } catch (Exception) { /* unknown mount: left out */ }
        try
        {
            var (exit, output, _) = await idevice.RunAsync("ideviceinfo", "Backup", new[] { "-q", "com.apple.disk_usage" }, ct);
            var usage = IdeviceText.ParseInfo(output);
            if (exit == 0 && long.TryParse(usage.GetValueOrDefault("TotalDataCapacity"), out var cap) && long.TryParse(usage.GetValueOrDefault("TotalDataAvailable"), out var avail))
                used = Gb(cap - avail);
        }
        catch (Exception) when (!ct.IsCancellationRequested) { /* phone gone: left out */ }
        return $"the drive holding the case folder has {(free is null ? "an unknown amount of" : free)} free" + (used is null ? "" : $"; the phone holds about {used} of data, and a full backup needs room for most of it") +
               ". Free up space or choose an output folder on a bigger drive, then scan again. Messages, calls, WhatsApp, Safari, photos and notes all come from this backup.";
    }

    private static string Gb(long bytes) => (bytes / 1e9).ToString("0.0", System.Globalization.CultureInfo.InvariantCulture) + " GB";

    /// <summary>Pinned by a test: <c>-k</c> must always be present.</summary>
    internal static string[] CrashReportArgs(string folder) => new[] { "-k", "-e", folder };

    private static string NewPassword()
    {
        const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        return "FS-" + new string(RandomNumberGenerator.GetItems<char>(alphabet, 24));
    }

    /// <summary>Runs one tool step; a timeout or other non-cancel failure is disclosed and returns null.</summary>
    private async Task<(int ExitCode, string StdOut, string StdErr)?> TryRunAsync(CollectionContext context, string step,
        Func<Task<(int ExitCode, string StdOut, string StdErr)>> run, CancellationToken ct)
    {
        try { return await run(); }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            Disclose(context, $"iPhone: {step} failed — {ex.GetType().Name}: {ex.Message}.");
            return null;
        }
    }

    private void Disclose(CollectionContext context, string detail) => context.Footprint.Record(FootprintKind.Other, Id, detail);
}
