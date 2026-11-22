using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Linux;

/// <summary>
/// Linux Live Artifacts — Gateway #15 phase-3a (docs/gateways/filesystem-system-artifacts.md §1.3,
/// APPROVED Option B, 2026-07-30). One registry-visible parent module fanning out to six Live-tier
/// sub-collectors, mirroring <c>WindowsArtifactsModule</c>/<c>MacArtifactsModule</c>'s exact
/// parent/<c>RunTier</c> fault-isolation shape:
///
///  - <see cref="LinuxAuthCollector"/> — wtmp/btmp/utmp (binary), lastlog (binary), auth.log/secure (text).
///  - <see cref="LinuxShellHistoryCollector"/> — .bash_history/.zsh_history/.python_history.
///  - <see cref="LinuxPersistenceCollector"/> — systemd units, cron/crontab, rc.local, XDG autostart.
///  - <see cref="LinuxSshCollector"/> — authorized_keys/known_hosts/id_* presence+type.
///  - <see cref="LinuxPackageHistoryCollector"/> — dpkg/apt/dnf/yum text logs + RPM sqlite db.
///  - <see cref="LinuxRecentMountCollector"/> — recently-used.xbel, fstab, passwd/group.
///
/// All Live tier (no journald/audit full-log parsing — that is phase-3b, Lab tier, separately
/// gated). Linux-only; runtime-gated (§4), never throws, returns empty on any other host.
///
/// COLLECTOR-type: emits FACTS only — no scoring/severity (§6.1; the analyzer layer owns that).
/// </summary>
public sealed class LinuxArtifactsModule : ICollectorModule
{
    public string Id => "linux.artifacts";
    public string DisplayName => "Linux Artifacts";

    public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Linux };

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): empty set cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();


        // §4.2 honest footprint disclosure: every sub-collector below (Auth/Logons, Shell History,
        // Persistence, SSH, Package History, Recent/Mount) reads its wtmp/btmp/utmp/lastlog binary
        // records, text logs, INI-format unit/desktop files, SSH key files, and the RPM rpmdb.sqlite
        // database via a standard file API (FileStream, or BrowserSqliteAcquisition's immutable/
        // scratch-copy SQLite open) — no Linux raw-volume-bypass route exists in this codebase yet
        // (only Windows has WindowsRawVolumeReader so far), the same disclosed-fallback-only posture
        // macOS's Live tier and this suite's own Lab tiers already take. This MAY touch atime on
        // each file read. Disclosed once here for the whole module, rather than per file/collector,
        // since every sub-collector shares this identical fallback posture with no exceptions —
        // mirroring MacArtifactsModule's identical module-level disclosure exactly (the round-1
        // test-engineer gate found THIS tier missing that disclosure and fixed macOS; this pass
        // fixes the same gap here).
        context.Footprint.Record(FootprintKind.Other, Id,
            "Linux Artifacts: files are read with O_NOATIME, so their access times are not updated; a file the process does not own and cannot override (no CAP_FOWNER) falls back to a normal open and is counted in a separate entry. The RPM database copy and any SQLite open follow their own entries. " +
"Files read: wtmp, btmp, utmp, lastlog, auth.log or secure, shell-history files, systemd unit, cron, rc.local and XDG autostart files, SSH authorized_keys, known_hosts and identity files, dpkg, apt, dnf and yum text logs, recently-used.xbel, fstab, passwd, group and the RPM rpmdb.sqlite database.");

        // The ponytail marker that used to sit here predicted this exact ceiling and it was reached:
        // every per-user root now loops the shared BrowserHomes enumerator instead of the current
        // user's home. Measured on the real host — two seeded XDG-autostart backdoors, one per user
        // home, of which the old single-home scope reported only one.
        context.Footprint.Record(FootprintKind.Other, Id,
            "Linux Artifacts: every user home in the system user list was covered. This applies to Shell History, SSH, the per-user parts of Persistence (systemd user units, XDG autostart, shell profiles) and recently-used.xbel in Recent/Mount. " +
"The 'Home directory discovery' entries above list the homes found. An account whose home directory was deleted leaves no per-user artifacts.");

        var atimeFallbacksBefore = ReadOnlyOpen.NoAtimeFallbackCount;
        var facts = new List<Fact>();

        // Isolate each sub-collector: a malformed/hostile on-disk artifact (a corrupt wtmp record, a
        // hostile RPM header blob) must not discard the facts sibling sub-collectors already
        // produced — the same per-tier isolation Windows/macOS Artifacts already established.
        // O1: shared helper, see ArtifactTierRunner's doc comment — previously an identical local
        // closure copy-pasted across all six Gateway #15 Artifacts parent modules.
        Task RunTier(string tier, Func<Task<IReadOnlyList<Fact>>> collect) =>
            ArtifactTierRunner.RunAsync(context, facts, Id, "Linux Live Artifacts", tier, collect);

        // Scratch dir for the RPM rpmdb.sqlite safe-open copy — same ephemeral-scratch pattern
        // MacArtifactsModule established: never the target volume, deleted before this method
        // returns regardless of outcome (§3). O1: shared lifecycle helper rather than a hand-copied
        // create/try/finally-delete block, previously duplicated verbatim with MacArtifactsModule's
        // identical scratch-dir block.
        await ArtifactTierRunner.RunWithScratchDirAsync(context, Id, "forensight-linuxartifacts-scratch", async scratchDir =>
        {
            await RunTier("Auth/Logons", () => LinuxAuthCollector.CollectAsync(Id, scratchDir, context, cancellationToken));
            await RunTier("Shell History", () => Task.FromResult(LinuxShellHistoryCollector.Collect(Id, context)));
            await RunTier("Persistence", () => Task.FromResult(LinuxPersistenceCollector.Collect(Id, context)));
            await RunTier("SSH", () => Task.FromResult(LinuxSshCollector.Collect(Id, context)));
            await RunTier("Package History", () => LinuxPackageHistoryCollector.CollectAsync(Id, scratchDir, context, cancellationToken));
            await RunTier("Recent/Mount", () => Task.FromResult(LinuxRecentMountCollector.Collect(Id, context)));
        });
        ReadOnlyOpen.RecordFallbackDisclosure(context.Footprint, Id, atimeFallbacksBefore);
        return facts;
    }
}
