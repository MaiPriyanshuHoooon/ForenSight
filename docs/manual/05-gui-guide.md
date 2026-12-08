# 5 — GUI guide

The desktop application is built with **Avalonia UI** (XAML + MVVM) and is a thin shell over the
same CLI-callable registry. Every GUI action maps to a CLI invocation, and no logic exists only in the interface.

Theme: **v2 "Dark Glass"**, the single locked design system in `UI.md`, shared with the HTML report.

---

## 5.0 Launching it elevated

ForenSight is an elevated-only tool. Nothing on macOS stops it starting without root, because the licence
check reads the storage-controller serial as an ordinary user. An unprivileged scan finishes
without error and returns names-only rows for every root-gated artifact. For example, a saved Wi-Fi
table can list 63 SSIDs with no connection history against any of them. The Scan Activity Log records the gap,
and the Modules screen shows an
amber banner ("Not running as administrator. Some artifacts will be incomplete.") before the scan starts. The banner disappears when the run is elevated.

```bash
tools/run-gui-elevated.sh                 # build as the current user, launch as root
tools/run-gui-elevated.sh -c Release
tools/run-gui-elevated.sh --no-build
```

Do not run `sudo dotnet run`. It runs the whole SDK as root and leaves root-owned `obj/`
and `bin/` trees in the checkout, which break every ordinary build afterwards. The script builds as
the invoking user and elevates only the launch. It preserves `HOME`, because the `env_reset` setting in `sudo` can
point `HOME` at `/var/root`, and the GUI's default output folder is `<Desktop>/ForenSight-Reports`, so
reports would land where Finder does not show them. On Windows, launch `ForenSight.Gui.exe` with
"Run as administrator".

**Full Disk Access is a separate grant, and root does not bypass it on macOS.** Safari history,
Messages, Mail, `TCC.db` and quarantine data stay unreadable without it. Grant it to the terminal
(System Settings → Privacy & Security → Full Disk Access), quit and reopen the terminal, then launch
from there. The child process inherits the grant through responsible-process attribution.

---

## 5.1 The screens

The left panel lists five numbered steps under **New Scan** (Case, Evidence Source, Modules, Scan, Report)
and three entries under **Application** (Licence, Updates, Settings). The panel also shows the case number,
the host name and the Licence status.

### 1. Case

The page is headed **New Case**: enter the case number and the report folder.

The case number is validated as it is typed, against `ForenSight.Core.CaseNumber`, the same
implementation the CLI uses. One implementation serves both surfaces, so the GUI and the CLI cannot
accept different case numbers. A test pins that the GUI
reports exactly what the shared rule says.

**Report Time Zone** sets the zone the report opens in. It defaults to this computer's own zone, which in
live triage is the examined machine. Type to search any IANA zone, for example "Kolkata" or "London".
Each zone shows its UTC offset, and its summer offset where it has one. The offsets come from tz data built into ForenSight, so listing them reads nothing on the machine. An id such as `Europe/London` can also be typed without picking it from the list. Text that names no known zone shows an error and blocks the next step; the GUI does not substitute another zone. Three entries are pinned at the top: the system zone, UTC, and
India (Asia/Kolkata). The setting changes the display only: the report can switch to UTC at any time, and the
collected timestamps stay UTC on disk. It matches the CLI's `--timezone`.

**Report Folder** is the only location the scan writes to.

**Save Case Database** is ticked by default. It saves `case.sqlite` in the report folder with the same artifacts as `facts.json`. Untick it to skip the file (CLI `--no-db`).

**Hash Collected Files (MD5 + SHA-256)** is unticked by default. When ticked, the scan reads every file named by the final results, and each artifact store a module parsed, once after collection and records its MD5 and SHA-256 (CLI `--hash-collected`). It works in Live Triage and Lab Mode.

### 2. Evidence Source

Choose **Live Triage** (reads high-value locations on scene) or **Lab** (deeper analysis later at the lab),
then the target.

- **This Computer**: the operating system is detected automatically. Under **Volumes to Include**, select the disks to scan (**Select All** selects every disk).
- **Connected Phone**: lists phones connected over USB (**Refresh** re-reads the list). **Phone Setup · Checked Live** shows the Android or iPhone preparation checks, and **Changes This Scan Makes to the Phone** lists every change the scan makes. An iPhone with an encrypted backup needs the **Existing Backup Password**, held in memory for the scan only and not written to the report or logs. Without it, the scan returns device information, apps and crash reports only.

The GUI never hardcodes an OS check. It renders what the registry exposes for the detected host
OS, the licence tier and the live-versus-offline target. A module unsupported on this host is not
offered. The filtering happens once, in the registry.

### 3. Modules

Every module the registry exposed, each with a switch and its opt-in options. **Select All** toggles the
whole list. Lab modules are grouped under **Lab**.

Modules are grouped by mode using each module's own `LabOnly` property and not by
pattern-matching on module ids, so a new Lab module cannot be grouped wrongly.

The page also holds:

- **Malware Detection**: a switch with a description ("Hashes files, excludes known operating system files, then checks the rest against known-bad hash lists and YARA rules. Also flags files whose content type does not match the file name."), plus its scope options.
- **Reference Data and Performance**: callouts for missing reference data and for the performance setting, each with an **Open Details** control.
- **Scan Limits**: **Only activity from the last N days** (the CLI `--since`) and **Cap each table at N rows** (the CLI `--report-fact-cap`). The page states that older activity is excluded from the report.

Opt-in capabilities that carry a real cost (RAM capture, BitLocker recovery key, active network
sweep, external IP) show that cost beside the switch.

### 4. Scan

Real-time progress while the scan runs.

| Element | Behaviour |
|---|---|
| Phase | The current stage: Collection, Analysis, Report Generation, Complete |
| Artifacts per Module | Artifacts collected so far, per module (a module shows **Waiting** until it starts) |
| Findings So Far | Findings so far, updating as each artifact is scored |
| Progress Log | Scan Activity Log entries as they are recorded |
| Current Activity | The module running now, with **Show Details** and **Hide Details** |
| Skip | Skips the running module. The screen shows "Skipping. Waiting for the module to stop." until it stops |
| Stop Scan | Stops the whole scan |

The progress bar is indeterminate: a horizontal marquee. It uses no artificial
delays, no hardcoded percentages and no implied total when the item count is not known up front.

**Performance note from the design system:** any surface that updates live during a scan (the progress log,
the running counters, the progress panel) uses a solid fill with no
`backdrop-filter`. Blur is for static chrome only (sidebar, header, modals, non-live dashboard
cards), because blur on every frame of a streaming log makes the interface stutter.

### 5. Report

The page is headed **Report Ready**, with the Triage Assessment, the recommended actions and the report location.

| Element | Content |
|---|---|
| Artifacts Collected, Findings, Scan Time | The scan's totals |
| Triage Assessment | The assessment value, its score "of 100" and its **Basis** |
| Recommended Actions | The next steps on scene |
| Saved To | The report folder, the only location the scan wrote to |
| Open Report, Open Output Folder, Start New Scan | Open the report, open the case folder, or return to step 1 |

**Open Output Folder** opens the case folder, derived from the report path the run actually wrote and
not from the directory the operator picked. The scan nests its exhibit under `<output>/<case-number>/`,
so a button pointing at the parent folder would open one level above the case.

### Licence

Licence status, the drive the licence is bound to, this host's live fingerprint, tier, expiry and entitled modules.
These are the same details as `triage license status`, from the same code. **Generate Request…**
writes a request for the medium running ForenSight, **Import Licence…** installs a licence file, and
**View Licence** on the left panel opens this screen.

### Updates

Installs an offline update bundle (**Install Update Bundle…**: the `.zip`, `.manifest` and `.manifest.sig` files) and
switches between installed versions (**Roll Back**). The page does not use the network.

### Settings

Shows this computer's logical cores and memory, the **Performance** preset (Auto unless a preset is saved), the
**Colour Theme** (applies to the application only; the report has its own theme switch) and the **Reference Data** folder in use.
Presets and the colour theme are stored on the tool medium, not on the examined computer.

---

## 5.2 Live artifacts grid

The GUI hands `ScanRunner` its own artifact store so that the store outlives the call and can be polled
during the scan. The GUI then owns disposal. Every CLI path constructs the store inside `ScanRunner`,
uses it, and wipes it at the end of the method. The store is ephemeral in both cases; only its
lifetime differs.

---

## 5.3 Design system

`UI.md` is a locked token source. Colours, blur values and hover timings are fixed in it.

- **Severity has four fixed tiers** with fixed colours, used identically everywhere: badges, chart
  segments and table flags. No component recolours them.
- **`backdrop-filter` is for static chrome only** (see above).
- **One typeface** is used for text and values: SF Pro (system font) on macOS, and Inter (bundled) on Windows and Linux.
  No web fonts load from a network. The bundled font's rendering is verified.
- **The HTML report carries a `@media print` fallback** that flattens glass, blur and glow for clean
  evidence-document export.

---

## 5.4 What the GUI cannot do

The GUI has no capability that the CLI lacks. If a capability
exists in one and not the other, that is a defect.

The reverse holds in practice. The wallet password list (`--wallet-password-file`) has no GUI control, so
a scan started from the GUI reads wallets stored without a password (an Electrum wallet, for example) and does not try any password on a
locked one. A locked wallet still gets a crack hash in `wallet-hashes/` in the case folder, and the
Keys & Secrets screen of the report shows it as an Encrypted Wallet. To try known passwords on scene, run
the scan from the command line (section 4). The DEV/LAB licence commands (`keygen-dev`, `issue-dev`,
`resign-acquirers`) are also CLI-only, because they are provisioning operations and not examination
operations.
