# 5 — GUI guide

The desktop application is built with **Avalonia UI** (XAML + MVVM) and is a **thin shell over the
same CLI-callable registry**. Anything the GUI can do, the CLI can do. There are no divergent code
paths, and no logic exists only in the UI.

Theme: **v2 "Dark Glass"** — the single locked design system in `UI.md`, shared with the HTML report.

---

## 5.0 Launching it — elevated

ForenSight is an elevated-only tool, and nothing on macOS stops it starting without root: the licence
gate reads the storage-controller serial fine as an ordinary user. An unprivileged scan then finishes
cleanly, reports no error, and returns names-only rows for every root-gated artefact — a saved Wi-Fi
table listing 63 SSIDs with no connection history against any of them reads as a machine that never
connected to anything. The gap is recorded in `footprint.json`, and the Modules screen carries an
amber banner saying so before the scan starts; it disappears when the run is elevated.

```bash
tools/run-gui-elevated.sh                 # build as you, launch as root
tools/run-gui-elevated.sh -c Release
tools/run-gui-elevated.sh --no-build
```

Do **not** run `sudo dotnet run`. That executes the whole SDK as root and leaves root-owned `obj/`
and `bin/` trees in the checkout, which breaks every ordinary build afterwards. The script builds as
the invoking user and elevates only the launch, and it preserves `HOME` — `sudo`'s `env_reset` can
point it at `/var/root`, and the GUI's default output folder is `<Desktop>/ForenSight-Reports`, so
reports would land somewhere Finder never shows you. On Windows, launch `ForenSight.Gui.exe` with
"Run as administrator".

**Full Disk Access is a separate grant, and root does not bypass it on macOS.** Safari history,
Messages, Mail, `TCC.db` and quarantine stay unreadable without it. Grant it to your terminal
(System Settings → Privacy & Security → Full Disk Access), quit and reopen the terminal, then launch
from there — the child process inherits the grant through responsible-process attribution.

---

## 5.1 The six screens

### 1 — Template selector

Choose a scan template, enter the **case number**, and pick the output directory.

The case number is validated as you type, against `ForenSight.Core.CaseNumber` — **the same
implementation the CLI uses**. A rule enforced on two surfaces from two copies is a rule that drifts,
and "the GUI accepted this but the CLI rejected it" is exactly the inconsistency an investigator
would later have to explain in court. There is one implementation, and a test pins that the GUI
reports exactly what the shared rule says.

**Time zone** sets the zone the report opens in. It defaults to this machine's own zone, which in
live triage is the examined machine. Type to search any IANA zone, for example "Kolkata" or "London".
Each zone shows its UTC offset, and its summer offset where it has one. The offsets come from tz data built into ForenSight, so listing them reads nothing on the machine. You can also type an id such as `Europe/London` without picking it from the list. Text that names no known zone shows an error and blocks the next step; it never falls back silently. Three entries are pinned at the top: the system zone, UTC, and
India (Asia/Kolkata). This is display only: the report can switch to UTC at any time, and the
collected timestamps stay UTC on disk. It is the GUI mirror of the CLI's `--timezone`.

**Save case database (.sqlite) with the report** is ticked by default. It writes `case.sqlite` beside
the report, holding the same facts as `facts.json`. Untick it to skip the file (CLI `--no-db`).

### 2 — OS and scope selection

Confirm the detected host OS and pick the target volume or path.

The GUI **never hardcodes an OS check**. It renders what the registry exposes for the detected host
OS, the licence tier and the live-vs-offline target. A module unsupported here simply is not
offered — the filtering happens once, in the registry.

### 3 — Module toggles

Every module the registry exposed, with its opt-in flags.

Modules are grouped by mode using each module's own `LabOnly` property rather than by
pattern-matching on module ids — so adding a Lab module cannot silently leave it mis-grouped.

Opt-in capabilities that carry a real cost (RAM capture, BitLocker recovery key, active network
sweep, external IP) are presented with that cost stated, not buried in a tooltip.

### 4 — Live scan view

Real-time progress while the scan runs.

| Element | Behaviour |
|---|---|
| Phase | The current stage — Collection, Analysis, Report Generation, Complete |
| Artefacts | Facts collected so far |
| Hits | Findings so far, updating as each fact is matched |
| Log stream | Footprint entries as they are recorded |
| Facts grid | Collected facts, pollable mid-scan |

**The progress bar is genuinely indeterminate** — a horizontal marquee. There are no artificial
delays, no hardcoded percentages, and no implied total when the item count is not known up front.
A progress bar that claims to know how long a forensic scan will take is lying, and a report built
on a tool that lies about small things is easier to attack on the large ones.

**Performance note from the design system:** any surface that live-updates during a scan — the log
stream, the running counters, the progress panel — uses a solid-ish fill with **no**
`backdrop-filter`. Blur is for static chrome only (sidebar, header, modals, non-live dashboard
cards). Compositing a blur on every frame of a streaming log is what makes a UI stutter.

### 5 — Licensing tab

Licence status, bound fingerprint, this host's live fingerprint, tier, expiry and entitled modules —
the same information as `triage license status`, from the same code.

### 6 — Result handoff

Where the report landed, with buttons to open the report and its folder.

**"Open folder" points at the case folder**, derived from the report path the run actually wrote —
not from the directory the operator picked. The scan nests its exhibit under `<output>/<case-number>/`,
so a button pointing at the parent would land the investigator one level above their own case.

---

## 5.2 Live facts grid

The GUI hands `ScanRunner` its own fact store so the store outlives the call and can be polled
mid-scan. That caller then owns disposal. Every CLI path constructs the store inside `ScanRunner`,
uses it, and wipes it at the end of the method — the store is **ephemeral in both cases**; only its
lifetime differs.

---

## 5.3 Design system

`UI.md` is a **locked token source**. Colours, blur values and hover timings are not invented ad hoc.

- **Severity has four fixed tiers** with fixed colours, used identically everywhere — badges, chart
  segments, table flags. Never recoloured per component.
- **`backdrop-filter` is for static chrome only** (see above).
- **Fonts are self-hosted** `.woff2` / embedded resources — Inter and JetBrains Mono. No Google
  Fonts, no CDN. *Declaring a font without confirming it actually renders was a real bug in a prior
  build*, so rendering is verified, not assumed.
- **The HTML report carries a `@media print` fallback** that flattens glass, blur and glow for clean
  evidence-document export.

---

## 5.4 What the GUI cannot do

Nothing, by design. Every GUI action maps to a CLI invocation of the same registry. If a capability
exists in one and not the other, that is a bug.

The reverse is not true in practice: DEV/LAB licence commands (`keygen-dev`, `issue-dev`,
`resign-acquirers`) are CLI-only, because they are provisioning operations rather than examination
ones.
