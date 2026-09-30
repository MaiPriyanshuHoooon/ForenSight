# Gateway #18 — Predefined Scan Templates (§13.1)

> **Status:** ✅ GATEWAY APPROVED — 2026-07-31, **Option B** (flat, embedded-default + USB-overridable
> JSON template catalog, resolved via a `TemplateResolver` to existing `-m`/`--lab`/flag CLI inputs).
> Locked decisions in §6.1 below. **Implementation deliberately HELD** — user has queued build order
> #16 → #17 → #18 and asked to hold all coding until told to start.
>
> Sits **on top of** the existing Module Registry (`src/ForenSight.Core/ModuleRegistry.cs`) and CLI
> `scan` command (`src/ForenSight.Cli/Program.cs`) — this gateway proposes an **input-expansion layer**,
> not a new execution path, new collector, or new analyzer. Pairs with two sibling not-yet-gatewayed
> items: **#16 Critical Hits UI + Thumbnails** and **#17 GUI Live-Scan Facts Grid** (see §0 for the one
> GUI dependency note; neither sibling is designed here).

> **Amendment 2026-09-30:** a template may set `carveWholeDisk` (whole-surface carve). `full-forensic-sweep`
> sets only `carveUnallocated`, so it now carves FREE SPACE by default, not the whole surface.

---

## 0. What this is (and what it is NOT)

Planning.md §13.1 ("Case/Scan Templates"): named bundles saved as lightweight **JSON profile files**
(`triage_profile.json`) on the USB, read by the Avalonia GUI at startup to "dynamically show/hide tabs,
toggle targeted scan directories, and set keyword rules." Purpose stated explicitly: **"let a senior
investigator build a template that guides non-technical field users."** Investigators still individually
toggle which drives/volumes to include, plus a one-click "scan everything" — §13.1 keeps *drive/target
selection* and *module selection* as separate axes, and a template only pre-populates the latter.

| Already built | This gateway |
|---|---|
| **Module Registry** (`ModuleRegistry.ForHost(os, entitlement)`): OS detection + licence-tier filtering, fail-closed | A **named preset that requests a set of module ids** against that same registry — never a second gate |
| **CLI `-m`/`--module`** (comma list or `all`), `--lab`, and ~10 per-gateway opt-in flags (`--capture-ram`, `--content-extraction`, `--carve-unallocated`, `--encryption-file-triage`, `--bitlocker-recovery-key`, `--active-network-sweep`, `--external-ip`, `--screenshot`, `--export-index` + its sub-flags) | A **single named token** (`--template quick-triage`) that **expands to** that same `-m`/`--lab`/opt-in flag set — one new parse step ahead of the existing scan pipeline, not a parallel one |
| **Gateway #13 Smart Filter/Match** (post-scan result filtering, already built) | Out of scope — templates gate *what runs*, Filter/Match gates *what's shown afterward* |
| GUI Module-selection screen (UI.md §9.3): toggle switches per module, filtered by OS + tier | A template pre-sets the **initial toggle state** of that same screen — it does not replace it |

**Not:** a new collector or analyzer (no new facts, no new scoring). Not a licensing feature (a template
cannot grant entitlement — see §4). Not a bypass of `ModuleRegistry.ForHost` — a template is a *request*,
the registry is still the sole authority on what actually runs. Not GUI screen design (that's #16/#17's
job) or the keyword-list/Filter engine (Gateway #13, already built). Not a "save the current toggle state
as a new template" authoring feature — v1 is templates-as-input; authoring/export is a natural follow-on,
noted as future scope in §5, not designed here.

**One-line GUI note (no design, per instructions):** template selection is UI.md §9's **screen 1**
("Template selector / case setup"), feeding the initial toggle state of **screen 3** ("Module selection").
It has **no dependency on #17** (screen 4, the live-scan facts grid) — #17 consumes whatever module set
ran, regardless of whether that set came from manual toggles or a template.

## 1. What a template must express (the gap, enumerated)

| Axis | Existing mechanism it must expand to | Notes |
|---|---|---|
| **Module selection** | `-m`/`--module` comma-list, or `all` | A template is fundamentally a **named, curated module-id list** |
| **Live vs. Lab** | `--lab`/`-l` | §13.1's "Quick Triage" is Live-only; "Full Forensic Sweep" opts into Lab |
| **Per-gateway opt-in flags** | `--capture-ram`, `--content-extraction`, `--carve-unallocated`, `--encryption-file-triage`, `--bitlocker-recovery-key`, `--active-network-sweep`, `--external-ip`, `--screenshot`, `--export-index`(+ `--index-passphrase`/`--index-license-bound`/`--index-soft-cap-mb`) | **Growing list** — Gateway #7, #9, #12, #15 each added one independently. A template must carry these **generically** (a flag-name/value bag), not as named C# properties re-edited per new gateway |
| **Keyword rules** | Not yet wired to scan-time; today lives in Gateway #13's post-scan Smart Filter | §13.1 says templates "set keyword rules" — this gateway proposes carrying a keyword list *as template data* that hands off to the existing Gateway #13 engine at report-view time, not a new keyword-matching engine |
| **Target/scope narrowing** | `--target` (required, investigator-supplied per §13.1's own "toggle which drives/volumes" wording) | Templates do **not** choose the drive — that stays a separate, explicit per-run choice. A template MAY narrow *within* a target (e.g. skip Lab-heavy full-volume walks) but never substitutes for `--target` |
| **Degrade behavior** | None today for a *bundle* — see §4 point 2 | New: a template naming an unentitled/unsupported module must skip + disclose, not abort the whole run |

**Illustrative templates** (from the brief, not locked — final catalog is a §-open-question):
- **Quick Triage** — Live-tier only: OS metrics, browser artifacts, `windows/macos/linux.artifacts` (Live
  sub-tiers), deleted-file recovery's trash tier. No `--lab`, no opt-in flags.
- **Full Forensic Sweep** — everything: all Live + Lab modules, `--lab` set, and every opt-in flag
  (`--capture-ram --content-extraction --carve-unallocated --encryption-file-triage
  --bitlocker-recovery-key`).
- **USB/Device Focus** — USB history + deleted files + browser artifacts only.

## 2. How tier-one tools handle it

| Tool | Approach | Note |
|---|---|---|
| **KAPE** | `!Target`/`!Module` **compound** files — a `.tkape`/`.mkape` in the `Compound/` folder whose `Path` entries name *other* target/module files by filename (`!BasicCollection`, `!SANS_triage`, `KapeTriage.tkape`) | Reference/upstream files stay flat; compounds are a thin **name → list-of-other-names** indirection layer, not a nested execution engine |
| **UAC (`tclahr/uac`)** | Named **YAML profiles** (`ir_triage.yaml`, `full.yaml`, `offline.yaml`, `offline_ir_triage.yaml`) listing artifacts to collect; **individual artifacts may be added to or excluded from the profile's list via CLI flags** at invocation time | The most directly relevant precedent for composing a preset with per-run overrides — profile picks the baseline, CLI flags adjust it, exactly the shape §13.1 implies (template + investigator toggles) |
| **Velociraptor** | Named **artifact collections** (server-side, VQL-defined) bundling multiple individual artifacts per response/hunt | Same "named bundle of granular units" shape, at larger scale (hundreds of artifacts) than our ~15–20 modules |
| **FTK/EnCase/AXIOM** | Saved **case/processing profiles** — investigator picks a named profile once, tool re-applies the same processing options across evidence items | Closer to "workstation setting memory" than a portable field-template — still validates naming a bundle of options as a first-class object |
| **Magnet OUTRIDER** | See §3 — this is the closest analog and carries the most weight | |

**Pattern:** every precedent is a **name → flat list of already-existing units** (files, artifacts, or
flags), with the CLI/profile layer allowed to **add/remove individual items on top** of the named preset.
Nobody in this set builds a general nested-template graph engine for a module count in our range — KAPE's
compound files are the only nesting example, and KAPE has *hundreds* of granular targets where an
indirection layer earns its keep; UAC (the closer scale-match to us) stays flat.

## 3. Magnet OUTRIDER cross-reference (weighted heaviest)

OUTRIDER **does** ship "pre-configured scan templates that allow users to select templates they need when
in the field," and it **persists configuration across scans** ("saves your settings so that you don't
need to waste time reconfiguring with each scan") — so the closest analog is not "no templates at all," it
is **a small, vendor/senior-curated set of named presets, selected (not authored from scratch) in the
field, with sticky settings.** Its scan-profile axis is coarse — Live-system collection options (OS
artifacts, RAM, screenshot, external IP), a **standard scan** (logged-in user only) vs. an **advanced
admin-level scan** (all user accounts, given admin credentials) — not a fine-grained per-module toggle
matrix.

**What this tells us:** OUTRIDER's simplicity is evidence **for constraining the template's *surface*, not
against having templates at all.** OUTRIDER proves the pattern (named presets, field-selected, config
persisted) while keeping the axis count low (a handful of options, not dozens of independent module
toggles authored ad hoc). That maps directly onto §13.1's own framing — *"let a senior investigator build
a template that guides non-technical field users"* — which is OUTRIDER's exact division of labor: someone
upstream (Magnet's product team / the senior investigator) curates a short list of named bundles; the
field user picks one and goes. It argues against a deep, freely-nestable templating DSL (KAPE-compound-
style) and for a **flat catalog of a handful of named JSON presets** that a senior investigator edits, not
a general graph-composition engine.

## 4. Cross-cutting architecture constraints (apply to every option)

1. **Never a second access-control path.** A template resolves to a *requested* module-id list; that list
   is still run through `ModuleRegistry.ForHost(os, entitlement)` exactly as `-m`/`all` are today
   (`Program.cs` lines ~196–219). A template can never grant access to a module the verified licence
   entitlement or the detected host OS doesn't already allow (Gateway #8 Q6/M2 fail-closed posture is
   untouched — licensing decides entitlement, the registry decides rendering, a template decides neither).
2. **New degrade requirement — templates must never abort the whole run.** Today, an *unknown* id typed
   directly to `-m` fails the entire scan (`Console.Error.WriteLine($"Unknown module '{id}'...")`, `return
   1` — `Program.cs` ~208–212). That's the right behavior for a hand-typed argument (almost certainly a
   typo). A **template is different**: it is authored ahead of time and shipped/reused across many hosts —
   a "Full Forensic Sweep" template built on a Windows+FULL-tier dev box will legitimately name modules
   that don't exist for a BASIC-tier licence or a macOS host at scan time. Per this project's universal
   degrade posture (never throw, always disclose — same spirit as the existing `SupportedOs` mismatch note
   at `Program.cs` ~234–236), a template-resolved module that isn't in `ForHost(os, entitlement)`'s
   returned set must be **skipped and recorded in the footprint/report disclosure**, and the run proceeds
   with whatever subset *is* entitled and supported. A template that resolves to **zero** runnable modules
   still hits the existing "No modules to run" hard stop (Program.cs ~224–228) — that guard is correct and
   needs no change.
3. **Opt-in flags carried generically, not per-flag-coded.** The opt-in flag list has grown once per
   gateway (#7 `--capture-ram`, #9 `--content-extraction`, #12 `--carve-unallocated`, #15's disclosure
   flags) with no sign of stopping. The template schema/engine must treat these as a **flag-name → value
   bag** resolved against the *existing* `System.CommandLine` option set already registered on
   `scanCommand`, so a future gateway's new opt-in flag needs **zero template-engine code changes** — only
   a catalog-data update.
4. **Offline-first, no external fetch.** Per §13.1's own text, templates are **JSON files carried on the
   USB** (`triage_profile.json`) — read locally, no network, consistent with UI.md §0/§10 and this
   project's `file-categories.json`/`thesaurus.json` precedent (embedded-resource JSON catalogs, already
   shipped, zero network).
5. **CLI-first, GUI as thin shell.** Template resolution must be invocable headlessly — e.g. `triage scan
   --template quick-triage --target E: --output ./report` — expanding to the exact same `-m`/`--lab`/opt-in
   arguments the `scan` command already parses. The GUI's screen-1 template picker (UI.md §9.1) calls the
   identical resolution path the CLI does; no divergent logic (per CLAUDE.md's architecture-shape rule).
6. **Ephemeral / read-only posture.** A template file is a **read** input; nothing in this gateway writes
   to the USB or the target. A "save current toggles as a new template" authoring flow, if ever added,
   would write only to the USB-side template file, never the target — flagged as out-of-v1-scope, not
   designed here.
7. **Target/drive selection stays orthogonal.** Per §13.1's own text, a template never chooses *which*
   drive/volume to scan — that remains the investigator's explicit per-run toggle (UI.md §9.2). A template
   may narrow scope *within* whatever target is chosen (which modules run against it) but must not carry a
   baked-in path, which would also violate the no-hardcoded-absolute-paths rule.

## 5. Architectural options

### Option A — Hardcoded C# template definitions
Define each named template (`QuickTriageTemplate`, `FullSweepTemplate`, `UsbFocusTemplate`, …) as C#
classes/records compiled into the CLI, each listing its module ids + flags in code.
- ➕ Simplest possible v1; strong compile-time checking of module ids against the registry's actual types.
- ➖ Contradicts §13.1's explicit spec ("saved as lightweight JSON profile files ... on the USB") and this
  project's own established pattern for exactly this kind of data (`file-categories.json`,
  `thesaurus.json`, entitlement blobs are all data, not code). Every new/edited template needs a rebuild —
  defeats "senior investigator builds a template for field users" without touching the compiler. Rejected.

### Option B — Flat JSON template catalog (embedded defaults + USB-loadable) — **RECOMMENDED**
A template is a small JSON object: `{ "id", "label", "moduleIds": [...], "lab": bool, "flags": {
"captureRam": bool, "contentExtraction": bool, ... }, "keywordRules": [...] }`. Ship a handful of
defaults (Quick Triage / Full Forensic Sweep / USB-Device Focus) as an **embedded-resource JSON catalog**
(same pattern as `file-categories.json`), with an **optional USB-side override/additional file**
(`triage_profile.json`, per §13.1's exact filename) that a senior investigator edits or adds to without a
rebuild. A `TemplateResolver` expands `--template <id>` (or `--template-file <path>`) into the *same*
`moduleIds`/`lab`/flag values `Program.cs`'s `scanCommand` already consumes — it is a pre-processing step
in front of the existing pipeline, not a new one. Unentitled/unsupported module ids in the resolved set are
skipped + disclosed per §4 point 2, never a hard failure, unless the resolved runnable set is empty (existing
guard).
- ➕ Matches §13.1's spec verbatim; matches this codebase's existing config-as-data precedent exactly;
  new opt-in flags need zero engine changes (just a new optional JSON key, §4 point 3); investigator can
  edit templates on the USB with a text editor, no rebuild, no dev environment; small, auditable, easy to
  unit-test (`TemplateResolver` is pure data-in/data-out); OUTRIDER's "curated small preset list, field-
  selected" shape (§3) maps directly onto "ship 3 embedded defaults, allow USB overrides."
- ➖ Needs a schema-validation pass (reject malformed JSON with a clear error, never a stack trace) and a
  version/compat story for the flag-bag as new gateways add flags (mitigated: unknown/missing flag keys
  simply default to `false`/off, so older templates keep working against newer builds — additive-only).

### Option C — Nested compound-template graph (KAPE-style, templates reference other templates)
Templates can `include` other templates recursively (mirroring KAPE's `!Target`-referencing-`!Target`
compound files), letting a senior investigator compose e.g. "Full Sweep = Quick Triage + USB Focus + Lab
extras."
- ➕ Maximum reuse/composability; directly precedented by KAPE.
- ➖ **Disproportionate for this project's scale.** KAPE's compound layer earns its keep across *hundreds*
  of granular `.tkape` targets; ForenSight has on the order of 15–20 total module ids. A cycle-detection /
  graph-resolution engine for a problem this small is exactly the kind of speculative flexibility the
  ladder (Planning.md §0.1's own spirit, and this project's YAGNI posture elsewhere) argues against — UAC,
  the closer scale-match tier-one analog (§2), stays flat for the same reason. If real duplication pain
  shows up later (several templates repeating the same 6-module core), a single-level, non-recursive
  `"extends": "<template-id>"` merge is a one-line-diff upgrade from Option B — no need to build the full
  graph engine now. Rejected for v1; noted as the natural upgrade path if it's ever actually needed.

**Recommended Option: B.** A flat, embedded-default + USB-overridable JSON template catalog, resolved by a
`TemplateResolver` that expands to the exact `-m`/`--lab`/flag inputs the existing `scan` command already
accepts — reusing the Module Registry's entitlement/OS gate unchanged, adding only the new "skip +
disclose, don't abort" degrade path a *bundle* (as opposed to a hand-typed single id) requires.

**Open scope questions to lock at approval:**
1. **Default catalog contents** — lock the exact module-id list per default template (Quick Triage / Full
   Forensic Sweep / USB-Device Focus), including which opt-in flags each sets.
2. **CLI surface** — `--template <id>` (resolves from the embedded catalog, USB override folder searched
   first) vs. `--template-file <path>` (explicit file) — one flag with both behaviors, or two? Recommend
   one flag that accepts either a known id or a filesystem path.
3. **Keyword-rule handoff** — confirm a template's `keywordRules` array is consumed by the existing
   Gateway #13 Smart Filter/Match engine at report-view time (no new keyword-matching code), not scan-time.
4. **Disclosure format** — confirm skipped-module-from-template entries land in the same footprint/report
   disclosure surface as the existing `SupportedOs` mismatch note, so there's one place investigators check
   for "what didn't run and why," not two.
5. **Authoring (out of v1, confirm deferral)** — a GUI "save current toggle state as a new template" write-
   back flow is explicitly NOT in this gateway; confirm it stays deferred rather than being pulled in.

## 6.1 Locked decisions (approved 2026-07-31)

1. **Option B adopted** as recommended §5.
2. **Default catalog (v1):** the three illustrative templates in §1 are locked as the actual v1 set —
   **Quick Triage** (Live-tier only: OS metrics, browser artifacts, `windows/macos/linux.artifacts` Live
   sub-tiers, deleted-file recovery's trash tier; no `--lab`, no opt-in flags), **Full Forensic Sweep**
   (everything: all Live + Lab modules, `--lab`, every opt-in flag), **USB/Device Focus** (USB history +
   deleted files + browser artifacts). Exact per-OS module-id lists get finalized in the C# architecture
   plan against the live Module Registry, not re-litigated here.
3. **CLI surface:** one flag, `--template <id-or-path>` — resolves a known catalog id first (USB
   override folder searched before the embedded default), falls back to treating the value as a
   filesystem path otherwise.
4. **Keyword-rule handoff:** a template's `keywordRules` array is consumed by the existing Gateway #13
   Smart Filter/Match engine at report-view time — no new keyword-matching code, no scan-time keyword
   engine.
5. **Disclosure format:** a template-skipped module (unentitled/unsupported) lands in the same
   footprint/report disclosure surface as the existing `SupportedOs`-mismatch note — one place to check,
   not two.
6. **Authoring deferred:** a GUI "save current toggles as a new template" write-back flow is explicitly
   OUT of this gateway's v1 — confirmed deferred, not pulled in.

Build sequencing: this is queued **third** of the three 2026-07-31 gateways (#16 → #17 → #18).

---

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
