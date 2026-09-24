# Ship Plan — Updates, Licensing, Publishing

**Status:** research complete, decisions made, not yet built.
**Scope:** the three remaining chapters. Features and bug fixes continue independently and ride the
update channel this document defines.
**Written:** 2026-09-22.

> **This document does not need a Gateway Review.** Licensing already has one
> (`docs/gateways/licensing.md`, approved, built). Updates and publishing are *distribution*
> mechanics, not artifact families — nothing here reads a new artifact off a target machine.
>
> **Amended 2026-09-22:** the HQ update check *does* add network code to the product, which is a
> `CLAUDE.md` §non-negotiables change and is recorded there. It is confined to an operator-invoked
> code path that can never run during a scan (§1.2). If that confinement is ever relaxed — a
> background check, a launch-time ping, anything automatic — **that** needs its own gateway.

---

## 0. The three sentences

1. **Updates** are a signed bundle that arrives one of two ways — an operator-clicked **Check for
   Updates** at HQ, or a `.zip` applied by hand anywhere — and both land in the same place. Nothing
   automatic, nothing during a scan, and **whole files are replaced, never patched**. Rollback is a
   pointer flip, because the previous version is still sitting there.
2. **Licensing** is already built and correct. What is missing is the *customer-facing round trip* —
   three commands and an offline signing station — plus the honest sentence about what binding can
   and cannot prevent.
3. **Publishing** is a GitHub Actions matrix that builds and tests, and an offline signing station
   that signs. The two must not share keys. The single highest-value thing in this chapter is a
   packaging smoke test that reads the footprint log, because every missing sidecar file fails
   silently and legitimately.

---

# PART 1 — UPDATES

## 1.1 What the field actually does

| Tool | Update mechanism | What it teaches us |
|---|---|---|
| **KAPE** | `Get-KAPEUpdate.ps1` pulls from the internet into the portable folder. No air-gap story at all. | The *portable folder* is the unit of update. There is no installer, no registry, no service. Replace the folder and you are updated. |
| **Eric Zimmerman tools** | `Get-ZimmermanTools.ps1` downloads everything, and keeps a CSV of each file's signature so a re-run only fetches what changed. Everything is Authenticode-signed. | Two ideas worth stealing: a **manifest of hashes** is the whole change-detection mechanism, and the **code signature is the trust anchor** when the transport is untrusted. |
| **Velociraptor** | Release binaries are signed. **Repacking** a collector — embedding config and tools *into* the binary — invalidates the signature, and **macOS then refuses to execute it**. Their fix was to stop repacking: the "generic collector" ships config and tools in a *separate file* beside the untouched signed binary. | **Narrow but important, and easy to over-read (see §1.3.1).** The sin is *modifying a signed binary*, not *shipping a new one*. Anything that rewrites our exe in the field destroys the Authenticode/codesign signature — which is simultaneously our Gatekeeper pass *and* our anti-tamper layer (Gateway #8 Q3). Replacing the file wholesale is fine; patching it is not. |
| **Magnet OUTRIDER** | **Dual-mode.** In-app **Manage → Check for Updates** on an internet-connected HQ workstation, *or* a manual `.zip` from the Customer Portal. The investigator updates at HQ, then writes/refreshes the field USB from that machine and carries it to the air-gapped scene. | The model we are adopting. Proves the two modes coexist commercially, and that the network lives at **HQ**, never on-scene. |
| **Magnet AXIOM** | Full installer (2 GB+) *plus* "delta packs" as small as 150 MB carrying only changed code. Magnet names air-gapped forensic shops as the reason delta packs exist. | Confirms the problem is real at our scale, and that the answer is **splitting what changes often from what is large**. Note both options coexist — the full installer never went away. |
| **Cellebrite / EnCase / FTK** | Offline installer packages, dongle-held entitlements (CodeMeter / Sentinel). | Offline-first is the norm in this market, not a concession. Customers expect to be handed a file. |
| **TUF / Uptane** | Signed role metadata with expiry, giving freeze- and rollback-protection. Uptane specifically addresses building an **offline bundle for air-gapped networks "without creating a permanent vector for rollback attacks."** | The one security subtlety in rollback: an unrestricted rollback lets an attacker pin a customer to an old version with a known flaw. §1.5 handles this with one field, not with TUF. |

### The forensic-legal constraint nobody else on that list has to care about

NIST CFTT validation reports cover **a specific tool version**, and they lag production releases by
12–24 months. Daubert challenges turn on exactly this: *which version produced this report, and was
that version validated?*

Two consequences that shape the design:

- **The report must name the exact build.** Right now it does not —
  [`ScanRunner.cs:522`](src/ForenSight.Core/ScanRunner.cs#L522) hardcodes `ToolVersion: "1.0.0"` as a
  string literal, and the data contract calls it "informational only". That is a defect to fix in this
  chapter, not a nicety.
- **Rollback is not just an ops convenience — it can be a legal requirement.** A lab mid-case on a
  validated version must be able to stay on it, or return to it. This is why rollback is a first-class
  feature here and not an afterthought.

## 1.2 Decision: dual-mode, exactly like OUTRIDER — online at HQ, offline everywhere else

**Both routes deliver the identical signed bundle. The only difference is how it arrives.**

| | **Route A — HQ update check** | **Route B — offline bundle** |
|---|---|---|
| Where | The investigator's internet-connected HQ workstation | Anywhere, including a lab with no network at all |
| Trigger | Operator clicks **Check for Updates** | Operator is handed a `.zip` (email, portal, courier) |
| Then | Downloads the signed bundle, verifies, installs locally | `triage update apply ./bundle.zip` |
| Then what | **Refresh the field medium from HQ** and carry it to the scene | Same |

This is precisely OUTRIDER's shape: update on the connected HQ machine, then write the field USB from
it. Route B is not a fallback — it is the first-class path for labs whose policy forbids network on
every machine, and the route that must keep working if your download server is ever unreachable.

### The rule that makes the network safe

`CLAUDE.md` has been amended (2026-09-22) to say what was always meant: the offline-first ban covers
**the scan**, not the product's whole lifetime.

> **On-scene: zero network, no exceptions.** A scan never opens a socket — not for licensing, not for
> telemetry, not to check whether an update exists.
> **At HQ: an explicit, operator-clicked update check is allowed**, and only that.

Three constraints keep that honest, and they are the whole of the security argument:

1. **The updater is a separate code path from the scan path.** Nothing reachable from `ScanRunner`,
   a collector, an analyzer or the report generator can open a socket.
2. **It only ever runs when a human clicks it.** No background timer, no launch-time ping, no
   "check once a week". An unattended ForenSight makes zero network calls, ever.
3. **It is provable, not promised.** A forensic-integrity test asserting the scan path opens no socket
   goes in the suite beside the no-write and no-timestamp-mutation tests. That test is what you show a
   defence expert who asks whether your tool phoned home during their client's search.

The attack surface this adds is one operator-initiated HTTPS GET of a file whose signature is verified
before a single byte is trusted (§1.3). That is a smaller exposure than the USB stick the bundle would
otherwise arrive on.

## 1.3 The mechanism — reusing what is already built

Everything needed already exists in the repo. This is assembly, not invention:

- [`Ed25519Signing.cs`](src/ForenSight.Modules/licensing/Ed25519Signing.cs) — sign/verify.
- [`AcquirerManifest.cs`](src/ForenSight.Modules/licensing/AcquirerManifest.cs) — the exact pattern of
  *verify a signed manifest, then verify each file's hash before trusting it*. An update bundle is the
  same object with more rows.
- [`tools/provision-sidecar.py`](tools/provision-sidecar.py) — already writes `manifest.json` with a
  SHA-256 and a provenance `source` per file.
- [`SidecarBase.Resolve()`](src/ForenSight.Core/SidecarBase.cs) — already walks ancestor directories
  looking for `sidecar/`, which is what makes the layout in §1.6 work with **zero code changes**.

**Bundle shape:**

```
forensight-1.4.0-win-x64.zip
forensight-1.4.0-win-x64.manifest       every file + SHA-256 + version + min_rollback_version
forensight-1.4.0-win-x64.manifest.sig   Ed25519, the same root key that signs licences
```

**The CLI verbs:**

```bash
triage update check                                      # Route A, HQ only: ask the server what's newer. Operator-invoked.
triage update apply    ./forensight-1.4.0-win-x64.zip    # verify sig → verify every hash → extract → flip pointer
triage update rollback                                   # flip the pointer back
triage update status                                     # installed versions, which is current, which is validated
triage update stage    --to E:\                          # write/refresh a field medium from this HQ machine
```

`check` is the *only* verb that touches the network, and it downloads into the same bundle format
Route B hands you by hand — so `apply` is one implementation with one verification path, not two.
`stage` is the OUTRIDER "refresh your field USB from HQ" step.

`apply` extracts to `versions/1.4.0/` and **never touches `versions/1.3.0/`**. That is the whole
rollback feature: the old version is still on disk, and rollback is a pointer flip. No patch files, no
reverse deltas, no installer database.

### 1.3.1 Why this does not break the code signature — and what Velociraptor's lesson actually was

Worth stating precisely, because the earlier draft of this document over-read it.

**Velociraptor's problem is repacking, not updating.** Their offline collector is built by *writing
config and tool payloads into an already-signed binary*. That edits the file after signing, so the
signature no longer matches the bytes, and macOS refuses to run it. The fix was to stop editing the
binary and put the payload in a file beside it.

**Downloading a new release is a completely different operation.** The vendor signs `ForenSight.exe`
v1.4.0 at build time; it travels intact; it lands on disk byte-identical. The signature covers exactly
the bytes that arrived. Nothing was patched, so nothing is invalidated. This is why OUTRIDER, AXIOM,
Chrome, and every other signed application can ship an in-app updater without breaking Gatekeeper.

**The rule we hold ourselves to, stated as a rule:**

> **Replace whole files. Never modify one.** An update writes a new directory and flips a pointer. It
> never patches, appends to, or rewrites a signed binary — not to inject a config, not to stamp a
> version, not to embed a licence.

That rule is also why the licence is a **separate file beside the binary** rather than something baked
into it, and why `sidecar/` sits outside the version folder. The architecture was already compatible
with this; it just needed naming.

**Two verification layers, and they answer different questions:**

| Layer | Question it answers | Who checks it |
|---|---|---|
| **Ed25519 bundle manifest** (§1.3) | "Did ForenSight publish this exact set of files?" | Us, in `update apply`, before extracting a single byte |
| **OS code signature** (Authenticode / codesign) | "Is this binary unmodified since it was signed?" | Windows/macOS, at every launch, forever after |

The first stops a tampered download. The second stops a tampered *install* — someone editing the exe
on the stick a week later. You need both; neither substitutes for the other.

> *Skipped: binary delta packs. Add when a customer complains about the download size.* The code
> bundle is ~120 MB and the 2.2 GB of data is already split per-dataset (§1.4), so you ship only the
> dataset that changed. AXIOM needed deltas because its code and data are one 2 GB installer. Ours are
> not.

## 1.4 Two cadences, and why the sidecar must be versioned separately

This is the structural decision of Part 1. Measured from the current tree:

| Component | Size | Changes |
|---|---|---|
| `hashsets/known-good/nsrl-modern-minimal.hashidx` | **2.2 GB (93% of everything)** | quarterly — NSRL publishes Mar/Jun/Sep/Dec, first Friday |
| `ocr/` (binaries + tessdata) | 108 MB | rarely |
| `hashsets/known-bad/` (MalwareBazaar) | 72 MB | continuously; feed regenerates every few minutes |
| `yara/` + `yara-rules/` | 36 MB | weekly — YARA Forge auto-publishes weekly |
| `oui/`, `keywords*`, `crypto-addresses` | ~1 MB | occasionally |
| **the code bundle** | ~120 MB | whenever we ship a fix |

Shipping these as one unit means mailing 2.4 GB to change 3 MB of code. So:

**Code bundles and data bundles are separate artifacts with separate version numbers.** A customer on
code 1.4.0 can be on dataset 2026.09 or 2026.06, and both are valid, recorded states. The footprint log
already names every sidecar file it loaded with its SHA-256, so the exact combination used on any given
scan stays part of the evidentiary record without any new work.

Data bundles get the same signed manifest treatment and are applied by extracting over `sidecar/`.

## 1.5 Rollback — the feature, and its one security catch

**The feature:** `triage update rollback` flips the pointer to the previous version. Keep N-1 by
default (≈120 MB), configurable to keep more. Nothing is downloaded, nothing is reconstructed.

**The catch (the Uptane finding):** unrestricted rollback is an attack. Someone who can hand a customer
a file can hand them an *old* file, pinning them to a version with a known flaw — including a flaw in
the licence gate itself.

**The lazy mitigation that actually holds:** the manifest carries a `min_rollback_version` field. The
launcher refuses to point at anything below it. One integer comparison, set by us when a release fixes
something security-relevant. That is TUF's rollback protection reduced to the one line we actually need.

**But rollback below the floor must still be possible**, because of §1.1 — a lab legally required to
re-run on a CFTT-validated version outranks our preference. So the floor is a refusal with a documented
override (`--force-rollback`), and using it is **stamped into the report and the footprint log**. The
pattern is the same as everywhere else in this codebase: do not prevent, detect and disclose.

**Two things rollback deliberately does not do:**

- It does not roll back the sidecar. An examiner returning to a validated *code* version still wants
  current malware hashes. Disclose this: a rollback reproduces the earlier code, not the earlier data.
  The footprint log identifies which data the earlier run used, so it is reconstructible if a court
  needs it.
- It does not touch the licence. See §2.5.

## 1.6 What has to be built

| # | Item | Where | Why |
|---|---|---|---|
| ~~U1~~ | ✅ **DONE 2026-09-23** — `Directory.Build.props` (`<Version>0.9.0</Version>`, Product, Company, AssemblyTitle) + `BuildInfo.ToolVersion` reading it back at runtime | `Directory.Build.props`, `src/ForenSight.Core/BuildInfo.cs`, `ScanRunner.cs:522` | The evidence report claimed `1.0.0` forever regardless of build. Verified: `--version` → `0.9.0`, and the report's Tool version row now follows the build. |
| U2 | `triage update apply\|rollback\|status` | new `UpdateCommand.cs` in CLI | ~150 lines: verify sig, verify hashes, unzip, write a pointer file. **Route B — build this first, it has no server dependency.** |
| U2b | `triage update check` + `stage --to <path>` | same file | Route A. `check` is the only network caller in the product; `stage` refreshes a field medium from HQ. Needs a download endpoint (§3.1) to exist first. |
| U2c | Forensic-integrity test: **the scan path opens no socket** | `tests/ForenSight.Tests` | §1.2 constraint 3. This is what makes the network claim provable rather than asserted. Non-optional once U2b lands. |
| U2d | Default `--output` to `<medium>/cases` | `Program.cs:95` | §4.1a. Small; the per-case subfolder logic already exists. |
| U3 | `min_rollback_version` in the manifest + `--force-rollback` disclosure | manifest schema + `UpdateCommand` | §1.5. |
| U4 | Bundle builder: zip + manifest + sign | extend `tools/provision-sidecar.py`'s manifest writer, or a sibling `tools/build-bundle.py` | Reuses the existing manifest writer and `Ed25519Signing`. |
| U5 | Version + rollback state surfaced in `footprint.json` and the report header | `FootprintLog.cs`, `ReportGenerator.cs` | So a report always answers "which build made this?". |

---

# PART 2 — LICENSING

## 2.1 What is already built — do not rebuild any of it

`src/ForenSight.Modules/licensing/` is complete and matches the approved Gateway #8:

- **Ed25519** detached signature over the exact payload bytes, verified against an **embedded public
  key**, fully offline. (The minisign/signify pattern — the right primitive, confirmed in the gateway.)
- **Device fingerprint** = `SHA-256(salt ‖ storage-controller serial of the medium holding the binary)`.
  No raw serial is ever stored or transmitted. Per-OS readers for Windows, macOS (`ioreg`
  `IOBlockStorageDevice`) and Linux (`/sys/block/<dev>/device/serial`).
- **Fail-closed at two independent sites** — the CLI at launch, and `ScanRunner` again before it creates
  `--output`. A caller who forgets `--license` runs *nothing*.
- **Sealed entitlements** — the tier→module table is AES-256-GCM encrypted inside the binary and only a
  genuine licence's content key opens it. A patched launch check finds no plaintext module list to fall
  through to.
- **Clock-rollback high-water-mark**, stored on the tool media, off-target.
- **Signed acquirer manifest**, verified before any RAM acquirer executes.
- **Release anchor guard** — `Directory.Build.targets` refuses `publish -c Release` if the embedded
  trust anchor still hashes to a committed dev placeholder.

**The tamper layer is OS code-signing, not a self-hash** — decided in the gateway, and correctly:
`codesign` rewrites the Mach-O *after* build, so a compiled-in whole-file hash can never match. This is
why Part 2 and Part 3 are the same problem wearing different hats.

## 2.1-plain The fingerprint in plain language

Skip to §2.1a for the engineering. This section is the one to read aloud to a customer.

**Every storage device has a serial number burned into its controller chip at the factory** — the
little computer inside the USB stick or SSD that actually manages the flash. Not a filename, not
something Windows made up, not something stored in a file anywhere. It is in the hardware, like the
engine number stamped on a car block.

**When ForenSight starts, it asks one question: "which physical device am I sitting on?"** It looks at
where its own program file lives, follows that back to the physical disk, and reads that disk's
factory serial.

**It then scrambles that serial into a fingerprint** — a 64-character code. The scrambling only works
one way: the fingerprint can be produced from the serial, but the serial can never be recovered from
the fingerprint. That is why the customer can email their fingerprint to you safely, and why nothing
in the licence file reveals anything about their hardware.

**Your licence file says, in signed form: "this licence is valid on the device whose fingerprint is
X."** Every time ForenSight launches, it recomputes the fingerprint and checks it matches. Same stick →
match → it runs. Any other device → no match → it refuses, and no module runs at all.

**Why copying does not defeat it.** Copy the whole ForenSight folder — licence file included — onto a
second USB stick. That second stick has a different factory serial, so it produces a different
fingerprint, so the licence does not match it. The files copied fine. They just will not run. The
licence is not really a file you possess; it is a *statement about one piece of hardware*, and carrying
the statement somewhere else does not make it true there.

**The three limits, stated plainly, because over-promising here is how you lose a court argument:**

1. **You cannot stop someone copying the files.** Nobody can — not us, not Magnet, not Cellebrite.
   Copying is what filesystems do. What you stop is the copy *running*.
2. **Someone with a valid licence can study their own copy.** A determined reverse-engineer who has
   legitimately bought the tool can pull it apart. This scheme stops casual copying and licence
   sharing between colleagues, which is the actual commercial problem.
3. **A faked serial number is theoretically possible.** Hardware serials can be spoofed with enough
   effort. Detected in some cases, not prevented.

**One thing the customer must get right, and it is the only thing:** run the licence request **from the
device the tool will live on**. Ask from a laptop and the licence binds to the laptop. Ask from the USB
stick and it binds to the stick. The tool is asking "where am I *right now*" — so it must be in its
permanent home when it asks.

## 2.1a Exactly what the hardware fingerprint checks

The algorithm is one sentence, and every word in it was bought with a bug:

> Resolve the volume **the running binary sits on** → reduce it to the **whole physical disk** →
> read **that disk's controller serial** → `SHA-256(serial ‖ salt)`.

**The four design rules, and why each exists:**

| Rule | Why |
|---|---|
| Bind to the medium **the binary runs from** — never the host, never "the first disk" | This is the BYOD model. The tool is meant to travel; the host changes every scene. |
| Use the **storage-controller serial**, not a volume UUID or serial | A volume UUID survives nothing — reformat the stick and it changes; clone the filesystem and it copies. The controller serial is in the hardware, so a byte-for-byte clone onto a *different* stick produces a *different* fingerprint. That is the whole anti-copy property. |
| An unreadable serial is a **hard, disclosed failure** — never fall back to another disk | Two shipped bugs came from exactly this fallback, on two OSes (below). Substituting a different medium's serial silently binds the licence to the wrong thing. |
| The salt is a **packaging constant**, swapped at §17 | It must match the salt used when licences were issued — changing it re-keys every fingerprint in the field. It is not the security (the serial is); it stops trivially-recomputable fingerprints. |

**Per-OS, what is actually read:**

| OS | Resolution chain | Source of the serial |
|---|---|---|
| **macOS** | `df` on the binary's path → device node (`/dev/disk3s5`) → whole disk (`disk3`) | `ioreg -a -l -r -c IOBlockStorageDevice` **and** `-c IOUSBHostDevice`, walked to map *every* BSD name beneath a device — including the APFS synthesised container — to that physical device's serial |
| **Windows** | Binary's volume → volume identity → physical disk | `Win32_DiskDrive.SerialNumber` via a CIM query, spawned as an absolute-path argument array (no shell string, no PATH lookup) |
| **Linux** | `/proc/mounts` longest-prefix match → block device → whole disk | `/sys/block/<disk>/device/serial`, walking *up* the sysfs tree to the first ancestor that publishes one — a USB-bridged SSD exposes its serial on the `usb_device`, not at the SCSI layer |

**The two bugs this design is scar tissue from** (both found on real hardware, 2026-08-16, and both the
same defect wearing different clothes):

- *macOS:* with the tool on an external Samsung T7, `SPUSBDataType` returned an empty array, and the
  reader fell back to "the host's sole storage serial" — handing back the **internal** Apple SSD's
  serial. A licence "bound to the stick" was really bound to the Mac. Identical fingerprint from both.
- *Windows:* the reader took the **first** `Win32_DiskDrive` row and ignored the tool's own volume, so a
  licensed USB was refused on every machine except the one it was minted on — the exact deployment this
  product exists for — while a licence copied to a second stick on the same machine still ran. WMI does
  not even enumerate in disk-index order, so "first" was never stable.

Both are why the code now says, in three places, that it must never substitute another disk's serial.

**The honest ceiling, and one open item:**

- A serial spoofed with a known-legitimate value remains possible. Disclosed, not defended.
- Some controllers expose the serial only via `ID_SERIAL_SHORT` from `udevadm` / `/dev/disk/by-id`
  rather than the sysfs paths above.
- ⚠️ **`SerialReaderLinux` is marked UNVERIFIED against real hardware** — its comment still says "there
  is no Linux VM in this project yet", which is now stale (there is one, aarch64). **Binding on Linux
  must be run on a real host with a real stick before any Linux licence is issued.** This is a
  Real-Host Verification Gate item, and it is on the build list as **L0** below.

## 2.2-plain The process, end to end — and how it differs from your old device-ID tool

Your previous tool worked like this: the customer read a device ID off their screen, emailed it to you,
you generated a licence from it, you emailed it back. **The shape here is identical.** Everything below
is the same four steps with the weaknesses of that scheme closed.

### What actually changes hands

| | Your old tool | ForenSight |
|---|---|---|
| Customer sends | a device ID they read and retyped | a small **file** the tool writes (`forensight-request.json`) |
| Bound to | whatever the device ID described | the **physical storage medium** the tool runs from |
| You send back | a licence key | a signed licence **file** (`license.forensight`) |
| Forgery protection | whatever the key format provided | **Ed25519 signature** — unforgeable without your private key, which never leaves your offline machine |
| Typos possible? | yes — a mistyped ID means a useless licence | **no** — it is a file, copied not retyped |
| Also carries | — | expiry date, feature tier, and the key that decrypts which modules unlock |

### The four steps

**Step 1 — the customer asks.** They download ForenSight, put it on the USB stick or SSD they intend to
use, and from *that device* run:

```
ForenSight license request --out forensight-request.json
```

That writes a small file: their fingerprint, a human-readable description of the device ("Samsung T7,
1 TB, USB"), the tool version, their OS, and a timestamp. They email it to you. It contains nothing
sensitive — a one-way hash and a device model. (In the GUI, this is a button on the Licensing tab that
writes the file and opens the folder.)

**Step 2 — you check it.** Real commercial questions, not technical ones: have they paid? Which tier?
Is this a renewal or a new seat? Does the device description look sane? The `medium` field is there so
you can catch "this says internal disk but they told me it was a stick" before issuing.

**Step 3 — you issue, on your offline signing machine.**

```
triage license issue --request ./forensight-request.json --out ./license.forensight \
    --licensee "Delhi Police Cyber Cell" --tier FULL --le-verified --days 365
```

One command. It reads their fingerprint out of the request, wraps it with the tier and expiry, and
signs the whole thing with your private key. Append a line to your issuance ledger. Email the file back.

**Step 4 — they install it.** Drop `license.forensight` next to the ForenSight binary on the same
device. Confirm with `ForenSight license status`, which prints valid/invalid, the tier, the expiry and
the bound fingerprint. Done — and it never needs the internet again.

### The things that will actually generate support tickets

1. **"I ran the request from my laptop."** Then it bound to the laptop. Re-run from the stick, send a
   new request, you re-issue. Make the command *shout* this before it writes the file.
2. **"I bought a new SSD."** New device, new serial, new fingerprint — needs a new licence. One licence,
   one medium, exactly like OUTRIDER's BYOD model. Decide now whether a device swap is free or chargeable.
3. **"My licence expired mid-case."** It is a date in a signed file; you cannot extend it remotely.
   Ship renewals early and put the expiry somewhere they see it.
4. **"Can I use one licence on five examiners' sticks?"** No. Five media, five licences. This is your
   pricing model, so make it explicit in the quote rather than discovering it in support.

### What you need in place before the first customer

- The **offline signing machine** — holds the private key, never connects to a network. A laptop in a
  drawer is fine. If you lose this key, you can never issue or renew another licence for any existing
  customer; if it leaks, anyone can mint licences. Back it up encrypted, offline, in two places.
- The **issuance ledger** — an append-only CSV. Your audit trail and your only answer to "we never got
  our licence."
- **L4** — the real trust anchors and the salt swap. Until then you are issuing against the dev key
  whose private half is in the repo.

## 2.2 The missing piece: the customer round trip

What exists is `issue-dev` — mint a licence bound to *this* host. That works for you, on your machine.
It does not work for a customer 2,000 km away. Three things are needed.

### Step 1 — the customer declares their medium

```bash
# Run this FROM THE DEVICE THE TOOL WILL LIVE ON.
ForenSight license request --out forensight-request.json
```

Emits:

```json
{
  "fingerprint": "3169bd4e…",         // already a salted SHA-256 — no raw serial leaves their site
  "medium": "Samsung Portable SSD T7, 1.0 TB, USB",   // human-readable, so you can sanity-check it
  "host_os": "Windows 11 26100 x64",
  "tool_version": "1.4.0",
  "requested_utc": "2026-09-22T10:14:00Z",
  "nonce": "…"
}
```

They email you that file. It contains nothing sensitive — a salted hash and a device model.

> **The one thing that must be shouted in the docs, the GUI and the command's own output:**
> `license request` **must be run from the medium the tool will live on.** The binding is to *that*
> medium. Run it from a laptop's internal disk and the licence binds to the laptop, and the stick will
> not work. This will be your single largest support-ticket category if it is not made loud.

### Step 2 — you issue, on the offline signing station

```bash
# On the air-gapped signing machine that holds the real Ed25519 private seed.
triage license issue \
  --request ./forensight-request.json \
  --out ./license.forensight \
  --licensee "Delhi Police Cyber Cell" --tier FULL --le-verified --days 365
```

The production twin of `issue-dev`, differing only in that it takes a fingerprint from a file instead of
reading the local host.

**Keep an issuance ledger** — an append-only CSV on the signing station: fingerprint, licensee, tier,
medium description, issue date, expiry, bundle version, who approved it. This is your audit trail, your
answer to "we never received a licence", and your only handle on revocation (see §2.4).

### Step 3 — the customer drops the file in

They copy `license.forensight` next to the binary, on the same medium. Done. `license status` already
prints everything they need to confirm it.

## 2.3 "No one can copy the tool to another system" — the honest answer

You asked for two things. One is achievable and already achieved. The other is not achievable by anyone,
including Magnet and Cellebrite, and claiming it would violate `CLAUDE.md`'s rule that this scheme is
**never marketed as tamper-proof**.

**Achieved: the licence never moves.** Copy the whole folder to another stick, another laptop, a network
share — the fingerprint computed at launch is the new medium's, it will not match the signed
`bound_fingerprint`, and the gate refuses at both sites. **Zero modules run.** Copy the licence file
alone: same outcome. This is exactly the guarantee you asked for, and it is already enforced.

**Not achievable: preventing the file from being copied.** Bytes on a mounted filesystem can be read.
There is no mechanism — ours, Magnet's, or anyone's — that stops `cp`. What you control is whether the
copy *runs*, and it does not.

**Do not add a second anti-copy layer on top.** It cannot stop the one attacker the current scheme
doesn't stop (a determined reverse-engineer with a valid licence), and every extra mechanism is another
way to deny a legitimate examiner at 2am on a scene. The ceiling is the ceiling; state it and move on.
The stated limitations in `docs/manual/09-licensing.md` §9.8 stay exactly as written:

> A **licensed** attacker can memory-dump their own valid install. Clock rollback is **detected, not
> prevented**. A serial spoofed with a known-legitimate value remains possible.

## 2.4 Distribution, revocation, renewal

**Distribution of the binary is deliberately unrestricted.** Email the exe, host it on a public
download page, let them grab it onto any stick — it is inert without a licence. This is precisely the
OUTRIDER BYOD model: Magnet stopped shipping pre-loaded dongles so customers could "create your own
device and start using your full license immediately by downloading OUTRIDER to your device." The
download is not the product; the licence is.

**Renewal** is the same round trip with a new expiry — annual term, per `Planning.md` §15.4. Nothing
expires the binary; only the licence. A GUI Licensing tab field for dropping in a renewed file is
already in the UI spec.

**Revocation, honestly:** there is no online check, so there is no true revocation. What you have is
**expiry** — which is why the annual term matters, and why you should not issue 10-year licences. A
misbehaving customer stops working at renewal. That is the air-gapped trade, and LicenseSpring's own
air-gapped docs concede the same thing: *"the server cannot verify the device's state in an air-gapped
environment."* A future release can ship a revocation list in the update bundle if a real case ever
arises. *Skipped until then.*

**One licence per medium.** A five-examiner lab needs five licences. That is the BYOD model and it is
how you price.

## 2.5 Updates × licensing — the interaction, stated so it can go in the customer docs

**An update never invalidates a licence.** This is a property of the design, not a special case the
updater has to handle — and it is worth walking through, because it is the question every customer
will ask before they agree to update mid-case.

The licence payload binds one thing: `bound_fingerprint`, which is
`SHA-256(controller serial of the medium ‖ salt)` (§2.1a). Run down what an update actually changes:

| What an update changes | Does it affect the fingerprint? |
|---|---|
| The bytes of `ForenSight.exe` | **No** — the binary is not an input to the fingerprint |
| Which directory the binary sits in (`versions/1.3.0` → `1.4.0`) | **No** — resolution reduces the path to the *whole physical disk*, and both are on the same disk |
| `sidecar/` contents | **No** — not an input |
| The medium itself | **Unchanged — it is the same stick** |

So the fingerprint computed at launch after the update is byte-identical to the one computed before it,
and it still matches the signed `bound_fingerprint`. **Nothing in `update apply` needs to touch the
licence, and it must not.** Rollback likewise. The same holds for `update stage` writing a *fresh*
field medium from HQ — except there, the new stick has a different serial, so it needs its own licence.
That is the one interaction worth documenting for customers, and it falls straight out of "one licence,
one medium".

There is a real trap adjacent to this, and it is worth naming so nobody walks into it later: **the
fingerprint salt is a packaging constant.** If a future release ships a different salt, every existing
licence in the field stops matching — not because the medium changed, but because the *function*
changed. The salt is swapped exactly once, at §17 productionisation (L4), and never again. Treat it
like a database primary key, not a configuration value.

Say all of this out loud in the release notes. A customer who *suspects* updating might break their
licence mid-case will simply never update — and then your bug fixes never reach the field.

## 2.6 What has to be built

| # | Item | Notes |
|---|---|---|
| **L0** | **Verify `SerialReaderLinux` on a real Linux host with a real external medium** | §2.1a. Currently unverified — only its path-parsing logic is fixture-tested. A Linux licence issued against an unverified reader could bind to the wrong disk, which is the exact class of bug already found on macOS *and* Windows. **Blocking for Linux licensing.** |
| L1 | `triage license request --out <file>` | Small. Reuses `DeviceFingerprint`. Must print the "run me from the right medium" warning prominently. |
| L2 | `triage license issue --request <file>` | Production twin of `issue-dev`; same signing path, fingerprint from file. |
| L3 | Offline signing-station runbook + issuance ledger | Doc + a CSV. The private seed never touches a networked machine, ever. |
| L4 | Real trust anchors generated; `DevSha256` pins updated in `Directory.Build.targets`; `ReleaseAnchorGuardPinTests` green | `docs/manual/14-release-packaging.md` §5. **Blocking for any real release.** |
| L5 | GUI Licensing tab wired to L1 (generate request, show status, import licence) | UI.md §9 already specifies the screen. |

---

# PART 3 — PUBLISHING

## 3.1 The pipeline splits in two, along the key boundary

**The Ed25519 root key must never enter GitHub Actions.** It signs licences, entitlement seals and the
acquirer manifest. A CI secret compromise would not cost you a certificate — it would cost you every
licence you have ever issued and the integrity of the acquirer chain.

| | **GitHub Actions (online)** | **Offline signing station** |
|---|---|---|
| Does | build, test, assemble candidate bundles, per-RID sidecar binaries | generate trust anchors, sign bundle manifests, mint licences, hold the ledger |
| Holds | OS code-signing creds (Authenticode / Apple Developer ID) | the Ed25519 root private seed, `dev-provisioning.json`'s production twin |
| If compromised | revoke a cert, re-sign | catastrophic — rebuild the entire trust root |

OS code-signing credentials *can* live in CI: worst case you revoke and reissue a certificate. The root
key cannot. This split is also what the existing release-anchor guard was designed around — CI builds
`-c Release`, the guard fails the build if the anchors are still dev placeholders, and the only way to
make it pass is to have done L4 on the station.

## 3.2 The build matrix

| Bundle | RID | Runner |
|---|---|---|
| Windows x64 | `win-x64` | `windows-latest` |
| macOS Apple Silicon | `osx-arm64` | `macos-latest` |
| macOS Intel | `osx-x64` | `macos-15-intel` (`macos-13` was retired) |
| Linux x64 | `linux-x64` | `ubuntu-latest` |

**All four ship, including macOS Intel** (operator decision, 2026-09-23). Intel Macs remain common in
forensic labs, which replace hardware slowly, and the marginal cost is one extra CI job plus one OCR
bundle — far cheaper than telling a customer their workstation is unsupported.

`linux-arm64` is **not** in the shipping matrix, but its sidecar binaries are kept anyway: the project's
only Linux VM is aarch64, so without them nothing Linux-related can be exercised before release. Ship
`linux-x64`; test on `linux-arm64`. Per `MEMORY.md` — build for mainstream arches, not for the VM you
happened to test on — the VM defines what you can *verify*, never what you *ship*.

Each job: `dotnet publish -c Release -r <rid> --self-contained /p:PublishSingleFile=true` → run the test
suite → build the per-RID sidecar binaries (§3.4) → rename `triage(.exe)` to `ForenSight(.exe)` (the
decision in `docs/manual/14-release-packaging.md` §8 — do **not** change `<AssemblyName>`) → code-sign →
upload as an unsigned-manifest candidate. The station then signs the manifest and publishes.

## 3.3 Code signing — the 2026 state of play

**Windows.** Since June 2023 the CA/Browser Forum requires code-signing private keys on an HSM or
hardware token. Two routes:

- *Azure Trusted Signing* (rebranded **Azure Artifact Signing** in 2026) — Microsoft holds the key, no
  token to buy, cheap, CI-friendly. **But it is limited to verified US, Canadian, EU and UK businesses.**
  If ForenSight is registered in India this is likely closed to you — **verify before budgeting for it.**
- *An OV certificate on an HSM/token from a commercial CA* — the fallback, and probably your route.

Buy **OV, not EV**, unless a customer contractually demands EV: since 2024 EV no longer bypasses
SmartScreen on first download, so both now build reputation the same way and EV's premium buys little.
**Always timestamp** (`/tr`) — a timestamped signature stays valid after the certificate expires, which
matters enormously for a forensic binary that may be re-verified in court years later.

**macOS — the most important detail in this entire chapter.** Developer ID signature → `xcrun notarytool
submit --wait` → **`xcrun stapler staple`**.

Stapling is not optional for us. Without a stapled ticket, Gatekeeper makes a **network call** to Apple
to check notarization — and if it cannot reach Apple, **it refuses to launch the app**. Our product runs
on air-gapped scenes and inside networks that block Apple's endpoints. An unstapled ForenSight would
work perfectly on your desk and fail on every real deployment. Staple the `.app`, the `.dmg` and any
`.zip` you ship, and add a CI step that runs `stapler validate` and fails the build if the ticket is
absent.

**Linux.** No Gatekeeper equivalent. Detached signature (`.sig`, the same Ed25519 root key via the
station) plus a published SHA-256. Ship as a plain tarball — no `.deb`/`.rpm`. The tool is portable by
design and an installed package fights that.

**Never evade EDR — always sign.** Per `MEMORY.md`: an unsigned forensic binary trips EDR on exactly the
machines it is meant to run on, and an examiner cannot explain away an AV alert on their own tooling.

### 3.3.1 Phase 0 — internal testing, before any certificate is bought

**Decision (2026-09-22): no certificates for now.** The immediate goal is to run ForenSight from a real
USB/SSD on real machines and see how it behaves — not to ship to a customer. Certificates cost money
and carry weeks of lead time, and none of that buys anything for a test you run on your own hardware.

**What you lose by not signing, per OS, and how to get past it for testing only:**

| OS | What happens unsigned | Test-only workaround |
|---|---|---|
| **macOS** | Gatekeeper quarantines anything from a browser/USB: *"cannot be opened because the developer cannot be verified."* | `xattr -dr com.apple.quarantine /Volumes/<stick>/ForenSight` once per copy. Or ad-hoc sign (`codesign -s - --deep`) — free, no account, makes it launchable locally but conveys **no** trust. |
| **Windows** | SmartScreen "Windows protected your PC" on first run; Defender/EDR far more likely to flag a self-contained unsigned exe that reads raw volumes. | "More info → Run anyway". Expect AV noise and add a Defender exclusion **on your test machine only**. |
| **Linux** | Nothing — no Gatekeeper equivalent. `chmod +x` and go. | None needed. |

**Three things to keep straight while unsigned:**

1. **This is Phase 0 only.** The moment a bundle goes to anyone outside your own machines, signing is
   mandatory — not for polish, but because §2.1's anti-tamper layer **is** the code signature. An
   unsigned ForenSight has *no* tamper-evidence at all, and the Gateway #8 threat model assumes it does.
2. **Do not let the workaround become the instruction.** If "run `xattr -dr`" ends up in the customer
   manual, you have taught operators to strip quarantine from forensic binaries — the exact habit that
   gets a real attacker's tool run on an evidence machine. It stays in the internal test notes.
3. **Nothing else in this plan is blocked.** The Ed25519 bundle manifest (§1.3.1, layer one) is *ours*
   and costs nothing — build it now. It already gives you "did ForenSight publish these exact bytes".
   The OS signature (layer two) is what gets deferred, and it slots in later without redesign.

**What to buy, when you do:** Apple Developer Program ($99/yr) covers Developer ID + notarization, and
is the higher priority of the two because macOS *refuses to launch* unsigned-and-quarantined binaries
while Windows merely nags. Windows OV-on-token comes second. Start the paperwork before you need it —
identity validation is the slow part, not the signing.

## 3.4 Name and logo on all three operating systems

Most of the asset work is already done — `assets/brand/` holds `forensight.ico`, `forensight.icns`, the
full Linux hicolor icon set and a `.desktop` file, and `tools/brand/` holds the generators. What is
left is wiring:

**Windows.** The exe currently has **no version resource at all** — no `<Version>`, `<Product>`,
`<Company>` or `<ApplicationIcon>` anywhere in the csproj files. Right now it ships with blank
Properties→Details, a generic icon, and shows as `triage` in Task Manager. Set `<ApplicationIcon>`,
`<Product>ForenSight</Product>`, `<AssemblyTitle>`, `<Company>`, `<FileVersion>`, `<InformationalVersion>`.
This is the same fix as **U1** — do it once, it serves both chapters.

**macOS.** A bare Mach-O binary cannot carry an icon; icons live in a `.app` bundle's `Info.plist`.
`tools/brand/make-macos-app.sh` already exists. Ship the GUI as `ForenSight.app` (CFBundleName
`ForenSight`, CFBundleIconFile `forensight.icns`) with the CLI binary inside it, and sign + notarize +
staple **the bundle**, not the loose binary.

**Linux.** `install-linux-icons.sh` installs the `.desktop` file and hicolor icons — but a portable
stick cannot write to `/usr/share`, and must not try. Ship the `.desktop` file in the bundle and
document the optional one-liner to install it to `~/.local/share/applications`. Do not require it; a CLI
on a stick does not need a launcher entry.

## 3.5 Sidecar completeness — and three defects found while writing this

This is the highest-risk item in the whole chapter, because **every gap fails silently and
legitimately**. A missing `ocr/tesseract` and an image with no writing in it produce byte-identical
output: the scan runs, exits 0, and finds nothing. That is the `CLAUDE.md` broken-vs-legitimately-empty
trap, operating at packaging time.

**Audited against the exact filenames the code looks for** (`KeywordHashAnalyzerModule.ResolveYaraBinary`,
`OcrSidecarRunner.PlatformSidecarDirectories`, `RamAcquisitionModule`), **and repaired 2026-09-22:**

| Component | Required filename | Verified as | Status |
|---|---|---|---|
| YARA, Windows x64 | `yara/yara.exe` | `PE32+ x86-64` | ✅ fixed (from SSD) |
| YARA, Linux x64 | `yara/yara-linux-x86_64` | `ELF x86-64, static-pie` | ✅ fixed (from SSD) |
| **YARA, Linux arm64** | `yara/yara-linux-aarch64` | `ELF aarch64, static` | ✅ **fixed 2026-09-23** — downloaded, was genuinely absent |
| YARA, macOS arm64 | `yara/yara-macOS-arm64` | `Mach-O arm64` | ✅ already present |
| YARA, macOS x64 | `yara/yara-macOS-x86_64` | `Mach-O x86_64` | ✅ fixed (from SSD) |
| OCR, Windows x64 | `ocr/windows-x64/tesseract.exe` | `PE32+ x86-64` | ✅ |
| **OCR, Linux x64** | `ocr/linux-x64/tesseract` | `ELF x86-64, pie` | ✅ **built 2026-09-23** in an amd64 container |
| OCR, Linux arm64 | `ocr/linux-arm64/tesseract` | `ELF aarch64` | ✅ |
| OCR, macOS arm64 | `ocr/macos-arm64/tesseract` | `Mach-O arm64` | ✅ |
| OCR, macOS x64 | `ocr/macos-x64/tesseract` | — | 🔨 **in progress** — Intel Mac support confirmed in scope (operator decision, 2026-09-23) |
| Acquirers, Windows | `acquirers/forenram_x64.exe`, `forenram_arm64.exe` | | ✅ |
| Acquirers, Linux | `acquirers/avml`, `acquirers/avml-aarch64` | | ✅ **fixed** — AVML **v0.20.0**, both hashes verified against the signed manifest |
| Acquirers, macOS | — | | n/a by design (no macOS RAM acquirer in the approved gateways) |

**The sidecar is now complete for every RID in the shipping matrix.** Every binary above was identified
with `file`, not by trusting its filename.

**On the yara filenames — they are correct, and the naming is worth understanding:**

- `yara-macOS-x86_64` is **not** a mistake. macOS ran on Intel until 2020, and those machines are still
  in service — forensic labs in particular run older hardware for years. `osx-x64` is in the shipping
  matrix (§3.2) precisely for them. Confirmed `Mach-O 64-bit executable x86_64`.
- `yara.exe` is **x86-64 only**, and that is sufficient for all Windows. Windows on ARM64 runs x64
  processes under built-in emulation, and YARA is only ever spawned as a child process — the same
  reasoning `OcrSidecarRunner` already documents for tesseract, verified on a real Windows 11 ARM64
  host. A separate Windows ARM64 build is not published by anyone and is not needed.
- `yara-linux-aarch64` **was** genuinely missing, and it mattered more than the others: **your own Linux
  VM is aarch64**, so YARA had never run on the Linux VM at all. It silently did nothing, which is
  exactly the failure mode this section exists to catch.

All five are **yara-x 1.19.0**, matching the version `YaraRunner` documents its NDJSON parsing against.
1.20.0 is available; deliberately not taken — a forensic tool should not parse one version's output on
macOS and another's on Linux. Upgrade all five together or none.

**On AVML:** the release to use is **[v0.20.0](https://github.com/microsoft/avml/releases/tag/v0.20.0)**
(2026-07-08, current as of this writing) — assets `avml` (x86-64) and `avml-aarch64`. `avml.exe` exists
upstream but is not used; Windows RAM capture goes through `forenram`. The files restored on 2026-09-22
hash to exactly the values already pinned in the **signed** `forensight-acquirers.manifest`:

```
avml           a67010b08af2edf5a04d2f051a133e0d8e30853c308f055b8335e759609d6dc9   ✅ matches pin
avml-aarch64   d3fa9285e94ad4268cb7ed20a62d8bd7b1ac4561e191b8a82654864b4541b3ad   ✅ matches pin
```

Because they match, **no re-signing is required** — the existing manifest already covers them, and the
acquirer gate will accept them. Nothing was lost; the binaries had just gone missing from the working
tree (`sidecar/` is gitignored, so they were never in git to begin with).

**Why the Linux gaps existed, and what they teach:** the Linux VM is **aarch64** (VMware Fusion on
Apple Silicon), so every Linux artifact ever provisioned was ARM. `ocr/linux-arm64` existed and
`ocr/linux-x64` did not — yet `linux-x64` is the RID in the shipping matrix and `linux-arm64` is not.
Meanwhile YARA had *no* Linux ARM build, so on the one Linux machine you could actually test, YARA
silently did nothing. This is `MEMORY.md`'s *"the VM is not the target spec"* in both directions at
once: the test environment decided what got built, and then could not exercise what got built.

**How `ocr/linux-x64` was produced (2026-09-23), since it cannot be downloaded:** a distro tesseract is
dynamically linked against ~30 shared objects, so `tools/bundle-tesseract-linux.py` must run **on** an
x86-64 Linux host — it walks the `ldd` closure, copies the non-glibc libraries, and rewrites RPATH to
`$ORIGIN`. Docker with `--platform linux/amd64` is a perfectly good x86-64 Linux host for this:

```bash
docker run --rm --platform linux/amd64 \
  -v "$PWD/tools:/tools:ro" -v "$PWD/sidecar/ocr:/out" ubuntu:24.04 \
  bash -c 'apt-get update && apt-get install -y tesseract-ocr patchelf python3 &&
           python3 /tools/bundle-tesseract-linux.py --out /out'
```

Result: tesseract 5.3.4, 53 shared objects bundled, 70 MB, and the script's own check confirmed it
**runs from a relocated copy with an empty environment** and **sees the sidecar `eng`/`hin` tessdata**.
That self-verification is the part that matters — a copied binary that still links to the build host's
libraries looks identical in a folder listing and produces zero OCR on a target.

Keep both Linux OCR arches. `linux-x64` is what ships; `linux-arm64` is what your VM can test.

Minor: `yara-rules/rules.yar` and `yara-rules/yara-forge-core.yar` are byte-identical 7.7 MB copies.
`rules.yar` is the name the runner reads; the other is the unused source copy.

**Portable (identical bytes everywhere, provision once):** `keywords/`, `keywords-regex/`,
`hashsets/known-bad/`, `hashsets/known-good/`, `oui/`, `yara-rules/`, `ocr/tessdata/`,
`crypto-addresses/`.

**Per-OS (must be produced on or for each RID):** `ocr/<os>-<arch>/tesseract` + its dependency closure,
`yara/<binary>`, `acquirers/`.

### The fix that catches all of this, forever

`docs/manual/14-release-packaging.md` §9 already prescribes the right check — run a real scan from the
packaged stick and confirm each capability appears in `footprint.json`. **Make it a script and put it in
CI.** The footprint log already names every sidecar file it loaded with SHA-256, so the test is
mechanical:

```
tools/verify-bundle.sh <bundle-dir>
  → runs a real scan against a fixture folder holding a known document and a known image
  → asserts footprint.json contains a line for EACH of:
       keyword lists · regex lists · known-bad hashes · known-good (NSRL) suppression
       YARA binary + rules (with SHA-256) · OCR binary + language list · OUI · acquirer
  → asserts report.html shows extracted text for the test image and entity hits for the test document
  → FAILS the release if any line is absent
```

That one script is worth more than the rest of Part 3 combined. It is the only thing that converts a
silent packaging failure into a loud one, and it is the direct descendant of the Real-Host Verification
Gate — a passing test suite cannot tell a broken capability from an absent one.

### Also gate on

- `ReleaseAnchorGuardPinTests` green (L4) — otherwise the guard's known silent failure mode, pin drift,
  waves a forgeable anchor through.
- A "must not ship" scan of the publish output: fail if `dev-provisioning.json`, `dev-license/`,
  `*.pem`, `*.pfx`, `*.snk` or any `.pdb` is present. `docs/manual/14-release-packaging.md` §10 lists
  these; make it a grep, not a memory exercise.
- `THIRD-PARTY-NOTICES.md` present and its table filled in — `Planning.md` §17 requires per-release
  verification, and ImageSharp's commercial-use terms are the one to actually re-read each time.

## 3.6 What has to be built

| # | Item |
|---|---|
| P1 | `.github/workflows/release.yml` — 4-RID matrix, build + test + assemble (`.github/` is currently empty) |
| P2 | **`ocr/linux-x64/tesseract`** — the one remaining §3.5 gap. Provision in the `ubuntu-latest` job. (yara ×4 and AVML ×2: done 2026-09-22.) |
| P3 | `tools/verify-bundle.sh` — the footprint-log completeness gate |
| P4 | ~~Code signing~~ — **deferred, §3.3.1.** Phase 0 ships unsigned for internal testing. The Ed25519 bundle manifest is built now; OS signing slots in later without redesign. |
| P5 | Version + icon metadata in the csproj files (**= U1**) |
| P6 | `ForenSight.app` bundle for the macOS GUI; `.desktop` shipped-not-installed for Linux |
| P7 | "Must not ship" grep step |
| P8 | Signing-station runbook: anchors → sign manifests → publish (**= L3/L4**) |

---

# PART 4 — WHAT THE CUSTOMER ACTUALLY ENDS UP WITH

## 4.1 The folder layout

This is the shape of an installed ForenSight on a customer's stick or external SSD:

```
E:\ForenSight\                          ← the LICENSED MEDIUM. The fingerprint is this device.
│
├─ ForenSight.exe                       launcher shim → whatever `current` points at
├─ license.forensight                   bound to THIS medium. Never copy it off.
├─ .forensight-state                    clock high-water-mark (must live here — off-target, by design)
│
├─ current                              a pointer: symlink/junction, or a one-line VERSION file
│
├─ cases/                               ← DEFAULT --output. Every case lands here.
│   ├─ 2026-CF-0042/                    one folder per case number, created automatically
│   │   ├─ report.html
│   │   ├─ facts.json
│   │   └─ footprint.json
│   └─ 2026-CF-0043/
│
├─ versions/
│   ├─ 1.4.0/                           ~120 MB   ← current
│   │   ├─ ForenSight.exe               signed, self-contained, single-file
│   │   ├─ e_sqlite3.dll                native SQLite — libe_sqlite3.dylib/.so on macOS/Linux
│   │   ├─ THIRD-PARTY-NOTICES.md
│   │   ├─ RELEASE-NOTES.md
│   │   └─ bundle.manifest + .sig
│   └─ 1.3.0/                           ~120 MB   ← kept for rollback. Delete it and rollback is gone.
│
└─ sidecar/                             ← OUTSIDE versions/. Shared by all of them.
    ├─ manifest.json + manifest.sig      every file + SHA-256 + provenance
    ├─ hashsets/
    │   ├─ known-good/nsrl-modern-minimal.hashidx     2.2 GB    quarterly
    │   └─ known-bad/abusech-malwarebazaar-sha256.txt  72 MB    weekly
    ├─ ocr/
    │   ├─ <os>-<arch>/tesseract(.exe) + lib/          ~40 MB   per-OS
    │   └─ tessdata/eng,hin,….traineddata              ~68 MB   portable
    ├─ yara/<binary>                                    22 MB   per-OS
    ├─ yara-rules/rules.yar                             ~8 MB   weekly
    ├─ oui/oui.csv                                     1.2 MB
    ├─ keywords/ · keywords-regex/ · crypto-addresses/  <1 MB   operator-editable
    └─ acquirers/ + signed manifest                     <1 MB   per-OS
```

**The whole publish output ships, not just the executable:** `PublishSingleFile` bundles managed
assemblies but **not native libraries**, so `e_sqlite3` always lands beside the binary and a version
folder missing it dies on `TypeInitializationException` at the first store write. Do not "fix" this
with `IncludeNativeLibrariesForSelfExtract` — that unpacks natives into the **target** machine's temp
directory at runtime, a write to the evidence machine. The separate file is the forensically correct
form. On macOS both live inside `ForenSight.app/Contents/MacOS/`, with a wrapper script beside the
bundle so `./ForenSight scan …` still works from a terminal.

**Total: ≈2.6 GB with one version, ≈2.7 GB with two.** A 64 GB stick is ample; 32 GB is comfortable.
NSRL is **93% of the bytes** — it is the only component whose size is worth a conversation.

## 4.1a The `cases/` folder — default output, and why it lives at the root

**The per-case folder already exists.** `ScanRunner` does
`Path.Combine(output, CaseNumber.ToFolderName(caseNumber))`, so `--output ./cases --case-number
2026-CF-0042` already produces `cases/2026-CF-0042/`, and it already refuses to overwrite a folder that
holds a completed scan. What is missing is only the **default**: `--output` is currently `Required =
true` with no default, so every operator invents their own location.

**The change:** default `--output` to `<medium root>/cases` — the directory beside the binary, resolved
the same way `SidecarBase` resolves the sidecar. An explicit `--output` still wins and is never
second-guessed.

**Why at the medium root and not inside `versions/`** — the same four reasons as `sidecar/`, plus one
that matters more than all of them:

- **Case data must survive an update.** If cases lived under `versions/1.3.0/`, updating would appear
  to delete an investigator's completed work. That is the single worst failure this product could have.
- **And it must survive a rollback.** Cases produced by 1.4.0 stay readable after rolling back to 1.3.0.
- Evidence output and program files are different things with different retention, different backup
  rules and different chain-of-custody handling. Keep them apart.

**Three notes for the customer docs:**

1. **`cases/` on the tool medium is a staging area, not an archive.** Copy completed cases off to
   lab storage; do not let a stick accumulate a year of evidence. Budget the medium accordingly — one
   `facts.json` on a full scan is not small.
2. **`cases/` is the one directory on the medium ForenSight writes to** (plus `.forensight-state` and,
   on update, `versions/`). Everything else it touches is read-only. That sentence belongs in the
   footprint disclosure.
3. **Writing to the tool medium is never writing to the target.** The read-only pillar is about the
   machine under examination; the stick is ours. These are routinely confused in review.

## 4.2 Why `sidecar/` sits outside `versions/`

Four reasons, in order of how much they'd hurt to get wrong:

1. **Duplication.** Inside `versions/`, keeping one old build doubles the install to 4.7 GB. Keeping two
   makes it 7 GB.
2. **Different clocks.** Code ships when a bug is fixed; NSRL ships four times a year; YARA Forge ships
   weekly. Coupling them means a 2.4 GB transfer to deliver a 3 MB fix.
3. **Zero code required.** `SidecarBase.Resolve()` already walks *ancestor* directories looking for a
   `sidecar/` folder. `versions/1.4.0/ForenSight.exe` finds `E:\ForenSight\sidecar\` on its own. This
   layout works today, unchanged.
4. **Rollback semantics.** Rolling back the code must not roll back the malware hashes. An examiner
   returning to a validated build still wants current intelligence. (Disclosed per §1.5.)

## 4.3 How the GBs actually reach a customer

The binary is easy — it is small, signed, and inert without a licence, so email or a public download
link both work. The 2.4 GB of data is the real question. Three options, and a recommendation:

| Option | Size to move | Verdict |
|---|---|---|
| Ship a pre-provisioned stick | 0 (it's in the post) | Best for a first sale or a procurement that expects hardware. Charge for the media. |
| Thin bundle download + one command for NSRL | ~250 MB | Originally recommended here; **NOT the default any more.** Keep available. |
| **Full 2.6 GB download** | 2.6 GB | ✅ **THE DEFAULT — operator decision, 2026-09-24.** Offline-first tool, field investigators: zero setup friction beats 2.35 GB of transfer. See Part 5's answered calls for the NSRL redistribution obligation this creates. |

**The recommended route:** ship a **thin bundle** — everything *except* NSRL, about 250 MB — as the
standard download. The customer then runs one documented command to add known-good hashes from NIST
directly:

```bash
python3 tools/provision-sidecar.py --out ./sidecar --only nsrl \
    --nsrl-sqlite /path/RDS_2026.09.1_modern_minimal.db
```

This is the laziest option *and* the cleanest one legally: NIST is the authoritative source, so you are
not redistributing a 2 GB US Government dataset, which quietly sidesteps a `Planning.md` §17
redistribution question you would otherwise have to answer in the notices table. The customer also ends
up recording the RDS release version themselves — which is exactly what they will need to name in court
when asked how they knew a file was benign.

## 4.4 The customer's whole lifecycle, end to end

```
Buy       →  download ForenSight-1.4.0-<os>.zip, extract to the stick/SSD
Bind      →  run `ForenSight license request` FROM THAT DEVICE  →  email forensight-request.json
Licence   →  you issue on the offline station  →  email back license.forensight  →  they drop it beside the exe
Data      →  extract the thin sidecar bundle; add NSRL from NIST with one command
Verify    →  `ForenSight license status` → Valid (RUNNABLE);  a smoke scan → read footprint.json
Use       →  `ForenSight scan … --case-number …`  →  lands in cases/<case-number>/ by default
Update A  →  at HQ, on a connected machine: Check for Updates → verify → install → `update stage --to E:\`
Update B  →  anywhere: you email forensight-1.5.0-<os>.zip  →  `ForenSight update apply`
             …either way the licence is unaffected — the medium did not change
Rollback  →  `ForenSight update rollback`  →  pointer flips to 1.4.0, still licensed, cases/ untouched
Data upd. →  quarterly NSRL, weekly YARA — `provision-sidecar.py`, independent of code version
Renew     →  annually: same request/issue round trip, new expiry, drop the new file in
```

---

# PART 5 — BUILD ORDER

Nothing here is large. The dependencies matter more than the effort.

Split by phase, because Phase 0 (internal testing, unsigned) changes the order materially.

### Phase 0 — get it running off a real stick on real machines

This is the immediate goal. No certificates, no server, no customers.

| Order | Items | Depends on | Note |
|---|---|---|---|
| ~~**1**~~ | ~~**U1** — dynamic version~~ | — | ✅ **DONE 2026-09-23.** `Directory.Build.props` sets `<Version>0.9.0</Version>` once; `BuildInfo.ToolVersion` reads it back from the assembly; `ScanRunner` no longer hardcodes `"1.0.0"`. Verified: `--version` → `0.9.0`. **P5's icon half is still open.** |
| ~~**2**~~ | ~~**P2** — sidecar per-RID binaries~~ | — | ✅ **DONE 2026-09-23.** All 5 yara binaries + all 4 OCR bundles + both AVMLs present and arch-verified. §3.5. |
| ~~**3**~~ | ~~**U2d** — default `--output` to `<medium>/cases`~~ | — | ✅ **DONE** `fd2afe1`. Resolves via `ToolMedium.Root()`. |
| ~~**3b**~~ | ~~**P5 icon half**~~ | — | ✅ **ALREADY DONE** before this chapter — `<ApplicationIcon>` was committed on both the CLI and GUI projects all along. Verified by parsing a cross-published win-x64 PE: all 7 icon sizes and both version strings are embedded. **Not yet eyeballed rendering in Windows Explorer** — someone on Windows should confirm once. |
| ~~**4**~~ | ~~**P1** — GitHub Actions matrix, unsigned~~ | — | ✅ **DONE** `4477901`. actionlint clean. |
| ~~**5**~~ | ~~**P3** — `tools/verify-bundle.sh`~~ | — | ✅ **DONE** `4477901`. Proven to fail in three seeded scenarios, not merely to pass. |
| ~~**6**~~ | ~~**U4 + U2** — bundle builder + apply/rollback/status~~ | — | ✅ **DONE** `fd2afe1`. Route B only; no network code exists. |

**Phase 0 is complete.** You can build a stick, plug it into a Windows/macOS/Linux box, run a real
scan, and update or roll it back by hand. Remaining Phase 0 caveat: the Release publish still fails
`FSG8001` by design until the signing station regenerates the anchors (L4) — use the workflow's
`workflow_dispatch` Debug input for a Phase 0 smoke build, which is the guard's own sanctioned bypass.

### Decisions the build surfaced — these need your call

| # | Decision | Recommendation |
|---|---|---|
| D1 | ~~**One key roots both licences and bundles.**~~ ✅ **DECIDED AND BUILT `4df6e33` (2026-09-24).** SPLIT. A second Ed25519 keypair (`release-pubkey.bin`) signs update-bundle manifests and the acquirer manifest; the licence key keeps licences and entitlement sealing. Rationale: a leaked licence key costs revenue, a leaked release key ships malware to an LEA. See `docs/manual/17-trust-anchor-ceremony.md` §17.0(a). |
| D2 | ~~**The RAM-acquirer capability is gated by file presence, not by the footprint.**~~ ✅ **CLOSED (2026-09-24).** `crossplatform.ramacquisition` now ATTESTS the acquirer without acquiring: its existing `--capture-ram` opt-out branch resolves the acquirer through the same per-OS spec the real capture path uses, hashes it, and runs that digest through `AcquirerManifest.VerifyDigest` — the real refuse-to-exec gate — then records ONE footprint line naming the filename, resolved location, SHA-256 and PASSED/FAILED with the verifier's own reason. No flag was added (the opt-out branch is the path the gate already hits), nothing is spawned, no driver is loaded, no file is written and no Fact is emitted. `tools/verify-bundle.sh` now asserts that line like every other capability, failing loudly and distinctly on a FAILED signature/digest, an ABSENT acquirer, a wrong-architecture probe and a module that never ran; the bundle file-presence check is kept because it names the missing file. macOS stays `n/a by design`. | The one hole in the gate is closed — a stale or mismatched signed manifest (live since the acquirer manifest moved to the RELEASE key in `4df6e33`) now fails the release instead of the scene. |
| D3 | **`apply` never deletes old versions.** N-1 retention is described in §4.1 but not implemented — a stick accumulates every version installed until an operator removes a folder by hand. | Add pruning with an explicit `--keep N`, **defaulting to N-1 (operator decision, 2026-09-24)**, before shipping to customers. At ~120 MB a version this is slow-motion, not urgent. |
| D4 | **The rollback floor is read from the *current* version's manifest**, not the maximum across all installed versions. | Correct as built: the newest thing installed states the floor. A max-across-all rule would let a long-dead version pin a medium forever. Flagged because it is a security-relevant choice worth a second opinion. |
| D5 | **`rollback --to <version>` was added beyond the brief.** Without it the product had a one-way door — `apply` refuses to reinstall over an existing version folder, so a lab that rolled back had no supported way forward. | Keep. Same floor check applies. |
| D6 | **Bundle zips carry a fixed 1980 timestamp** for reproducibility, so installed files show a 1980 mtime. | Keep — determinism is worth more than cosmetic mtimes, and it does not affect code signing. |
| D7 | ~~**`THIRD-PARTY-NOTICES.md` does not exist**~~ ✅ **WRITTEN `347865b`; both BLOCKERS since closed** — §2.1 GPL (`fb5e1d4`) and §2.2 PdfPig provenance (`9b0c5cc`). Still a PRE-RELEASE DRAFT: 20 UNVERIFIED items in §9, and licence texts do not yet ship. | Remaining work is §9 plus a `licenses/` directory in the bundle; §3.5's attribution gate can now be written and should gate on both. |

### Phase 1 — first real customer

| Order | Items | Depends on | Note |
|---|---|---|---|
| **7** | **L0** — verify `SerialReaderLinux` on real Linux hardware with a real stick | — | §2.1a. **Blocking for Linux licensing.** Start it early; it needs hardware, not code. |
| **8** | **L1/L2** — `license request` / `license issue` | — | Can run in parallel with everything above. |
| **9** | **L3/L4/P8** — offline signing station, real anchors, **salt swap**, pins updated, issuance ledger | 8 | **Blocking for any real release.** The salt is swapped exactly once, here, forever (§2.5). |
| **10** | **P4** — code signing: Apple Developer ID + notarize + **staple** first, Windows OV second | 9 | §3.3.1. **Start the Apple Developer enrolment before you need it** — identity validation is the slow part. |
| **11** | **U5 (remaining half)** — name the installed/current version and pointer state in `ScanMetadata`, not just the rollback disclosure | 1, 6, 9 | U3, P6 and P7 are **done** — U3 and P7 in `fd2afe1`/`4477901`, P6 in `6954c68`. All that is left of this row is the report header naming which installed build ran. |

### Phase 2 — the online channel

| Order | Items | Depends on | Note |
|---|---|---|---|
| **12** | Download endpoint + **U2b** (`update check` / `stage`) + **U2c** (no-socket test) | 6, 10 | Route A. Deliberately last: Route B already delivers updates, so this is convenience. Do not ship `check` without `U2c`. |
| **13** | **L5** — GUI Licensing tab ✅ **DONE `86e59a2`, ahead of its phase**; the GUI's own "Check for Updates" button remains | 8, 12 | The OUTRIDER-shaped surface. Only the update-check button is left, and it depends on row 12. |

## Three calls that were yours — ANSWERED by the operator, 2026-09-24

**1. Default download: FULL BUNDLE (~2.6 GB), overriding §4.3's thin-bundle recommendation.**
Reasoning: ForenSight is offline-first and used by field investigators; a bundle that works the moment
it is extracted beats one that needs a documented NIST fetch before its known-good suppression works.
Setup friction on-scene is worth more than 2.35 GB of transfer at point of sale. Keep the thin bundle
**available** for customers who want it, exactly as §4.3 says AXIOM keeps both.

> **The consequence this choice creates, and it is not optional.** Shipping NSRL ourselves means
> **redistributing a US Government dataset**, which the thin route deliberately avoided. Two things
> follow: (a) `Planning.md` §17's redistribution question must be answered in
> `THIRD-PARTY-NOTICES.md` for the NSRL RDS, not sidestepped; (b) **the exact RDS release that
> produced `nsrl-modern-minimal.hashidx` becomes OURS to record, not the customer's.** It is
> currently recorded nowhere, and it is the answer to "how did you know this file was benign" in
> court. Close both before the first full bundle ships.

**2. Version retention: N-1** — the current version plus one previous. A safety net to roll back
without clogging the medium (≈120 MB per version). This is what D3's `--keep N` should default to.

**3. Update server (Phase 2, after code signing P4): secure static hosting over HTTPS, serving two
plain files** — a version manifest and the bundles. No application server, no API, no database. To be
stood up when Phase 2 starts, not before; Route B already delivers updates without it.

*Previously on this list and now answered: the Windows CA question is deferred with P4 (§3.3.1), and
Azure Trusted Signing's US/CA/EU/UK-only restriction only matters when you reach step 10.*
