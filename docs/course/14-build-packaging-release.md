# 14 — Build, packaging & release

The first time anyone tried to build a ForenSight release on GitHub Actions, it had **never once
succeeded**. Every job died at `MSB3030`, because a test fixture was gitignored while the test project
still referenced it. When that was fixed, tag `v0.9.0` still produced no build. 94 licence-related test
failures turned out to be a lid on a dozen unrelated bugs, each invisible from the developer's Mac:
Windows line endings, Git Bash rewriting `/p:` into a path, a missing `shasum`, and a Windows collector
that hung the suite by rebuilding a whole-volume index seven times. Run `36211528397` was the first in
the repository's history to pass on all four RIDs (runtime identifiers, section 3 below), and `v0.9.1` was tagged from it. Two days later, the
`v0.9.5` tag was **moved** after a race in one test failed only on the win-x64 runner. Meanwhile,
every full release run costs real money on a $10 budget. This chapter covers how a C# solution becomes
six self-contained programs, a DMG, a zip laid out like a USB drive, and a GitHub Release, and what
each step taught.

---

## Learning goals

After this chapter you can:

- Explain what `dotnet build` and `dotnet publish` produce, and the difference between Debug and Release, framework-dependent and self-contained, single-file and NativeAOT.
- Pick runtime identifiers (RIDs), and explain why ForenSight ships six of them instead of one universal binary.
- Explain why native libraries such as `e_sqlite3` must ship **beside** the executable in a forensic tool.
- Read `.github/workflows/release.yml` and explain the matrix, the test filter traits, the anchor swap, and why the release job only runs for tags.
- Cut a release: the version-bump pattern, tagging, and what to do when a tag build fails.
- Update a field SSD safely, verifying checksums and proving the licence, sidecar and cases were untouched.
- Estimate CI cost, and explain why architecture-neutral managed code still needs care with byte order.
- Describe the planned final phase (icons, code signing, EDR compatibility) and why the rule is "sign, don't evade".

## Prerequisites

- [Chapter 2 — Architecture](02-architecture.md): the project layout (`Core`, `Modules`, `Cli`, `Gui`, `report-template`).
- [Chapter 7 — The HTML report](07-report-frontend.md): what `template.html` is.
- [Chapter 12 — Testing & verification](12-testing-and-verification.md): traits and real-host tests.
- [Chapter 13 — Licensing & cryptography](13-licensing-and-cryptography.md): trust anchors and the `FSG8001` guard.

---

## Theory, basic → advanced

### 1. From source to something runnable

C# compiles to **IL** (intermediate language), which is CPU-independent bytecode stored in `.dll`
assemblies. At run time, the .NET runtime's **JIT** (just-in-time compiler) turns IL into machine
code for whatever CPU it is running on. That gives you three layers:

```
.cs source ──(Roslyn compiler)──► IL in .dll ──(JIT at run time, or AOT ahead of time)──► x64 / ARM64 machine code
```

- **`dotnet build`** compiles your projects into IL, which you run with an installed runtime. It is for development.
- **`dotnet publish`** produces a deployable folder, and has options for how much of the runtime to bring along.

**Debug vs Release** is a *configuration*. Debug disables optimisations and emits full symbols, so
you can step through code. Release optimises. ForenSight adds a third meaning. The trust-anchor
guard (`Directory.Build.targets`) only runs for `Configuration == Release`, so on a dev machine
**`publish -c Release` fails by design** (`FSG8001`), and developers publish `-c Debug` for VM
testing. ([Chapter 13](13-licensing-and-cryptography.md) explains why.)

### 2. Deployment models

| Model | What's in the folder | Target needs | ForenSight? |
|---|---|---|---|
| Framework-dependent | your `.dll`s + a small launcher | the .NET runtime installed | ❌ an evidence machine has no guaranteed runtime and must not be changed |
| **Self-contained** | your code + the whole .NET runtime | nothing | ✅ |
| **Self-contained + single-file** | one executable bundling managed code and runtime (+ native libs beside it by default) | nothing | ✅ **what ships today** |
| NativeAOT | one native executable, no IL, no JIT | nothing | 🟠 planned (pkg-4), not done |

**Single-file** is a *bundle*: the apphost executable has the managed assemblies appended to it and
maps them at startup. Since .NET 6 the runtime is prelinked into the bundle, so managed code does
not need to be extracted to disk. There is an important exception. **Native libraries** (C/C++
`.dll`/`.so`/`.dylib`) are *not* bundled by default. They sit beside the executable. You can force
them in with `IncludeNativeLibrariesForSelfExtract=true`, but then the bundle **extracts them to a
temp directory on the machine where it runs**. On a seized computer, that is a write to evidence.

**NativeAOT** compiles IL to native code at publish time. That gives fast startup, a smaller
footprint and no JIT. The cost is that anything relying on runtime code generation or unbounded
reflection breaks: classic `System.Text.Json` reflection, dynamic proxies, `Assembly.Load`. The
compiler must see every type it will ever need. That is why ForenSight's JSON is **source-generated**
(`LicensingJsonContext`, `ForenSightJsonContext`), and why every library project sets
`<IsAotCompatible>true</IsAotCompatible>`, which turns on the AOT and trim analysers as warnings.

**Trimming** removes unused IL from a self-contained publish to shrink it. It uses the same "can the
compiler prove this is unused?" analysis, so it carries the same reflection hazards. NativeAOT always
trims.

**InvariantGlobalization** (set in every ForenSight project) drops the ICU culture data. Formatting
becomes culture-neutral, which you want for evidence timestamps anyway, and the runtime no longer
needs `libicu` on Linux targets.

### 3. Runtime identifiers (RIDs)

A **RID** names a target platform as `os-arch`. For example `win-x64`, `win-arm64`, `linux-x64`,
`linux-arm64`, `osx-x64` and `osx-arm64`. Since .NET 8 the SDK only considers portable,
non-distro-specific RIDs, so there is no `ubuntu.22.04-x64` any more. A self-contained publish is
per-RID, because the runtime inside it is native code for one OS and one CPU.

Why not one universal binary? The `Planning.md` §16 answer is that Magnet OUTRIDER ships dedicated
per-OS builds too, and a "detect the OS and exec the right thing" launcher is one more moving part.
macOS *could* merge `osx-x64` and `osx-arm64` into a universal Mach-O with `lipo`. ForenSight ships
two folders instead.

### 4. x64 vs ARM64, and why managed code is "mostly" portable

IL is CPU-neutral, and a self-contained publish for `linux-arm64` runs the same C# as `linux-x64`.
What changes between architectures:

1. **Native dependencies.** SQLite, SkiaSharp (Avalonia's renderer), the tesseract binary, YARA and the RAM acquirers each need a build for each architecture. That is why the acquirer manifest pins both `forenram_x64.exe` and `forenram_arm64.exe`, and both `avml` and `avml-aarch64`.
2. **Byte order.** Every shipped CPU is **little-endian**, but the forensic *file formats* are fixed by their specification, not by the host. NTFS, EVTX and the registry are little-endian. Spotlight's store and the macOS keychain are big-endian. Code that reads a struct with `BitConverter` or `MemoryMarshal.Read<T>` gets *host* order. That happens to be right today, and would be silently wrong on a big-endian host. `System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian` states the file's order explicitly and costs nothing on a little-endian CPU. ForenSight has 435 `BinaryPrimitives` call sites across 33 files.
3. **Memory model.** ARM has a weaker memory ordering than x86. Racy code that "works" on x64 can fail on ARM. The `v0.9.5` tag failure was a timing race that surfaced on a *Windows x64* runner, which shows the general point: **run the suite on each CPU you ship.**

### 5. Versioning

**Semantic Versioning** (`MAJOR.MINOR.PATCH`): increment MAJOR for breaking changes, MINOR for
compatible features, PATCH for fixes. `0.y.z` means "initial development; anything may change",
which is exactly ForenSight's status. The release job marks any `0.*` tag as a GitHub *prerelease*.

For a forensic tool, the version number is also **evidence**. A report must name the exact build
that produced it, so an expert can say under oath which code examined the machine.

### 6. Git tags

A **tag** is a named pointer to a commit. An *annotated* tag is its own object, with a tagger, a date
and a message. Tags are how CI knows "this commit is a release". Git's own documentation, in the
"On Re-tagging" section of `git tag`, is blunt about the rule. If you have *not* pushed the tag
publicly, `git tag -f` is fine. If others may have fetched it, **don't re-tag**: use a new name,
because people must be able to trust tag names. The fact that matters is whether anyone consumed
the tag, not whether a push happened.

### 7. CI: matrices, runners and billing

GitHub Actions runs **jobs** on **runners**, which are fresh VMs. A **matrix** fans one job
definition out over a list of variables. `fail-fast: false` stops one failing leg from cancelling the
others. Hosted runners are billed per minute, rounded up per job, at different rates per OS. For a
private repository, GitHub's pricing reference lists roughly $0.006/min for Linux x64, $0.005 for
Linux arm64, $0.010 for Windows (x64 and arm64), and $0.062 for macOS. That is why the "minute
multipliers" are often quoted as Linux 1×, Windows 2×, macOS 10×.

**Native runners vs cross-compilation.** .NET can cross-publish `linux-arm64` from an x64 machine.
But a cross-compiled binary that no CI job ever *executed* has not had its tests run on that CPU.
ForenSight uses **native ARM runners** (`windows-11-arm`, `ubuntu-24.04-arm`, and `macos-latest`,
which is Apple Silicon), so the suite runs on the CPU it ships for.

### 8. Code signing, notarization and EDR

- **Windows Authenticode** embeds a signature from a certificate chained to a trusted CA, plus a timestamp countersignature so the signature outlives the certificate. SmartScreen builds *reputation* per publisher. An EV (extended validation) certificate historically bought instant reputation.
- **macOS**: `codesign` embeds a signature in the Mach-O. **Notarization** submits the binary to Apple for an automated malware check, and **stapling** attaches the ticket so Gatekeeper can validate it offline. Without a Developer ID, users see "unidentified developer" or "damaged" warnings.
- **Linux** has no gatekeeper. The practice is a detached GPG signature plus published checksums.
- **EDR** (endpoint detection and response) products flag *behaviour* and *reputation*. An unsigned self-extracting binary that spawns PowerShell and reads raw disks looks very much like malware. The answer is **legitimacy, not evasion**. Packers, in-memory loading and anti-debug are exactly what EDR hunts for. They would get the tool blocked on the machines it exists to examine, and they would be indefensible in court.

---

## In ForenSight: the practical story

### One version, set in one place

Every report used to claim "1.0.0", because the version was a string literal in `ScanRunner`. A
report that cannot name the build that produced it is, in the file's own words, "a Daubert
problem, not a cosmetic one". `Directory.Build.props` now holds the single `<Version>`. MSBuild
imports that file into every project automatically, `BuildInfo.ToolVersion` reads it back from the
assembly, and CI overrides it with `-p:Version=<tag>`.

### The version-bump pattern

Commit `23eb31f` ("release: 0.9.3") is the template the handoffs point to. It touches exactly four
files:

```
.github/workflows/release.yml   fallback version for non-tag builds
Directory.Build.props           <Version>
docs/dist/README-CLI.txt        header
docs/dist/README.txt            header
```

`72552c0` ("release: 0.9.5") repeated it. The four-file pattern is slightly fragile, because the
workflow's fallback string duplicates the props value. A one-line `grep -r "0.9.4"` before tagging
catches a forgotten file.

### Six RIDs, on native hardware

The first packaging checklist (`docs/manual/14-release-packaging.md` §1) listed four RIDs. By v0.9.3,
`win-arm64` and `linux-arm64` had been added, "built and tested on native ARM runners" (handoff
2026-09-26 §9). The project's own VMs are ARM64 (a Windows 11 ARM VM and an Ubuntu ARM VM on an
Apple-silicon Mac), and there is no x64 Windows or Linux hardware in the loop
(`docs/CROSS-OS-PARITY-CHECKLIST.md`). So **CI is the only place the x64 builds' tests ever run**.

### `e_sqlite3`: the file that must travel with the binary

A stick was built by copying only the executable. Every scan died with
`TypeInitializationException` at the first store write, which was reproduced on 2026-09-23 by
deleting `e_sqlite3`. The tempting fix, `IncludeNativeLibrariesForSelfExtract`, would unpack native
code into the **target's** temp directory. The workflow comment rejects it for the forensic reason,
and the package ships the **whole publish directory**. A second lesson came from macOS: .NET resolves
native libraries *beside the executable*. Moving them into a subfolder "fails with
`DllNotFoundException` on Skia and `TypeInitializationException` on SQLite", so the CLI in `cli/`
carries its own copy.

WHATS-LEFT pkg-4 records what *was* verified about the current (non-AOT) bundle on 16 August. It
extracts nothing to the target's `%TEMP%`, and an NTFS change-journal census of a full scan saw no
such write.

### NativeAOT: settled in the plan, deferred in practice

`CLAUDE.md` names NativeAOT as the target. What ships is self-contained single-file. The blocker
(pkg-4) is practical: an AOT `win-x64` publish needs the MSVC toolchain and Windows SDK on the build
host, and the VM had neither. The code is prepared for it. Projects set `IsAotCompatible`, JSON is
source-generated, and BouncyCastle was chosen over libsodium partly to stay pure-managed. But some
dependencies are "UNVERIFIED under `PublishAot`" (for example NPOI, per the comment at
`src/ForenSight.Modules/ForenSight.Modules.csproj:123`). The finishing-tasks memory also records a
caution: **unsigned** AOT binaries attract Defender false positives, so AOT only pays off once the
binaries are signed.

### The report template: a build within the build

The HTML report ([Chapter 7](07-report-frontend.md)) is built by Vite and inlined into one file. The
.NET build deliberately does **not** run npm, so a C# developer can build without Node. The
procedure is manual:

```bash
cd src/report-template && npm run build      # vite build && mv dist/index.html dist/template.html
cp dist/template.html ../ForenSight.Core/Resources/template.html
```

The checked-in `Resources/template.html` is embedded with `<EmbeddedResource>` in
`src/ForenSight.Core/ForenSight.Core.csproj:49`. The trade-off is a committed build artifact that can
drift from its source. In exchange, the release pipeline gets a smaller dependency surface and no npm
supply chain at release time.

### The release workflow, step by step

`.github/workflows/release.yml` is 393 lines, and around half of them are comments explaining *why*.
It is worth reading in full. Its shape:

```mermaid
flowchart TB
  T[push tag v*  or  workflow_dispatch] --> M
  subgraph M[candidate job × 6 RIDs, fail-fast off, 90 min timeout]
    V[resolve version] --> TE[dotnet test -c Release, host-bound traits excluded]
    TE --> A[install PRODUCTION anchors]
    A --> P[publish CLI + GUI, self-contained, single-file, DebugType=none]
    P --> N[must-not-ship scan]
    N --> S[stage: rename, cli/ folder, .app / desktop/]
    S --> Z[archive: zip / tar.gz / dmg]
  end
  M --> R{tag push?}
  R -- yes --> REL[release job: assemble ForenSight-ver.zip, SHA256SUMS, GitHub Release]
  R -- no --> X[artifacts only]
```

Key decisions, each with its reason written in the file:

- **Tests run before the anchor swap** (lines 103-132). The suite signs licences with the committed dev bundle, so it needs the dev anchors embedded.
- **Two trait filters** (line 128): `RequiresBoundMedia!=true` and `RequiresRealHost!=true`. A runner's virtual disk has no controller serial to bind a licence to, and a fresh runner has no user history for real-host tripwires. The step then *prints the excluded count* (lines 130-132), so a growing exclusion is visible rather than silent. The comment adds that those tests "are NOT thereby unverified": the full suite must pass on real hardware before the tag is pushed.
- **`--blame-hang --blame-hang-timeout 10m`** turns a hang into a named test and a dump. That comes from the 43 minutes spent unable to tell "slow" from "hung" (line 53 comment).
- **`-p:` never `/p:`** (lines 158-159). Git Bash on the Windows runner rewrote `/p:PublishSingleFile=true` into a path, and MSBuild saw a second project (`MSB1008`).
- **Must-not-ship scan** (lines 164-175) fails the build if the publish tree contains `dev-provisioning.json`, any production provisioning file, a licence, `*.pem/*.pfx/*.snk`, or `*.pdb`. It is "a grep, not a memory exercise". `DebugType=none` means no `.pdb` is ever produced, so the scan passes for a real reason.
- **Rename at packaging** (lines 197-200): the GUI becomes `ForenSight(.exe)` and the CLI `ForenSight-cli(.exe)`. The assembly stays `forensight` because 58 literal references depend on that name. The rename also avoids a case-insensitive collision on exFAT/NTFS between `forensight` and `ForenSight`.
- **Archive in the job that built it** (lines 260-279), because `upload-artifact` drops the executable bit. `COPYFILE_DISABLE=1` stops macOS `bsdtar` from adding `._` AppleDouble files.
- **The release job runs only for tag pushes** (lines 316-321): `if: github.event_name == 'push' && github.ref_type == 'tag'`. Debug is only reachable through `workflow_dispatch`, so *a smoke build can never become a public Release*. The job requests `contents: write` for itself alone, while the build jobs stay read-only (least privilege).
- **CI holds no signing secret** (lines 5-7). The Ed25519 root key never enters Actions. A compromised CI secret must not be able to cost every licence ever issued.

### macOS: `.app`, ad-hoc sealing and a designed DMG

A bare Mach-O cannot carry an icon, so the GUI goes into `ForenSight.app`, built by
`tools/brand/make-macos-app.sh`. The CLI stays a plain binary in `cli/` next to a double-clickable
`.command` launcher, because "a CLI in a bundle just flashes in the Dock". v0.9.2 hit **"damaged",
with no Open Anyway button**. The SDK ad-hoc-signs the bare binary, the `.app` was then built around
it, and the bundle was never re-sealed. The fix is `codesign --force --deep --sign -` followed by
`codesign --verify --strict` (`make-macos-app.sh:60-61`).

The DMG is built with **dmgbuild 1.6.7** (`release.yml:293-297`, settings in
`tools/brand/dmg-settings.py`). dmgbuild writes Finder's `.DS_Store` layout file directly. Most DMG
tools drive Finder with AppleScript, and that hangs on headless CI runners. The background art is a
3072×1920-point canvas, so resizing the window never reveals white edges. The art explains the two
supported uses, drag to Applications for local analysis or copy to USB for field triage, and warns
that **a licence binds to the drive the tool runs from**.

### The field SSD layout

The customer-facing download is **`ForenSight-<version>.zip`**, assembled in the release job
(lines 336-356) "laid out exactly like your drive":

```
ForenSight/
  README.txt  README-CLI.txt  README-LICENSE-ACTIVATION.txt
  cases/                    (empty)
  osx-arm64/  ForenSight.app   cli/ForenSight-cli
  osx-x64/    ForenSight.app   cli/ForenSight-cli
  win-x64/    ForenSight.exe + dlls   cli/ForenSight-cli.exe
  win-arm64/  …
  linux-x64/  ForenSight + .so   cli/ForenSight-cli   desktop/
  linux-arm64/ …
```

It carries **no `sidecar/` and no licence**, so unzipping it over a drive can overwrite neither. The
drive itself adds `license.forensight` (bound to that drive's controller serial), `sidecar/` (hash
sets, YARA, OCR, OUI and acquirers, which are multi-GB and partly per-OS), and whatever `cases/`
already holds. A sanity check in the job fails if the number of OS folders differs from the number
of per-RID tarballs.

### Updating the field SSD

The handoff for 2026-09-27 §5 records the procedure used for 0.9.3 and 0.9.4:

1. Download `ForenSight-<v>.zip` and `SHA256SUMS.txt` to the SSD. The boot disk had about 2 GB free, which is a practical reason too.
2. Verify: `grep "ForenSight-<v>.zip$" SHA256SUMS.txt | shasum -a 256 -c -`.
3. Unzip, then replace **only** the six OS folders and the three READMEs.
4. Hash `license.forensight`, `.forensight-hwm`, `sidecar/` and `cases/` **before and after**. They must match. For 0.9.3, the sidecar's 217 files were byte-identical.
5. Run the new CLI's `license status` from the stick. It must read `Valid (RUNNABLE)`.

This works because of a licensing property from [Chapter 13](13-licensing-and-cryptography.md). The
fingerprint is computed from the **physical disk**. The binary's bytes, its folder and the sidecar are
not inputs, so an in-place update never invalidates the licence. A freshly written stick at HQ is a
new medium and needs its own licence.

Be clear about what the checksum proves. `SHA256SUMS.txt` comes from the same release page as the
zip, so it proves *integrity in transit*, not *authenticity*. The planned bundle manifest, signed
with the release key, is what will add authenticity (`LicenseService.VerifyReleaseSignature`).

### Moving a tag after a failed run: v0.9.5

`v0.9.5` was first created on `72552c0` ("release: 0.9.5"). The win-x64 runner then failed
`ScanRunnerConcurrencyTests`. The test's footprint-order check "raced the scheduler: the second fake
signalled before its 'finished' line was recorded" (`3a08807`). Because the candidate job failed,
the tag-only release job never ran, and **no GitHub Release was ever published** for the first
`v0.9.5`. The fix was committed and the tag moved. Today `git rev-parse v0.9.5^{}` resolves to
`3a08807`.

That squares with the rule recorded when `v0.9.0` failed: *"a published tag is never rewritten"*
(handoff 2026-09-26 §8). `v0.9.0` stayed at `8bc76b8`, and the working build became `v0.9.1`. The
difference between the two cases is **whether anyone could have consumed the tag**. A tag whose
release never materialised, in a private repository with one operator, is safe to move. A published
one is not. On a team or a public repository, the safer default is still a new patch number.

### What CI costs

The free minutes of this private repository ran out on 2026-09-27, and the operator set a $10
budget. The project memory records a full six-RID run at roughly **$1.10-1.60**, about 195
"included-minute equivalents". Two macOS legs at 10× dominate, then the two Windows legs at 2×. That
led to a standing rule: **no branch check runs, and the version tag build is the single full CI run.**
Branches are verified with the full local suite plus real-host VM runs. A failed tag build costs
another ~$1.50, which is one more reason to make the local suite green before tagging.

### The planned final phase: icons, signing, EDR

Icons are done: `tools/brand/generate-icons.py` produces the `.ico`, `.icns` and hicolor PNGs, and
`<ApplicationIcon>` is set in both csprojs. Signing is **deliberately deferred**. The workflow
header states the operator decision of 2026-09-22 ("do not add signing steps, secrets or certificate
handling here until a certificate actually exists"), and ceremony note P4 defers the Apple Developer
Program and Windows certificate until the demo is accepted. The finishing-phase plan in project
memory:

- Buy an Authenticode certificate first (the biggest SmartScreen unlock), then an Apple Developer ID ($99/yr) for signing and notarization with a stapled ticket.
- Publish SHA-256 and a GPG signature for Linux.
- Submit signed builds to the Microsoft and AV-vendor false-positive portals.
- Ship a "deploying past EDR" document with allowlist-by-hash and allowlist-by-publisher steps.
- **Never** use in-memory unpacking, packers or LOLBin-style spawning. The one PowerShell shell-out that remains, in the Windows serial reader (lic-1), is itself on the list to replace with a native WMI/SetupAPI read.

Signing also fixes a real bug. macOS privacy grants (TCC) attach to a code identity. An ad-hoc
signature changes on every build, so every update silently loses the Removable Volumes grant. A
Developer ID's designated requirement (team + bundle ID) is stable across builds.

---

## In the code

### `Directory.Build.props`: the one version

`Directory.Build.props:13-25`

```xml
<PropertyGroup>
  <Version>0.9.5</Version>
  <Product>ForenSight</Product>
  ...
  <AssemblyTitle>ForenSight Forensic Triage</AssemblyTitle>
  <IncludeSourceRevisionInInformationalVersion>false</IncludeSourceRevisionInInformationalVersion>
</PropertyGroup>
```

- MSBuild imports `Directory.Build.props` automatically into every project below that folder, so it is the right place for solution-wide properties.
- `AssemblyTitle` becomes the "File description" in Windows' Properties dialog. The comment (lines 19-20) explains why: without it, Windows shows the bare filename, which "looks like unsigned malware to an examiner inspecting their tools".
- `IncludeSourceRevisionInInformationalVersion=false` stops the SDK appending `+<commit-sha>`. The report then shows "0.9.5", a string "an operator can actually read out over a phone".

### The CLI project

`src/ForenSight.Cli/ForenSight.Cli.csproj:3-15`

```xml
<TargetFramework>net8.0</TargetFramework>
<IsAotCompatible>true</IsAotCompatible>
<InvariantGlobalization>true</InvariantGlobalization>
<AssemblyName>forensight</AssemblyName>
<ApplicationIcon>$(MSBuildThisFileDirectory)../../assets/brand/forensight.ico</ApplicationIcon>
```

There is no `PublishAot`, no `PublishSingleFile` and no `RuntimeIdentifier` here. Those are passed on
the command line by the workflow, which keeps `dotnet build` fast and portable for development.

### Version resolution and the test step

`.github/workflows/release.yml:91-100` and `:123-132`

```yaml
if [ "${GITHUB_REF_TYPE:-}" = "tag" ]; then
  version="${GITHUB_REF_NAME#v}"
else
  version="0.9.5"
fi
...
dotnet test tests/ForenSight.Tests -c Release --filter "RequiresBoundMedia!=true&RequiresRealHost!=true" \
  --logger "console;verbosity=normal" --blame-hang --blame-hang-timeout 10m
```

`${GITHUB_REF_NAME#v}` is shell parameter expansion that strips a leading `v`: `v0.9.5` → `0.9.5`.
The filter uses xUnit **traits**, which are key/value labels on tests such as
`[Trait("RequiresBoundMedia","true")]`, and the `vstest` filter syntax (`!=`, `&`, `|`).

### The anchor swap, then publish

`.github/workflows/release.yml:137-161`

```yaml
- name: Install production trust anchors
  run: ./run-ceremony.sh --install-anchors
- name: Publish
  run: |
    for proj in src/ForenSight.Cli/ForenSight.Cli.csproj src/ForenSight.Gui/ForenSight.Gui.csproj; do
      ...
      dotnet publish "$proj" -c "${{ inputs.configuration || 'Release' }}" -r ${{ matrix.rid }} \
        --self-contained -p:PublishSingleFile=true -p:DebugType=none \
        -p:Version=${{ steps.version.outputs.version }} -o "$out"
    done
```

`--install-anchors` copies the **public** production artefacts from `assets/release-anchors/` into
`src/ForenSight.Modules/Resources/` (`run-ceremony.sh:107-118`). No private material exists in CI.
Then the `Release` publish runs the `FSG8001` guard, which now passes because the embedded files match
the allowlisted pins. `${{ inputs.configuration || 'Release' }}` means a tag push (which has no
inputs) is always Release.

### The release job's guard

`.github/workflows/release.yml:318-326`

```yaml
release:
  needs: candidate
  if: github.event_name == 'push' && github.ref_type == 'tag'
  runs-on: ubuntu-latest
  permissions:
    contents: write
```

`needs: candidate` waits for **every** matrix leg. With `fail-fast: false`, one failing RID still
lets the others finish (so you learn what built), but it blocks the release job. A half-released
version is impossible.

### Explicit byte order

`src/ForenSight.Modules/analyzers/HashSetStore.cs:138-143` documents the reasoning:

```csharp
/// The HEADER is the only part carrying multi-byte integers, so it is the only endianness risk, and
/// it is pinned explicitly LITTLE-ENDIAN via <see cref="BinaryPrimitives"/> on both read and write.
/// <c>BitConverter</c> / <c>MemoryMappedViewAccessor.Read&lt;T&gt;</c> are deliberately NOT used for
/// header fields — both are host-endian by definition and would read garbage on a big-endian host.
```

The same pattern runs through every on-disk parser. For example,
`src/ForenSight.Modules/windows/EvtxParser.cs:93-94` reads the EVTX oldest/current chunk numbers with
`ReadUInt64LittleEndian`, and `WindowsRawVolumeReader.cs:1886` reads NTFS file references the same
way.

---

## Terms

| Term | Plain-English meaning | Where it shows up in ForenSight |
|---|---|---|
| IL | CPU-neutral bytecode that .NET compiles C# into | every `.dll` before publish |
| JIT / AOT | Compile to machine code at run time / at build time | JIT today; NativeAOT planned (pkg-4) |
| Self-contained | The publish includes the .NET runtime itself | every shipped RID |
| Single-file | Managed code + runtime bundled into one executable | `-p:PublishSingleFile=true` |
| Native library | C/C++ code loaded by .NET (`.dll/.so/.dylib`) | `e_sqlite3`, Skia |
| IncludeNativeLibrariesForSelfExtract | Bundle native libs and extract them to temp at run time | rejected: a write to the target |
| Trimming | Removing unused code at publish | implied by AOT; reflection hazard |
| InvariantGlobalization | No culture data; culture-neutral formatting | every csproj |
| RID | Runtime identifier, `os-arch` | six in the matrix |
| Endianness | Byte order of multi-byte numbers | `BinaryPrimitives` in parsers |
| Directory.Build.props/.targets | MSBuild files auto-imported by every project below | version; `FSG8001` guard |
| SemVer | `MAJOR.MINOR.PATCH` versioning | `0.9.x` = prerelease |
| Annotated tag | A git tag object with author, date and message | `v0.9.x` |
| Matrix job | One CI job definition fanned out over variables | `candidate` × 6 |
| Trait | A label on a test used for filtering | `RequiresBoundMedia`, `RequiresRealHost` |
| Ad-hoc signature | A code signature with no identity (`codesign -s -`) | `.app` sealing today |
| Notarization / stapling | Apple's malware check / attaching its ticket for offline validation | planned |
| Authenticode | Windows code signing with a CA-issued certificate | planned |
| dmgbuild | A Python tool that builds DMGs without driving Finder | `release.yml:293` |
| SHA256SUMS | A list of file hashes for integrity checks | release page, SSD update |

---

## What we could have done differently

**Set up CI on day one.** CI first succeeded on 2026-09-26, about ten weeks into a project begun on
2026-07-15. A dozen bugs that only Windows or a clean clone could reveal (line endings, `/p:`
mangling, host-state assumptions in tests, a gitignored fixture) all queued up behind one another.
A single cheap Linux job running on every push from week one would have surfaced the clean-clone
problems immediately. **Next time:** a minimal Linux check job from the first commit, and the full
matrix only on tags. That is roughly the budget rule this project arrived at anyway.

**Self-hosted runners.** An Apple-silicon Mac mini as a self-hosted runner would remove the 10×
macOS multiplier, and it could also host ARM Linux and Windows VMs. The trade-off is maintenance, and
the security of running CI on a machine near the signing key. Given that last point, hosted runners
were the right call here.

**NativeAOT from the start.** Starting AOT early would have forced every dependency choice through
the AOT analyser immediately. The price is a slower inner loop and toolchain setup on each OS.
Deferring was reasonable. The risk is that NPOI or Avalonia turns out to be un-AOT-able late.

**One universal zip vs per-OS.** Shipping the six-folder zip made updating a field drive a copy
operation, and customers asked for exactly that. The per-OS archives remain for single-platform
users. This worked well.

**Industry comparison.** KAPE ships as a zip of signed EZ Tools binaries plus text targets and
modules. Velociraptor ships one signed static Go binary per OS/arch, with the configuration embedded
by "repacking". Magnet OUTRIDER ships signed per-OS builds and relies on vendor reputation with AV
companies. ForenSight's per-OS self-contained folders are closest to Velociraptor's model. Its
missing piece is the signing.

---

## Common mistakes & how we caught them

1. **Gitignored test fixture** referenced by the test csproj, so CI never succeeded (`MSB3030`). Caught only by CI's clean clone. Fixed in `8bc76b8` by committing the dev fixtures, which are *test data*; their public halves are the dev anchor.
2. **Windows `autocrlf`** added `\r` to raw-string fixtures and nearly broke the signed text manifest. Fixed with `.gitattributes`.
3. **`/p:` rewritten by Git Bash** into a path (`MSB1008`). Use `-p:`.
4. **Git Bash has no `shasum`**, so the anchor-hash record printed blank. `run-ceremony.sh` now picks `sha256sum` or `shasum`.
5. **A single-binary stick** without `e_sqlite3` died at the first store write. The whole publish directory now ships.
6. **"Damaged" macOS app**: the bundle was never re-sealed after assembly. Fixed with `codesign --force --deep --sign -`.
7. **`upload-artifact` loses the exec bit**. The workflow archives inside the building job.
8. **A timing race that only one runner saw** (`3a08807`) moved the `v0.9.5` tag. Earlier, a GIF test that timed itself with a stopwatch was changed to count frames, and every other wall-clock bound was measured at ≥5× headroom on win-x64. Lesson: CI runners are slower and noisier than your laptop, so a test must wait for events, not for durations.
9. **A seven-fold `$MFT` index rebuild hung the Windows suite** on a runner's large `C:` but not on the small VM. The handoff's line to remember: *"A seized developer workstation looks like the runner, not the VM."*
10. **Stale docs.** `docs/manual/14-release-packaging.md` §1 lists four RIDs and §5 a denylist-only guard. Both are out of date against the workflow. Treat the workflow and `Directory.Build.targets` as the source of truth.

---

## Self-check

1. What does a self-contained publish include that a framework-dependent one does not?
<details><summary>Answer</summary>The .NET runtime itself, so the target needs nothing installed.</details>

2. Why does `publish -c Release` fail on a dev checkout while `-c Debug` succeeds?
<details><summary>Answer</summary>The <code>FSG8001</code> guard runs only for Release and requires the embedded anchors to match the production pins; the repo embeds dev anchors.</details>

3. Why is `IncludeNativeLibrariesForSelfExtract` forbidden?
<details><summary>Answer</summary>It extracts native libraries to a temp directory on the machine running the tool, which is the seized target. That is a write to evidence.</details>

4. Name the six RIDs in the matrix.
<details><summary>Answer</summary>win-x64, win-arm64, linux-x64, linux-arm64, osx-arm64, osx-x64.</details>

5. Why run ARM tests on native ARM runners instead of cross-compiling?
<details><summary>Answer</summary>A cross-compiled binary is never executed, so its tests never run on the CPU it ships for. Native runners run the suite there.</details>

6. Why use `BinaryPrimitives.ReadUInt32LittleEndian` instead of `BitConverter.ToUInt32`?
<details><summary>Answer</summary><code>BitConverter</code> uses host byte order. The file format's order is fixed by its spec, so stating it explicitly stays correct on any host.</details>

7. Which two traits does CI exclude, and why is that not a gap in verification?
<details><summary>Answer</summary><code>RequiresBoundMedia</code> (a runner has no storage serial) and <code>RequiresRealHost</code> (no real user history). The full suite must pass on real hardware before tagging, and the excluded count is printed.</details>

8. Why does the anchor swap happen after the tests, not before?
<details><summary>Answer</summary>Tests sign with the dev bundle and verify against the embedded anchor, so they need the dev anchors. Publishing needs production anchors.</details>

9. How does the workflow guarantee a Debug smoke build never becomes a public Release?
<details><summary>Answer</summary>Debug is only selectable via <code>workflow_dispatch</code>, and the release job runs only when <code>github.event_name == 'push' && github.ref_type == 'tag'</code>.</details>

10. When is it acceptable to move a tag, and why was `v0.9.5` moved but `v0.9.0` not?
<details><summary>Answer</summary>When nobody could have consumed it. The first v0.9.5 run failed before the release job, so nothing was published. v0.9.0 was left in place, and the next working build became v0.9.1.</details>

11. What three things are hashed before and after an SSD update, and why must they match?
<details><summary>Answer</summary><code>license.forensight</code> (and <code>.forensight-hwm</code>), <code>sidecar/</code> and <code>cases/</code>. The update must replace only tool folders, never the licence, the reference data or existing case output.</details>

12. Why does an in-place update not invalidate the licence?
<details><summary>Answer</summary>The fingerprint comes from the physical controller serial. The binary, its folder and the sidecar are not inputs.</details>

13. What dominates the cost of a full release run, and what rule followed?
<details><summary>Answer</summary>The macOS legs (about 10× Linux per minute), then Windows (2×). The rule: no branch check runs; the tag build is the only full CI run.</details>

14. Why is "sign, don't evade" also a court argument, not just an EDR one?
<details><summary>Answer</summary>Packers, anti-debug and in-memory loading are malware tradecraft. A forensic tool that resists inspection cannot be explained or defended by an examiner under cross-examination.</details>

---

## Hands-on exercises

1. **Publish two ways and compare.** Run `dotnet publish src/ForenSight.Cli -c Debug -r osx-arm64 --self-contained -p:PublishSingleFile=true -o /tmp/sf`, then the same without `PublishSingleFile` into `/tmp/multi`. Compare file counts and sizes, and find `libe_sqlite3.dylib` in both.
2. **Break the stick on purpose.** In `/tmp/sf`, rename `libe_sqlite3.dylib`, run a dev-licensed scan of a scratch folder, and read the exception. Restore the file.
3. **Read the workflow as a reviewer.** For each step in `release.yml`, write one sentence on what failure it prevents. Which step would you remove first to save CI minutes, and what would you lose?
4. **Endianness audit.** `grep -rn "BitConverter.ToU\?Int" src/ForenSight.Modules` and classify each hit as host data (fine) or file-format data (should be `BinaryPrimitives`).
5. **Dry-run a release bump.** On a scratch branch, apply the `23eb31f` pattern for a pretend `0.9.6`, then `grep -rn "0\.9\.5"` to find anything you missed. Do not push a tag.
6. **Cost model.** Using the per-minute prices in Further reading and a guessed duration per leg, estimate one full matrix run, then the saving from dropping `osx-x64`.

---

## Further reading

- [Microsoft Learn — Single-file deployment](https://learn.microsoft.com/en-us/dotnet/core/deploying/single-file/overview): how bundling works, including native libraries and `IncludeNativeLibrariesForSelfExtract`.
- [Microsoft Learn — Native AOT deployment](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/): limitations (reflection, dynamic loading) and toolchain prerequisites per OS.
- [Microsoft Learn — Trim self-contained deployments](https://learn.microsoft.com/en-us/dotnet/core/deploying/trimming/trim-self-contained): what trimming removes and why reflection breaks it.
- [Microsoft Learn — .NET RID catalog](https://learn.microsoft.com/en-us/dotnet/core/rid-catalog): the portable RID graph and the .NET 8 change to non-distro RIDs.
- [GitHub Docs — Running variations of jobs (matrix)](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/run-job-variations): `include`, `fail-fast` and matrix mechanics.
- [GitHub Docs — Actions runner pricing](https://docs.github.com/en/billing/reference/actions-runner-pricing): per-minute rates by OS and architecture, and rounding per job.
- [Semantic Versioning 2.0.0](https://semver.org/): the spec, including what `0.y.z` means.
- [git-tag — "On Re-tagging"](https://git-scm.com/docs/git-tag): Git's own guidance on when a tag may be moved.
- [dmgbuild documentation](https://dmgbuild.readthedocs.io/): building designed DMGs without driving Finder.
- [Apple — Notarizing macOS software before distribution](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution): Developer ID, notarization and stapling.
- [Microsoft Learn — Authenticode signing](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/authenticode): how Windows code signing and timestamping work.
