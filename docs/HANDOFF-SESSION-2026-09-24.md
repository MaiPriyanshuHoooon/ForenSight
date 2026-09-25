> **SUPERSEDED by `docs/HANDOFF-SESSION-2026-09-26.md`.** The ceremony has since been
> executed and the packaging reshaped around the GUI. Kept for the history of how the
> chapter got here; read the newer one for current state.

# Handoff — 2026-09-24 (updates / licensing / publishing chapter)

Written to close a long session. Everything below is committed on `main`; the tree is clean.

## Where the chapter stands

The governing document is **`docs/PLAN-SHIP-UPDATES-LICENSING-PUBLISHING.md`**. Read Part 5 for the
phase tables. Phase 0 is complete; Phase 1 is complete except for items that need hardware, money, or
the operator personally.

| | Item | State |
|---|---|---|
| U1 | Dynamic tool version | ✅ `6bb350b` |
| U2 U2d U3 U4 | `update apply/rollback/status`, `cases/` default, rollback floor, bundle builder | ✅ `fd2afe1` |
| U5 | Report names the installed version and pointer state | ✅ `1706193` |
| P1 P3 P7 | CI matrix, `verify-bundle.sh`, must-not-ship grep | ✅ `4477901` |
| P2 | Per-RID sidecar binaries (5 yara, 5 OCR, 2 AVML) | ✅ |
| P6 P9 | `.app` / `.desktop`, GitHub Release job | ✅ `6954c68` |
| L1 L2 L3 | `license request` / `license issue` / ledger + runbook | ✅ `d09c01c` |
| L5 | GUI Licensing tab | ✅ `86e59a2` |
| L4 | Trust-anchor ceremony | 📄 decided, **not executed** — `docs/manual/17-trust-anchor-ceremony.md` |
| **17.0** | **Key split + allowlist guard** | ✅ `4df6e33` — see `docs/manual/17-trust-anchor-ceremony.md` §17.0 |
| L0 | Verify `SerialReaderLinux` on real x86-64 Linux | ⏸ deferred to the operator, after publishing |
| P4 | Code signing (Apple, Windows EV) | ⏸ deferred until the demo is accepted |
| U2b U2c | `update check` / `stage`, no-socket test | ⏸ Phase 2 |

## The next task: §17.0 of the ceremony doc

Two prerequisite code changes, both decided by the operator on 2026-09-23, both of which **must land
before** the trust-anchor ceremony because the keygen produces material whose shape they determine.

**(a) Split the licence key from the release key.**

| Key | Signs | Used |
|---|---|---|
| Licence | licence files, entitlement sealing | every customer purchase or renewal |
| Release | update-bundle manifests, the acquirer manifest | a few times a year |

Rationale: exposure through use, and the two fail differently. A leaked licence key costs revenue; a
leaked release key ships malware to law-enforcement agencies. The acquirer manifest moves to the
**release** key — it is a vendor-artifact integrity claim of the same shape as a bundle, and it gates
loading a kernel driver onto a target.

Work: `keygen` emits two keypairs; embed a second public artefact `release-pubkey.bin`;
`LicenseService.VerifyReleaseSignature` reads the release anchor instead of the licence anchor;
`AcquirerManifest` verification follows it.

**(b) Convert the release guard to an allowlist.** `Directory.Build.targets` is a denylist of four
dev hashes today and its own comment names the hole — a locally regenerated dev key passes. Land the
*mechanism* first, failing closed with empty pins; the production hashes do not exist until step 2 of
the ceremony, which is where they get filled in. `ReleaseAnchorGuardPinTests` must stay green.

## Two blockers found in the licence audit — both now closed

`THIRD-PARTY-NOTICES.md` (committed `347865b`) is a full third-party audit. Two blockers plus 20
unverified items, each with the action that closes it.

**1. ~~GPL code ships in the Linux OCR sidecar.~~ CLOSED 2026-09-24 — see `THIRD-PARTY-NOTICES.md`
§2.1.** `libjbig.so.0` was JBIG-KIT 2.1 under the full GPL. Both Linux closures are now rebuilt from
pinned upstream source by `tools/build-tesseract-linux-docker.py`, 53 and 52 libraries down to 17
each, with no GPL and no LGPL library left in either.

**The fix recommended here was wrong and must not be repeated.** `--disable-jbig` does **not** "drop
the entire `libcurl` branch": `libtesseract` links `libcurl` **and** `libarchive` directly, verified
from the superseded binaries' `DT_NEEDED`, and `libarchive` does not link `libcurl` at all. Disabling
JBIG alone would have removed exactly one file and left every LGPL library in place. Three switches
were needed — libtiff `--disable-jbig`, tesseract `-DDISABLE_CURL=ON` and `-DDISABLE_ARCHIVE=ON`.

**2. ~~`UglyToad.PdfPig 1.7.0-custom-5` cannot be restored on any other machine.~~ CORRECTED AND
CLOSED 2026-09-24 — see `THIRD-PARTY-NOTICES.md` §2.2.** The restore claim was wrong: the package IS
published on nuget.org and restores on a clean clone with no `nuget.config`. The real defect was
supply-chain provenance — `UglyToad.PdfPig` is an unaffiliated republish owned by nuget.org user
`grinay`, pinned to a 2023 snapshot, whose only stated provenance is a commit that does not exist in
the upstream repo. Resolved by moving to the official `PdfPig` 0.1.16, which also drops four
transitive packages.

## Things worth knowing before touching this code

- **Delegate coding to subagents** (`MEMORY.md`). This session ran ~9 of them. **Give each one its own
  git worktree** — running several in one working tree left their changes interleaved and made
  commits a manual separation exercise. That was the session's main process mistake.
- **Comment style is ONE LINE.** State it explicitly in every subagent brief; agents otherwise imitate
  the surrounding multi-paragraph `///` blocks.
- **The Real-Host Verification Gate is not ceremony.** Every genuine bug this session came from running
  the real binary on real media, never from the suite: the missing native SQLite library, AppleDouble
  files posing as OCR language packs, `macos-13` retired from GitHub Actions, the never-verified
  macOS-arm64 OCR bundle. A green suite proved none of them.
- **The test stick is `/Volumes/exFAT/ForenSight/`** — four RIDs, full sidecar, a licence bound to the
  SSD. `sidecar/` is gitignored, so the binaries there are not in the repo.
- **Builds are Debug only.** `publish -c Release` fails `FSG8001` by design until the ceremony runs.

## Open questions for the operator

1. Whether both private seeds live in one file after the split. One file recreates the single point of
   failure the split was meant to remove; decide deliberately (`17-trust-anchor-ceremony.md` step 2).
2. The 20 unverified items in `THIRD-PARTY-NOTICES.md` §9 — several need a reading of upstream terms,
   not code.
3. The NSRL RDS release that produced `nsrl-modern-minimal.hashidx` is recorded nowhere. This is
   evidentiary, not just legal.
