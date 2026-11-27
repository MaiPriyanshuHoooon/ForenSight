# Release checklist

Everything that must be done, decided or confirmed before a customer release. Tick each item, and
record anything accepted rather than fixed in the sign-off log of
[22 — Open-source compliance](manual/22-open-source-compliance.md#sign-off-log).

Last reviewed: 2026-11-24, at commit `26472c08` on `main`.

---

## 1. Legal: needs counsel (blocks release)

- [ ] **Product EULA.** ForenSight has no end-user licence agreement and no LICENSE file of its own.
      Counsel writes it; it then ships at the bundle root.
- [ ] **Visual C++ runtime DLLs** (Windows OCR folder). Microsoft allows redistribution only by licensed
      Visual Studio users. Either record the licence held, or ship Microsoft's `vc_redist.x64.exe`
      instead of the loose DLLs.
- [ ] **adb / Android Platform-Tools.** The SDK terms restrict redistribution; clause 3.5 leaves
      open-source parts to their own licences. Counsel confirms before adb ships, and its `NOTICE.txt`
      must ship with it.
- [ ] **Written source offer** (`WRITTEN-SOURCE-OFFER.txt`) for every LGPL or GPL binary shipped:
      today libiconv (`iconv.dll`, `charset.dll`) in the Windows OCR folder; later libimobiledevice,
      libplist, libusbmuxd and `ideviceinstaller` if they ship. Counsel approves the wording;
      engineering keeps the exact source tarballs (or pinned URL and SHA-256) for three years.
- [ ] **"Separate program" position.** ForenSight runs every copyleft tool as a separate process and
      never links it. Counsel confirms this keeps ForenSight's own source private
      (compliance chapter §4.8).
- [ ] **YARA-Forge rules (DRL-1.1)** checked against commercial use and pricing. CC BY / CC BY-SA
      texts for indicator data sets still need to ship.
- [ ] **Data-set terms recorded:** BIP-39 wordlist, IANA TLD list, IEEE OUI list (`sidecar/oui/`).
- [ ] **Windows driver (ForenRam).** Record the Visual Studio and WDK entitlement used; release signing
      needs an EV certificate and Microsoft attestation signing; no test certificate ships.

## 2. Claims: what customers are told

- [ ] **Review the "Flagged" lines** in [Feature list evidence](internal/FEATURE-LIST-EVIDENCE.md):
      features that are in the list but not confirmed on a real host. Verify each or strike it.
      They include BitLocker recovery key and EFS, `--hash-collected`, the active network sweep,
      reverse DNS, deleted browser records, Windows RAM capture, offline update apply and rollback,
      the encrypted-index export, macOS unified logs and App Intents, and HQ correlation rule packs.
- [ ] **Keep out what was excluded** as half-built or unproven, unless it is verified first: Volume
      Shadow Copies, Windows and Linux desktop screenshots, Wi-Fi passwords, QuickLook thumbnails,
      APFS snapshot recovery, wallet deep parse, carved-name restoration, phone correlation rules,
      Android Wi-Fi, several iPhone artifact types, binary self-integrity and online update check.
- [ ] **Decide the `[ID]` tags** in [9 — Feature list](manual/09-feature-list.md): strip them from
      the customer copy, or keep them as references.
- [ ] **Audit the presentation material** against the feature list before handing it out. It was not
      checked line by line: `presentation/DEMO-QA.md`, `presentation/TECHNICAL-QA.md`,
      `presentation/forensight-guide.html`, the two phone PDFs, and `ForenSight Proposal.pdf` at the
      repository root.
- [ ] **Check the Installation Guide** (`docs/dist/ForenSight-Installation-Guide.pdf`) against the current GUI and CLI; re-render it if any label or version changed.
- [ ] **Resolve the Android wording.** The feature list says Android was verified on one Galaxy M21;
      some code comments still say "UNVERIFIED ON HARDWARE" and `LiveIocModule` says macOS is the only
      hardware-verified path.
- [ ] **Never say "tamper-proof".** The licensing limits (clock rollback detected not prevented,
      memory dump of a valid install, spoofed serial) stay stated as they are.

## 3. Licence files in the bundle

- [ ] Run the 17-step **release compliance procedure** (compliance chapter §8) and fill in its sign-off log.
- [ ] Record versions still unknown: Windows tesseract, yara-x on the four builds other than macOS arm64,
      and the NSRL release. Run `tesseract.exe --version` once on a real Windows host.
- [ ] Confirm `Inter-LICENSE.txt` is inside the report build and the GUI assets.
- [ ] macOS: the notices sit inside `ForenSight.app/Contents/Resources/`. Decide whether they should
      also show in the `.dmg` window (`dmg-settings.py`).
- [ ] Do not upgrade **SixLabors.ImageSharp** past 2.x: version 3 and later use a paid split licence.
- [ ] The rebuilt macOS x64 OCR folder (no GPL `liblzo2`) is local only, because `sidecar/` is
      gitignored. Copies are in `sidecar/ocr/macos-x64/` and on the external SSD at
      `/Volumes/exFAT/ForenSight-sidecar/ocr/macos-x64/`. The release medium must use it.

## 4. Build and test before the tag

- [ ] **Full test suite** on the Mac. After the 2026-11-24 docs and comment sweep only the build and a
      filtered set (99 tests) were run.
- [ ] **Cross-OS suite:** CI's exact filter
      (`dotnet test tests/ForenSight.Tests -c Release --filter "RequiresBoundMedia!=true&RequiresRealHost!=true"`)
      on the Windows VM (approve a Defender exclusion for the source folder first) and the Linux VM.
      osx-x64 cannot be run locally and remains the residual risk.
- [ ] **Walk the known CI failure classes:** gitignored build inputs, Mac-only test runs, host-bound tests
      missing `RequiresRealHost` / `RequiresBoundMedia` traits, wall-clock or load-sensitive asserts,
      Windows test-host hangs, CRLF checkouts of hash-pinned files, `-p:` not `/p:` in Git Bash.
- [ ] **Production entitlements.** If the module table changed, reseal
      `assets/release-anchors/entitlements.bin` with the production key, update its pin in
      `Directory.Build.targets`, and confirm with `triage license status` on a production-anchored
      build run from the licensed SSD.
- [ ] Review the two existing shellcheck warnings in `release.yml` (SC2193, SC2295) flagged by actionlint.
- [ ] **CI is paid.** The version tag is the single full run. If one OS is in doubt, dispatch that one
      platform; don't re-tag.

## 5. Signing and distribution

- [ ] macOS: Apple Developer ID signing and notarisation.
- [ ] Windows: Authenticode signing (EV certificate preferred).
- [ ] Linux: GPG-signed release with published SHA-256.
- [ ] Submit signed binaries to the Microsoft Defender false-positive portal and VirusTotal.
- [ ] Ship a short "why antivirus may flag this and how to verify it" note for examiners.
- [ ] Package the shipped binary as `ForenSight.exe` / `ForenSight.app` / `forensight`; the command
      stays `triage`.

## 6. Code decisions still open

- [ ] **`wip/unmerged-hardening` branch.** Two uncommitted security fixes recovered from an old worktree:
      a guard against redirected Documents folders pointing outside the home (UNC share or another
      volume) in `DocumentRoots.cs`, and updater checks that refuse symbolic links or files not listed
      in the signed manifest in `ToolUpdater.cs`. Merge with tests, or delete the branch.
