# Handoff: phone documents, keeping files with finds (phone and laptop), and what is left

Written 2026-12-02 at the end of a long chat. The next chat starts here. Read CLAUDE.md first, then
`docs/decisions/phone-documents-and-keyboard-cache.md` (Gateway Review #30, approved, §10a and §10b hold
the operator's locked answers).

## 1. Where things stand

| Area | State | Commits |
|---|---|---|
| Seed phrases in phone text (iPhone and Android) | Done, on main and pushed | earlier |
| Keys & Secrets report screen | Done | `cd4ca685` and earlier |
| RAM key scan (Gateway #29) | Done and verified on the real Windows VM (BitLocker, Confirmed) and Linux VM (LUKS2, Confirmed; `cryptsetup` opened the volume with the recovered key) | `8fdb608e`, `28332179`, `db2b900f` |
| Phone screenshot OCR (`Screenshot Text`, `--ocr-screenshots`) | Built; real tesseract checked on a rendered two-column wallet screen; never run on a real phone | `f3915d50` … `3264b5b0`, `99c2777a`, `6acdec61` |
| Gateway #30 step 0 | Done: the iPhone keyboard learned-words files are **not** in an encrypted backup, so the keyboard half is **dropped** (full file system only) | `49896b21` |
| Phone Documents (iPhone Files / app Documents, Android Download / Documents) | **Half built, stopped by the operator.** Collection and text reading are committed; report-side pieces are uncommitted in the working tree; no tests yet | `58861808`, `c0b226c1`, `7acd11de` |
| Find retention (keep only copies with a find; phone copies and laptop copy-out to `files-with-finds/`) | **Half built.** Seam and implementation committed; no tests; never run | `7533f562`, `f9066c92`, `c4cb8435` |

The working tree at handoff holds the stopped agent's **uncommitted** global-standards edits for
Phone Documents (`sub-artifact-briefs.json`, `CorrelationTable.cs`, `FactFilePaths.cs`,
`KeywordHashAnalyzerModule.cs`, `archetype-map.json`, `content.js`, `registry.js`, `template.html`).
They are unreviewed. Review them with `git diff` before committing; do not `git checkout .` them away.

## 2. Known failures on main at handoff

Built and tested at `c4cb8435` (targeted filters, 1,568 passed, 2 failed):

1. `PhoneChromeTests.Partial_selection_is_the_exact_set_and_none_is_empty`: expects the old category set
   `comms, os, photos, whatsapp`; the new `files` category is now offered. Update the expectation after
   confirming the GUI should list Files.
2. `PhoneDataCategoryTests.Every_android_artifact_has_an_explicit_category_that_the_catalog_offers`: the
   catalog offers `files` for Android but no Android artifact maps to it. Map Android `Phone Documents`
   to `files` in `PhoneDataCategories.cs`.

`CorrelationBenchmarkTests` (one million facts, 5 s target) fails on timing when tests run in parallel. It
failed before this work too; it is not caused by it.

## 3. What is left, in order

1. Finish Phone Documents: commit the reviewed report-side edits, fix the two failures above, write
   tests (synthetic iOS backup fixture and a fake adb), rebuild the template.
2. Test find retention: phone copies kept only when the row fed a Keys & Secrets item or an operator
   keyword/regex hit; laptop copy-out to `files-with-finds/` with the 50 MB / 1 GB caps (Keys & Secrets
   files first), `ReadOnlyOpen`, no links, `MountBoundary` only, SHA-256 while copying, evidence
   manifest, `export_file` on rows, footprint wording as in Gateway #30 §10b.
3. Update docs: manual 10 (Phone Documents, find retention), 04 (CLI), 09 feature list and
   `docs/internal/FEATURE-LIST-EVIDENCE.md`, `outrider-parity.md` row named in Gateway #30 §2.
4. One review and audit over the whole batch (memory: build everything, then ONE test run and ONE
   review+audit). Include the security review of the licensing self-key fingerprint change `b47d88c8`.
5. Real-host checks:
   - laptop copy-out on the Mac, the Windows VM and the Linux VM (`tools/vm-seed/verify-*-module.sh`);
   - phones need the operator: a test seed phrase in a `.txt` and a born-digital `.pdf` in Files /
     Download, a password-protected PDF, a deleted file, and a screenshot of a test phrase (BIP-39 test
     vector `legal winner thank year wave sausage worth useful legal winner thank yellow`).
6. RAM key scan leftovers (Gateway #29): VeraCrypt and plain dm-crypt on a real host; YARA over memory;
   Live URL/email/PII checkbox; `also_on_disk`; RSA High-on-match; feature list and evidence appendix.

## 3a. RAM Capture Manifest screen: operator-requested layout change (not started)

The operator wants the RAM Capture Manifest view simplified on Windows and Linux alike. File:
`src/report-template/src/next/views/archetypes/ram-manifest.js` (`render`, lines ~14-37).

- **Remove the Mechanism card** (the `group("Mechanism", …)` built from `f.mechanism`) and the plain
  `row("Mechanism", f.mechanism)` fallback inside Acquisition. The method used is not shown on this
  screen.
- **Remove the Scan Activity Log card** at the bottom (`f.footprint_disclosure`). The full log stays
  where it already lives in the report; only this card goes.
- **Move the "Download memory image" button to the top of the screen**, directly under the status
  header (title and Captured pill), so it is visible without scrolling.
- **Keep only:** the status header (with the degraded note and partial-dump list when they apply), the
  **Acquisition** card and the **Image** card.
- Keep the collector's facts unchanged (`mechanism` and `footprint_disclosure` stay in facts.json for
  the record); this is a report-view change only. Touch only these named items (memory: don't redesign
  unasked).
- Rebuild the template and open the Windows, Linux and Mac reports in Brave to check (memory: open all
  three). A RAM-capture report for each OS can be regenerated with the VM runners in section 4.

## 4. Verification setup that exists

- Windows VM: `Priyanshu@172.16.247.133` (DHCP moves it; sweep `172.16.247.0/24` port 22; the ED25519
  host key fingerprint is `SHA256:PXssHbIHRg2UYikp0IKu48Em4NF2+SAigAZVa1cApy0`). BitLocker test volume
  `V:` from `tools/vm-seed/seed-windows-bitlocker.ps1`. Runner: `WIN_VM_HOST=… WIN_VM_TARGET=V:
  tools/vm-seed/verify-windows-module.sh crossplatform.ramacquisition --capture-ram --scan-memory-keys`.
- Linux VM: `priyanshu@172.16.247.129`. LUKS2 test volume at `/mnt/lukstest` from
  `tools/vm-seed/seed-linux-luks.sh` (it does not survive a reboot: rerun the script). Runner:
  `LINUX_VM_TARGET=/mnt/lukstest tools/vm-seed/verify-linux-module.sh …`. The Linux runner rsyncs the
  **working tree**; while anything is uncommitted, run it from a clean `git worktree` (not on exFAT).
- Replay a real memory image without a VM: `FORENSIGHT_MEMSCAN_REPLAY=<image> dotnet test … --filter
  Replay_pattern_scan`.
- RAM images go to `/Volumes/exFAT` and are deleted after checking.

## 5. Paste-ready agent briefs

### Brief A: finish Phone Documents and find retention (Sonnet, collector-dev)

> Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight, main. Read CLAUDE.md, then
> docs/HANDOFF-PHONE-DOCS-AND-FINDS.md and docs/decisions/phone-documents-and-keyboard-cache.md (§10a,
> §10b are locked). Finish section 3 items 1 to 3 of the handoff: review and commit the uncommitted
> report-side edits in the working tree, fix the two failing tests (section 2), write tests for Phone
> Documents (`mobile/PhoneDocuments.cs`) and find retention (`common/FindRetention.cs`,
> `Core/FindRetention.cs`, `ScanRunner`) with synthetic fixtures only, rebuild the template
> (`cd src/report-template && npm run build:next && cp dist-next/template.html
> ../ForenSight.Core/Resources/template.html`), update the docs named in item 3. The keyboard half is
> dropped (step 0): do not build it. One-line code comments. Commit each piece, one-line imperative
> messages, author Priyanshu Malik only, no Co-Authored-By or Claude attribution, named paths only,
> tests in separate commits. Targeted test filters only. Do not push. Report: table of pieces and
> commits, tests, what is unverified.

### Brief C: RAM Capture Manifest layout (Sonnet, report-frontend)

> Repo as above. Read CLAUDE.md and section 3a of docs/HANDOFF-PHONE-DOCS-AND-FINDS.md, and apply exactly
> that change to `src/report-template/src/next/views/archetypes/ram-manifest.js`: remove the Mechanism
> card and the Mechanism row, remove the Scan Activity Log card, move the Download memory image button
> directly under the status header, keep only the header, Acquisition and Image cards. Change nothing
> else. Rebuild (`cd src/report-template && npm run build:next && cp dist-next/template.html
> ../ForenSight.Core/Resources/template.html`), commit the view and the template as two commits (author
> Priyanshu Malik only, no attribution, named paths), and report back so the operator can see the
> Windows, Linux and Mac reports.

### Brief B: one review and audit over the batch (Sonnet, code-reviewer then security-auditor)

> Repo as above. Review `git diff fb5747c3..HEAD` (seed phrase OCR, Phone Documents, find retention, RAM
> key scan fixes) for correctness, CLAUDE.md rules (read-only, MountBoundary, no shell strings, footprint
> disclosure, global standards table) and simplification; then a security and forensic-footprint audit
> with highest weight on the laptop copy-out (`common/FindRetention.cs`: links, path traversal from
> target names, reads outside the selected volume, own-output exclusion) and on commit `b47d88c8`
> (licensing self-key fingerprints; treat as a security change). Report findings ranked; fix only
> after the operator agrees.
