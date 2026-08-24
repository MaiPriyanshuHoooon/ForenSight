# Cross-OS verification queue

Every change written on macOS that **has not been run on a real Windows or Linux host**, with the
command that proves it and the result that counts as proof.

**Why this file exists.** CLAUDE.md's Real-Host Verification Gate: this codebase degrades to empty and
discloses rather than throwing, so a broken collector and a correct-but-empty one are indistinguishable
— no exception, no failed test, just "nothing found", which is a legitimate forensic result. A green
suite proves nothing here. `FsEventsCollector` shipped a dead path through all three review gates that
way. **Synthetic-fixture tests never touch the real OS path, so they pass either way.**

**How to use it.** Work top-down on the matching VM. For each row: run the command, compare against
"proof", then tick the box and record the date + what was actually seen. A row that comes back EMPTY is
**not** a pass — prove the empty is legitimate (the artifact genuinely does not exist on that host) or
treat the collector as broken.

**Keep appending.** Every future change to a `crossplatform.*` module, or to any report-side behaviour
that depends on a field's shape, gets a row here at the time it is written — not later.

---

## Standing setup (both VMs)

```
git pull
dotnet build src/ForenSight.Cli/ForenSight.Cli.csproj -c Debug
```

Then, from the repo root — Windows elevated (Administrator), Linux with `sudo`:

```
# Windows
.\src\ForenSight.Cli\bin\Debug\net8.0\triage.exe scan --module crossplatform.osmetrics,crossplatform.browser `
  --target C: --output .\vm-out --case-number VM-WIN-0001 --license dev-license\license.forensight

# Linux
sudo ./src/ForenSight.Cli/bin/Debug/net8.0/triage scan --module crossplatform.osmetrics,crossplatform.browser \
  --target / --output ./vm-out --case-number VM-LNX-0001 --license dev-license/license.forensight
```

Add `--wifi-passwords` where a row calls for it. Inspect `vm-out/<case>/facts.json`,
`footprint.json`, and open `report.html`.

---

## 1. Saved Wi-Fi Networks — one table per OS `b5f76c8`

Windows and Linux no longer emit a separate `Saved Wi-Fi Passwords` sub-artifact; the key is a
`password` column on the network row, matching macOS.

| # | OS | What to check | Proof it worked |
|---|---|---|---|
| 1.1 | Win | `Saved Wi-Fi Passwords` sub-artifact is **gone** | `facts.json` contains no `"SubArtifact": "Saved Wi-Fi Passwords"` |
| 1.2 | Win | `password` column present on network rows | run with `--wifi-passwords` as Administrator; ≥1 row has a non-empty `password` |
| 1.3 | Win | `first_connected_utc` / `last_connected_utc` present **and** `*_local` still present | all four keys on the same row |
| 1.4 | Win | UTC is the local reading shifted by the machine's own bias | `local + time_zone_bias_minutes == utc`, using the bias from OS Install Info |
| 1.5 | Win | Report sorts Wi-Fi rows newest-first | open `report.html` → Saved Wi-Fi Networks → header reads "sorted newest first"; top row has the latest `last_connected_utc` |
| 1.6 | Win | UTC/Local toggle moves the Wi-Fi timestamps | flip the header toggle; `*_utc` columns re-render, `*_local` columns do **not** (correct — they carry no offset) |
| 1.7 | Lnx | `password` column carries the NetworkManager `psk` | root scan; a WPA profile with an inline psk shows it |
| 1.8 | Lnx | No first-connected column, and the footprint says why | footprint states NetworkManager records only `timestamp` |

> ⚠️ **1.4 is the one most likely to be wrong.** The conversion uses the CURRENT registry bias. Check a
> profile last connected in the opposite DST half of the year — if it is an hour out, that is the known
> imprecision, and the `*_local` column is the record. Confirm the report does not present the derived
> UTC as authoritative.

- [ ] Windows verified — date: ______ notes: ______
- [ ] Linux verified — date: ______ notes: ______

## 2. Browser `visit_time_utc` normalization `7b06267`

All browsers file the history visit time under one key.

| # | OS | What to check | Proof it worked |
|---|---|---|---|
| 2.1 | Both | No `last_visit_utc` / `visit_utc` anywhere | neither key appears in `facts.json` |
| 2.2 | Both | Chromium history rows carry `visit_time_utc` | Chrome/Edge/Brave rows have it populated |
| 2.3 | Lnx | **Firefox** rows carry it too — the only untested one | seed a Firefox profile with history; rows appear with `visit_time_utc` |
| 2.4 | Lnx | Firefox **Downloads** rows carry `visit_time_utc` | Downloads sub-artifact, Firefox rows |

> Firefox is on both OSes but was not exercised on the macOS host (no Firefox installed), so 2.3/2.4
> are unverified **everywhere**, not just on these VMs.

- [ ] Windows verified — date: ______ notes: ______
- [ ] Linux verified — date: ______ notes: ______

## 3. Default browser detection `788bdbf`

macOS LaunchServices is host-verified. **Windows and Linux are not.**

| # | OS | What to check | Proof it worked |
|---|---|---|---|
| 3.1 | Win | `HKCU\...\UrlAssociations\https\UserChoice\ProgId` is read | footprint names the ProgId source; `is_default_browser` is `yes` on exactly one browser |
| 3.2 | Lnx | `mimeapps.list` is read | footprint names the file + section |
| 3.3 | Lnx | **snap/flatpak suffix match** — the fix in `788bdbf` | with a snap Chromium as default, rows labelled `Chromium (snap)` get `is_default_browser = yes` |
| 3.4 | Both | Default browser's rows lead the table | report header reads "&lt;Browser&gt; (default browser) first" |
| 3.5 | Both | Unknown default degrades honestly | with no registration, every row reads `unknown`, footprint says so, no browser is promoted |

> ⚠️ **3.3 is the whole reason that commit exists** and cannot be reproduced on macOS. On Ubuntu, snap
> is how Chromium and Firefox ship, so a regression here silently disables default-browser ordering for
> the majority of Linux desktops.

- [ ] Windows verified — date: ______ notes: ______
- [ ] Linux verified — date: ______ notes: ______

## 4. Fair-share report budget `a6514d7`

Applies on every OS, but only bites when one sub-artifact exceeds 5,000 facts from several sources.

| # | OS | What to check | Proof it worked |
|---|---|---|---|
| 4.1 | Both | Multi-browser history splits fairly | with >5,000 history rows across ≥2 browsers, every browser appears in `report.html`, none at zero |
| 4.2 | Both | Truncation banner names the per-source split | `Truncations[].PerSource` reads `X n of N; Y n of N` |
| 4.3 | Both | `facts.json` stays complete | its history count exceeds the report's |

- [ ] Windows verified — date: ______ notes: ______
- [ ] Linux verified — date: ______ notes: ______

## 5. Report-wide behaviour `a6514d7`

One code path for all OSes, so a failure here is about the **data shape** a collector emits.

| # | OS | What to check | Proof it worked |
|---|---|---|---|
| 5.1 | Both | UTC/Local toggle in every sub-module header | present on each; flipping one changes all |
| 5.2 | Both | Expanded row shows the collected UTC verbatim | click a row → `(collected: …)` beside a converted stamp |
| 5.3 | Both | Every table sorts newest-first | header states it wherever a table has dated rows |
| 5.4 | Both | Columns no fact populates are dropped | no column of all-dashes |
| 5.5 | Both | **Sweep for tables that DON'T say "newest first"** | any dated table missing it is a collector emitting a non-`_utc` timestamp — log it as a new row here |

> 5.5 is the general form of the Windows Wi-Fi bug. Known non-`_utc` timestamp fields still unswept:
> `install_date`, `last_hit_date`, `link_date`, `registration_date`, `bios_release_date`,
> `deletion_time_recorded`, `deletion_time_source`.

- [ ] Windows verified — date: ______ notes: ______
- [ ] Linux verified — date: ______ notes: ______

## 7. Wi-Fi timestamp normalization + bplist unsigned-int fix

Two changes made on macOS, both touching the shared Wi-Fi schema; verify the Windows/Linux halves.

**7a — one Wi-Fi timestamp schema across OSes.** Collapsed the old `first_connected_utc` /
`added_to_this_mac_utc` / `added_to_device_utc` mess into **`first_seen_utc`** (when this device first
recorded the network) + `last_connected_utc`. macOS fills `first_seen_utc` from AddedAt; Windows from
`DateCreated`; Linux leaves it null (NetworkManager has only `timestamp`). Windows' local-time copy was
renamed `first_connected_local` → `first_seen_local`.

| # | OS | What to check | Proof it worked |
|---|---|---|---|
| 7.1 | Windows | Saved Wi-Fi table has `first_seen_utc` + `first_seen_local`, NOT `first_connected_*` | column header reads "First Seen"; value equals the profile's DateCreated |
| 7.2 | Windows | No `added_to_device_utc` column and no empty `first_connected_utc` column | neither appears in report.html or facts.json |
| 7.3 | Linux | `first_seen_utc` column is absent from the report (all-null, dropped), `last_connected_utc` present | Wi-Fi table shows last-connected only; footprint says first-seen is absent in NM's store |
| 7.4 | Both | `facts.json` uses the same key names as macOS | `first_seen_utc` / `last_connected_utc` present; no OS-specific spelling |

**7b — bplist 1-byte integers read unsigned.** `BinaryPlist` sign-extended 1/2/4-byte ints; per
CFBinaryPlist they are unsigned. Symptom was macOS Wi-Fi 5GHz channels 149/153/157 showing as
-107/-103/-99. **macOS-only parser** (plists are Apple), so no Windows/Linux row — noted here only so
the channel-value fix is not mistaken for a cross-OS change. Covered by a synthetic unit test.

- [ ] Windows verified — date: ______ notes: ______
- [ ] Linux verified — date: ______ notes: ______

## 6. Recently Logged-On Users — known OS gap

Not a verification item; a **parity gap** recorded so it is not mistaken for a bug.

| OS | State |
|---|---|
| macOS | Full session history from `last` — 9 columns, sub-minute bursts grouped, year inferred `9e7c00b` |
| Windows | ONE record from the LogonUI registry key. A real logon history needs Security EVTX, which this module does not parse. |
| Linux | **Does not exist.** No collector reads `/var/log/wtmp`, though `last` works there the same as on macOS. |

Closing the Linux side means a new collector, not a tweak. Decide before promising parity.


## 8. OS Artifacts noise reduction + normalized column names

Written on macOS in response to real-report review. Three sub-artifacts were reporting OS/vendor
plumbing beside real evidence, and the same value was filed under a different column name on each OS.
**The Windows and Linux halves of every row below are unverified.**

### 8a — The normalized column contract

One key per concept, identical on all three OSes. A collector that has nothing for a column leaves it
null (the report drops all-null columns) — it does **not** invent a differently-named one.

**`USB Device History`**

| column | macOS | Windows | Linux |
|---|---|---|---|
| `name` | `_name` / volume name | `FriendlyName` ?? `Prod_` | `product` |
| `device_kind` | `mass-storage` / `usb-device` / `external-volume` | `mass-storage` | USB class code → `mass-storage`/`unknown` |
| `vendor` | `manufacturer` | `Ven_` | `manufacturer` |
| `product` | — | `Prod_` | — |
| `vendor_id` / `product_id` | ✅ | — | `idVendor` / `idProduct` |
| `serial_number` | `serial_num` | USBSTOR instance key | `serial` |
| `revision` | — | `Rev_` | — |
| `mount_point` | ✅ (volume rows) | — | — |
| `attached_now` | `yes` / `no` | `unknown` | `yes` |
| `last_seen_utc` | — | USBSTOR key last-write | — |
| `source` / `evidence` | ✅ | ✅ | ✅ |

Renamed away: `manufacturer`→`vendor`, `serial_num`→`serial_number`, `friendly_name`→`name`,
`key_last_write_utc`→`last_seen_utc`, `key_last_write_meaning`/`scope`→`evidence`.

**`Hardware Footprint`** — `platform_uuid`, `serial_number`, `system_manufacturer`, `model_name`,
`model_identifier`, `cpu_type`, `physical_memory`, `bios_*`. Renamed: Linux `model_version` →
`model_identifier`. Added: Windows `cpu_type` (live `HKLM\HARDWARE\DESCRIPTION\System\
CentralProcessor\0\ProcessorNameString`, **not** WMI) and `physical_memory`. macOS `cpu_type` now
falls back to `chip_type`, which is where Apple Silicon reports it — it was blank on every M-series Mac.
`physical_memory` is now the SAME probe and formatter on all three (`RamCapacityCheck.ProbePhysicalRam`
→ `HardwareText.DescribeMemory`), replacing "8 GB" / "8039312 kB" / nothing.

**`Installed Applications`** — `name`, `version`, `publisher`, `install_location`, `install_date`.
Renamed: macOS `path` → `install_location`.

### 8b — What each OS now suppresses, and why

Every suppression is a **reporting** filter with a counted, disclosed footprint entry. Nothing is
skipped unread.

| OS | Suppressed from `Installed Applications` | Measured |
|---|---|---|
| macOS | bundles outside `/Applications`, `~/Applications` and download folders; bundles with no version string | 427 → 73 on the dev host |
| Windows | `SystemComponent=1`, `ReleaseType` in Security Update/Update/Hotfix/ServicePack/Update Rollup, non-empty `ParentKeyName` | **unmeasured** |
| Linux | nothing yet — dpkg is already state-filtered; a "user-installed vs pulled-in dependency" split would need `/var/lib/apt/extended_states` | n/a |

| OS | Suppressed from `USB Device History` | Measured |
|---|---|---|
| macOS | Finder FavoriteVolumes entries that are disk-image FILES, volumes served BY a disk image, and volumes on this machine's own internal disk | 113 → 8 on the dev host |
| Windows | nothing — USBSTOR is mass-storage only by construction | n/a |
| Linux | positively-identified hub/hid/video/wireless/printer/audio devices; **fail-open** — an unreadable class is reported | **unmeasured** |

> The macOS discriminator is the bookmark's TOC chain (`AppleBookmark`): a volume served by a disk
> image carries an extra `0xFA0`-family level naming the image file. Verified against 59 real
> bookmarks. **Beware: `0xF000` is numerically larger than `0xFA0`** — a `>=` threshold instead of a
> family match flags every bookmark and empties the section. There is a unit test pinning exactly this.

### 8c — Rows to run

| # | OS | What to check | Proof it worked |
|---|---|---|---|
| 8.1 | Win | `Hardware Footprint` has a populated `cpu_type` | matches what Task Manager reports for the CPU |
| 8.2 | Win | `physical_memory` reads `N GB (n bytes)`, same shape as macOS | not blank, not a raw byte count |
| 8.3 | Win | `USB Device History` rows use `name`/`vendor`/`serial_number`/`last_seen_utc` | no `friendly_name` or `key_last_write_utc` anywhere in `facts.json` |
| 8.4 | Win | Attach a known USB stick, scan, find it | its serial appears with `device_kind = mass-storage` |
| 8.5 | Win | Installed-apps suppression count is sane | footprint names the suppressed count; VC++ redistributables and KB patches are gone, real apps remain |
| 8.6 | Win | ⚠️ Suppression did not eat real software | compare against Settings → Installed apps. **A big count with an empty table means the filter is too broad — that is the failure mode.** |
| 8.7 | Lnx | `USB Device History` uses the normalized columns | no `manufacturer` / `serial_num` / `scope` keys |
| 8.8 | Lnx | Attach a USB stick, scan as root, find it | row with `device_kind = mass-storage` and the stick's serial |
| 8.9 | Lnx | ⚠️ Non-storage suppression is fail-open | on a VM whose USB tablet/keyboard is emulated, footprint lists the suppressed kinds AND the table is not empty; a device with an unreadable class must still be reported |
| 8.10 | Lnx | `Hardware Footprint` has `model_identifier`, not `model_version` | key renamed in `facts.json` |
| 8.11 | Lnx | `physical_memory` normalized | reads `N GB (n bytes)`, not `8039312 kB` |
| 8.12 | Both | `Search Terms` collapse per term | one fact per term, `url_count` counts them, `other_urls` holds the extras; expand-row shows them |
| 8.14 | Both | `Browsing History` is one row per title per host | `url_count` > 1 somewhere; `other_urls` + `other_visits_utc` populated; a `grouped` note on those rows |
| 8.15 | Both | ⚠️ Untitled rows stayed separate | count rows with an empty `title` — each must still be its own fact, never one fused row |
| 8.16 | Both | ⚠️ Nothing was lost to the collapse | for each row compute `1 + lines(other_visits_utc)` and sum: it must equal the pre-collapse record count. **Do NOT use `url_count`** — it counts DISTINCT URLs, and repeat visits to one URL legitimately make it smaller |
| 8.17 | Lnx | **Firefox** history collapses too — the only untested collector | seed a Firefox profile with a title visited via ≥2 URLs; one row with `url_count = 2` |
| 8.13 | Both | `Installed Applications` uses `install_location` | no `path` key on macOS rows, no divergent name on Win/Lnx |

> **8.9 is the one most likely to be wrong**, and it is the CLAUDE.md failure mode exactly: if
> `bInterfaceClass` is unreadable in the VM's sysfs, `ClassifyUsbDevice` returns `unknown`, which is
> deliberately REPORTED rather than suppressed. If the Linux USB table comes back empty, do not accept
> it — that means the classifier is suppressing what it should keep.

> **8.16 is the row that matters most.** The history collapse is a RE-SHAPING, not a filter — unlike
> every other row in this section, it must lose nothing. If the grouped row count drops but
> `url_count` does not account for the difference, records are being dropped and that is a defect.

> **Firefox has no `Search Terms` sub-artifact on any OS** — Firefox keeps no `keyword_search_terms`
> equivalent; its searches are ordinary `moz_places` URLs. 8.12 covers Chromium-family only. Recorded
> so the absence is not read as a Linux regression.

- [ ] Windows verified — date: ______ notes: ______
- [ ] Linux verified — date: ______ notes: ______

---

## Not on this list, and why

- **macOS System keychain Wi-Fi passwords** — BUILT (`f65715c`): in-process System.keychain decrypt
  against SystemKey, no dialogs. macOS-only; no VM row. VERIFIED non-viable on Apple Silicon + FileVault
  (root cannot read SystemKey — Secure Enclave holds it; degrades + discloses). The readable-SystemKey
  happy path is unverifiable without an Intel / FileVault-off Mac.
- **`--wifi-passwords` on macOS** — now non-interactive (in-process decrypt, no cap). Windows (`netsh`)
  and Linux (`psk`) are non-interactive too, so rows 1.2/1.7 should just work.
