# User file list and application history

> **Status:** Built 2026-12-30 on the operator's instruction to implement both items. The options below were written at the same time as the code, not reviewed beforehand. The choice can still be changed.

## 1. Metadata of all files (`User File List`)

The question on scene: which files does this person keep, of what type, and when were they made or changed?

| Option | What it gives | Cost |
|---|---|---|
| **A. Folder listing, user folders only (chosen)** | Name, type, folder, size, created, modified and accessed dates | No extra reading: the file-count walk already visits each entry |
| B. A, plus details stored inside each file (author, camera, GPS) | Document authors and photo locations | Opens every file; minutes to hours. Lab document extraction already reads document contents |
| C. Every file on the disk | System files too | Mostly operating-system files, which the relevance standard excludes |

- **Kept:** files under each user's home folder.
- **Removed:** Library, AppData, hidden items, app packages, developer dependency folders. A person does not save files there by hand.
- **Edge case:** deleted files are not in a folder listing. They stay with the Deleted Files, `$MFT` and FSEvents artifacts.
- **Ceiling:** 100,000 files, most recently modified first. The cut is disclosed; the counts still cover every file.
- `--hash-collected` skips this artifact, because hashing every user file reads the whole disk.

## 2. Applications no longer on a Mac (`Application Installs and Removals`)

macOS keeps no uninstall record, so no option can give a removal date.

| Option | What it gives | Limit |
|---|---|---|
| **A. Install history, plus usage traces with no matching application (chosen)** | Install dates for packages; last use for applications that are gone | An application run from Downloads, a disk image or another drive also reads as "No longer found" |
| B. A, plus file-system events for deleted `.app` folders | Sometimes an approximate removal date | FSEvents gives no exact time and is a Lab tier read |

- Sources: `/Library/Receipts/InstallHistory.plist`, `App Usage` rows, `~/Library/Saved Application State`.
- Apple packages are excluded. Repeated updates of one package fold into one row with a count.
- On Windows the same artifact comes from MsiInstaller events 1033 and 1034. Programs with their own uninstaller do not write them.

## 3. Not built

The Windows channel `TerminalServices-RDPClient/Operational` (events 1024 and 1102) would give a time for each outgoing RDP connection. The Live channel list is locked by the event log gateway, so adding it needs an explicit decision. `Outgoing RDP Connections` reads the saved history in NTUSER.DAT instead.
