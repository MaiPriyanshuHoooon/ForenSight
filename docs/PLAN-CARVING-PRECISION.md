# Carving precision — tier-one research and design options

Step 1 of `docs/HANDOFF-SESSION-2026-10-01.md` §3. Research done 2026-09-30. It checks and extends §2.1
and refines rules 1–8 in §2.2. The plan (Step 2) gets appended below §4. **No code has been written.**

Goal (operator): *a short list of real, openable, user-relevant recovered files, or an honest statement
that nothing recoverable exists.* We want precision over recall.

Legend: **V** = verified from the cited URL or source file, fetched in this session. **U** = unverified,
meaning inferred or not fetched. Every U is marked where it appears.

---

## 1. Per-tool findings

| # | Tool | Practice | Status | Source |
|---|---|---|---|---|
| 1 | Magnet AXIOM | A signature hit is only a candidate. "One or more validations on the data" have to pass before it is reported. | V | [Magnet: false positives](https://www.magnetforensics.com/blog/false-positives-forensic-tools/) |
| 2 | Magnet AXIOM | "For NTFS/FAT: AXIOM Process will automatically deduplicate results from unallocated space if they are covered by a range of space that's occupied by a known deleted file." A parsed hit is always kept, and a carved duplicate of it is discarded. **Correction to §2.1:** this is in the AXIOM Cyber *Customizing* doc, not the false-positives blog. | V | [AXIOM Cyber: Customizing (Processing > Duplicates)](https://docs.magnetforensics.com/docs/axiom-cyber/html/Content/en-us/general-topics/customizing-magnet-axiom.htm) |
| 3 | Magnet AXIOM | "Carved results often don't include metadata … datestamps and file locations". Parsing is preferred. | V | [AXIOM: parsing and carving](https://docs.magnetforensics.com/docs/artifacts/html-axiom/Content/artifacts/parsing-carving.htm) |
| 4 | Magnet OUTRIDER | No public doc describes OUTRIDER's carving. It is a triage tool, and we found no evidence that it carves free space at all. | U | not found |
| 5 | X-Ways | The default search is **sector-aligned**. Byte-level search "comes at the cost of … false positives". There are per-type flags for cluster, sector or byte alignment. The directory browser filter lets the examiner keep only sector-aligned carves, because garbage files "are more frequent among files that are not aligned". | V | [X-Ways manual](https://www.x-ways.net/winhex/manual.pdf) §8.2 p.185, §3.x p.29 |
| 6 | X-Ways | The flag `c` ignores headers that are not at a cluster boundary. The flag `F` discards a hit when its footer is never found. | V (search-engine excerpt of the X-Ways docs; the page itself returned 403) | [File type definitions](https://documentation.help/WinHex-X-Ways/filetypedefinitions.htm), [forum 16.4](https://www.x-ways.net/winhex/forum/messages/1/3685.html) |
| 7 | X-Ways | A carve is added "only if there is no other file in the volume snapshot with the same start sector" (overwritten files do not count). This is dedupe against known and deleted files. The start sectors of known files are excluded from carving. | V | manual §6.2.3 p.152, §8.2 p.185 |
| 8 | X-Ways | Size comes from an internal **structure algorithm** for about 40 types (JPEG, PNG, BMP, GIF, ZIP, GZIP, 7Z, RAR, PDF, SQLite-like…). If that fails, it uses the footer, then the default size. A per-type "size detection limit" bounds the footer search. | V | manual §8.2 p.184–185 |
| 9 | X-Ways | The Pixels column plus a filter separate "small browser cache garbage graphics and high-quality digital photos". Type rank #0 excludes fonts, cursors, **icons**, themes and skins. | V | manual p.30 (Pixels), p.122 (type rank) |
| 10 | X-Ways | §2.1 claimed a "48×48 floor / 80×80 recommended". That claim is **not** in forum 17.9, which was fetched and does not contain it. We found no source for those numbers. | U | [forum 17.9](https://www.x-ways.net/winhex/forum/messages/1/4448.html) (fetched, no match) |
| 11 | X-Ways | The attribute `e?` means "high entropy, possibly fully encrypted". For BitLocker it runs a second carve pass that bypasses decryption over areas that were never encrypted. | V | manual, Attr. column legend; §6.2.3 p.152–153 |
| 12 | X-Ways | Irrelevant hash sets, including NSRL RDS imported as "irrelevant", let known files be omitted from all further refinement. | V | manual p.122–124, §6.3 |
| 13 | EnCase | File Carver takes length from the header where it can, and uses GDI to size JPEG, ICO, GIF and PNG. With no length and no footer it carves a 4096 B default. It does **not** separately carve thumbnails embedded in a JPEG. Carved names encode the offset and physical sector. | V | [EnCase 8.07 User Guide](http://encase-docs.opentext.com/documentation/encase/forensic/8.07/Content/Resources/External%20Files/EnCase%20Forensic%20v8.07%20User%20Guide.pdf) p.155–156 |
| 14 | EnCase | Recover Folders parses deleted directory and MFT records out of unallocated space (metadata first). It supports NSRL and Project VIC hash libraries. | V | same guide, "Recovering Folders" and "NSRL Hash Sets" (p.291) |
| 15 | FTK Central | Has fixed per-type carvers (BMP, GIF, JPEG, PNG, PDF, OLE, ZIP, …), a KFF known-file filter (ignorable versus alert), and an entropy test. "Include KFF Ignorable Files" is off unless the examiner selects it. | V | [FTK Central Processing Options](https://d1kpmuwb7gvu1i.cloudfront.net/8.x/8.1.0/Exterro%20FTK%20Central%20-%20Processing%20Options%20Guide.pdf) p.21, p.81 |
| 16 | FTK | Data Carving limits: minimum and maximum file size, maximum height in pixels, and a **Minimum Image Size (pixels)**. | U (search snippet only; the source page returned 403) | [1library FTK guide](https://1library.net/article/data-carving-ftk-usersguide-pdf.nzwnplvz) |
| 17 | NIST CFTT | Graphic-carving test classes: Viewable-Complete, Viewable-Incomplete, Not Viewable, False Positive. The test layouts include "Byte Shifted" (not sector-aligned). The report blames false positives on signatures "within another file". | V | [CFTT FTK v4.1 graphic carving report](https://www.dhs.gov/sites/default/files/publications/508_Test%20Report_NIST_FTK%20v4.1%20Test_%20August%202015_Final.pdf) |
| 18 | PhotoRec | It only tests headers at **block starts**. `psearchn.c` reads one blocksize at a time. `find_blocksize()` in `photorec.c` infers the block size from the offsets of the first recovered files, and "Expert mode" lets the user force size and offset. | V | [psearchn.c](https://github.com/cgsecurity/testdisk/blob/master/src/psearchn.c), [photorec.c](https://github.com/cgsecurity/testdisk/blob/master/src/photorec.c), [Step-by-step](https://www.cgsecurity.org/wiki/PhotoRec_Step_By_Step) |
| 19 | PhotoRec | The "Free" option carves unallocated space only, on ext2/3/4, FAT and NTFS. It is paranoid by default: "recovered files are verified and invalid files rejected". "Keep corrupted files" is off by default. | V | [Step-by-step](https://www.cgsecurity.org/wiki/PhotoRec_Step_By_Step) |
| 20 | PhotoRec | On ext2/3 it skips indirect blocks: after 12 blocks of the file, `ind_block()` is appended and skipped. | V | psearchn.c (the `STATUS_EXT2_ON` branch) |
| 21 | PhotoRec | JPEG is fully decoded with libjpeg. A JPEG header seen *inside* an open JPEG (≤16 KB in, APP0, <200×200) is ignored as an embedded thumbnail. JPEGs inside AVI and MOV are ignored too. Per-format detail is in §2. | V | [file_jpg.c](https://github.com/cgsecurity/testdisk/blob/master/src/file_jpg.c) |
| 22 | PhotoRec | "ZIP footers are detected but the file integrity isn't checked". | V | [PhotoRec Data Carving](https://www.cgsecurity.org/wiki/PhotoRec_Data_Carving) |
| 23 | Garfinkel 2007 | Fast object validation: header and footer checks "should only be used to reject". Survivors go to full decoders (`v_jpeg` = segment check + libjpeg decode; `v_msole` = CDH/MSAT/SAT/SSAT; `v_zip` = ECDR/CDR + `unzip -t`). Sector-start-only candidates eliminate 511/512 (99.8 %) of strings. The corpus had 6 % of files fragmented, with JPEG, DOC and PST more fragmented than average. The authors had "never seen" libjpeg report a corrupt JPEG as fully decoded. | V | [NPS copy](https://calhoun.nps.edu/server/api/core/bitstreams/22c52db8-a881-475e-9a66-7709b50176fb/content) |
| 24 | bulk_extractor | The JPEG carver runs a full segment validator (`validate_jpeg`: SOI, DQT, DHT, SOS, EOI, with COMPLETE, TRUNCATED or CORRUPT results) and ignores anything under 200 B. It also has `jpeg_min_carve_size`. **The default is `CARVE_ENCODED`**: bare JPEGs in unallocated space are *not* carved, only JPEGs found inside decoded layers (gzip, hiberfil, …). Every carve is **hash-deduplicated** (`carve_cache`, and repeats are recorded as `CACHED`). | V | [scan_exif.cpp](https://github.com/simsong/bulk_extractor/blob/main/src/scan_exif.cpp), [jpeg_validator.h](https://github.com/simsong/bulk_extractor/blob/main/src/jpeg_validator.h), [be20_api feature_recorder.cpp](https://github.com/simsong/be20_api/blob/main/feature_recorder.cpp) |
| 25 | Foremost | `-q` searches only at sector starts. `-b` sets the block size. `-d` detects indirect blocks on Unix filesystems. Without `-a` it runs error detection on built-in types. | V | [foremost(1)](https://linux.die.net/man/1/foremost) |
| 26 | Scalpel | Header and footer regex plus minimum carve sizes. It does no structural validation. | V | [Scalpel README](https://github.com/sleuthkit/scalpel/blob/master/README) |
| 27 | NSRL | RDS is a known-software hash set (about 41.8 M entries in the v2.75 modern set). It is used to hide known-good files, and RDSv3 is SQLite. | V | [DFIR Science: efficient NSRL](https://dfir.science/2022/02/A-more-efficient-NSRL-for-digital-forensics) |

### 1a. Filesystem and media specifics (NTFS, ext4, SSD)

| Topic | Finding | Status | Source |
|---|---|---|---|
| NTFS resident data | Files under about 700 B live **inside the MFT record**, not in clusters, so a free-cluster carve cannot see them. Deleted resident data survives in free MFT slots, and the MFT parser (Gateway #11) handles it, not the carver. | V | [mftparser: resident data](https://www.mftparser.com/en/blog/resident-data) |
| NTFS $MFT, $LogFile, $UsnJrnl | All three are allocated metafiles, so free-space-only carving never reads them. Carving them is the job of the targeted-carve tier (§2.2 rule 9), not the free-space sweep. | V (follows from free-space-only scope) | — |
| Windows icon PNGs | App packages ship each icon as a set of PNGs at many exact sizes: 16, 20, 24, 30, 32, 36, 40, 48, 60, 64, 72, 80, 96, 256 (`targetsize-*`), plus scale variants of 44, 71, 150 and 310 px (for example 55, 66, 88, 110, 132, 176). Each comes in three theme variants, usually with a transparent background. **A power-of-two square list (16/24/32/48/64/96/128/256) misses about half of them.** Our hypothesis is that Store app updates deleting old package versions put thousands of these PNGs in free space. | V (sizes) / U (the free-space cause) | [MS Learn: app icon construction](https://learn.microsoft.com/en-us/windows/apps/design/style/iconography/app-icon-construction) |
| Windows thumbcache | `thumbcache_{32,96,256,1024,…}.db` hold JPEG, PNG and BMP thumbnails that "survive deletion of the source file". **Small JPEGs can be user-picture thumbnails, which is evidence** (CLAUDE.md §2 puts a user image thumbnail in scope). So a size in bytes must not be a drop rule. Pixel size works as one. | V | [Forenza: thumbcache](https://forenza.io/filesystem-thumbcache/) |
| ext4 deletion | On delete, the extent pointers in the inode are zeroed (the leaves keep `ei_block`), but the data blocks stay. That is why carving is the main recovery route on ext4. Older inode copies survive in the jbd2 journal, which this repo already parses. | V (search-engine excerpt of Fairbanks, DI 9 (2012); ScienceDirect returned 403) | [Fairbanks, An analysis of Ext4 for digital forensics](https://www.sciencedirect.com/science/article/pii/S1742287612000357) |
| ext4 gzip noise | Our hypothesis is that most of the 1,591 gzip hits are logrotate `.gz` files and package or man-page caches that were deleted by rotation or upgrade. That is machinery even when the file is valid. The gzip `FNAME` field (which PhotoRec uses to rename carves) names them. | U (needs a measured sweep) | [file_gz.c](https://github.com/cgsecurity/testdisk/blob/master/src/file_gz.c) (`file_rename_gz`) |
| Linux TRIM | `fstrim.timer` "Discard unused filesystem blocks once a week" (`OnCalendar=weekly`). | V | [util-linux fstrim.timer](https://github.com/util-linux/util-linux/blob/master/sys-utils/fstrim.timer) |
| SSD TRIM | With RZAT/DZAT, the controller returns zeros for a trimmed LBA, so carving sees "a sea of zeroes". Small resident NTFS files, MFT metadata, and some Windows files truncated but not yet trimmed do survive. | V | [dfir.ru: TRIM and unallocated space](https://dfir.ru/2020/06/12/trim-and-unallocated-space/), [Rossmann: TRIM/RZAT](https://rossmanngroup.com/services/ssd-data-recovery/trim-data-recovery) |
| Apple silicon / T2 | "The volume is still encrypted" with FileVault off. The key is bound to the Secure Enclave UID, so raw `rdisk` reads return ciphertext. | V | [Apple Platform Security: FileVault](https://support.apple.com/guide/security/volume-encryption-with-filevault-sec4c6dc1b6e/web) |

**What this means for us.** No tier-one tool shows raw signature hits to the examiner. They all layer
the same gates: **alignment → structure/decoder validation → dedupe against file-system knowledge →
known-file and relevance filtering → hash dedupe.** bulk_extractor goes further than the rest: by
default it does not carve bare JPEGs from unallocated space at all.

---

## 2. Per-format validation checklist

Columns:

- **PhotoRec**: what `file_*.c` actually checks.
- **Ours today**: `SignatureCarver.DefaultSignatures()` / `FormatStructure`.
- **Required**: what the new validator must check. Every validator is **accept-only-on-full-parse**: the
  footer or end structure must be reached, or the carve is dropped (X-Ways `F`, PhotoRec paranoid).

| Format | PhotoRec | Ours today | Required | Bomb / DoS cap |
|---|---|---|---|---|
| JPEG | Marker chain, DHT validity (`jpg_check_dht`). Header needs APP0 "JF" or APP1 "Exif". Full libjpeg decode, cutting the carve at the first bad row (`jpg_find_error`). Embedded thumbnails ignored. | Marker-chain skeleton to EOI | SOI → segments (DQT, DHT and SOF must be present) → SOF dims 1..65535 → **walk the Huffman-coded scan with the file's own DHT tables** (Garfinkel's "faster way … examining all of the Huffman symbols", with no IDCT) → EOI. Skip nested SOI inside APP1 (the thumbnail). .NET has no cross-platform JPEG decoder, so we write the Huffman walk ourselves. | Pixels ≤ 200 M; scan bytes ≤ MaxBytes; symbol count bounded by the pixel count |
| PNG | Signature. Chunk types must be letters. IHDR sanity (w,h > 0; valid colour type and bit depth). Chunk-length walk to IEND. **No CRC check.** | Chunk walk. CRC is checked only to confirm reassembly. | Chunk walk + **every chunk CRC-32** + IHDR sanity + at least one IDAT + IEND. Inflate the concatenated IDATs with `ZLibStream` and check the exact expected size `h × (1 + ⌈w·bpp/8⌉)` and that every filter byte is ≤ 4. | w·h ≤ 200 M px; inflated size known up front, so cap it at that size |
| GIF | Walks blocks (0x21 extension, 0x2C image, 0x3B trailer); anything else is an error. Global colour table size is taken from the flags. | Footer `00 3B` only (no validator) | Logical screen descriptor → GCT → block walk (0x21, 0x2C with LZW min code 2..8 and sub-block chain, 0x3B). Reaching the trailer through the walk is the footer. | Sub-block walk bounded by MaxBytes; dims ≤ 65535 |
| BMP | `hdr_size` ∈ {12,40,52,56,64,108,124}, reserved = 0, offset < size, size ≥ 65, hdr_size < size | `len ≥ 54` only | PhotoRec's checks + planes = 1 + bpp ∈ {1,4,8,16,24,32} + compression ∈ {0..6} + w,h ≠ 0 + (if BI_RGB) `size ≥ offset + stride·|h|`, within one row of tolerance | size ≤ MaxBytes, w·|h| ≤ 200 M |
| GZIP | Reserved flag bits = 0. Parses FEXTRA, FNAME, FCOMMENT and FHCRC. Trial-inflates the first block and needs ≥ 16 output bytes. Names the file from FNAME. **No CRC check.** | Header only | Header as PhotoRec. **Full raw inflate to the end of the stream + CRC32 + ISIZE** (the 8-byte trailer is the footer). Keep FNAME and MTIME as fact fields. Multi-member streams are allowed. | Output ≤ 256 MB **and** ratio ≤ 1000:1. Stop at the first cap and drop, disclosed as "bomb cap". |
| ZIP / OOXML | Walks local headers, then CD and EOCD. Names the file from its first entry (docx, xlsx, odt, epub, …). **Does not check entry integrity.** | Footer at EOCD + 18 B | EOCD → CD offset and size point back inside the carve → every CD entry matches its local header (name, sizes, CRC) → **inflate each entry and check CRC-32** (Garfinkel's `unzip -t`). Detect OOXML from `[Content_Types].xml`. Encrypted entries: structure checked, contents not; disclose them. | ≤ 65,535 entries; total inflate ≤ 512 MB; ratio ≤ 1000:1 per entry |
| PDF | Byte 6 printable. The `/Linearized /L` value gives the size. Otherwise it takes the **last** `%%EOF` before the next header (`file_search_footer` = reverse search) and allows a trailing EOL. | **First** `%%EOF` + EOL; `len ≥ 8` | Header `%PDF-1.x` / `2.x`. Use `/L` if linearized; otherwise extend to the **last** `%%EOF` inside the bounded window (incremental updates add more). Require `startxref <n>` before `%%EOF` with n inside the carve, and `xref` or `/Type /XRef` at n. | Search window ≤ 100 MB; startxref digits ≤ 12 |
| SQLite | pagesize a power of two ≥ 512 (1 means 65536). The in-header page count is trusted only if `change_counter == version_valid_for`. | Page size × count; `len ≥ 512` | PhotoRec's rule. If the page count is not trustworthy, **drop** (the size is unknown). Page 1 b-tree type ∈ {0x0D, 0x05}. Sample pages: type byte ∈ {2,5,10,13} or a freelist/overflow page. | pages × pagesize ≤ MaxBytes; sample ≤ 64 pages |
| TIFF | IFD walk (`file_tiff_le.c` / `_be.c`, not read) | Header only | IFD0 offset inside the carve → entry count ≤ 4096 → strip or tile offsets + byte counts give the end → ImageWidth and ImageLength present. **Do not carve TIFF bare in phase 1** (CFTT: FTK "does not carve tiff"). Raw camera formats are TIFF-based. | IFD chain ≤ 64 hops; entries ≤ 4096 |
| WAV / RIFF | Size from the RIFF header (`file_riff.c`) | Size from the header | RIFF size + `WAVE` + a `fmt ` chunk with sane rate and channels + `data` chunk walk to the RIFF size | Chunk walk ≤ 10k chunks |
| 7z | Major version = 0, NextHeaderSize ≠ 0; size = off + size + 32 | Header only | PhotoRec's rule + **StartHeaderCRC** (CRC32 of bytes 12–31) + **NextHeaderCRC** over the next header ([7zFormat.txt](https://github.com/ip7z/7zip/blob/main/DOC/7zFormat.txt)) | NextHeaderSize ≤ 64 MB |
| RAR | Header only; min 70 B (v1.5) or 60 B (v5). Checks the main header if not password-protected. | Header only | v4: HEAD_CRC of the main header. v5: vint header + CRC32 per block walk to the end-of-archive block. If the block walk is too costly in phase 1, **do not carve RAR**. | Block walk ≤ 100k blocks |

A format without a full validator is **not carved**. It is disclosed as "format not carved: no
structural validator" (rule 3).

---

## 3. Design options

All options share these parts:

- Rule 1: the self-carve REFUSE, which compares devices, not paths.
- Rule 6: an entropy and zero pre-scan.
- Rule 7: the disclosure table: found → aligned → validated → relevant → deduped → kept.
- Rule 8: report grouping.

They differ in **where the gates sit** and in **how the surface is scanned**.

### Option A — Gate the existing byte-level engine (post-hit filters)

Keep `SignatureCarver`'s vectorised byte search. Add the alignment test on each hit (`offset %
ClusterBytes == 0`), then the §2 validators, relevance, dedupe and suppression, all before
`ExtractAsync`.

- **Footprint:** unchanged. Writes still go only to `--output/carved/`.
- **Speed:** the same scan cost. The validators add CPU only for aligned hits.
- **Precision:** good. The same final set as B, but only after byte-scanning every offset, so it pays for
  a scan whose results are 99.8 % thrown away.
- **Code:** smallest diff.

### Option B — Cluster-stride carver (the PhotoRec/X-Ways model) — **RECOMMENDED**

Change the scan itself: test headers **only at cluster starts inside free extents**. The allocation map
already returns `ClusterBytes` and the extents. On a raw or unknown surface, fall back to 512 B
**sector** stride, which is the X-Ways default. Byte stride never ships. The same stride reads a cheap
per-cluster sample that feeds rule 6 (zero fraction, byte entropy) at no extra I/O.

A candidate then passes through these gates in order:

1. **Header sanity** (§2 PhotoRec-level checks) — cheap reject.
2. **Full structural decode** (§2 "Required") with bomb caps.
3. **Relevance**:
   - Pictures: drop if max(w,h) < 80. Classify as `icon` if the image is square, ≤ 256 px, and
     (it is a PNG with alpha, colour type 4 or 6, **or** its size is in the Windows target-size set
     from §1a). Never drop by byte size.
   - JPEG with EXIF Make/Model: surface it as a strong user signal.
   - gzip: classify by the FNAME and payload type.
4. **Known-file hash**: drop a match against the sidecar hashset categorised *irrelevant* (NSRL-style,
   `HashsetLoader` / `HashSetStore`).
5. **Hash dedupe**: one row per SHA-256, carrying `occurrence_count` and every offset (bulk_extractor
   `carve_cache`).
6. **Named-deleted suppression**: if a deleted $MFT, ext4 or APFS record's runs cover the start cluster,
   the named record wins and the carve is dropped (AXIOM #2, X-Ways #7).

Relevance and hash drops use **classify-then-drop** (CLAUDE.md §2a), so a known-bad hash or a PII hit
still survives.

- **Footprint:** as A.
- **Speed:** faster than today. There is 1 header probe per 4 KB instead of a byte search, and the
  entropy sample comes free.
- **Precision:** highest per unit of work.
- **Cost:**
  - It misses objects that are not aligned. Those are embedded objects, and their container is what gets
    carved. Disclose this, and keep `--carve-whole-disk` plus a hidden sector-stride fallback.
  - It needs the reassembly path adjusted. Gap candidates are already cluster-granular.

### Option C — Metadata-first, carve the residue (the AXIOM/EnCase model)

First, turn every deleted $MFT, ext4-journal or APFS record whose runs are still free into a **named
recovered file**. Mark those clusters consumed. Then carve only the residual free clusters using B's
pipeline.

- **Precision/value:** best. Names, paths and dates come first.
- **Speed:** slower to build, and it depends on three OS-specific deleted-record collectors feeding the
  carver.
- **Architecture:** it couples a crossplatform module to per-OS collectors. `CarvedNameAnalyzer` exists
  precisely to avoid that coupling. It also partly duplicates Gateway #11 recovery, which the "one
  artifact = one module" memory warns against.

### Recommendation: Option B

B puts the gates where the tier-one tools put them. It also makes the scan cheaper instead of dearer.
Take C's value through rule 5 as *suppression*: extend `analyzers.carvedname` from annotating to
suppressing. Do not restructure around it.

| §2.2 rule | How B implements it |
|---|---|
| 1 Self-carve REFUSE | Compare the device of `--output` with the carve surface before the scan: `st_dev` or `stat -f %Sd` on Unix, volume GUID or disk extents on Windows. REFUSE with a footprint line. No carve at all. |
| 2 Cluster alignment | It is how the scan works (a cluster stride over free extents), not a filter afterwards. Sector stride only when there is no map. |
| 3 Validate, don't match | The §2 validators. Accept only on full parse (footer reached). Formats with no validator are not carved and are disclosed. Bomb caps as in §2. |
| 4 Relevance | Pixel floor 80 px (it matches FTK's "minimum image size" and X-Ways' Pixels filter; **the exact 80 is our choice**, since no tool publishes a number). Icon classifier (alpha + Windows size set). Hash set = irrelevant. Classify-then-drop. |
| 5 Prefer named deleted | The analyzer suppresses (drops) a carve whose start cluster is covered by a sequence-corroborated deleted record, and keeps the record. |
| 6 Encrypted surface | Sample 1 cluster in N across the free extents. If ≥ 95 % of the non-zero samples have entropy > 7.9 bits/byte **and** no validator accepts in the first M candidates, the surface is "encrypted — carving cannot recover content": zero carves. Also disclose the **zero fraction** ("x % of free space reads as zeros, consistent with TRIM/RZAT"). That is the honest answer to "why no family photos". |
| 7 Cap on what matters | `MaxTotalBytes` and `MaxFiles` count **kept** objects only. Footprint table per format: found → aligned → validated → relevant → deduped → kept, with a count for each drop reason. |
| 8 Report shape | Groups: Pictures, Documents, Archives, Databases, Media. Picture rows use `<img src="carved/…">`, which is relative and offline, so nothing is embedded. Rows carry the decoded dims, EXIF, FNAME/OOXML type, occurrence count and offset. Every listed file has passed a full decode (CFTT "Viewable-Complete" is the bar). |

**Open items for the Step 2 plan:**

1. Measure how many of the Linux gzip hits are logrotate (from FNAME) before writing a gzip
   relevance rule. There is no rule yet.
2. Confirm on the real NTFS sweep that the alpha + size-set icon classifier catches the 5,409 PNGs, and
   that it does not catch square user avatars. Avatars are usually JPEG without alpha.
3. RAR and TIFF: ship the validator or drop the format in phase 1.
4. The PDF last-`%%EOF` change alters the carved hashes of existing fixtures. Tests need updating.

---

## 4. Plan (Step 2) — Option B, cluster-stride carver

Planned 2026-09-30 against the code as it stands (`CarvingModule.cs`, `SignatureCarver.cs`,
`FormatStructure.cs`, `AllocationMap*.cs`, `CarvedNameAnalyzer.cs`, `HashMatcher.cs`/`HashsetLoader.cs`,
`NoiseClassifier.cs`, `ScanRunner.DropSystemNoise`, `AnalysisPostPass.cs`). These are decisions, not
options. No Gateway Review is needed: Gateway #12 is approved, and this changes filtering, validation
and schema. It adds no new artifact family.

### 4.0 Decisions that shape everything else

| # | Decision | Why |
|---|---|---|
| D1 | **Relevance, known-good and dedupe drops happen at COLLECTION, before a byte is written to `carved/`.** They are not stamped and dropped later. | The operator's standard says an icon "must not reach `carved/`, facts.json or the report". Classify-then-drop would leave orphaned bodies in `carved/`. The §2a safety net is kept by other means (D2). |
| D2 | **The carver loads the sidecar hashsets itself (`HashMatcher`). A known-bad hash match overrides every relevance drop.** | A carved fact has no `path`, so YARA, keyword and PII analyzers never read a carved body. The **hash is the only thing any analyzer can score a carve on**. Checking known-bad before the relevance drop is therefore the whole §2a floor for this artifact. A 32 px known-bad thumbnail (Project VIC style) survives. Precedent for a collector reading hashsets: `FileCategoryModule` → `HashsetLoader.LoadKnownBadSizeIndex`. The implementer must confirm with grep that no analyzer reads `relative_path`. |
| D3 | **Every kept format has a full validator (accept only on a full parse). All length guessing is deleted:** `DetermineLength`, `FindFooter`, `LengthFromHeader`, `Validator`, `IsUnvalidatedAtCap` and the "dropped at cap" disclosure. | Rule 3. A format with no validator is not carved. `Footer` stays on PNG only, because bifragment reassembly anchors on IEND. |
| D4 | **Phase 1 formats KEPT:** JPEG (baseline and extended-sequential Huffman only), PNG, GIF, BMP, PDF, ZIP/OOXML/ODF, GZIP, SQLite, 7-Zip, WAV. **DROPPED:** TIFF (bare TIFF is raw-camera and scanner territory, and CFTT notes FTK doesn't carve it either); RAR (a v4+v5 block walk is not cheap); **progressive and arithmetic JPEG** (SOF2/SOF3/SOF5–15, with no scan validator in phase 1). Each is disclosed as "format not carved: no structural validator". | A validator must be cheap and sound. Progressive JPEG is mostly web cache. Phone and camera originals are baseline. Phase-2 candidates: progressive JPEG, OLE `.doc`/`.xls`, TIFF, MP4. |
| D5 | **Stride:** probe headers only at `ClusterBytes` steps inside the map's free extents. Use 512 B steps when there is no map, with `--carve-whole-disk`, or for an extent whose length is not a multiple of `ClusterBytes` (an unpartitioned gap). Windows are still read sequentially (8 MiB), because sequential beats per-cluster seeks on HDDs. Only the **probing** is strided. | Rule 2. Map extents start at `partStart + lcn·cs`, so stepping from each extent start stays aligned. |
| D6 | **Reuse, don't add:** `FormatStructure` gets the validators, split as partial files (the `AllocationMap.*.cs` precedent). `SplicedStream` is the bounded view. `FormatStructure.Crc32` gets an incremental overload. ImageSharp (already referenced by Core) reads **EXIF only** (`Image.Identify`, no pixel decode). **SharpZipLib 1.4.2** (already shipped through NPOI) provides the raw-deflate `Inflater`, because gzip needs the exact end of the deflate stream (`RemainingInput`). Pin it with an explicit `PackageReference` at the same version so it cannot silently disappear. | Ladder: existing code, then installed dependency. .NET's `DeflateStream` cannot report how much input it consumed. |
| D7 | **Rule 5 = merge, not a bare drop.** A corroborated name moves ONTO the carve row (name, original path, deleted time). If the named `$MFT` record is itself noise-stamped, the carve inherits that stamp and is dropped. The standalone "Carved File Naming" rows are then merged away (§2c: one object = one row). | This is the AXIOM outcome (the named file is shown, not an anonymous carve), and it keeps the openable body and its thumbnail in the right group. It also removes named OS machinery, such as deleted installer and icon caches, which is a large Windows win. |
| D8 | **Report grouping = sub-artifacts:** `Recovered Pictures`, `Recovered Documents`, `Recovered Archives`, `Recovered Databases`, `Recovered Media`, plus one `Carving Summary`. | The report already groups by (module, sub-artifact). One new view renders the five `Recovered *` groups. No Core change is needed. |

### 4.1 Rule-by-rule implementation

**Rule 1 — self-carve guard (REFUSE).** This goes in `CarvingModule`, after `OpenTargetAsync` and **before
`Directory.CreateDirectory(carvedDir)`**.

- The guard runs only when the surface is a raw device. An image-file target cannot be overwritten by
  writes to `--output`, so it is skipped and that fact is disclosed.
- **Fail closed.** If `--output`'s device cannot be resolved, the module refuses and writes: "could not
  prove --output is on a different device than the carve surface".
- Structure:
  - A pure `internal static bool SharesDevice(SurfaceId surface, OutputId output)` makes the decision.
  - Per-OS resolvers produce the two ids.
  - The two are kept separate so the decision can be unit-tested.

| OS | Surface id | Output id | Refuse when |
|---|---|---|---|
| Linux | kernel name of the surface node (`realpath` → `sda`, `nvme0n1p2`, `dm-0`) | the longest-match mountinfo row for `--output`. Add `LinuxDeletedCollector.ResolveMount(path) → (source, fstype)`; `ResolveBlockDevice` becomes a wrapper. | `fstype ∈ {tmpfs, ramfs}` → **allow**. Any other non-`/dev` source → refuse. Otherwise, walk the output device's ancestry in `/sys/class/block/<name>`: itself, its partition parent (`/sys/class/block/<disk>/<part>` exists), and recursively its `slaves/*` (LVM, dm-crypt, md). Refuse if the surface name is in that set. |
| macOS | disk ref of the surface (`rdiskNsM` → `diskN`, keeping the `sM` suffix for comparison) | `MacDeletedCollector.ResolveTargetAsync` split into a path-taking overload `ResolvePathAsync(moduleId, context, path, ct)`. `ParseDiskutilInfo` also parses `APFS Physical Store`. `stat -f %Sd` already handles firmlinks, because it names the Data volume that holds `/Users/...`. | The surface disk ref equals the output's container ref, **or** equals the output's physical store (for example `disk0s2`), **or** is that physical store's whole disk (`disk0`). CarvingModule is not a Gateway #15 module and already spawns `stat`/`diskutil` through this resolver, so the no-child-process test does not apply. |
| Windows | `\\.\X:` is normalised through `RawVolume.DevicePath("X:\\")` to the volume GUID; `\\.\PhysicalDriveN` → disk N | `RawVolume.DevicePath(output)` (volume GUID) plus the disk numbers of that volume. Expose `StorageMediaProbe`'s existing `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` call as `internal static int[]? DiskNumbersOf(string volumePath)`. | The GUIDs are equal, **or** the surface is `PhysicalDriveN` and N is one of the output volume's disk numbers. |

Refusal footprint text: "Carving REFUSED: --output '<p>' is on <device>, the same device as the carve
surface <device>. Writing carved bodies there would overwrite the free space being recovered, and 30% of
a measured Linux carve was the tool re-finding its own output. Re-run with --output on other media
(e.g. the ForenSight USB)." The module also emits one `Carving Summary` fact with
`surface_verdict = "refused — output on the evidence device"`, so the refusal appears in the report and
not only in the footprint.

**Rule 2 — cluster-stride scan (`SignatureCarver`).**

- `CarveRange` takes `strideBytes`. It replaces the byte-level `NextCandidate`/`pos++` loop with
  `pos += stride`.
- At each probe, the header table is matched against the window (headers are ≤ 16 B, so the window
  overlap stays at `maxHeader`).
- After a **kept or validated** object, resume at `RoundUp(pos + len, stride)`.
- After a reject, resume at `pos + stride`.
- An object nested inside a validated container (a stored JPEG in a ZIP) is therefore never carved
  twice.
- A new `internal sealed class CarveStats` is a mutable counter sink passed in by the module. It holds:
  - per-format candidate and drop-reason counts
  - `BytesSwept`, `ZeroBlocks`, `TotalBlocks`
  - `EntropySamples`, `HighEntropySamples`
  - `StoppedAsEncrypted`
- The engine fills the format, validation and surface counters, and the module fills the rest.
- Keep bifragment reassembly (PNG only). A reassembled body must also pass the full PNG validator over
  the `SplicedStream` before it is emitted.

**Rule 3 — validators.**

- Validator signature: `Func<Stream, long offset, long budget, Verdict>`.
- `Verdict` gains:
  - `DropReason Reason` (enum: `NotThisFormat`, `Truncated`, `Corrupt`, `BombCap`, `Unsupported`)
  - `int Width`, `int Height`, `bool Alpha`
  - `string? Detail` (the plain-language contents line)
  - `string? Extension` (an override, e.g. `docx`)
- "Footer never found" is `Truncated` → drop.
- Every read is bounded, and every walk ends in a verdict, never a throw.
- Files:
  - `FormatStructure.cs`: existing PNG skeleton and JPEG code, `Verdict`, incremental CRC.
  - **new** `FormatStructure.Images.cs`
  - **new** `FormatStructure.Containers.cs`

| Format | Validator (accept only when all of it holds) | Bomb / DoS cap | Detail / extension |
|---|---|---|---|
| JPEG | SOI → segment walk. DQT, DHT and **SOF0/SOF1** are required (8-bit, 1–4 components, sampling 1–4). SOF2/3/5–15 or 12-bit → `Unsupported`. Each SOS decodes **every Huffman symbol** with the file's own tables: DC category ≤ 11; AC run/size with k ≤ 63, `Corrupt` otherwise; restart markers must arrive in RST0–7 order every DRI MCUs. At the end of the scan, the decoded MCU/block count must equal the count SOF implies: interleaved `⌈W/8Hmax⌉·⌈H/8Vmax⌉`, non-interleaved per component. Every component must be covered before EOI. APP segments are skipped by length, so an embedded EXIF thumbnail is never a separate carve. | W·H ≤ 200 M px; body ≤ 30 MB | `W × H`. Camera make/model and date taken come from ImageSharp `Identify` over the bounded bytes (EXIF only). |
| PNG | Existing skeleton to IEND, then **every chunk CRC** (streamed and incremental). IHDR: w,h ≥ 1; valid bit-depth/colour-type pair; compression = filter = 0; interlace ∈ {0,1}. At least one IDAT, and the IDATs are consecutive. Inflate the concatenated IDAT (`ZLibStream` over a concatenating view). The output length must equal the expected size exactly (Adam7 summed per pass when interlaced), and every scanline filter byte must be ≤ 4. | W·H ≤ 200 M px; inflated size is known up front and reading stops at it | `W × H`; Alpha = colour type 4/6 **or** a `tRNS` chunk |
| GIF | GIF87a/89a → LSD (w,h ≥ 1) → GCT → block walk: 0x21 label + sub-block chain; 0x2C descriptor (the frame lies within the LSD) + LCT + LZW min code 2..8 + sub-blocks; 0x3B ends it. At least one image block. | ≤ 10 MB; ≤ 100k blocks | `W × H`; Alpha = the GCE transparency flag |
| BMP | PhotoRec checks (hdr_size ∈ {12,40,52,56,64,108,124}, reserved = 0, offset < size) plus planes = 1, bpp ∈ {1,4,8,16,24,32}, compression 0..6, w,h ≠ 0. When BI_RGB/BITFIELDS: `size ∈ [offset + stride·|h|, + stride]`. | ≤ 20 MB; W·H ≤ 200 M | `W × H`; Alpha = bpp 32 with an alpha mask |
| PDF | `%PDF-1.x`/`2.x`. Collect every `%%EOF` inside the window (≤ 100 MB or the extent end). **Walk them from LAST to first.** Accept the first whose preceding `startxref <n>` (≤ 12 digits, within 1 KiB before it) points inside the carve at `xref` or at `<num> <gen> obj` whose dictionary holds `/XRef`. The length is that `%%EOF` plus its real trailing EOL. None accepted → `Truncated`. | window ≤ 100 MB | the `%PDF-x.y` version |
| ZIP / OOXML / ODF | Scan forward for `PK\5\6` whose CD offset+size equals (EOCD pos − carve start). Every CD entry must match its local header (name, method, sizes, CRC). Inflate every entry (method 0/8 only, otherwise `Unsupported`) and compare CRC-32. Encrypted entries (flag bit 0) get a structure check only, recorded in Detail. Type comes from the entry names: `word/document.xml` → docx, `xl/workbook.xml` → xlsx, `ppt/presentation.xml` → pptx, a first-entry `mimetype` → odt/ods/odp/epub. | ≤ 65,535 entries; Σ inflated ≤ 512 MB; per-entry ratio ≤ 1000:1 | "Word document, 14 entries" / "ZIP archive, 3 entries (2 encrypted)"; Extension `docx`/`xlsx`/`pptx`/`odt`/`epub`/`zip` |
| GZIP | CM = 8, reserved flag bits = 0; FEXTRA, FNAME (≤ 1 KiB, NUL-terminated), FCOMMENT, FHCRC. **SharpZipLib raw `Inflater` to the end of the stream.** `RemainingInput` gives the exact trailer offset. CRC-32 + ISIZE must match. Multi-member streams (≤ 64 members) are allowed. | output ≤ 256 MB **and** ratio ≤ 1000:1 → `BombCap` | `original_name` = FNAME, `compressed_on` = MTIME, and contents = "tar archive" (`ustar` at 257) / "text" / "binary" |
| SQLite | Page size is a power of two, 512..65536. Bytes 18/19 ∈ {1,2}, 21 = 64, 22 = 32, 23 = 32. The page count is trusted **only if** change_counter (24) = version_valid_for (92), otherwise `Unsupported` (size unknown → drop). Page 1 b-tree type @100 ∈ {0x0D, 0x05}. Up to 64 evenly sampled pages have a first byte ∈ {0x00, 0x02, 0x05, 0x0A, 0x0D}. | pages·size ≤ 500 MB | "N pages × S bytes" |
| 7-Zip | Major version = 0. StartHeaderCRC over bytes 12–31. Total = 32 + NextHeaderOffset + NextHeaderSize. NextHeaderCRC over the next header. | NextHeaderSize ≤ 64 MB; total ≤ 200 MB | — |
| WAV | RIFF size + 8 ≤ cap; `WAVE`. Chunk walk: `fmt ` (≥ 16 B; channels 1..32; rate 1..768,000; for PCM, blockAlign = ch·bits/8) and `data`. The walk lands exactly on the RIFF end, with the pad byte allowed. | ≤ 100 MB; ≤ 10k chunks | "44,100 Hz, 2 ch, 3 m 12 s" |

**Rule 4 — relevance, in `CarvingModule`.** Applied in this order after a validator accepts. The first
match wins, and every step is counted.

1. **Hash** the body into SHA-256/MD5 with a read-only pass. `ExtractAsync` gets a no-write mode;
   bodies are short-listed and few.
2. **Known-bad** (`HashMatcher.Match` → `KnownBad`) → **keep**, skipping steps 3–6 (D2).
3. **Known-good** (`Suppressed`) → drop `known-good hash (<set name>)`.
4. **Duplicate** SHA-256 already kept → drop `duplicate`, and increment `occurrence_count` and
   `other_offsets` on the first row.
5. **Pictures:**
   - `min(W,H) < 80` → drop `picture under 80 px`. The 80 is our choice (see #10); pixel size is used,
     **never byte size**.
   - **Icon:** `W == H`, `W ≤ 256`, format ≠ JPEG, **and** (`Alpha` **or** W is in the Windows
     target-size set {80, 88, 96, 100, 110, 120, 128, 132, 142, 150, 176, 180, 188, 200, 210, 225, 256})
     → drop `icon (transparent square)` / `icon (Windows icon size)`. Sizes below 80 are already gone.
     JPEG is exempt because icons are PNG/BMP/GIF, while square JPEGs are avatars and thumbcache
     entries, which are user evidence.
6. **GZIP:** no rule until real-host measurement #1 (§4.5). Chunk 3 adds it, keyed on FNAME + contents,
   but only if the measurement supports it.
7. Otherwise **keep** → write → fact.

`HashMatcher.Load` / `HashsetLoader.LoadAll` gain an overload taking `(string sidecarBaseDirectory,
FootprintLog footprint)`. The `AnalysisContext` overloads delegate to it. The matcher is loaded once per
run and disposed at the end (`DiscloseMemoryFootprint` is called).

**Rule 5 — named deleted file wins (D7).**

- `CarvedNameAnalyzer` recognises carves by `ModuleId == "crossplatform.carving"` and
  `SubArtifact.StartsWith("Recovered ")`. It stops keying on the old `"Carved File"`.
- New `public static IReadOnlyList<Fact> CarvedNameAnalyzer.MergeIntoCarves(IReadOnlyList<Fact>,
  FootprintLog)` is called in `AnalysisPostPass.Apply` **after** `NoiseClassifier.Classify` and before
  `FrequencyStacker`. For each "Carved File Naming" fact, it finds the carve by `relative_path` and the
  record by `record_number` in `NTFS $MFT (Deleted)`:
  - **Corroborated, and the record is noise-stamped** → stamp the carve
    `noise_class = carve-named-system-file`, with a reason that quotes the record's path and its own
    `noise_reason`.
  - **Corroborated, and the record is kept** → add `original_name`, `original_path`, `deleted_utc`,
    `user_account` and `name_ceiling` to the carve.
  - **Refused** → add `name_not_attributed` (the refusal reason) to the carve.
  - Then stamp the naming fact `noise_class = merged-into-carve`.
- The footprint gets counts for all four outcomes.
- The existing sha256 rescue in `DropSystemNoise` keeps a known-bad-scored carve even when it is stamped.
- **ext4/APFS:** their deleted-record collectors emit no block extents (only
  `MftDeletedCollector` writes `content_clusters`). Disclose "correlation is NTFS-only in phase 1" and
  do not add a collector change here.

**Rule 6 — encrypted and zeroed surface (same pass, in `SignatureCarver`).**

- Every 4 KiB block the stride passes is checked all-zero with `IndexOfAnyExcept((byte)0)`, which gives
  an exact `ZeroBlocks/TotalBlocks`.
- Every 16th non-zero block gets a byte-entropy measurement over 4 KiB.
- **Early stop:** checked at each window refill, once ≥ 1 GiB of non-zero surface has been swept. If
  `HighEntropySamples/EntropySamples ≥ 0.95` at > 7.9 bits/byte, **and zero candidates have validated**,
  set `StoppedAsEncrypted` and `yield break`.
- A photo card cannot trip this, because its JPEG headers validate.
- Final verdict:
  - `encrypted` (as above)
  - `mostly zeros` (≥ 50 % zero blocks)
  - `insufficient sample` (< 256 samples)
  - `readable`

Disclosure texts (both go in the footprint and in the `Carving Summary` surface row):

- **Encrypted:** "The free space reads as ciphertext: 97.2% of N sampled non-zero blocks have
  >7.9 bits/byte entropy and no header validated in the first X GiB. This is what an encrypted volume
  looks like without its key (BitLocker, FileVault, and Apple-silicon/T2 APFS, which is encrypted even
  with FileVault off). Carving cannot recover content from it. The scan stopped at P% of the surface,
  and 0 objects were carved. That is a property of the surface, not evidence that nothing was deleted.
  Carve a decrypted image or the unlocked volume instead."
- **Zeros:** "Z% of the free space reads as zeros. On an SSD this is consistent with TRIM (deleted
  blocks are erased and read back as zeros) or with a wiped volume. Deleted files whose blocks were
  zeroed cannot be recovered by any carving tool. The absence of recovered pictures here is expected,
  not a scan failure."

**Rule 7 — caps and disclosure.**

- `MaxFiles` (50,000) and `MaxTotalBytes` (5 GiB) count **kept, written** objects only. Make them
  `internal static` test seams (the `ThumbnailStage.MaxTotalEmbeddedBytes` idiom).
- One footprint line per format: `found (cluster-aligned headers) → validated → relevant → kept`,
  followed by every drop reason with its count. For example:
  `PNG: 6,209 found → 6,190 validated (12 corrupt, 7 truncated) → 402 relevant (3,211 under 80 px, 2,540 icon-transparent, 37 icon-size) → 380 kept (22 duplicate)`.
- Invariant, asserted by a test: `found = Σ drops + kept` for every format.
- Plus one line stating that non-aligned offsets are never probed, and why (X-Ways `c`, PhotoRec, and
  Garfinkel's 99.8 %).
- Plus one line per dropped format (D4).
- Plus the unchanged coverage line (`SURFACE SWEPT` / `DID NOT REACH THE END`).
- Facts are **buffered and published once at the end**, because dedupe must update the first row. The
  live signal stays: `Progress.SetActivity` shows kept and validated counts, and `ReportItems` is called
  per kept object.

**Rule 8 — report.**

- New `src/report-template/src/modules/carved-files.js`, branched in `main.js` like `ram-manifest.js`
  for `crossplatform.carving` + a `Recovered *` sub-artifact.
- **Pictures:** a lazy grid of `<img loading="lazy" src="./carved/…">`. `relativeHref` is copied from
  `ram-manifest.js`, so the page is relative, offline and has no `data:` URIs. Each image has an
  `onerror` fallback: "preview unavailable — report.html is not next to its carved/ folder". Under each
  image: dimensions, size, camera, original name, and an "Open" link.
- **The other groups:** a compact list with an Open link and the Detail line.
- `Carving Summary` uses the generic table. Its labels go in `field-labels.js`.
- Add recovery vocabulary to `thesaurus.json` (memory `thesaurus-maintenance`).
- Rebuild `template.html` and copy it to `ForenSight.Core/Resources/`.
- Nothing unopenable can be listed, because every row passed a full validator (D3).

### 4.2 Fact schema (collector facts; `Severity = null`)

`Recovered <Group>` rows use plain-language labels in `field-labels.js`:

| Key | Label | Notes |
|---|---|---|
| `format` | File Type | "JPEG image" |
| `relative_path` | Recovered File | Opens the body. The key is kept for continuity with the analyzer. |
| `size_bytes` | File Size | |
| `dimensions` | Dimensions | pictures only, "1920 × 1080" |
| `camera` / `taken_utc` | Camera (EXIF) / Photo Taken (EXIF) | JPEG only, and only when EXIF is present |
| `contents` | Contents | Verdict.Detail |
| `original_name` / `compressed_on` | Name Inside File / Compressed On | GZIP only |
| `offset` | Disk Offset | hex |
| `sha256`, `md5` | SHA-256, MD5 | |
| `occurrence_count` / `other_offsets` | Copies Found / Other Offsets | only when > 1; offsets capped at 100 plus "…+N more" |
| `reassembled`, `fragment_offsets` | Reassembled / Fragments | **only when reassembled** (§4C) |
| `hash_match` | Hash Set Match | only on a known-bad keep |
| merged by rule 5 | `original_name`, `original_path`, `deleted_utc`, `user_account`, `name_ceiling`, `name_not_attributed` | Original Name, Original Path, Deleted, User Account, Naming Caveat, Name Not Attributed |

**Removed:**

- `extension`: 1:1 with `format`.
- `validated`: always true now.
- `source`: static boilerplate, moved to the footprint.
- `fragments`: redundant with `fragment_offsets`.

`Carving Summary` rows:

- One per format that had ≥ 1 candidate: `format`, `headers_found`, `failed_validation`,
  `not_relevant`, `duplicates`, `kept`, `why_dropped`.
- Plus exactly one `surface` row: `surface_verdict`, `zero_percent`, `high_entropy_percent`,
  `swept_percent`, `stride_bytes`.
- A run that recovers nothing still emits the surface row. That row is the honest "nothing
  recoverable" statement.

### 4.3 Files

| File | Change |
|---|---|
| `src/ForenSight.Modules/common/SignatureCarver.cs` | Stride engine, `CarveStats`, entropy/zero sampling plus early stop, trimmed signature table (Group + Validator per format), deletion of the length-guessing machinery |
| `src/ForenSight.Modules/common/FormatStructure.cs` | Extended `Verdict` + `DropReason`, incremental CRC-32 |
| `src/ForenSight.Modules/common/FormatStructure.Images.cs` **(new)** | JPEG Huffman walk, full PNG, GIF, BMP |
| `src/ForenSight.Modules/common/FormatStructure.Containers.cs` **(new)** | PDF, ZIP/OOXML, GZIP, SQLite, 7z, WAV |
| `src/ForenSight.Modules/crossplatform/CarvingModule.cs` | Rule 1 guard, relevance chain, hash matcher, dedupe, buffered publish, groups, summary facts, footprint table, caps |
| `src/ForenSight.Modules/crossplatform/LinuxDeletedCollector.cs` | `ResolveMount` (source + fstype); `ResolveBlockDevice` wraps it |
| `src/ForenSight.Modules/crossplatform/MacDeletedCollector.cs` | `ResolvePathAsync` overload; `APFS Physical Store` in `ParseDiskutilInfo` |
| `src/ForenSight.Modules/common/StorageMediaProbe.cs` | `internal static int[]? DiskNumbersOf(string volumePath)` |
| `src/ForenSight.Modules/analyzers/HashMatcher.cs`, `HashsetLoader.cs` | `(sidecarBaseDirectory, footprint)` overloads |
| `src/ForenSight.Modules/analyzers/CarvedNameAnalyzer.cs` | Module-id carve detection; `MergeIntoCarves` |
| `src/ForenSight.Modules/analyzers/AnalysisPostPass.cs` | Call `MergeIntoCarves` |
| `src/ForenSight.Modules/ForenSight.Modules.csproj` | Pin `SharpZipLib` 1.4.2 explicitly |
| `src/report-template/src/main.js`, `modules/carved-files.js` **(new)**, `modules/field-labels.js`, `modules/thesaurus.json`; `ForenSight.Core/Resources/template.html` | Rule 8 |
| `docs/report-data-contract.md`, `docs/FEATURES-LAB-MODE.md` (carving), `docs/MODULE-INTELLIGENCE-PASS.md`, `docs/CROSS-OS-PARITY-CHECKLIST.md`, `docs/gateways/unallocated-carving.md` (amendment note) | Documentation |

### 4.4 Tests (synthetic only; `tests/ForenSight.Tests`)

**Fixtures.** Rewrite `Functional/CarveFixtures.cs`. The random-entropy JPEG and PNG fixtures fail a
real validator by design. New fixtures:

- **Images:** encode real images with ImageSharp: baseline JPEG, progressive JPEG (for `Unsupported`),
  PNG RGB and RGBA, GIF, BMP.
- **Archives:** ZIP/docx with `ZipArchive`; GZIP with `GZipStream`, plus a hand-built header carrying
  FNAME.
- **SQLite:** built with `Microsoft.Data.Sqlite`.
- **Hand-built:** PDF with a correct xref/startxref, including an incremental-update variant; 7z;
  WAV.
- Keep `Noise` and `Concat`. Add `AlignedSurface(clusterBytes, params (int cluster, byte[] body)[])`.

**`Functional/CarveValidatorTests.cs` (new)** — for each of the 10 formats:

- **valid** → Complete, exact length, dims/Detail
- **truncated at 50 %** → `Truncated`
- **corrupt** → `Corrupt`:
  - JPEG: flip scan bytes
  - PNG: bad CRC; separately, correct CRCs over bad deflate
  - GZIP: CRC
  - ZIP: entry CRC
  - SQLite: page type
  - 7z: NextHeaderCRC
  - WAV: chunk overrun
  - PDF: startxref pointing nowhere
- **magic-only** (header + noise) → drop
- **bomb** → `BombCap`, finishing under 5 s:
  - GZIP of 300 MB of zeros
  - PNG IHDR 100000²
  - ZIP ratio

Special cases:

- PDF with an incremental update → the last `%%EOF` wins. PDF with a later unrelated `%%EOF` → the
  earlier one wins through the startxref check.
- docx → extension `docx`.
- JPEG with an EXIF thumbnail → one object.

**`Functional/SignatureCarverTests.cs` (update):**

- A valid JPEG at cluster + 17 B is **not found**; at a cluster boundary it is found.
- With no map, 512 B stride finds a file at a 512 multiple.
- An extent with a non-cluster length falls back to 512.
- Resume past a kept object; a stored JPEG inside a ZIP is not carved separately.
- `FragmentedCarveTests`: PNG reassembly still works with real deflate fixtures, and a reassembly that
  passes CRC but fails inflate is rejected.

**`Functional/CarvingModuleTests.cs` (update):**

- **Relevance:**
  - 64×64 JPEG dropped
  - 128² RGBA PNG → icon-transparent
  - 150² RGB PNG → icon-size
  - **256² JPEG kept**
  - 300² RGBA PNG kept
- **Hash rules:**
  - A known-good sidecar hash → dropped and **no file written**.
  - A **known-bad hash of a 32² icon → kept** with `hash_match`.
  - The same PNG at 3 offsets → 1 fact, `occurrence_count = 3`, 1 file.
- **Surface:**
  - A 64 MB random surface (tune the early-stop threshold through a test seam) → verdict
    `encrypted`, 0 carves, disclosure text present, `carved/` empty.
  - An all-zero surface → `mostly zeros` text.
  - Random + 3 valid JPEGs → **not** encrypted.
- **Disclosure balances:** `found = Σ drops + kept` per format.
- `MaxFiles = 2` with 50 dropped candidates → still sweeps to the end.
- Dropped formats (TIFF/RAR/progressive) are disclosed.
- `Carving Summary` surface row is present when 0 are kept.
- Every collector fact has `Severity == null`.

**`Functional/CarveGuardTests.cs` (new):**

- `SharesDevice` table cases:
  - same Linux device
  - partition of the surface disk
  - dm → slaves → surface (a fake sysfs root is passed in)
  - tmpfs → allow
  - an unresolvable output → refuse
  - macOS: container equal, physical store, whole disk of the physical store
  - Windows: GUID equal, `PhysicalDriveN` in the disk numbers, different volume → allow
  - image-file target → guard skipped
- **Tripwire (real host, skips on other OSes):** resolving a temp dir's output id returns non-null.
  This is Real-Host Gate rule 3.

**`Functional/CarvedNameAnalyzerTests.cs` (update):**

- `MergeIntoCarves` has 4 outcomes: kept record → fields added; noise record → carve stamped and then
  removed by `DropSystemNoise`; refused → `name_not_attributed`; naming row stamped
  `merged-into-carve`.
- A known-bad-scored carve survives its stamp.

**`ForensicIntegrity/CarvingOutputIntegrityTests.cs` (new):**

- The target image's bytes, mtime and length are unchanged.
- Only `--output/carved/` is written.
- **Every file in `carved/` is referenced by exactly one fact's `relative_path`.** Nothing is
  unlisted, so no icon or duplicate ever lands on disk.
- The refusal path writes no `carved/` directory.
- `NoCarveVetoTests` stays green.

### 4.5 Work split (sequential; one collector-dev each; targeted tests only; one-line comments; do not commit)

**Chunk 1 — engine and validators (rules 2, 3; rule 6 counters).**

- **Files:** `SignatureCarver.cs`, `FormatStructure*.cs` (the two new partials), the csproj pin,
  `CarveFixtures.cs`, `CarveValidatorTests.cs`, `SignatureCarverTests.cs`, `FragmentedCarveTests.cs`,
  and the minimal `CarvingModule.cs` edits needed to compile.
- `CarvingModule` keeps writing every validated hit, with no relevance yet. The PDF hash change is
  absorbed here (open item 4).
- **Exit gate:** every format has valid, truncated, corrupt, magic-only and bomb tests passing, and the
  stride tests pass.

**Chunk 2 — module pipeline (rules 1, 4, 6 verdict and early stop, 7, schema, groups).**

- **Files:** `CarvingModule.cs`, the Linux/Mac/Windows resolver helpers, the `HashMatcher` and
  `HashsetLoader` overloads, `CarveGuardTests.cs`, `CarvingModuleTests.cs`,
  `CarvingOutputIntegrityTests.cs`.
- **Exit gate:** targeted tests pass, then the **main session runs real-host passes 1–3 below** before
  chunk 3 starts. Measurement #1 feeds chunk 3.

**Chunk 3 — rule 5 merge, rule 8 report, gzip rule, docs.**

- **Files:** `CarvedNameAnalyzer.cs`, `AnalysisPostPass.cs`, `CarvedNameAnalyzerTests.cs`, the report
  front-end files and `template.html`, the gzip relevance rule (only if measurement #1 supports it), and
  the docs listed in §4.3.
- The report part may go to the `report-frontend` agent if preferred. It is ~150 lines of JS.
- **Exit gate:** real-host pass 4 below.

Then test-engineer → code-reviewer → security-auditor, as in handoff §4. Review focus: bomb caps on
every validator, no write before the guard, and disclosure balance.

### 4.6 Real-host verification (main session; seed first, delete after, per memory `seed-inode-reuse-invalidates-ground-truth`)

**1. Linux VM, ext4, and measurement #1.**

- Check that `findmnt -no OPTIONS /` has no `discard`, and do not run `fstrim`.
- Seed `~/seed/`: create **all** of these first, then `sha256sum`, then `rm` + `sync`:
  - 3 baseline camera JPEGs
  - 1 PNG screenshot
  - 1 PDF
  - 1 docx
  - 1 user `.tar.gz`
- Run the carve with **`--output /dev/shm/carve`** (tmpfs, allowed): every seeded sha256 must be among
  the kept rows and open.
- Run again with `--output ~/out` → **REFUSED**, and no `carved/` exists.
- **Measurement #1:** group the kept gzip rows' `original_name` by pattern (rotated `*.log.N`, `*.N.gz`,
  `syslog*`, man pages `*.[1-9].gz`, `changelog*`).
  - If ≥ 80 % are rotation or man-page names, chunk 3 adds a drop `rotated system log / man page`,
    keyed on FNAME pattern **and** contents = text.
  - Otherwise, record a decline with its numbers.

**2. Windows C: (NTFS), and measurement #2.**

- Output on the T7, never on C:. The footprint must show `length via Windows ioctl
  (IOCTL_DISK_GET_LENGTH_INFO)` with 254,620,467,200, which closes out the uncommitted `DeviceLength.cs`
  change.
- Read the per-reason PNG counts. Pass = **≥ 95 % of the ≤ 256 px PNG bucket is dropped** (baseline
  5,409 of 6,209), split into under-80, icon-transparent and icon-size.
- **Avatar check.** C: is an SSD, and Windows TRIMs on delete, so seed on the T7's exFAT/NTFS
  partition instead and carve it with `--output C:\ForenSight-verify\carve-t7`. The seeds are:

  | Seed | Must be |
  |---|---|
  | 256² JPEG avatar | kept |
  | 192² RGB PNG crop | kept |
  | 256² RGBA PNG | dropped (the documented ceiling) |
  | 4000×3000 camera JPEG | kept, with camera EXIF |
  | PDF + docx | kept |

- Also run with `--output` on C: while targeting C: → REFUSED.

**3. Mac internal.** Paste-ready for the operator:
`sudo ./triage scan --module crossplatform.carving --lab --carve-unallocated --target /dev/rdisk3 --output /Volumes/T7/carve-mac --case-number <n> --license <l>`.
It must report surface verdict **encrypted** with 0 carves and an early stop at a small percentage of
the surface. A second run with `--output ~/carve-out` must be REFUSED (Data volume on the same
container).

**4. After chunk 3, repeat 1 and 2.**

- `report.html` opened from the output folder shows the Pictures grid thumbnails loading.
- Every listed file opens.
- The Windows run shows the named-system-file drops from rule 5, with counts.
- Seeded T7 files come back named when the `$MFT` record survives.
- Record the results in `docs/WINDOWS-VM-PROGRESS.md` / `LINUX-VM-PROGRESS.md`.
