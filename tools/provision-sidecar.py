#!/usr/bin/env python3
"""Lab-side sidecar provisioning (Planning.md §17) — downloads the offline databases and writes
them in the exact shapes SidecarPaths/OuiLookup/YaraRunner expect.

RUN THIS AT HQ, NEVER ON-SCENE. It is the only part of ForenSight that touches the network, and
it is deliberately NOT part of the product: the shipped binary reads the tree this produces and
never fetches anything itself.

    python3 tools/provision-sidecar.py --out ./sidecar

Output tree (relative to the binary's directory at scan time — AnalysisContext.SidecarBaseDirectory):

    oui/oui.csv                                     IEEE OUI -> manufacturer
    hashsets/known-bad/abusech-malwarebazaar-sha256.txt
    yara-rules/yara-forge-core.yar

Every written file's SHA-256 is printed — that is the same value the footprint log discloses at
scan time (SidecarPaths.DisclosureLoad), so record it with the dataset currency stamp.

NSRL known-good is built from SQLite you download yourself (NIST publishes no hash-only feed):

    python3 tools/provision-sidecar.py --skip oui,bazaar,yara \
        --nsrl-sqlite /path/RDS_2026.03.1_modern_minimal.db /path/RDS_2026.06.1_delta.db

Pass the full base set first, then any quarterly deltas; they are merged, deduped and written as
one sorted index. The source databases are only ever opened READ-ONLY and are never modified —
NIST digitally signs them, so they must stay byte-for-byte intact.

NOT handled here, and not handleable by downloading:
  * per-OS `yara`    - fetch static yara-x builds from github.com/VirusTotal/yara-x/releases
                       and drop them in yara/ per RID.
  * keyword lists    - case/jurisdiction specific. Author them into keywords/ and keywords-regex/.
"""

import argparse, csv, datetime, hashlib, heapq, io, json, pathlib, platform, re, shutil, struct, subprocess, sys, zipfile

OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
BAZAAR_URL = "https://bazaar.abuse.ch/export/csv/full/"
YARA_FORGE_URL = "https://github.com/YARAHQ/yara-forge/releases/download/{tag}/yara-forge-rules-core.zip"

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def fetch(url, note):
    """Shells out to curl rather than urllib: curl uses the SYSTEM trust store, so this keeps
    working behind a TLS-intercepting corporate proxy that python's bundled certifi rejects
    (hit for real on this dev host). curl ships on macOS, Linux and Windows 10+."""
    print(f"  fetching {note} … ", end="", flush=True)
    r = subprocess.run(["curl", "-sSL", "--fail", "--max-time", "900", url],
                       capture_output=True)
    if r.returncode != 0:
        sys.exit(f"\n  ERROR: curl failed for {url}\n  {r.stderr.decode(errors='replace').strip()}")
    print(f"{len(r.stdout) / 1048576:.1f} MB")
    return r.stdout


def write(path, text, source):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    lines = text.count("\n")
    print(f"  wrote {path}  ({lines:,} entries, sha256={digest})")
    return {"file": str(path), "sha256": digest, "entries": lines, "source": source}


def provision_oui(out):
    """IEEE 'Registry,Assignment,Organization Name,Address' -> OuiLookup's 'AABBCC,Org'."""
    raw = fetch(OUI_URL, "IEEE OUI")
    rows = csv.reader(io.StringIO(raw.decode("utf-8", "replace")))
    next(rows, None)  # header
    lines = []
    for row in rows:
        if len(row) < 3:
            continue
        prefix, org = row[1].strip().upper(), row[2].strip()
        # OuiLookup accepts bare hex or colon form; commas in org would split its 2-field parse.
        if len(prefix) == 6 and org:
            lines.append(f"{prefix},{org.replace(',', ' ')}")
    header = "# IEEE OUI (MA-L/MA-M/MA-S) -> manufacturer. Source: %s\n" % OUI_URL
    return write(out / "oui" / "oui.csv", header + "\n".join(lines) + "\n", OUI_URL)


def provision_bazaar(out):
    """MalwareBazaar full dump -> one SHA-256 per line (HashsetLoader's plain hash-per-line form).

    Sizeless by construction, which HashsetLoader handles explicitly: a sizeless known-bad set
    disables the size prefilter and makes the collector hash every category-matched candidate
    instead of silently matching nothing (its fix B1).
    """
    blob = fetch(BAZAAR_URL, "abuse.ch MalwareBazaar full dump")
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        name = next(n for n in z.namelist() if n.endswith(".csv"))
        text = z.read(name).decode("utf-8", "replace")

    seen = set()
    # skipinitialspace: the dump writes `, "value"` — without it the quote isn't at field start,
    # csv keeps it literal, and every hash fails the regex (caught by the zero-hash guard below).
    for row in csv.reader((l for l in text.splitlines() if l and not l.startswith("#")),
                          skipinitialspace=True):
        if len(row) > 1:
            h = row[1].strip().lower()
            if SHA256_RE.match(h):
                seen.add(h)

    if not seen:
        sys.exit("  ERROR: parsed 0 hashes from the MalwareBazaar dump — the export shape changed.")

    # Refuse rather than ship a set the loader will silently truncate (HashsetLoader caps at 5M).
    if len(seen) > 5_000_000:
        sys.exit(f"  ERROR: {len(seen):,} hashes exceeds HashsetLoader's 5,000,000 cap — it would "
                 "load a TRUNCATED set. Split the file or build the H1 mmap store first.")

    body = "# abuse.ch MalwareBazaar, distinct SHA-256, sizeless. ToS: https://bazaar.abuse.ch/faq/#tos\n"
    return write(out / "hashsets" / "known-bad" / "abusech-malwarebazaar-sha256.txt",
                 body + "\n".join(sorted(seen)) + "\n", BAZAAR_URL)


def provision_yara(out, tag):
    """YARA Forge 'core' package — already licence-filtered per rule, which is what §17's
    per-rule licence review needs. Ships one concatenated .yar; YaraRunner takes a single path."""
    blob = fetch(YARA_FORGE_URL.format(tag=tag), f"YARA Forge core rules ({tag})")
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        name = next(n for n in z.namelist() if n.endswith(".yar"))
        rules = z.read(name).decode("utf-8", "replace")
    return write(out / "yara-rules" / "yara-forge-core.yar", rules,
                 YARA_FORGE_URL.format(tag=tag))


HASHIDX_MAGIC = b"FSHIDX02"
HASHIDX_MAGIC_V1 = b"FSHIDX01"
HASHIDX_HEADER_BYTES = 32
HASHIDX_PREFIX_SLOTS = 65536              # one per leading two bytes of the hash
HASHIDX_PREFIX_BYTES = HASHIDX_PREFIX_SLOTS * 4


def write_hashidx(out_path, sorted_hashes, width):
    """Stream `sorted_hashes` (an ASCENDING iterable of raw hash bytes) into the .hashidx format
    MappedFileHashSetStore mmaps at scan time. Constant memory — nothing is accumulated.

    Layout — 32-byte header, a 256 KB prefix table, then `count` records, ascending:

        0  magic   8B  b"FSHIDX02"   ASCII, no endianness
        8  width   u32 LITTLE-ENDIAN (16=MD5, 32=SHA-256)
       12  flags   u32 LITTLE-ENDIAN (reserved, 0)
       16  count   u64 LITTLE-ENDIAN
       24  pad     8B  zero
       32  prefix  65536 * u32 LITTLE-ENDIAN — slot i is the index of the first record whose
                   leading two bytes are >= i, so a lookup reads [slot[p], slot[p+1]) and skips
                   the ~17 widest binary-search probes, the ones that always miss the page cache.
                   Monotonic non-decreasing; an empty slot equals its successor (empty range).
   262176  records count * width raw bytes, sorted ASCENDING BYTEWISE

    The table is written last (the record positions are not known until the stream is exhausted)
    but occupies a fixed span reserved up front, so records never move.

    BYTE ORDER: the records carry none — a hash is a byte sequence, not an integer, so writing
    raw bytes and sorting them bytewise is identical on every architecture. The header's integers
    ARE endianness-sensitive, so they are pinned little-endian with struct's explicit '<'.

    The count is not known until the stream is exhausted, so it is written as 0 and patched in
    afterwards; the file is never valid-looking-but-wrong in between, because a 0 count is exactly
    what MappedFileHashSetStore.TryOpen rejects.

    SORT ORDER IS LOAD-BEARING AND UNCHECKABLE AT SCAN TIME: TryOpen validates magic, width, count
    and file size, but CANNOT detect unsorted records — it would just binary-search them and return
    confident wrong answers. So every record is verified strictly greater than its predecessor
    HERE, where a violation can still be a hard failure instead of silent bad evidence.
    """
    out_path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    duplicates = 0
    previous = None
    prefix = [None] * HASHIDX_PREFIX_SLOTS

    with open(out_path, "wb") as f:
        f.write(HASHIDX_MAGIC)
        f.write(struct.pack("<II", width, 0))   # '<' = explicit little-endian
        f.write(struct.pack("<Q", 0))           # count patched in below
        f.write(b"\0" * 8)
        f.write(b"\0" * HASHIDX_PREFIX_BYTES)  # table space reserved, filled after the records

        for h in sorted_hashes:
            if len(h) != width:
                continue
            if previous is not None:
                if h == previous:
                    duplicates += 1
                    continue
                if h < previous:
                    sys.exit(f"  ERROR: input is not ascending ({previous.hex()} then {h.hex()}). "
                             "The index would be silently unsearchable — refusing to write it.")
            slot = (h[0] << 8) | h[1]
            if prefix[slot] is None:
                prefix[slot] = count
            f.write(h)
            previous = h
            count += 1
            if count % 1_000_000 == 0:
                print(f"    ... {count:,} written", end="\r", flush=True)

        if count == 0:
            sys.exit("  ERROR: no hashes of the expected width — nothing to index.")

        # Backfill empty slots with their successor's start so every slot is the first record
        # with that prefix-or-higher, and the table reads monotonically.
        nxt = count
        for i in range(HASHIDX_PREFIX_SLOTS - 1, -1, -1):
            if prefix[i] is None:
                prefix[i] = nxt
            else:
                nxt = prefix[i]

        f.seek(16)
        f.write(struct.pack("<Q", count))
        f.seek(HASHIDX_HEADER_BYTES)
        f.write(struct.pack(f"<{HASHIDX_PREFIX_SLOTS}I", *prefix))

    print(f"    ... {count:,} written")
    if duplicates:
        print(f"  deduped {duplicates:,} repeat hash(es)")

    # Chunked, so hashing a 2.3 GB index costs ~1 MB of RAM rather than 2.3 GB.
    digest = hashlib.sha256()
    with open(out_path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    digest = digest.hexdigest()

    print(f"  wrote {out_path}  ({count:,} entries, {out_path.stat().st_size / 1048576:.1f} MB, "
          f"sha256={digest})")
    return {"file": str(out_path), "sha256": digest, "entries": count}


def iter_sqlite_sha256(sqlite_path):
    """Yield every sha256 in one RDSv3 database as raw bytes, ASCENDING, in constant memory.

    `ORDER BY sha256` is free here rather than a sort: RDSv3's FILE table has a compound primary
    key led by sha256, so SQLite serves the rows straight off that covering index —
    `EXPLAIN QUERY PLAN` on a real 2026.03.1 set shows a bare `SCAN FILE USING COVERING INDEX`
    with no temp b-tree for ORDER BY and none for DISTINCT.

    NSRL stores hashes as UPPERCASE hex, whose ASCII ordering is identical to the raw-byte
    ordering of the values it encodes, so SQLite's BINARY text collation, the bytes written to
    the index, and .NET's ReadOnlySpan<byte>.SequenceCompareTo at scan time all agree. Dedup is
    left to write_hashidx: on a sorted stream it is an adjacent comparison, so DISTINCT is not
    asked for and cannot tempt SQLite into materializing anything.

    Opened read-only via a URI — NIST digitally signs these databases and they must stay intact.
    """
    import sqlite3
    con = sqlite3.connect(f"file:{sqlite_path}?mode=ro", uri=True)
    try:
        cur = con.execute("SELECT sha256 FROM FILE ORDER BY sha256")
        while True:
            rows = cur.fetchmany(100_000)
            if not rows:
                return
            for (hexh,) in rows:
                try:
                    b = bytes.fromhex(hexh.strip())
                except (ValueError, AttributeError):
                    continue          # a malformed row is skipped, never fatal
                if len(b) == 32:
                    yield b
    finally:
        con.close()


def provision_nsrl(out, sqlite_paths):
    """RDSv3 SQLite -> known-good .hashidx, in constant memory.

    Pass the full base set plus any quarterly deltas: each is streamed in sorted order and
    heapq.merge interleaves them into one ascending stream, so merging costs one buffered row per
    database rather than one Python object per hash. The earlier implementation accumulated every
    hash in a set() first, which at NSRL scale is 8-12 GB of RAM and swap-thrashes the machine.

    The deltas are NOT applied into the base database — that would rewrite a 180 GB signed
    artifact. They are merged at read time and only the derived index is written.
    """
    for path in sqlite_paths:
        print(f"  reading NSRL RDSv3 SQLite (read-only): {path}")
    streams = [iter_sqlite_sha256(path) for path in sqlite_paths]
    merged = heapq.merge(*streams) if len(streams) > 1 else streams[0]
    return write_hashidx(out / "hashsets" / "known-good" / "nsrl-modern-minimal.hashidx", merged, 32)


def upgrade_index(path):
    """Rewrite an existing v1 .hashidx as v2, in place, without touching the source database.

    Re-deriving the index from NSRL's SQLite takes about an hour; the records themselves are
    already sorted and deduped, so streaming them into the v2 writer is a plain 2.3 GB copy.
    """
    path = pathlib.Path(path)
    raw = path.read_bytes()[:HASHIDX_HEADER_BYTES]
    magic = raw[:8]
    if magic == HASHIDX_MAGIC:
        print(f"  {path.name} is already v2 — nothing to do.")
        return None
    if magic != HASHIDX_MAGIC_V1:
        sys.exit(f"  ERROR: {path} is not a .hashidx this tool wrote (magic {magic!r}).")

    width = struct.unpack_from("<I", raw, 8)[0]
    count = struct.unpack_from("<Q", raw, 16)[0]
    expected = HASHIDX_HEADER_BYTES + count * width
    if path.stat().st_size != expected:
        sys.exit(f"  ERROR: {path} size {path.stat().st_size} != header's {expected} — refusing.")
    print(f"  upgrading {path.name}: v1 -> v2 ({count:,} entries, width {width})")

    def records():
        with open(path, "rb") as f:
            f.seek(HASHIDX_HEADER_BYTES)
            while True:
                chunk = f.read(width * 8192)
                if not chunk:
                    return
                for i in range(0, len(chunk) - width + 1, width):
                    yield chunk[i:i + width]

    tmp = path.with_suffix(path.suffix + ".v2tmp")
    result = write_hashidx(tmp, records(), width)
    tmp.replace(path)
    result["file"] = str(path)
    print(f"  replaced {path}")
    return result


def self_test():
    """One runnable check that the writer emits exactly what MappedFileHashSetStore.TryOpen
    parses, and that the sort-order guard actually fires."""
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        hashes = sorted({bytes([i]) * 32 for i in range(5)})
        result = write_hashidx(root / "t.hashidx", iter(hashes + [hashes[-1]]), 32)  # trailing dup
        raw = (root / "t.hashidx").read_bytes()
        assert raw[:8] == HASHIDX_MAGIC, "magic"
        assert struct.unpack_from("<I", raw, 8)[0] == 32, "width"
        assert struct.unpack_from("<Q", raw, 16)[0] == len(hashes), "count excludes the duplicate"
        records_at = HASHIDX_HEADER_BYTES + HASHIDX_PREFIX_BYTES
        assert len(raw) == records_at + len(hashes) * 32, "size matches the header"
        assert raw[records_at:] == b"".join(hashes), "records, ascending"
        assert result["entries"] == len(hashes)

        # the prefix table must be monotonic, in range, and actually bracket each record
        table = struct.unpack_from(f"<{HASHIDX_PREFIX_SLOTS}I", raw, HASHIDX_HEADER_BYTES)
        assert all(a <= b for a, b in zip(table, table[1:])), "table is monotonic"
        assert max(table) <= len(hashes), "no slot points past the records"
        for idx, h in enumerate(hashes):
            slot = (h[0] << 8) | h[1]
            end = table[slot + 1] if slot + 1 < HASHIDX_PREFIX_SLOTS else len(hashes)
            assert table[slot] <= idx < end, f"record {idx} outside its own prefix window"

        # descending input must be refused, not silently written
        try:
            write_hashidx(root / "bad.hashidx", iter(list(reversed(hashes))), 32)
        except SystemExit as ex:
            assert "not ascending" in str(ex), str(ex)
        else:
            raise AssertionError("unsorted input was accepted")
    print("self-test OK")


TESSDATA_URL = "https://github.com/tesseract-ocr/tessdata_fast/raw/65727574dfcd264acbb0c3e07860e4e9e9b22185/{lang}.traineddata"


def provision_ocr(out, langs, tesseract_binary):
    """OCR sidecar for the Document + OCR Content Extraction module (Gateway #9 Tier 2).

    Produces exactly the tree OcrSidecarRunner looks for:

        ocr/<os>-<arch>/tesseract(.exe)   the per-platform CLI binary + its dependency closure
        ocr/tessdata/<lang>.traineddata   SHARED - language models are pure data, ABI-free

    The binary is per-platform because ONE stick gets carried between a Windows, a macOS and a Linux
    target in the same job. A flat ocr/tesseract cannot hold a Mach-O and an ELF at once, and the
    loser is invisible: a wrong-ABI binary fails to spawn, which the module reports as a disclosed
    skip - identical on the report to an image that genuinely held no text.

    NOTE what is deliberately NOT here: a pdfium rasterizer. The module used to shell out to a
    "pdfium_test" CLI for scanned PDFs, which meant scanned PDFs silently produced no text on every
    OS - that binary ships in no pdfium release (the project publishes shared libraries only). The
    scanned-PDF path is now pure-managed (PdfPig pulls the embedded page image), so tesseract is the
    ONLY native binary this module needs. Do not re-add a rasterizer to this tree.

    The language data downloads cleanly and identically on every OS. The BINARY does not: there is
    no single portable tesseract build for all three targets, so it is COPIED from a path you name
    (--tesseract-binary) or found on PATH. Copying is honest but not automatically redistributable -
    the run-check below tells you whether the copy actually stands on its own.
    """
    ocr = out / "ocr"
    tessdata = ocr / "tessdata"
    tessdata.mkdir(parents=True, exist_ok=True)
    entries = []

    for lang in langs:
        url = TESSDATA_URL.format(lang=lang)
        blob = fetch(url, "tessdata " + lang)
        dest = tessdata / (lang + ".traineddata")
        dest.write_bytes(blob)
        digest = hashlib.sha256(blob).hexdigest()
        print("  wrote %s  (%.1f MB, sha256=%s)" % (dest, len(blob) / 1048576, digest))
        entries.append({"file": str(dest), "sha256": digest, "entries": 0, "source": url})

    # No 'configs/' directory is provisioned, on purpose: OcrSidecarRunner asks for TSV output with
    # '-c tessedit_create_tsv=1' rather than the bare 'tsv' CONFIG NAME it used to pass. That old
    # form made tesseract look for '<tessdata>/configs/tsv', not find it, print
    # "read_params_file: Can't open tsv", fall back to plain text, and still exit 0 - after which
    # the TSV parser found no rows and recorded an EMPTY transcription with no error. Setting the
    # variable directly is identical output with nothing extra to ship.

    # This host's slot in the per-platform tree, matching
    # OcrSidecarRunner.PlatformSidecarDirectories().
    host_os = "windows" if sys.platform == "win32" else "macos" if sys.platform == "darwin" else "linux"
    host_arch = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "x64", "AMD64": "x64"}.get(
        platform.machine(), platform.machine())
    slot = ocr / ("%s-%s" % (host_os, host_arch))

    src = tesseract_binary or shutil.which("tesseract")
    if not src:
        exe = "tesseract.exe" if sys.platform == "win32" else "tesseract"
        print("  WARNING: no tesseract binary on PATH and --tesseract-binary not given.")
        print("           tessdata is provisioned; OCR stays disabled until a binary is dropped at")
        print("           %s" % (slot / exe))
        print("           Prefer the bundlers - they ship the dependency closure, which a bare copy")
        print("           does not, and each VERIFIES the result actually stands alone:")
        print("             macOS   -> python3 tools/bundle-tesseract-macos.py   --out %s" % ocr)
        print("             Linux   -> python3 tools/bundle-tesseract-linux.py   --out %s" % ocr)
        print("             Windows -> python3 tools/bundle-tesseract-windows.py --out %s" % ocr)
        print("           The Windows one fetches prebuilt binaries and runs on ANY host; the other")
        print("           two re-link local libraries and must run on that OS.")
        return entries

    print("  NOTE: copying a bare binary. It carries no dependency closure, so it will only run on")
    print("        a target that already has the same shared libraries. tools/bundle-tesseract-%s.py"
          % host_os)
    print("        produces a self-contained tree instead - prefer it for a stick that leaves HQ.")

    slot.mkdir(parents=True, exist_ok=True)
    dest = slot / ("tesseract.exe" if src.lower().endswith(".exe") else "tesseract")
    shutil.copy2(src, dest)
    dest.chmod(0o755)
    digest = hashlib.sha256(dest.read_bytes()).hexdigest()
    print("  copied %s -> %s  (sha256=%s)" % (src, dest, digest))
    entries.append({"file": str(dest), "sha256": digest, "entries": 0, "source": src})

    # Verify it actually runs AND sees the language data, rather than assuming the copy is usable.
    # This is the point of provisioning at HQ: catch a non-portable binary here, not on-scene where
    # the only symptom is an empty transcription.
    r = subprocess.run([str(dest), "--list-langs", "--tessdata-dir", str(tessdata)],
                       capture_output=True, text=True)
    listed = set(l.strip() for l in r.stdout.splitlines() if l.strip())
    missing = [l for l in langs if l not in listed]
    if r.returncode != 0:
        print("  WARNING: the copied binary does not run standalone (exit %d)." % r.returncode)
        print("           %s" % r.stderr.strip()[:300])
        print("           It likely needs shared libraries outside this tree (otool -L on macOS,")
        print("           ldd on Linux). Bundle those alongside it or use a static/portable build.")
        print("           OCR will be SKIPPED and disclosed at scan time, never silently empty.")
    elif missing:
        print("  WARNING: binary runs but does not see language(s) %s in %s." % (missing, tessdata))
    else:
        print("  verified: binary runs and sees %s in the sidecar tessdata." % sorted(listed & set(langs)))

    return entries


# Default LEA regex lists written by the "lea-regex" step. These live HERE, in version control,
# rather than in sidecar/ (which is .gitignore'd operator media) so the patterns an investigation
# depends on are reviewable, diffable and reproducible. The step never overwrites a file that
# already exists - an operator's own edits always win.
#
# The FILE NAME is the artefact category: KeywordMatcher compiles each list under its file stem,
# and the analyzer stamps that stem onto every hit as "listName". A ".high" suffix before ".txt"
# raises the whole list's severity (HashsetLoader.ParseSeveritySuffix, shared by both loaders), so
# "credentials-secrets.high.txt" makes every credential hit High while identity/financial hits stay
# Medium. That is how this codebase already expresses "high-value hit" - no extra field needed.
LEA_REGEX_LISTS = {
    "credentials-secrets.high.txt": """\
# Credentials & secrets NOT covered by the built-in PII engine. HIGH severity via the ".high"
# filename suffix: a credential in a document is a far stronger triage signal than a generic
# identity-document pattern.
#
# The PEM private-key header, AWS access key ids (AKIA/ASIA/ABIA/ACCA), GitHub ghp_ tokens, Slack
# xox tokens, OpenAI sk- keys and Google AIza keys USED to live here. They moved into the PII engine
# (PiiPatterns.cs, kinds PrivateKeyBlock / CloudAccessKey / ApiKeySecret / DatabaseCredential / Jwt),
# which types them, names the entity, and reports them at High. Leaving them here as well made every
# one of them report TWICE - once as an untyped "Regex Hit" and once as a typed "PII Hit" - which is
# exactly the report noise these lists exist to help an investigator cut through.
#
# Matching is case-INSENSITIVE by default; (?-i:...) forces case-sensitivity where the format is
# defined as upper-case only, so ordinary lower-case prose cannot false-positive.
# AWS SECRET access key by its own variable name - "secret_access_key" is not the "secret_key"
# spelling the engine's generic labelled-credential pattern matches.
\\baws_secret_access_key\\s*[:=]\\s*\\S{20,}
# A password assigned in a config file or a note. No engine equivalent, and there cannot be one:
# the value has no shape at all, so only the label makes it findable.
\\b(?:password|passwd|pwd|passphrase)\\s*[:=]\\s*\\S{6,}
""",
    "financial-accounts.txt": """\
# Bank/payment account identifiers NOT covered by the built-in PII engine.
#
# IFSC codes and labelled account numbers used to live here; card PANs, IBAN and BIC/SWIFT were
# always deliberately excluded because the engine already handled them. All of them are now typed
# by the engine (PiiPatterns.cs), and IBAN is mod-97 validated there, so a pattern here would only
# duplicate the finding.
#
# This file intentionally ships with no patterns: it is the place for operator-added, case-specific
# account shapes. Add them below.
""",
    "identity-documents.txt": """\
# Government / identity document numbers NOT covered by the built-in PII engine.
#
# PAN, Aadhaar, UK NINO, US SSN, IBAN, BIC/SWIFT, Indian passport and GSTIN have all moved into the
# engine (PiiPatterns.cs), where each is typed with a published entity name and - where the format
# defines one - validated by a real checksum (Verhoeff for Aadhaar, mod-97 for IBAN, mod-36 for
# GSTIN). A checksum is what separates a real identifier from the order numbers, timestamps and
# serials a bare digit pattern hits, and a flat regex list cannot do it. Re-adding any of them here
# would double-report every match AND reintroduce those false positives.
#
# What remains are the Indian documents with no checksum and no engine detector, kept as
# pattern-only leads to verify rather than confirmed identifiers.
# Indian vehicle registration plate.
(?-i:\\b[A-Z]{2}\\s?[0-9]{2}\\s?[A-Z]{1,2}\\s?[0-9]{4}\\b)
# Indian driving licence: 2-letter state code, 2-digit RTO, 4-digit year of issue, 7-digit serial.
# The embedded 19xx/20xx year is what keeps this from matching arbitrary alphanumeric runs; the
# separators are optional because the printed form varies by state (DL-0420110149646, HR06 2011...).
(?-i:\\b[A-Z]{2}[-\\s]?[0-9]{2}[-\\s]?(?:19|20)[0-9]{2}[-\\s]?[0-9]{7}\\b)
# Voter ID / EPIC: 3 letters then 7 digits. Case-SENSITIVE upper-case only, because the lower-case
# form of this shape is extremely common in ordinary text and identifiers. Deliberately the loosest
# pattern in this file - it has no checksum, so it is pattern-only evidence and should be read as a
# lead to verify, not a confirmed identifier.
(?-i:\\b[A-Z]{3}[0-9]{7}\\b)
""",
    "social-handles.txt": """\\
# Social-media handles and usernames recovered from screenshots and chat exports.
# Deliberately NARROW. A bare @word regex is unusable in this corpus: it matches npm scopes
# (@types/node), Python decorators, email local parts and Obj-C keywords, and would bury the real
# hits. So a handle only counts when it is either (a) label-anchored, or (b) long enough and
# adjacent to social-app vocabulary. Precision over recall - a missed handle costs one lead, a
# flood of false handles costs the investigator's trust in the whole table.
#
# The engine's own SocialHandle detector covers the PLATFORM-URL form (instagram.com/<name>,
# t.me/<name>); these cover the label-anchored prose form, which it deliberately does not, so the
# two do not overlap.
# 'by <name>' needs an @ sigil (prose: 'followed by the'); separators stay on one line ([ \\t], never \\s).
(?-i:\\b(?:instagram|insta|ig|telegram|snapchat|snap|twitter|tiktok|discord|signal|whatsapp)[ \\t]*(?:id|handle|user(?:name)?)?[ \\t]*[:@=][ \\t]*@?[A-Za-z0-9._]{3,30}\\b)
\\b(?:liked|followed|shared|messaged|posted|commented)\\s+by\\s+@[A-Za-z0-9._]{3,30}\\b
# Form (a) also needs the handle to END the line: "    user: users.find(u => ...)" (code) and
# "User: What should we work on next?" (a dialogue transcript) matched on a real Mac sweep.
(?m)(?:(?<=^[ \\t]*)user(?:name)?[ \\t]*[:=][ \\t]*@?(?!(?:none|null|nil|true|false|undefined)[ \\t]*\\r?$)[A-Za-z0-9._]{3,30}(?=[ \\t]*\\r?$)|\\buser(?:name)?[ \\t]*[:=][ \\t]*@[A-Za-z0-9._]{3,30}\\b)
""",

}


def provision_lea_regex(out):
    """Write the default LEA regex lists into keywords-regex/, never clobbering operator edits."""
    d = out / "keywords-regex"
    d.mkdir(parents=True, exist_ok=True)
    entries = []
    for name, body in sorted(LEA_REGEX_LISTS.items()):
        dest = d / name
        if dest.exists():
            print("  kept %s (already present - operator copy wins)" % dest)
            # A sidecar provisioned before the PII engine took over PAN/Aadhaar/IBAN/SWIFT/passport/
            # GSTIN/IFSC/private-key/cloud-key detection still holds those patterns, so every one of
            # them will report twice - a typed "PII Hit" and an untyped "Regex Hit". Say so rather
            # than leaving the operator to work it out from a duplicated report.
            print("     NOTE: if this file predates the typed PII engine, delete it and re-run this")
            print("     step - a stale copy double-reports PAN/Aadhaar/IBAN/SWIFT/GSTIN/keys.")
            continue
        entries.append(write(dest, body, "ForenSight default LEA regex list"))
    return entries


def write_manifest(out, entries):
    """Persist what was provisioned, when, and from where — the dataset currency stamp.

    The per-file SHA-256s were only ever printed to a terminal that scrolls away, which makes a
    match un-reproducible after the fact: a report says a hashset matched, and nothing on the
    medium records WHICH edition of that hashset it was. The footprint log already discloses each
    file's hash at scan time, so this is the other half — the provenance side, written next to the
    data it describes.

    Merged, not overwritten: a run with --skip must not erase the entries it skipped.
    """
    path = out / "manifest.json"
    existing = {}
    if path.exists():
        try:
            for e in json.loads(path.read_text()).get("files", []):
                existing[e["file"]] = e
        except (ValueError, KeyError):
            pass  # unreadable manifest is replaced, never a hard failure

    stamped = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for e in entries:
        if e:
            existing[e["file"]] = {**e, "provisioned_utc": stamped}

    payload = {"generated_utc": stamped, "files": sorted(existing.values(), key=lambda e: e["file"])}
    path.write_text(json.dumps(payload, indent=2) + "\n")
    print(f"  wrote {path}  ({len(payload['files'])} entries)")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", default="./sidecar", help="sidecar root to write (default ./sidecar)")
    p.add_argument("--yara-forge-tag", default="20260802", help="YARA Forge release tag")
    p.add_argument("--skip", default="", help="comma-separated: oui,bazaar,yara,ocr,lea-regex")
    p.add_argument("--only", default="", help="comma-separated allowlist of steps (inverse of --skip)")
    p.add_argument("--ocr-langs", default="eng", help="comma-separated tessdata languages (default eng)")
    p.add_argument("--tesseract-binary", help="tesseract CLI to copy onto the sidecar (default: PATH)")
    p.add_argument("--nsrl-sqlite", nargs="+", metavar="DB",
                   help="RDSv3 SQLite db(s) -> known-good .hashidx; full base set first, then deltas")
    p.add_argument("--self-test", action="store_true", help="verify the .hashidx writer and exit")
    p.add_argument("--upgrade-index", metavar="PATH",
                   help="rewrite an existing v1 .hashidx as v2 (adds the prefix table) and exit")
    args = p.parse_args()

    if args.self_test:
        self_test()
        return

    if args.upgrade_index:
        upgrade_index(args.upgrade_index)
        return

    out = pathlib.Path(args.out).resolve()
    skip = {s.strip() for s in args.skip.split(",") if s.strip()}
    print(f"Provisioning sidecar tree at {out}\n")

    only = set(x.strip() for x in args.only.split(",") if x.strip())

    def wanted(step):
        return step not in skip and (not only or step in only)

    manifest = []
    if wanted("oui"):
        manifest.append(provision_oui(out))
    if wanted("bazaar"):
        manifest.append(provision_bazaar(out))
    if wanted("yara"):
        manifest.append(provision_yara(out, args.yara_forge_tag))
    if wanted("lea-regex"):
        manifest.extend(provision_lea_regex(out))
    if wanted("ocr"):
        manifest.extend(provision_ocr(out, [l.strip() for l in args.ocr_langs.split(",") if l.strip()],
                                      args.tesseract_binary))
    if args.nsrl_sqlite:
        manifest.append(provision_nsrl(out, args.nsrl_sqlite))

    write_manifest(out, manifest)
    print("\nProvisioned. Copy this tree next to the ForenSight binary on the USB.")
    print("STILL MISSING (see module docstring): per-OS yara binary, case-specific keyword lists.")
    print("OCR: run --only ocr on EACH target OS - the tesseract binary is copied, not")
    print("     cross-built, so one host cannot provision the other platforms.")


if __name__ == "__main__":
    main()
