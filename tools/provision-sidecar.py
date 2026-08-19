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

import argparse, csv, hashlib, heapq, io, pathlib, re, struct, subprocess, sys, zipfile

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


HASHIDX_MAGIC = b"FSHIDX01"
HASHIDX_HEADER_BYTES = 32


def write_hashidx(out_path, sorted_hashes, width):
    """Stream `sorted_hashes` (an ASCENDING iterable of raw hash bytes) into the .hashidx format
    MappedFileHashSetStore mmaps at scan time. Constant memory — nothing is accumulated.

    Layout — 32-byte header then `count` fixed-width raw hash records, ascending:

        0  magic   8B  b"FSHIDX01"   ASCII, no endianness
        8  width   u32 LITTLE-ENDIAN (16=MD5, 32=SHA-256)
       12  flags   u32 LITTLE-ENDIAN (reserved, 0)
       16  count   u64 LITTLE-ENDIAN
       24  pad     8B  zero
       32  records count * width raw bytes, sorted ASCENDING BYTEWISE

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

    with open(out_path, "wb") as f:
        f.write(HASHIDX_MAGIC)
        f.write(struct.pack("<II", width, 0))   # '<' = explicit little-endian
        f.write(struct.pack("<Q", 0))           # count patched in below
        f.write(b"\0" * 8)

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
            f.write(h)
            previous = h
            count += 1
            if count % 1_000_000 == 0:
                print(f"    ... {count:,} written", end="\r", flush=True)

        if count == 0:
            sys.exit("  ERROR: no hashes of the expected width — nothing to index.")
        f.seek(16)
        f.write(struct.pack("<Q", count))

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
        assert len(raw) == HASHIDX_HEADER_BYTES + len(hashes) * 32, "size matches the header"
        assert raw[HASHIDX_HEADER_BYTES:] == b"".join(hashes), "records, ascending"
        assert result["entries"] == len(hashes)

        # descending input must be refused, not silently written
        try:
            write_hashidx(root / "bad.hashidx", iter(list(reversed(hashes))), 32)
        except SystemExit as ex:
            assert "not ascending" in str(ex), str(ex)
        else:
            raise AssertionError("unsorted input was accepted")
    print("self-test OK")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", default="./sidecar", help="sidecar root to write (default ./sidecar)")
    p.add_argument("--yara-forge-tag", default="20260802", help="YARA Forge release tag")
    p.add_argument("--skip", default="", help="comma-separated: oui,bazaar,yara")
    p.add_argument("--nsrl-sqlite", nargs="+", metavar="DB",
                   help="RDSv3 SQLite db(s) -> known-good .hashidx; full base set first, then deltas")
    p.add_argument("--self-test", action="store_true", help="verify the .hashidx writer and exit")
    args = p.parse_args()

    if args.self_test:
        self_test()
        return

    out = pathlib.Path(args.out).resolve()
    skip = {s.strip() for s in args.skip.split(",") if s.strip()}
    print(f"Provisioning sidecar tree at {out}\n")

    manifest = []
    if "oui" not in skip:
        manifest.append(provision_oui(out))
    if "bazaar" not in skip:
        manifest.append(provision_bazaar(out))
    if "yara" not in skip:
        manifest.append(provision_yara(out, args.yara_forge_tag))
    if args.nsrl_sqlite:
        manifest.append(provision_nsrl(out, args.nsrl_sqlite))

    print("\nProvisioned. Copy this tree next to the ForenSight binary on the USB.")
    print("STILL MISSING (see module docstring): per-OS yara binary, keyword lists.")


if __name__ == "__main__":
    main()
