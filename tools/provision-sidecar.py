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

NOT handled here, and not handleable by downloading:
  * NSRL known-good  - 72,877,109 distinct SHA-256 (RDS 2026.06.1), published only as multi-GB
                       SQLite. HashsetLoader caps at 5,000,000 entries / 256 MB and has no SQLite
                       reader, so this needs the deferred H1 mmap store first. See --help-nsrl.
  * per-OS `yara`    - VirusTotal publishes source only, no release binaries. Compile per RID.
  * keyword lists    - case/jurisdiction specific. Author them into keywords/ and keywords-regex/.
"""

import argparse, csv, hashlib, io, pathlib, re, subprocess, sys, zipfile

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


def build_hashidx(out_path, hashes, width):
    """Write the .hashidx format MappedFileHashSetStore mmaps at scan time.

    Layout — 32-byte header then `count` fixed-width raw hash records, ascending:

        0  magic   8B  b"FSHIDX01"   ASCII, no endianness
        8  width   u32 LITTLE-ENDIAN (16=MD5, 32=SHA-256)
       12  flags   u32 LITTLE-ENDIAN (reserved, 0)
       16  count   u64 LITTLE-ENDIAN
       24  pad     8B  zero
       32  records count * width raw bytes, sorted ASCENDING BYTEWISE

    BYTE ORDER: the records carry none — a hash is a byte sequence, not an integer, so writing
    raw bytes and sorting them bytewise is identical on every architecture. Python's `sorted()`
    over `bytes` is unsigned left-to-right, which is exactly what .NET's
    ReadOnlySpan<byte>.SequenceCompareTo does, so the offline sort and the online binary search
    agree by construction. The header's integers ARE endianness-sensitive, so they are pinned
    little-endian with struct's explicit '<' — never native '=' / '@'.
    """
    import struct
    uniq = sorted({h for h in hashes if len(h) == width})
    if not uniq:
        sys.exit("  ERROR: no hashes of the expected width — nothing to index.")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(b"FSHIDX01")
        f.write(struct.pack("<II", width, 0))   # '<' = explicit little-endian
        f.write(struct.pack("<Q", len(uniq)))
        f.write(b"\0" * 8)
        for h in uniq:
            f.write(h)

    digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
    print(f"  wrote {out_path}  ({len(uniq):,} entries, {out_path.stat().st_size / 1048576:.1f} MB, "
          f"sha256={digest})")
    return {"file": str(out_path), "sha256": digest, "entries": len(uniq)}


def provision_nsrl(out, sqlite_path):
    """RDSv3 SQLite -> known-good .hashidx. Streams the FILE table so the 72.9M-row Modern Minimal
    set never materializes as a Python list of 72.9M objects (that alone is multi-GB).

    NSRL publishes only SQLite now, and only multi-GB. The conversion belongs HERE, at HQ, where
    being slow is free — never on a live target."""
    import sqlite3
    print(f"  reading NSRL RDSv3 SQLite: {sqlite_path}")
    con = sqlite3.connect(f"file:{sqlite_path}?mode=ro", uri=True)
    try:
        cur = con.execute("SELECT DISTINCT sha256 FROM FILE WHERE sha256 IS NOT NULL")
        seen = set()
        while True:
            rows = cur.fetchmany(200_000)
            if not rows:
                break
            for (hexh,) in rows:
                try:
                    b = bytes.fromhex(hexh.strip())
                except (ValueError, AttributeError):
                    continue
                if len(b) == 32:
                    seen.add(b)
            print(f"    … {len(seen):,} distinct so far", end="\r", flush=True)
    finally:
        con.close()
    print()
    return build_hashidx(out / "hashsets" / "known-good" / "nsrl-modern-minimal.hashidx", seen, 32)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", default="./sidecar", help="sidecar root to write (default ./sidecar)")
    p.add_argument("--yara-forge-tag", default="20260802", help="YARA Forge release tag")
    p.add_argument("--skip", default="", help="comma-separated: oui,bazaar,yara")
    p.add_argument("--nsrl-sqlite", help="path to an already-downloaded RDSv3 SQLite db -> known-good .hashidx")
    args = p.parse_args()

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
    print("STILL MISSING (see module docstring): NSRL known-good, per-OS yara binary, keyword lists.")


if __name__ == "__main__":
    main()
