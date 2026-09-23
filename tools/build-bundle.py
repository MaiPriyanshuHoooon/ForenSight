#!/usr/bin/env python3
"""Lab-side release-bundle builder (ship plan §1.3, U4) — zips a published build, writes a manifest
naming every file with its SHA-256, and signs that manifest with the RELEASE Ed25519 key — a key
distinct from the licence key since §17.0(a), shared only with the acquirer manifest.

RUN THIS AT HQ ON THE SIGNING STATION, NEVER ON-SCENE. It touches no network. The private seed it
reads is the §17 lab RELEASE secret — keep dev-release-provisioning.json off-repo.

    dotnet publish src/ForenSight.Cli -c Release -r osx-arm64 -o /tmp/pub
    python3 tools/build-bundle.py --version 1.4.0 --rid osx-arm64 \
        --payload /tmp/pub --out ./dist --min-rollback-version 1.3.0 \
        --provisioning ./dev-license/dev-release-provisioning.json

Writes three sibling files, which travel together (email, portal, courier, USB):

    forensight-1.4.0-osx-arm64.zip            the payload
    forensight-1.4.0-osx-arm64.manifest       bundle_version, rid, min_rollback_version, created_utc, files[]
    forensight-1.4.0-osx-arm64.manifest.sig   Ed25519 detached signature over the manifest BYTES

`triage update apply <zip>` finds the other two beside the zip, verifies the signature BEFORE it
trusts a single byte, then verifies every file's SHA-256, then extracts. Nothing is patched: an
update writes a new versions/<ver>/ directory and flips a pointer (§1.3.1 — replace whole files,
never modify one), so the OS code signature on the binary inside stays intact.

min_rollback_version is the rollback floor (§1.5): `triage update rollback` refuses to go below the
floor declared by the installed version's manifest unless --force-rollback is passed, and a forced
rollback is disclosed in the footprint log of every subsequent scan. Set it to the version BELOW
which a known security flaw lives; leave it at 0.0.0 for an ordinary release.

Signing needs the `cryptography` package. Without it the manifest is still written, UNSIGNED, and
that is printed loudly — an unsigned manifest will be REFUSED by `triage update apply`.
"""

import argparse, datetime, hashlib, json, pathlib, sys, zipfile

MANIFEST_SUFFIX = ".manifest"
SIGNATURE_SUFFIX = ".manifest.sig"


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def collect(payload):
    """Every regular file under the payload root, sorted, as (posix relative path, absolute path)."""
    entries = []
    for path in sorted(payload.rglob("*")):
        if path.is_symlink():
            sys.exit(f"  ERROR: {path} is a symlink. A bundle carries real files only — "
                     "resolve or remove it, or the extracted install will not match its manifest.")
        if path.is_file():
            entries.append((path.relative_to(payload).as_posix(), path))
    if not entries:
        sys.exit(f"  ERROR: {payload} holds no files. Nothing to bundle.")
    return entries


def write_zip(out_zip, entries):
    """Deterministic: sorted order, fixed timestamp, stored paths relative to the payload root."""
    with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel, path in entries:
            info = zipfile.ZipInfo(rel, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (path.stat().st_mode & 0xFFFF) << 16
            zf.writestr(info, path.read_bytes())
    print(f"  wrote {out_zip}  ({len(entries)} files, {out_zip.stat().st_size / 1048576:.1f} MB)")


def write_manifest(out_manifest, version, rid, min_rollback, entries):
    payload = {
        "bundle_version": version,
        "rid": rid,
        "min_rollback_version": min_rollback,
        "created_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": [{"path": rel, "sha256": sha256_file(path), "size": path.stat().st_size}
                  for rel, path in entries],
    }
    blob = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    out_manifest.write_bytes(blob)
    print(f"  wrote {out_manifest}  ({len(payload['files'])} files, "
          f"sha256={hashlib.sha256(blob).hexdigest()})")
    return blob


def sign(out_sig, manifest_blob, provisioning):
    """Detached Ed25519 over the manifest bytes, with the same key as licences (§1.3)."""
    if provisioning is None:
        print("\n  WARNING: no --provisioning bundle given — manifest left UNSIGNED.")
        print("  `triage update apply` REFUSES an unsigned bundle. This build is for local inspection only.")
        return False
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError:
        print("\n  WARNING: python package 'cryptography' is not installed — manifest left UNSIGNED.")
        print("  Install it on the signing station (pip install cryptography) and re-run; "
              "`triage update apply` REFUSES an unsigned bundle.")
        return False

    import base64
    bundle = json.loads(pathlib.Path(provisioning).read_text())
    key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(bundle["ed25519_seed_b64"]))
    public = key.public_key().public_bytes_raw()
    declared = base64.b64decode(bundle["ed25519_public_b64"])
    if public != declared:
        sys.exit("  ERROR: the provisioning bundle's seed and public key disagree. Refusing to sign.")

    out_sig.write_bytes(key.sign(manifest_blob))
    print(f"  wrote {out_sig}  (Ed25519, key {base64.b64encode(public).decode()[:16]}…)")
    return True


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", required=True, help="bundle version, e.g. 1.4.0 — becomes versions/<this>/")
    p.add_argument("--rid", required=True, help="runtime id the payload was published for (win-x64 / osx-arm64 / linux-x64)")
    p.add_argument("--payload", required=True, help="directory to bundle (a `dotnet publish` output)")
    p.add_argument("--out", default="./dist", help="directory to write the three bundle files (default ./dist)")
    p.add_argument("--min-rollback-version", default="0.0.0",
                   help="rollback floor (§1.5). Default 0.0.0 = no floor.")
    p.add_argument("--provisioning", help="dev-release-provisioning.json holding the RELEASE Ed25519 seed (NOT the licence seed). Omit and the manifest is UNSIGNED.")
    args = p.parse_args()

    for label, value in (("--version", args.version), ("--min-rollback-version", args.min_rollback_version)):
        if "/" in value or "\\" in value or value in (".", "..") or not value.strip():
            sys.exit(f"  ERROR: {label} '{value}' is not a usable version — it names a directory on the medium.")

    payload = pathlib.Path(args.payload).resolve()
    if not payload.is_dir():
        sys.exit(f"  ERROR: --payload {payload} is not a directory.")
    out = pathlib.Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)

    stem = f"forensight-{args.version}-{args.rid}"
    print(f"Bundling {payload} as {stem}\n")

    entries = collect(payload)
    write_zip(out / (stem + ".zip"), entries)
    blob = write_manifest(out / (stem + MANIFEST_SUFFIX), args.version, args.rid,
                          args.min_rollback_version, entries)
    signed = sign(out / (stem + SIGNATURE_SUFFIX), blob, args.provisioning)

    print(f"\nBundle written to {out}. Ship all {'three' if signed else 'two'} files together — "
          "`triage update apply` reads the manifest and signature from beside the zip.")


if __name__ == "__main__":
    main()
