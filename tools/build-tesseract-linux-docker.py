#!/usr/bin/env python3
"""Build the Linux OCR sidecar closures from source, with no GPL and no LGPL library in them.

RUN THIS AT HQ, on any machine with Docker. Packaging step, not part of the product.

    python3 tools/build-tesseract-linux-docker.py --out ./sidecar/ocr

tools/bundle-tesseract-linux.py bundles whatever the host distro installed, and Ubuntu's stock
tesseract-ocr closure carries JBIG-KIT (full GPL, via libtiff) plus GnuTLS/Nettle/GMP/libidn2/
libunistring/libssh/librtmp/keyutils (LGPL, via libcurl and libarchive, both of which tesseract links
DIRECTLY — not via libtiff). Distributing those imposes obligations ForenSight does not meet, so
libtiff, leptonica and tesseract are rebuilt here from pinned tarballs with JBIG, libcurl and
libarchive off, over leaf codecs taken from Ubuntu 24.04 unchanged. THIRD-PARTY-NOTICES.md §2.1.

bundle-tesseract-linux.py is reused verbatim inside the container for the $ORIGIN RPATH and
empty-environment checks, so there is one bundling implementation. Three Dockerfile gates fail the
build rather than shipping a partial tree: DT_NEEDED read back from the ELF, a copyleft sweep, and
real OCR of a PNG, a JPEG and a TIFF against the real sidecar tessdata.

linux/arm64 is native on Apple Silicon; linux/amd64 is emulated and slow. Both build by default.
sidecar/ is gitignored, so THIS SCRIPT is the reproducible artefact, not its output.
"""

import argparse, pathlib, shutil, subprocess, sys

ARCHES = {"x64": "linux/amd64", "arm64": "linux/arm64"}
HERE = pathlib.Path(__file__).resolve().parent


def run(cmd, capture=False):
    r = subprocess.run(cmd, text=True, capture_output=capture)
    if r.returncode != 0:
        print("ERROR: command failed: %s" % " ".join(cmd), file=sys.stderr)
        if capture:
            print(r.stdout + r.stderr, file=sys.stderr)
        sys.exit(1)
    return (r.stdout or "").strip()


def build(arch, platform, tessdata, out):
    tag = "forensight-ocr-linux-" + arch
    print("\n=== building %s (%s) ===" % (arch, platform))
    run(["docker", "build", "--platform", platform,
         "--build-context", "tessdata=" + str(tessdata),
         "-f", str(HERE / "tesseract-linux.Dockerfile"), "-t", tag, str(HERE)])

    dest = out / ("linux-" + arch)
    cid = run(["docker", "create", "--platform", platform, tag, "true"], capture=True)
    try:
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        run(["docker", "cp", "%s:/out/linux-%s/." % (cid, arch), str(dest)])
    finally:
        run(["docker", "rm", "-f", cid], capture=True)

    libs = sorted(p.name for p in (dest / "lib").iterdir())
    total = sum(f.stat().st_size for f in dest.rglob("*") if f.is_file())
    print("installed %s — %d shared objects, %.1f MB" % (dest, len(libs), total / 1e6))
    for name in libs:
        print("    " + name)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="./sidecar/ocr", help="sidecar ocr/ directory to write into")
    ap.add_argument("--tessdata", help="tessdata dir for the OCR gate (default: <out>/tessdata)")
    ap.add_argument("--arch", choices=sorted(ARCHES), action="append", help="repeatable; default both")
    args = ap.parse_args()

    if not shutil.which("docker"):
        print("ERROR: docker not found on PATH", file=sys.stderr)
        sys.exit(1)
    out = pathlib.Path(args.out).resolve()
    tessdata = pathlib.Path(args.tessdata).resolve() if args.tessdata else out / "tessdata"
    if not (tessdata / "eng.traineddata").is_file():
        print("ERROR: no eng.traineddata under %s — the OCR gate needs it" % tessdata, file=sys.stderr)
        sys.exit(1)

    for arch in args.arch or sorted(ARCHES):
        build(arch, ARCHES[arch], tessdata, out)


if __name__ == "__main__":
    main()
