#!/usr/bin/env python3
"""Make a Linux tesseract self-contained so it runs from the USB sidecar on a machine that has
never had the distro package installed (i.e. every seized target).

RUN THIS AT HQ, ON A LINUX HOST, once per architecture. Packaging step, not part of the product.

    sudo apt-get install -y tesseract-ocr patchelf
    python3 tools/bundle-tesseract-linux.py --out ./sidecar/ocr

The Linux analog of tools/bundle-tesseract-macos.py, and it exists for the same reason: a distro
tesseract is dynamically linked against ~30 shared objects under /usr/lib/<triplet>, so copying the
binary alone produces one that dies with "error while loading shared libraries" the moment it leaves
this machine. Because OcrSidecarRunner treats a failed spawn as a DISCLOSED SKIP, the on-scene
symptom is simply no OCR output - indistinguishable from an image that genuinely held no text.

What this does:
  1. Walks the full dependency closure with ldd.
  2. Skips the loader and the glibc core (libc/libm/libdl/libpthread/librt/ld-linux). Those are
     ABI-locked to the kernel+loader of the host that will RUN the binary; shipping our own and
     forcing it via RPATH is how you get a segfault on a target with a different glibc. Every Linux
     target has them, so the host's copies are the correct ones to bind against.
  3. Copies the rest next to the binary as lib/ and sets RPATH to $ORIGIN/lib on the binary AND on
     every copied library, so the tree is position-independent - it works from /media/usb, from
     /tmp, from anywhere.
  4. Verifies the result by running it from a temp copy with an EMPTY environment (no LD_LIBRARY_PATH
     to accidentally paper over a missing library), which is the only check that proves it stands
     alone.

Output layout, matching OcrSidecarRunner.PlatformSidecarDirectories():

    <out>/linux-<arch>/tesseract
    <out>/linux-<arch>/lib/*.so*

Windows -> tools/bundle-tesseract-windows.py. macOS -> tools/bundle-tesseract-macos.py.
"""

import argparse, os, pathlib, platform, re, shutil, subprocess, sys, tempfile

# Provided by every Linux target and ABI-locked to its loader - never ship our own.
SYSTEM_SONAMES = re.compile(
    r"^(ld-linux.*|linux-vdso|libc|libm|libdl|libpthread|librt|libresolv|libutil)\.so"
)


def die(msg):
    print("ERROR: " + msg, file=sys.stderr)
    sys.exit(1)


def ldd_closure(binary):
    """Every non-system shared object the binary needs, resolved to a real file."""
    r = subprocess.run(["ldd", str(binary)], capture_output=True, text=True)
    if r.returncode != 0:
        die("ldd failed on %s:\n%s" % (binary, r.stderr))

    libs, missing = {}, []
    for line in r.stdout.splitlines():
        line = line.strip()
        if "=> not found" in line:
            missing.append(line.split()[0])
            continue
        # "libfoo.so.1 => /usr/lib/x86_64-linux-gnu/libfoo.so.1 (0x00007f...)"
        if "=>" in line:
            soname, _, rest = line.partition("=>")
            path = rest.strip().split(" (")[0].strip()
        else:
            # "/lib64/ld-linux-x86-64.so.2 (0x00007f...)" - the loader, no "=>"
            soname, path = os.path.basename(line.split(" (")[0]), line.split(" (")[0]
        soname = soname.strip()
        if not path or not os.path.exists(path):
            continue
        if SYSTEM_SONAMES.match(soname):
            continue
        libs[soname] = os.path.realpath(path)

    if missing:
        die("the source tesseract is already broken on THIS host - missing: %s" % ", ".join(missing))
    return libs


def set_rpath(path, value):
    r = subprocess.run(["patchelf", "--set-rpath", value, str(path)], capture_output=True, text=True)
    if r.returncode != 0:
        die("patchelf failed on %s:\n%s" % (path, r.stderr))


def verify(bundle_dir, tessdata):
    """Run the bundled binary from a COPY, with an empty environment. The copy proves the tree is
    relocatable; the empty env proves nothing leaked in from this host's LD_LIBRARY_PATH."""
    with tempfile.TemporaryDirectory() as tmp:
        staged = pathlib.Path(tmp) / "ocr"
        shutil.copytree(bundle_dir, staged, symlinks=True)
        exe = staged / "tesseract"
        r = subprocess.run([str(exe), "--version"], capture_output=True, text=True, env={})
        if r.returncode != 0:
            die("bundled tesseract does not run standalone:\n%s%s" % (r.stdout, r.stderr))
        print("  verified: runs from a relocated copy with an empty environment")
        print("            " + r.stdout.splitlines()[0].strip())

        if tessdata and tessdata.is_dir():
            r = subprocess.run([str(exe), "--list-langs", "--tessdata-dir", str(tessdata)],
                               capture_output=True, text=True, env={})
            langs = [l.strip() for l in (r.stdout + r.stderr).splitlines()
                     if l.strip() and " " not in l.strip()]
            print("  verified: sees sidecar tessdata languages %s" % sorted(set(langs) - {"List"}))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="./sidecar/ocr", help="sidecar ocr/ directory to write into")
    ap.add_argument("--tesseract", help="tesseract binary to bundle (default: first on PATH)")
    ap.add_argument("--arch", help="override the arch tag (default: this host's)")
    args = ap.parse_args()

    if sys.platform != "linux":
        die("run this on Linux - it bundles ELF dependencies. macOS -> bundle-tesseract-macos.py")
    for tool in ("ldd", "patchelf"):
        if not shutil.which(tool):
            die("%s not found. apt-get install -y patchelf binutils" % tool)

    src = args.tesseract or shutil.which("tesseract")
    if not src:
        die("no tesseract on PATH. apt-get install -y tesseract-ocr (or pass --tesseract)")
    src = pathlib.Path(src).resolve()

    arch = args.arch or {"aarch64": "arm64", "x86_64": "x64"}.get(platform.machine(), platform.machine())
    out = pathlib.Path(args.out).resolve()
    bundle = out / ("linux-" + arch)
    libdir = bundle / "lib"
    if bundle.exists():
        shutil.rmtree(bundle)
    libdir.mkdir(parents=True)

    print("bundling %s -> %s" % (src, bundle))
    shutil.copy2(src, bundle / "tesseract")
    os.chmod(bundle / "tesseract", 0o755)

    libs = ldd_closure(src)
    for soname, real in sorted(libs.items()):
        # Copy under the SONAME the binary actually asks for, not the realpath's versioned name.
        shutil.copy2(real, libdir / soname)
        os.chmod(libdir / soname, 0o755)
    print("  copied %d shared objects (glibc core left to the target host)" % len(libs))

    set_rpath(bundle / "tesseract", "$ORIGIN/lib")
    for so in libdir.iterdir():
        set_rpath(so, "$ORIGIN")
    print("  RPATH set to $ORIGIN - the tree is position-independent")

    verify(bundle, out / "tessdata")

    total = sum(f.stat().st_size for f in bundle.rglob("*") if f.is_file())
    print("done: %s (%.1f MB)" % (bundle, total / 1e6))


if __name__ == "__main__":
    main()
