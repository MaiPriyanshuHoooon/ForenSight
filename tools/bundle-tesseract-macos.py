#!/usr/bin/env python3
"""Make a macOS tesseract self-contained so it runs from the USB sidecar on a machine that has
never had Homebrew (i.e. every seized target).

RUN THIS AT HQ, on a Mac, once per architecture. It is a packaging step, not part of the product.

    python3 tools/bundle-tesseract-macos.py --out ./sidecar/ocr

A Homebrew tesseract hardcodes absolute load paths into the Mach-O header
(/opt/homebrew/opt/leptonica/lib/libleptonica.6.dylib and ~13 more). Copying the binary alone
produces one that dies with "Library not loaded" the moment it leaves this machine — and because
OcrSidecarRunner treats a failed spawn as a disclosed skip, the on-scene symptom is simply no OCR
output. So the copy has to bring its dependency closure and be rewritten to load it relatively.

What this does:
  1. Walks the FULL dependency closure, following absolute, @rpath/ and @loader_path/ references
     (the @rpath ones are what a naive `otool -L` sweep misses — verified: libwebpmux pulls
     libsharpyuv that way, and missing it is a runtime failure, not a build failure).
  2. Skips /usr/lib and /System/Library — those are OS-provided and present on every macOS.
  3. Rewrites every load command to @loader_path so the tree is position-independent.
  4. Re-signs ad hoc: on Apple Silicon ANY Mach-O edit invalidates the signature and the loader
     refuses to run it.
  5. Verifies the result by running it from a temp copy with an EMPTY environment, which is the
     only check that actually proves it stands alone.

Linux/Windows are NOT handled here — see docs/manual/BUNDLING-TESSERACT.md.
"""

import argparse, os, pathlib, shutil, subprocess, sys, tempfile

SYSTEM_PREFIXES = ("/usr/lib/", "/System/")


def _otool(path, flag):
    return subprocess.run(["otool", flag, str(path)], capture_output=True, text=True).stdout


def load_commands(path):
    """Every dependency this Mach-O names, verbatim (absolute, @rpath/… or @loader_path/…)."""
    lines = _otool(path, "-L").splitlines()[1:]
    return [l.split()[0] for l in lines if l.strip() and not l.strip().startswith("/usr/lib/dyld")]


def rpaths(path):
    """LC_RPATH entries, needed to resolve an @rpath/ dependency to a real file."""
    out, found, lines = [], False, _otool(path, "-l").splitlines()
    for i, line in enumerate(lines):
        if "LC_RPATH" in line:
            found = True
        elif found and "path " in line:
            out.append(line.split("path ", 1)[1].split(" (offset")[0].strip())
            found = False
    return out


def resolve(dep, referrer_dir, referrer_rpaths, extra_dirs):
    """Turn one load-command string into a real file on disk, or None if it is a system library."""
    if dep.startswith(SYSTEM_PREFIXES):
        return None
    if dep.startswith("@loader_path/") or dep.startswith("@executable_path/"):
        cand = os.path.normpath(os.path.join(referrer_dir, dep.split("/", 1)[1]))
        return cand if os.path.exists(cand) else None
    if dep.startswith("@rpath/"):
        tail = dep[len("@rpath/"):]
        for rp in referrer_rpaths:
            base = referrer_dir if rp.startswith("@loader_path") or rp.startswith("@executable_path") else rp
            rel = rp.split("/", 1)[1] if "/" in rp and rp.startswith("@") else ""
            cand = os.path.normpath(os.path.join(base, rel, tail))
            if os.path.exists(cand):
                return cand
        for d in extra_dirs:                      # fall back to the usual Homebrew lib dirs
            cand = os.path.join(d, os.path.basename(tail))
            if os.path.exists(cand):
                return cand
        return None
    return dep if os.path.exists(dep) else None


def collect(binary, extra_dirs):
    """binary -> {referenced name: real source path} for the whole non-system closure.

    Keyed by the basename used in the LOAD COMMAND, not by the basename of the file it resolves to.
    Those differ whenever Homebrew ships a versioned file behind a symlink: libarchive asks for
    "libzstd.1.dylib", which is a symlink to "libzstd.1.5.7.dylib". Copying under the resolved name
    while rewriting references to the requested name yields a bundle that passes every static check
    and then dies at runtime with "Library not loaded: @loader_path/libzstd.1.dylib" — caught here
    only because the verify step actually executes the result.
    """
    found, queue = {}, [(str(binary), os.path.dirname(str(binary)))]
    while queue:
        cur, cur_dir = queue.pop()
        cur_rpaths = rpaths(cur)
        for dep in load_commands(cur):
            real = resolve(dep, cur_dir, cur_rpaths, extra_dirs)
            if real is None:
                continue
            base = os.path.basename(dep)
            if base in found or base == os.path.basename(str(binary)):
                continue
            found[base] = os.path.realpath(real)
            queue.append((os.path.realpath(real), os.path.dirname(os.path.realpath(real))))
    return found


def rewrite(target, is_exe, extra_dirs):
    """Point every non-system load command at @loader_path, then re-sign."""
    target_dir = os.path.dirname(str(target))
    tgt_rpaths = rpaths(target)
    prefix = "@loader_path/lib/" if is_exe else "@loader_path/"
    for dep in load_commands(target):
        if dep.startswith(SYSTEM_PREFIXES) or dep.startswith("@loader_path/"):
            continue
        if resolve(dep, target_dir, tgt_rpaths, extra_dirs) is None and not dep.startswith("@rpath/"):
            continue
        subprocess.run(["install_name_tool", "-change", dep, prefix + os.path.basename(dep), str(target)],
                       capture_output=True)
    if not is_exe:
        subprocess.run(["install_name_tool", "-id", "@loader_path/" + os.path.basename(str(target)), str(target)],
                       capture_output=True)
    subprocess.run(["codesign", "--force", "--sign", "-", str(target)], capture_output=True)


def verify(out):
    """Run the bundle from a temp dir with an EMPTY environment — the only real proof."""
    with tempfile.TemporaryDirectory() as tmp:
        probe = pathlib.Path(tmp) / "ocr"
        shutil.copytree(out, probe)
        exe = probe / "tesseract"
        r = subprocess.run([str(exe), "--list-langs", "--tessdata-dir", str(probe / "tessdata")],
                           capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
        return r.returncode, (r.stdout + r.stderr).strip()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", default="./sidecar/ocr", help="sidecar ocr/ directory to write")
    p.add_argument("--tesseract-binary", help="tesseract to bundle (default: whatever is on PATH)")
    args = p.parse_args()

    if sys.platform != "darwin":
        sys.exit("This script is macOS-only. See docs/manual/BUNDLING-TESSERACT.md for Windows/Linux.")

    src = args.tesseract_binary or shutil.which("tesseract")
    if not src:
        sys.exit("No tesseract found. `brew install tesseract`, or pass --tesseract-binary.")
    src = os.path.realpath(src)

    out = pathlib.Path(args.out).resolve()
    lib = out / "lib"
    lib.mkdir(parents=True, exist_ok=True)

    extra_dirs = [d for d in ("/opt/homebrew/lib", "/usr/local/lib") if os.path.isdir(d)]
    print(f"Bundling {src} -> {out}")

    exe = out / "tesseract"
    shutil.copy2(src, exe)
    os.chmod(exe, 0o755)

    closure = collect(exe, extra_dirs)
    for base, real in sorted(closure.items()):
        shutil.copy2(real, lib / base)
        os.chmod(lib / base, 0o755)
    print(f"  copied {len(closure)} dependent dylib(s) into {lib}")

    rewrite(exe, is_exe=True, extra_dirs=extra_dirs)
    for so in sorted(lib.iterdir()):
        rewrite(so, is_exe=False, extra_dirs=extra_dirs)
    print("  rewrote load paths to @loader_path and re-signed (ad hoc)")

    leftover = [d for d in load_commands(exe)
                if not d.startswith(SYSTEM_PREFIXES) and not d.startswith("@loader_path/")]
    if leftover:
        print(f"  WARNING: executable still names non-relative libraries: {leftover}")

    if not (out / "tessdata" / "eng.traineddata").exists():
        print(f"  NOTE: no tessdata yet. Run: python3 tools/provision-sidecar.py --out {out.parent} --only ocr")
        return

    code, output = verify(out)
    if code == 0:
        print(f"  VERIFIED: runs from a copied path with an empty environment; languages: {output.splitlines()[-1:]}")
    else:
        print(f"  FAILED verification (exit {code}):\n    {output[:500]}")
        sys.exit(1)


if __name__ == "__main__":
    main()
