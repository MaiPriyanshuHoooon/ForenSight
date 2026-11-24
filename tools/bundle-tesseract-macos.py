#!/usr/bin/env python3
"""Make a macOS tesseract self-contained so it runs from the USB sidecar on a machine that has
never had Homebrew (i.e. every seized target).

RUN THIS AT HQ, on a Mac, once per architecture. It is a packaging step, not part of the product.

    python3 tools/bundle-tesseract-macos.py --out ./sidecar/ocr              # this host's arch
    python3 tools/bundle-tesseract-macos.py --out ./sidecar/ocr --arch x64   # the other one

Writes <out>/macos-<arch>/, reading the shared language data from <out>/tessdata/.

CROSS-ARCHITECTURE. Homebrew installs only the host's architecture, so an Apple Silicon Mac has
nothing x86_64 to copy and an Intel Mac has nothing arm64. Asking for the arch you are NOT on
fetches the pinned Homebrew Intel (sonoma) bottles from ghcr.io instead, digest-verified, and
relocates them with the identical Mach-O logic below. Rosetta 2 then runs the verify step for real, so an x86_64 bundle
built on Apple Silicon gets an actual execution test, not a structural one.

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

Linux/Windows are NOT handled here — see docs/manual/18-bundling-tesseract.md.
"""

import argparse, hashlib, json, os, pathlib, platform, shutil, subprocess, sys, tarfile, tempfile

SYSTEM_PREFIXES = ("/usr/lib/", "/System/")

# Homebrew core dropped its Intel macOS bottles for current releases, so the x64 closure is pinned to
# the newest Intel (`sonoma` tag) bottle of each formula still on ghcr.io: formula -> (version, digest of
# that bottle's OCI manifest). The same 13 formulae make up the arm64 closure; none of them links lzo,
# curl, krb5, openssl, icu or libiconv, so the result carries no GPL or LGPL library.
HB_BOTTLES = {
    "tesseract": ("5.5.3", "sha256:e036320e5116a61a792457f688f90241e7fb6e22511011464df32c58c4b8f851"),
    "leptonica": ("1.87.0", "sha256:d4743f4ffc9ddbffe03c07975e23e47af77c02e867dbf427bc4db4ffa251ed52"),
    "libarchive": ("3.8.9", "sha256:bb506b8254f76d405b7dd7b076e61aee3a1cacd2b790427345cb2e06afb2e0c6"),
    "libb2": ("0.98.1", "sha256:47539d2900540e648ca1cccc37ceeb172bff32c0f4ce07888b188d5f9e33e2ab"),
    "giflib": ("6.1.3", "sha256:73bac577c6e5ada62a87e17bdb1178d7ec2df168dd6196e26d236be50f68a9ce"),
    "jpeg-turbo": ("3.2.0", "sha256:a24c2c088138a7a28d45f1dee4b68387e4ebc5beb020e974e71690b4f476a425"),
    "lz4": ("1.10.0", "sha256:7aa5666021a40c42c18594a519f1238bb34643aa87b48dcc9048c0a990fc8a86"),
    "xz": ("5.8.3", "sha256:312391b9670fcde95c6ffec08c378d61cab8f3def75ff3660637f92c515d1e10"),
    "openjpeg": ("2.5.4", "sha256:56b4252171b3c7646bb97c19ac9ff6efc0ced50d01ea1db3601bb57112436a1e"),
    "libpng": ("1.6.58", "sha256:3fbb176919c88f2391970eaf178eb3ef8391c3cfc60e04fffe6840edfd52149c"),
    "libtiff": ("4.7.2", "sha256:444a85df6df1f01b09c51d065fbca9f1ae38144e35f0e24266a0e55d1065a4d9"),
    "webp": ("1.6.0", "sha256:99b82293931f3e5f1d68f254840518d32fd7afe8b57d097ad876ea35a44cb903"),
    "zstd": ("1.5.7_1", "sha256:3c626b0fef7dfab259f5f9c067156ba2243fd2313dc47574f7ca24b52e0330a4"),
}

# Where the unpacked bottles live while collect() runs; Homebrew load commands start @@HOMEBREW_PREFIX@@.
HB_ROOT = None


def _ghcr(formula, path, token, accept):
    """GET a ghcr.io path with curl (system trust store); -L drops the bearer on the CDN redirect."""
    cmd = ["curl", "-fsSL", "-H", "Authorization: Bearer " + token, "-H", "Accept: " + accept,
           "https://ghcr.io/v2/homebrew/core/%s/%s" % (formula, path)]
    return subprocess.run(cmd, capture_output=True, check=True).stdout


def stage_homebrew_intel(dest):
    """Download, verify and unpack the pinned Intel bottles into dest/Cellar; return (name, sha256) pairs."""
    global HB_ROOT
    HB_ROOT = dest
    digests = []
    for formula, (version, manifest) in HB_BOTTLES.items():
        tok_url = "https://ghcr.io/token?service=ghcr.io&scope=repository:homebrew/core/%s:pull" % formula
        token = json.loads(subprocess.run(["curl", "-fsSL", tok_url], capture_output=True, check=True).stdout)["token"]
        m = json.loads(_ghcr(formula, "manifests/" + manifest, token, "application/vnd.oci.image.manifest.v1+json"))
        layer = m["layers"][0]["digest"]
        blob = _ghcr(formula, "blobs/" + layer, token, "application/octet-stream")
        got = "sha256:" + hashlib.sha256(blob).hexdigest()
        if got != layer:
            sys.exit("%s bottle digest mismatch: %s != %s" % (formula, got, layer))
        tmp = pathlib.Path(dest) / (formula + ".tar.gz")
        tmp.write_bytes(blob)
        with tarfile.open(tmp) as tf:
            tf.extractall(os.path.join(dest, "Cellar"))  # digest-verified above
        tmp.unlink()
        keg = os.path.join(dest, "Cellar", formula, version)
        if not os.path.isdir(keg):
            sys.exit("%s %s: keg not found after unpack" % (formula, version))
        os.makedirs(os.path.join(dest, "opt"), exist_ok=True)
        os.symlink(keg, os.path.join(dest, "opt", formula))
        digests.append(("%s-%s.sonoma.bottle" % (formula, version), got[len("sha256:"):]))
        print("  %s %s  %s" % (formula, version, got))
    return digests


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
    if dep.startswith(("@@HOMEBREW_PREFIX@@/", "@@HOMEBREW_CELLAR@@/")) and HB_ROOT:
        rel = dep.split("/", 1)[1]
        cand = os.path.join(HB_ROOT, "Cellar" if "CELLAR" in dep.split("/", 1)[0] else "", rel)
        return cand if os.path.exists(cand) else None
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
        if resolve(dep, target_dir, tgt_rpaths, extra_dirs) is None and not dep.startswith(("@rpath/", "@@HOMEBREW")):
            continue
        subprocess.run(["install_name_tool", "-change", dep, prefix + os.path.basename(dep), str(target)],
                       capture_output=True)
    if not is_exe:
        subprocess.run(["install_name_tool", "-id", "@loader_path/" + os.path.basename(str(target)), str(target)],
                       capture_output=True)
    subprocess.run(["codesign", "--force", "--sign", "-", str(target)], capture_output=True)


def verify(bundle, tessdata, launcher):
    """Run the bundle from a RELOCATED temp copy with an EMPTY environment — the only real proof.

    `launcher` is ["arch", "-x86_64"] when the bundle is not this host's architecture; Rosetta 2
    runs the x86_64 result on Apple Silicon, so even a cross-arch bundle gets a real execution test
    rather than a structural one.
    """
    with tempfile.TemporaryDirectory() as tmp:
        probe = pathlib.Path(tmp) / "relocated"
        shutil.copytree(bundle, probe)
        shutil.copytree(tessdata, pathlib.Path(tmp) / "tessdata")
        cmd = launcher + [str(probe / "tesseract"), "--list-langs",
                          "--tessdata-dir", str(pathlib.Path(tmp) / "tessdata")]
        r = subprocess.run(cmd, capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
        ver = subprocess.run(launcher + [str(probe / "tesseract"), "--version"],
                             capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
        return r.returncode, (r.stdout + r.stderr).strip(), (ver.stdout + ver.stderr).strip()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", default="./sidecar/ocr", help="sidecar ocr/ directory to write")
    p.add_argument("--arch", default=None, choices=["arm64", "x64"],
                   help="bundle architecture (default: this host's)")
    p.add_argument("--tesseract-binary", help="tesseract to bundle (default: whatever is on PATH)")
    args = p.parse_args()

    if sys.platform != "darwin":
        sys.exit("This script is macOS-only. See docs/manual/18-bundling-tesseract.md for Windows/Linux.")

    host_arch = "arm64" if platform.machine() == "arm64" else "x64"
    arch = args.arch or host_arch
    cross = arch != host_arch
    if cross and arch != "x64":
        sys.exit("Cross-building is only supported for x64 (Intel bottles); build arm64 on an Apple Silicon Mac.")

    out = pathlib.Path(args.out).resolve()
    bundle = out / ("macos-" + arch)
    if bundle.exists():
        shutil.rmtree(bundle)
    lib = bundle / "lib"
    lib.mkdir(parents=True)

    staged, digests = None, []
    if args.tesseract_binary:
        src = os.path.realpath(args.tesseract_binary)
        extra_dirs = [d for d in ("/opt/homebrew/lib", "/usr/local/lib") if os.path.isdir(d)]
    elif cross:
        # No Intel Homebrew on an Apple Silicon Mac, so fetch the pinned Intel bottles instead of
        # relinking a local binary that does not exist. Same relocation logic applies either way.
        staged = tempfile.mkdtemp(prefix="forensight-macos-ocr-")
        print("fetching pinned Homebrew Intel (sonoma) bottles (no local %s tesseract on an %s host)"
              % (arch, host_arch))
        digests = stage_homebrew_intel(staged)
        src = os.path.join(staged, "opt", "tesseract", "bin", "tesseract")
        if not os.path.exists(src):
            sys.exit("no bin/tesseract in the downloaded Homebrew bottle")
        extra_dirs = [os.path.join(staged, "opt", f, "lib") for f in HB_BOTTLES]
    else:
        src = shutil.which("tesseract")
        if not src:
            sys.exit("No tesseract found. `brew install tesseract`, or pass --tesseract-binary.")
        src = os.path.realpath(src)
        extra_dirs = [d for d in ("/opt/homebrew/lib", "/usr/local/lib") if os.path.isdir(d)]

    print("Bundling %s -> %s" % (src, bundle))
    try:
        exe = bundle / "tesseract"
        shutil.copy2(src, exe)
        os.chmod(exe, 0o755)

        closure = collect(exe, extra_dirs)
        for base, real in sorted(closure.items()):
            shutil.copy2(real, lib / base)
            os.chmod(lib / base, 0o755)
        print("  copied %d dependent dylib(s) into %s" % (len(closure), lib))
    finally:
        if staged:
            shutil.rmtree(staged, ignore_errors=True)

    rewrite(exe, is_exe=True, extra_dirs=extra_dirs)
    for so in sorted(lib.iterdir()):
        rewrite(so, is_exe=False, extra_dirs=extra_dirs)
    print("  rewrote load paths to @loader_path and re-signed (ad hoc)")

    # Any load command left absolute is a library that will be missing on the target.
    for f in [exe] + sorted(lib.iterdir()):
        leftover = [d for d in load_commands(f)
                    if not d.startswith(SYSTEM_PREFIXES) and not d.startswith("@loader_path/")]
        if leftover:
            print("  WARNING: %s still names non-relative libraries: %s" % (f.name, leftover))

    print("  file: %s" % subprocess.run(["file", "-b", str(exe)], capture_output=True,
                                        text=True).stdout.strip())
    if digests:
        print("\nsource package digests (SHA-256):")
        for fn, dg in digests:
            print("  %s  %s" % (dg, fn))

    tessdata = out / "tessdata"
    if not (tessdata / "eng.traineddata").exists():
        print("  NOTE: no tessdata yet. Run: python3 tools/provision-sidecar.py --out %s --only ocr"
              % out.parent)
        return

    launcher = ["/usr/bin/arch", "-x86_64"] if cross else []
    code, output, version = verify(bundle, tessdata, launcher)
    total = sum(f.stat().st_size for f in bundle.rglob("*") if f.is_file())
    if code == 0:
        print("  VERIFIED: runs from a relocated copy with an empty environment%s"
              % (" (under Rosetta 2)" if cross else ""))
        print("    %s" % version.splitlines()[0] if version else "")
        print("    languages: %s" % ", ".join(output.splitlines()[1:]))
        print("\ndone: %s (%.1f MB)" % (bundle, total / 1e6))
    else:
        print("  FAILED verification (exit %d):\n    %s" % (code, output[:500]))
        sys.exit(1)


if __name__ == "__main__":
    main()
