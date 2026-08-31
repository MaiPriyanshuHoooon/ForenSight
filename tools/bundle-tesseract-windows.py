#!/usr/bin/env python3
"""Assemble a self-contained Windows tesseract for the USB sidecar.

RUN THIS AT HQ, once per architecture. Packaging step, not part of the product. Unlike its macOS
and Linux siblings this one runs on ANY host - it fetches prebuilt Windows binaries rather than
re-linking local ones, so no Windows machine is needed to produce the bundle.

    python3 tools/bundle-tesseract-windows.py --out ./sidecar/ocr

Why fetch instead of copy. The macOS/Linux bundlers rewrite load paths (@loader_path, $ORIGIN)
because those loaders search by absolute path or RPATH. Windows does not need any of that: the
DLL search order checks the EXECUTABLE'S OWN DIRECTORY first, so a flat directory of tesseract.exe
plus every dependent DLL IS the self-contained form. The only real work is collecting the closure.

Source: conda-forge, which publishes an MSVC-built tesseract for win-64 with each dependency as its
own package. That is a deliberate choice over the UB-Mannheim installer, which is an NSIS blob that
has to be scraped, carries a GUI, and pins whatever tessdata it feels like. Every artefact here is
downloaded over TLS and its SHA-256 recorded in the printed summary, so what shipped is auditable.

The MSVC runtime (vc14_runtime) IS included: a seized Windows box is not guaranteed to have the
Visual C++ redistributable, and a missing vcruntime140.dll makes tesseract fail to start - which
OcrSidecarRunner reports as a disclosed skip, i.e. it looks exactly like "no text in this image".
The UCRT is NOT included; it ships in Windows 10 and later as an OS component.

Output layout, matching OcrSidecarRunner.PlatformSidecarDirectories():

    <out>/windows-x64/tesseract.exe
    <out>/windows-x64/*.dll

This one bundle covers BOTH Windows architectures. There is no native ARM64 Windows tesseract to
build against - checked against the live channel: conda-forge's win-arm64 subdir carries 2,676
packages and neither `tesseract` nor `leptonica`, against 500k packages with both on win-64. Windows
on ARM runs x64 processes under the OS's built-in emulation, and OcrSidecarRunner only ever spawns
tesseract as a CHILD PROCESS, so the x64 build works there unchanged; PlatformSidecarDirectories()
puts `windows-x64` in an ARM64 host's search path for exactly this reason. Verified on a real
Windows 11 Pro ARM64 10.0.26100 host: `tesseract 5.5.3 ... Found SSE4.1`, exit 0, and a known probe
image transcribed exactly at 94.6% mean confidence.

The result CANNOT be executed here, so this script verifies structurally instead: it confirms
tesseract.exe is a PE binary for the expected machine type, parses its PE import table, and fails
if any imported DLL is neither in the bundle nor a known Windows-provided system DLL. Run
`tesseract.exe --version` on a real Windows host once before the stick goes out.
"""

import argparse, hashlib, io, json, os, pathlib, shutil, struct, subprocess, sys, tarfile, tempfile, zipfile
import urllib.request

CHANNEL = "https://conda.anaconda.org/conda-forge"

# Dependency closure for tesseract on win-64. Pinned by NAME, resolved to the newest build at run
# time; conda's own depends metadata is followed too, this list is the seed set plus the pieces
# conda expresses as virtual/compiler packages that dependency-walking alone would miss.
SEED = ["tesseract", "vc14_runtime"]

# Shipped by Windows itself. An import of one of these is not a missing dependency.
SYSTEM_DLLS = {
    "kernel32.dll", "user32.dll", "gdi32.dll", "advapi32.dll", "shell32.dll", "ole32.dll",
    "oleaut32.dll", "ws2_32.dll", "crypt32.dll", "bcrypt.dll", "ncrypt.dll", "secur32.dll",
    "version.dll", "comdlg32.dll", "comctl32.dll", "winspool.drv", "shlwapi.dll", "psapi.dll",
    "userenv.dll", "netapi32.dll", "iphlpapi.dll", "dnsapi.dll", "wldap32.dll", "normaliz.dll",
    "winhttp.dll", "wininet.dll", "rpcrt4.dll", "setupapi.dll", "cfgmgr32.dll", "dbghelp.dll",
    "msvcrt.dll", "ntdll.dll", "api-ms-win-core-synch-l1-2-0.dll", "mswsock.dll",
    # The UCRT: an OS component from Windows 10 on.
    "ucrtbase.dll", "api-ms-win-crt-runtime-l1-1-0.dll", "api-ms-win-crt-heap-l1-1-0.dll",
    "api-ms-win-crt-stdio-l1-1-0.dll", "api-ms-win-crt-string-l1-1-0.dll",
    "api-ms-win-crt-math-l1-1-0.dll", "api-ms-win-crt-locale-l1-1-0.dll",
    "api-ms-win-crt-convert-l1-1-0.dll", "api-ms-win-crt-time-l1-1-0.dll",
    "api-ms-win-crt-filesystem-l1-1-0.dll", "api-ms-win-crt-environment-l1-1-0.dll",
    "api-ms-win-crt-utility-l1-1-0.dll", "api-ms-win-crt-multibyte-l1-1-0.dll",
    "api-ms-win-crt-process-l1-1-0.dll", "api-ms-win-crt-conio-l1-1-0.dll",
}

PE_MACHINE = {"x64": 0x8664, "arm64": 0xAA64, "x86": 0x14C}


def die(msg):
    print("ERROR: " + msg, file=sys.stderr)
    sys.exit(1)


def _ssl_context():
    """A python.org Python carries no system root store, so plain urlopen fails TLS verification on
    a stock macOS install. certifi's bundle is the fix when it is present."""
    try:
        import certifi, ssl
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return None


def fetch(url, what):
    print("  fetching %s" % what)
    req = urllib.request.Request(url, headers={"User-Agent": "forensight-sidecar-provisioner"})
    try:
        with urllib.request.urlopen(req, timeout=180, context=_ssl_context()) as r:
            return r.read()
    except urllib.error.URLError as e:
        # curl ships its own trust store; never -k, an unverified download is not auditable.
        if not shutil.which("curl"):
            die("download failed (%s) and no curl available to fall back to" % e)
        r = subprocess.run(["curl", "-fsSL", url], capture_output=True)
        if r.returncode != 0:
            die("download failed for %s: %s" % (url, r.stderr.decode("utf-8", "replace")))
        return r.stdout


def repodata(subdir):
    raw = fetch("%s/%s/repodata.json" % (CHANNEL, subdir), "conda-forge %s index" % subdir)
    d = json.loads(raw)
    merged = {}
    for section in ("packages", "packages.conda"):
        merged.update(d.get(section, {}))
    return merged


def parse_version(v):
    """Conda version -> comparable tuple.

    ponytail: numeric segments only; a prerelease suffix is truncated ("4.0a0" -> (4, 0)). Conda's
    real ordering handles epochs, post/dev tags and alphanumeric segments. That fidelity is not
    needed here - the constraints in this closure are plain ">=x.y,<z.0a0" bounds - and the pinned
    digests printed at the end are what actually make a build reproducible. Swap in a real conda
    version parser if a dependency ever ships a prerelease we must distinguish.
    """
    out = []
    for seg in str(v).split("."):
        digits = ""
        for ch in seg:
            if ch.isdigit():
                digits += ch
            else:
                break
        out.append(int(digits) if digits else 0)
        if digits != seg:
            break
    return tuple(out)


def satisfies(version, constraint):
    """True when `version` meets one conda constraint string (",": AND, "|": OR)."""
    if not constraint:
        return True
    for alternative in constraint.split("|"):
        if all(_one_clause(version, c.strip()) for c in alternative.split(",") if c.strip()):
            return True
    return False


def _one_clause(version, clause):
    for op in (">=", "<=", "==", "!=", ">", "<", "="):
        if clause.startswith(op):
            want = clause[len(op):].strip()
            if not want:
                return True
            # A trailing ".*" / "*" is a prefix match, not a numeric comparison.
            if want.endswith("*"):
                prefix = want.rstrip("*").rstrip(".")
                matched = str(version).startswith(prefix)
                return matched if op in ("==", "=") else (not matched if op == "!=" else True)
            a, b = parse_version(version), parse_version(want)
            # Compare on equal length so 3.5 and 3.5.4 order sensibly.
            n = max(len(a), len(b))
            a += (0,) * (n - len(a))
            b += (0,) * (n - len(b))
            return {">=": a >= b, "<=": a <= b, "==": a == b, "=": a == b,
                    "!=": a != b, ">": a > b, "<": a < b}[op]
    if clause.endswith("*"):
        return str(version).startswith(clause.rstrip("*").rstrip("."))
    return parse_version(version) == parse_version(clause)


def best(index, name, constraints):
    """Newest build of `name` satisfying EVERY constraint its dependents declared.

    Picking the plain newest build is what produced a real, silent breakage: libssh2 is linked
    against OpenSSL 3 (libcrypto-3-x64.dll) but "newest openssl" resolved to 4.x, which ships
    libcrypto-5. Nothing fails at bundle time - the DLL is simply absent on the stick and tesseract
    dies at spawn on the target, which OcrSidecarRunner reports as a disclosed skip and an examiner
    reads as "this image had no text". Honouring the declared ranges is what keeps the tree coherent.
    """
    def key(item):
        return (parse_version(item[1]["version"]), item[1].get("build_number", 0))

    cands = [(fn, m) for fn, m in index.items()
             if m["name"] == name and not fn.endswith(".tar.bz2")]
    if not cands:
        cands = [(fn, m) for fn, m in index.items() if m["name"] == name]
    ok = [c for c in cands if all(satisfies(c[1]["version"], k) for k in constraints)]
    if not ok:
        return None
    return max(ok, key=key)


def resolve_closure(index, seeds):
    """Walk conda 'depends' from the seed packages, honouring the version ranges each dependent
    declares. Virtual packages (__*) and pure build pins (vc, ucrt) name no files we ship."""
    skip_names = {"vc", "ucrt", "vs2015_runtime"}
    constraints = {name: set() for name in seeds}
    out, queue, iterations = {}, list(seeds), 0

    # A newly-added constraint can invalidate an already-chosen build, so re-solve until stable.
    while queue and iterations < 200:
        iterations += 1
        name = queue.pop(0)
        if name.startswith("__") or name in skip_names:
            continue
        chosen = best(index, name, constraints.get(name, set()))
        if not chosen:
            print("  note: no win-64 build of %r satisfies %s - skipped"
                  % (name, sorted(constraints.get(name, set())) or "(no constraint)"))
            continue
        if out.get(name, (None,))[0] == chosen[0]:
            continue
        out[name] = chosen
        for dep in chosen[1].get("depends", []):
            parts = dep.split(" ", 1)
            dep_name = parts[0].strip()
            spec = parts[1].strip() if len(parts) > 1 else ""
            if dep_name.startswith("__") or dep_name in skip_names:
                continue
            known = constraints.setdefault(dep_name, set())
            before = len(known)
            if spec:
                known.add(spec)
            # Requeue when the package is new, or when its constraint set just got tighter.
            if dep_name not in out or len(known) != before:
                queue.append(dep_name)
    return out


def extract_conda(blob, dest):
    """A .conda is a zip holding pkg-*.tar.zst; a .tar.bz2 is the legacy flat form."""
    if blob[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            inner = [n for n in z.namelist() if n.startswith("pkg-") and n.endswith(".tar.zst")]
            if not inner:
                die("no pkg-*.tar.zst inside .conda package")
            data = z.read(inner[0])
        try:
            import zstandard
            data = zstandard.ZstdDecompressor().decompress(data, max_output_size=1 << 30)
        except ImportError:
            if not shutil.which("zstd"):
                die("need either the 'zstandard' python module or the 'zstd' CLI to read .conda "
                    "packages. brew install zstd  /  pip install zstandard")
            data = subprocess.run(["zstd", "-d", "-c"], input=data,
                                  capture_output=True, check=True).stdout
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            t.extractall(dest)
    else:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:bz2") as t:
            t.extractall(dest)


def pe_machine_and_imports(path):
    """Parse just enough PE to get the machine type and the import-table DLL names."""
    data = path.read_bytes()
    if data[:2] != b"MZ":
        die("%s is not a PE executable" % path.name)
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b"PE\0\0":
        die("%s has no PE header" % path.name)
    machine, nsections = struct.unpack_from("<HH", data, pe_off + 4)
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    # Data directories start after the optional header's fixed part: 96 bytes (PE32) / 112 (PE32+).
    dd_off = opt_off + (112 if magic == 0x20B else 96)
    import_rva, _ = struct.unpack_from("<II", data, dd_off + 8)

    sections = []
    sec_off = opt_off + opt_size
    for i in range(nsections):
        base = sec_off + i * 40
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, base + 8)
        sections.append((vaddr, max(vsize, rawsize), rawptr))

    def rva_to_off(rva):
        for vaddr, vsize, rawptr in sections:
            if vaddr <= rva < vaddr + vsize:
                return rawptr + (rva - vaddr)
        return None

    imports, off = set(), rva_to_off(import_rva)
    if off is None:
        return machine, imports
    while True:
        entry = data[off:off + 20]
        if len(entry) < 20 or entry == b"\0" * 20:
            break
        name_rva = struct.unpack_from("<I", entry, 12)[0]
        n_off = rva_to_off(name_rva)
        if n_off is not None:
            end = data.index(b"\0", n_off)
            imports.add(data[n_off:end].decode("ascii", "replace").lower())
        off += 20
    return machine, imports


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="./sidecar/ocr", help="sidecar ocr/ directory to write into")
    ap.add_argument("--arch", default="x64", choices=["x64"],
                    help="conda-forge publishes tesseract for win-64 only")
    args = ap.parse_args()

    subdir = "win-64"
    out = pathlib.Path(args.out).resolve()
    bundle = out / ("windows-" + args.arch)
    if bundle.exists():
        shutil.rmtree(bundle)
    bundle.mkdir(parents=True)

    print("assembling Windows tesseract -> %s" % bundle)
    index = repodata(subdir)
    closure = resolve_closure(index, SEED)
    print("  closure: %s" % ", ".join(sorted(closure)))

    digests, staged = [], tempfile.mkdtemp(prefix="forensight-win-ocr-")
    try:
        for name, (fn, meta) in sorted(closure.items()):
            blob = fetch("%s/%s/%s" % (CHANNEL, subdir, fn), "%s %s" % (name, meta["version"]))
            digests.append((fn, hashlib.sha256(blob).hexdigest()))
            extract_conda(blob, pathlib.Path(staged) / name)

        # conda puts Windows payloads under Library/bin (and Scripts/ for entry points).
        copied_exe, dll_count = None, 0
        for pkgdir in pathlib.Path(staged).iterdir():
            for sub in ("Library/bin", "bin", "."):
                d = pkgdir / sub
                if not d.is_dir():
                    continue
                for f in d.iterdir():
                    if f.suffix.lower() == ".dll":
                        shutil.copy2(f, bundle / f.name)
                        dll_count += 1
                    elif f.name.lower() == "tesseract.exe":
                        shutil.copy2(f, bundle / "tesseract.exe")
                        copied_exe = bundle / "tesseract.exe"
        if not copied_exe:
            die("no tesseract.exe found in the downloaded packages")
        print("  collected tesseract.exe + %d DLLs" % dll_count)
    finally:
        shutil.rmtree(staged, ignore_errors=True)

    machine, imports = pe_machine_and_imports(copied_exe)
    want = PE_MACHINE[args.arch]
    if machine != want:
        die("tesseract.exe machine type 0x%04X, expected 0x%04X for %s" % (machine, want, args.arch))
    print("  verified: PE machine type 0x%04X (%s)" % (machine, args.arch))

    # Conda's declared 'depends' is a BUILD-time closure, not a link-time one: following it pulls
    # packages nothing in this tree actually imports (ICU, krb5, openssl, a CA bundle) and roughly
    # triples the payload. Walk the real PE import graph from tesseract.exe instead and keep only
    # what is reachable - a sidecar that ships DLLs it never loads is dead weight on the stick and
    # extra surface to account for.
    present = {f.name.lower(): f for f in bundle.iterdir() if f.suffix.lower() == ".dll"}
    reachable, queue = set(), sorted(imports)
    while queue:
        dll = queue.pop().lower()
        if dll in reachable or dll in SYSTEM_DLLS or dll not in present:
            continue
        reachable.add(dll)
        _, deps = pe_machine_and_imports(present[dll])
        queue.extend(deps)

    pruned = 0
    for name, f in present.items():
        if name not in reachable:
            f.unlink()
            pruned += 1
    if pruned:
        print("  pruned %d DLL(s) nothing in the tree imports; kept %d" % (pruned, len(reachable)))

    have = {f.name.lower() for f in bundle.iterdir()}
    missing = sorted(d for d in imports if d not in have and d not in SYSTEM_DLLS)
    if missing:
        die("tesseract.exe imports DLLs that are neither bundled nor Windows-provided: %s\n"
            "       add the conda-forge package that supplies them to SEED and re-run." % ", ".join(missing))

    # Every kept DLL must also have its own imports satisfied, or the failure just moves one hop out.
    for dll in sorted(reachable):
        _, deps = pe_machine_and_imports(bundle / dll)
        gap = sorted(d for d in deps if d not in have and d not in SYSTEM_DLLS)
        if gap:
            die("%s imports DLLs that are neither bundled nor Windows-provided: %s" % (dll, ", ".join(gap)))
    print("  verified: every imported DLL across the whole tree is bundled or Windows-provided")

    total = sum(f.stat().st_size for f in bundle.rglob("*") if f.is_file())
    print("\nsource package digests (SHA-256):")
    for fn, dg in digests:
        print("  %s  %s" % (dg, fn))
    print("\ndone: %s (%.1f MB)" % (bundle, total / 1e6))
    print("REMAINING CHECK: run 'tesseract.exe --version' on a real Windows host before shipping "
          "the stick - a structural PE check cannot prove the binary actually starts.")


if __name__ == "__main__":
    main()
