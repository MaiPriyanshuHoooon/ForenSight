#!/usr/bin/env python3
"""Shared conda-forge fetcher/resolver for the sidecar bundlers.

Extracted from tools/bundle-tesseract-windows.py so the macOS bundler can reuse it: conda-forge is
the only channel publishing a prebuilt tesseract closure for a subdir you are NOT running on, which
is what makes an osx-64 (Intel) bundle possible from an Apple Silicon HQ Mac.

Not a product component - packaging only, run at HQ, needs the internet.
"""

import hashlib, io, json, pathlib, shutil, subprocess, sys, tarfile, zipfile
import urllib.request

CHANNEL = "https://conda.anaconda.org/conda-forge"

# Pure build pins / virtual packages: they name no files we ship.
SKIP_NAMES = {"vc", "ucrt", "vs2015_runtime"}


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


def resolve_closure(index, seeds, subdir="win-64"):
    """Walk conda 'depends' from the seed packages, honouring the version ranges each dependent
    declares. Virtual packages (__*) and pure build pins (vc, ucrt) name no files we ship."""
    constraints = {name: set() for name in seeds}
    out, queue, iterations = {}, list(seeds), 0

    # A newly-added constraint can invalidate an already-chosen build, so re-solve until stable.
    while queue and iterations < 200:
        iterations += 1
        name = queue.pop(0)
        if name.startswith("__") or name in SKIP_NAMES:
            continue
        chosen = best(index, name, constraints.get(name, set()))
        if not chosen:
            print("  note: no %s build of %r satisfies %s - skipped"
                  % (subdir, name, sorted(constraints.get(name, set())) or "(no constraint)"))
            continue
        if out.get(name, (None,))[0] == chosen[0]:
            continue
        out[name] = chosen
        for dep in chosen[1].get("depends", []):
            parts = dep.split(" ", 1)
            dep_name = parts[0].strip()
            spec = parts[1].strip() if len(parts) > 1 else ""
            if dep_name.startswith("__") or dep_name in SKIP_NAMES:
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


def stage_prefix(subdir, seeds, dest):
    """Download the closure for `subdir` and unpack it all into ONE merged conda prefix.

    Merged, not per-package, because a conda Unix package resolves its siblings through
    LC_RPATH/@loader_path/../lib (or $ORIGIN/../lib): only a single bin/ + lib/ prefix makes those
    relative references resolve the way they did on the build machine. Returns the digest list.
    """
    index = repodata(subdir)
    closure = resolve_closure(index, seeds, subdir)
    print("  closure: %s" % ", ".join(sorted(closure)))
    digests = []
    for name, (fn, meta) in sorted(closure.items()):
        blob = fetch("%s/%s/%s" % (CHANNEL, subdir, fn), "%s %s" % (name, meta["version"]))
        digests.append((fn, hashlib.sha256(blob).hexdigest()))
        extract_conda(blob, pathlib.Path(dest))
    return digests
