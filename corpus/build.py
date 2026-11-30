#!/usr/bin/env python3
"""Build the corpus: every program x compiler x optimisation level x linking mode.

For each variant we produce:
  build/corpus/unstripped/<id>   binary WITH symbols   -> ONLY used to build the ground truth
  build/corpus/bin/<id>          the same binary, stripped -> this is what the detectors analyse
  build/corpus/gt/<id>.json      ground truth (used + present + exact build command)
then we run every binary (it checks its own test vector): proof that it does what we claim.

Libraries and the compiler/optimisation axes:
  * mbedTLS and BearSSL are rebuilt by the Dockerfile once PER compiler x optimisation level;
    a static variant links the library built with the SAME compiler and level as the program.
    So for them the axes change the library code too.
  * OpenSSL, libsodium, zlib, SQLite and libpng come precompiled by Ubuntu (gcc -O2): the axes
    only change our main(). The evaluation reports the two groups separately.

Usage (inside the container): python3 corpus/build.py [--quick] [-j N]
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(__file__))
from groundtruth import present_families  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "src")
MB, BR = os.environ.get("MBEDTLS_PREFIX", "/opt/mbedtls"), os.environ.get("BEARSSL_PREFIX", "/opt/bearssl")
MB_STATIC = os.environ.get("MBEDTLS_STATIC", "/opt/mbedtls-static")
BR_STATIC = os.environ.get("BEARSSL_STATIC", "/opt/bearssl-static")

# Libraries whose static archive exists in one copy per compiler x optimisation level.
REBUILT_LIBS = {"mbedtls", "bearssl"}


def lib_flags(lib, cc, opt, link):
    """(cflags, ldflags) for one library, compiler, optimisation level and linking mode."""
    if lib == "none":
        return [], []
    if lib == "zlib":
        return [], ["-l:libz.a"] if link == "static" else ["-lz"]
    if lib == "openssl":
        return [], ["-l:libcrypto.a", "-l:libz.a", "-lpthread", "-ldl"] if link == "static" else ["-lcrypto"]
    if lib == "sodium":
        return [], ["-l:libsodium.a", "-lpthread"] if link == "static" else ["-lsodium"]
    if lib == "sqlite":
        return [], ["-l:libsqlite3.a", "-lm", "-lpthread", "-ldl"] if link == "static" else ["-lsqlite3"]
    if lib == "png":
        return [], ["-l:libpng16.a", "-l:libz.a", "-lm"] if link == "static" else ["-lpng16"]
    if lib == "mbedtls":
        if link == "static":
            return [f"-I{MB}/include"], [f"{MB_STATIC}/{cc}-{opt}/libmbedcrypto.a"]
        return [f"-I{MB}/include"], [f"-L{MB}/lib", f"-Wl,-rpath,{MB}/lib", "-lmbedcrypto"]
    if lib == "bearssl":
        if link == "static":
            return [f"-I{BR}/include"], [f"{BR_STATIC}/{cc}-{opt}/libbearssl.a"]
        return [f"-I{BR}/include"], [f"-L{BR}/lib", f"-Wl,-rpath,{BR}/lib", "-lbearssl"]
    raise ValueError(f"unknown library {lib}")


COMPILERS = ["gcc", "clang"]
OPTS = ["O0", "O2", "Os"]
LINKS = ["dynamic", "static"]


def variants(quick: bool):
    if quick:
        return [("gcc", "O2", "dynamic"), ("gcc", "O2", "static")]
    return [(c, o, l) for c in COMPILERS for o in OPTS for l in LINKS]


def build_one(prog, cc, opt, link, out):
    bid = f"{prog['name']}__{cc}__{opt}__{link}"
    unstripped = os.path.join(out, "unstripped", bid)
    stripped = os.path.join(out, "bin", bid)
    cflags, ldflags = lib_flags(prog["lib"], cc, opt, link)
    cmd = [cc, f"-{opt}", "-std=c11", "-Wall", "-D_GNU_SOURCE", *cflags, *prog.get("cflags", []),
           "-o", unstripped, os.path.join(SRC, prog["name"] + ".c")]
    cmd += (["-static"] + ldflags) if link == "static" else ldflags
    r = subprocess.run(cmd, capture_output=True, text=True)
    # "library_axes": does this variant's LIBRARY code change with the compiler/optimisation axes?
    entry = dict(id=bid, program=prog["name"], lib=prog["lib"], role=prog["role"], compiler=cc,
                 opt=opt, link=link, detail=prog["detail"], used=sorted(prog["used"]),
                 library_axes=prog["lib"] == "none" or (link == "static" and prog["lib"] in REBUILT_LIBS),
                 build_cmd=" ".join(cmd))
    if r.returncode != 0:
        entry.update(status="build_failed", error=r.stderr[-2000:])
        return entry
    shutil.copy(unstripped, stripped)
    subprocess.run(["strip", "--strip-all", stripped], check=True)
    pres = present_families(unstripped)
    for fam in prog.get("own", []):          # our own code: known by construction
        pres.setdefault(fam, []).insert(0, f"<source code of {prog['name']}.c>")
    with open(stripped, "rb") as f:
        data = f.read()
    try:
        run = subprocess.run([stripped], capture_output=True, text=True, timeout=300)
        status, output = ("ok" if run.returncode == 0 else "run_failed"), run.stdout + run.stderr
    except subprocess.TimeoutExpired:      # without this guard, one stuck program stops the whole corpus
        status, output = "run_failed", "timeout after 300 s"
    entry.update(status=status,
                 run_output=output.strip()[-500:],
                 kat_skipped="test skipped" in output,
                 present=sorted(pres), present_evidence=pres,
                 size=len(data), sha256=hashlib.sha256(data).hexdigest())
    return entry


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="build/corpus")
    ap.add_argument("--quick", action="store_true", help="2 variants per program (development)")
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count())
    a = ap.parse_args()
    for d in ("unstripped", "bin", "gt"):
        shutil.rmtree(os.path.join(a.out, d), ignore_errors=True)
        os.makedirs(os.path.join(a.out, d))
    with open(os.path.join(HERE, "manifest.json")) as f:
        progs = json.load(f)["programs"]
    jobs = [(p, *v) for p in progs for v in variants(a.quick)]
    index = []
    with ThreadPoolExecutor(a.jobs) as ex:
        for i, e in enumerate(ex.map(lambda j: build_one(*j, a.out), jobs), 1):
            flag = {"ok": "ok", "build_failed": "BUILD FAILED", "run_failed": "RUN FAILED"}[e["status"]]
            print(f"[{i}/{len(jobs)}] {e['id']}: {flag}", flush=True)
            with open(os.path.join(a.out, "gt", e["id"] + ".json"), "w") as f:
                json.dump(e, f, indent=1, ensure_ascii=False)
            index.append(e)
    with open(os.path.join(a.out, "index.json"), "w") as f:
        json.dump(index, f, indent=1, ensure_ascii=False)
    bad = [e for e in index if e["status"] != "ok"]
    print(f"\n{len(index) - len(bad)}/{len(index)} binaries OK")
    for e in bad:
        print(f"  {e['id']}: {e['status']}\n    {e.get('error', e.get('run_output', ''))[:400]}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
