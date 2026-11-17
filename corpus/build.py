#!/usr/bin/env python3
"""Construit le corpus : chaque programme x compilateur x optimisation x liaison.

Pour chaque variante on produit :
  build/corpus/unstripped/<id>   binaire avec symboles   -> sert UNIQUEMENT à la vérité terrain
  build/corpus/bin/<id>          même binaire strippé    -> c'est LUI que les détecteurs analysent
  build/corpus/gt/<id>.json      vérité terrain (used + present + commande de compilation)
puis on exécute chaque binaire (il vérifie son vecteur de test) : preuve qu'il fait ce qu'on annonce.

Usage (dans le conteneur) : python3 corpus/build.py [--quick] [-j N]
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

LIBS = {  # lib -> (cflags, ldflags dynamique, ldflags statique)
    "none":    ([], [], []),
    "zlib":    ([], ["-lz"], ["-l:libz.a"]),
    "openssl": ([], ["-lcrypto"], ["-l:libcrypto.a", "-l:libz.a", "-lpthread", "-ldl"]),
    "sodium":  ([], ["-lsodium"], ["-l:libsodium.a", "-lpthread"]),
    "mbedtls": ([f"-I{MB}/include"], [f"-L{MB}/lib", f"-Wl,-rpath,{MB}/lib", "-lmbedcrypto"],
                [f"{MB}/lib/libmbedcrypto.a"]),
    "bearssl": ([f"-I{BR}/include"], [f"-L{BR}/lib", f"-Wl,-rpath,{BR}/lib", "-lbearssl"],
                [f"{BR}/lib/libbearssl.a"]),
}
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
    cflags, ld_dyn, ld_static = LIBS[prog["lib"]]
    cmd = [cc, f"-{opt}", "-std=c11", "-Wall", "-D_GNU_SOURCE", *cflags, *prog.get("cflags", []),
           "-o", unstripped, os.path.join(SRC, prog["name"] + ".c")]
    cmd += (["-static"] + ld_static) if link == "static" else ld_dyn
    r = subprocess.run(cmd, capture_output=True, text=True)
    entry = dict(id=bid, program=prog["name"], lib=prog["lib"], role=prog["role"], compiler=cc,
                 opt=opt, link=link, detail=prog["detail"], used=sorted(prog["used"]),
                 build_cmd=" ".join(cmd))
    if r.returncode != 0:
        entry.update(status="build_failed", error=r.stderr[-2000:])
        return entry
    shutil.copy(unstripped, stripped)
    subprocess.run(["strip", "--strip-all", stripped], check=True)
    pres = present_families(unstripped)
    for fam in prog.get("own", []):          # notre propre code : connu par construction
        pres.setdefault(fam, []).insert(0, f"<code source de {prog['name']}.c>")
    with open(stripped, "rb") as f:
        data = f.read()
    run = subprocess.run([stripped], capture_output=True, text=True, timeout=300)
    entry.update(status="ok" if run.returncode == 0 else "run_failed",
                 run_output=(run.stdout + run.stderr).strip()[-500:],
                 kat_skipped="saut" in run.stdout,
                 present=sorted(pres), present_evidence=pres,
                 size=len(data), sha256=hashlib.sha256(data).hexdigest())
    return entry


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="build/corpus")
    ap.add_argument("--quick", action="store_true", help="2 variantes par programme (développement)")
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count())
    a = ap.parse_args()
    for d in ("unstripped", "bin", "gt"):
        shutil.rmtree(os.path.join(a.out, d), ignore_errors=True)
        os.makedirs(os.path.join(a.out, d))
    progs = json.load(open(os.path.join(HERE, "manifest.json")))["programs"]
    jobs = [(p, *v) for p in progs for v in variants(a.quick)]
    index = []
    with ThreadPoolExecutor(a.jobs) as ex:
        for i, e in enumerate(ex.map(lambda j: build_one(*j, a.out), jobs), 1):
            flag = {"ok": "ok", "build_failed": "ÉCHEC COMPILATION", "run_failed": "ÉCHEC EXÉCUTION"}[e["status"]]
            print(f"[{i}/{len(jobs)}] {e['id']}: {flag}", flush=True)
            with open(os.path.join(a.out, "gt", e["id"] + ".json"), "w") as f:
                json.dump(e, f, indent=1, ensure_ascii=False)
            index.append(e)
    with open(os.path.join(a.out, "index.json"), "w") as f:
        json.dump(index, f, indent=1, ensure_ascii=False)
    bad = [e for e in index if e["status"] != "ok"]
    print(f"\n{len(index) - len(bad)}/{len(index)} binaires OK")
    for e in bad:
        print(f"  {e['id']}: {e['status']}\n    {e.get('error', e.get('run_output', ''))[:400]}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
