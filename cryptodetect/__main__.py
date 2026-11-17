"""Interface en ligne de commande.

    python3 -m cryptodetect scan BINAIRE [BINAIRE...] [--json] [--mode full] [--no-code]
    python3 -m cryptodetect batch DOSSIER_BINAIRES DOSSIER_SORTIE [-j 4]
    python3 -m cryptodetect signatures        # liste chaque signature avec son origine et sa source
"""
import argparse
import json
import os
import sys
from concurrent.futures import ProcessPoolExecutor

from .detector import MODES, SIGNATURES, predict, scan
from .families import FAMILIES


def _print_human(res, mode):
    print(f"== {res['binary']}  ({'statique' if res['static'] else 'dynamique'}, {res['time_s']} s)")
    for fam, info in sorted(res["families"].items()):
        tag = "" if info["crypto"] else "  [NON CRYPTO]"
        ref = {True: "référencée", False: "NON référencée", None: "?"}[info["referenced"]]
        print(f"  {fam:<11} confiance={info['confidence']:<6} {ref:<15} {', '.join(info['signatures'])}{tag}")
    for fam, mn in (res.get("hardware") or {}).items():
        print(f"  {fam:<11} instructions matérielles : {mn}")
    for fam, names in res.get("imports", {}).items():
        print(f"  {fam:<11} imports : {', '.join(names[:4])}{' ...' if len(names) > 4 else ''}")
    print(f"  => verdict ({mode}) : {sorted(predict(res, mode)) or 'aucune primitive'}")


def _scan_to_file(args):
    path, outdir, with_code = args
    res = scan(path, with_code=with_code)
    with open(os.path.join(outdir, os.path.basename(path) + ".json"), "w") as f:
        json.dump(res, f, indent=1)
    return os.path.basename(path), res["time_s"]


def main(argv=None):
    ap = argparse.ArgumentParser(prog="cryptodetect", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="analyser un ou plusieurs binaires")
    s.add_argument("binaries", nargs="+")
    s.add_argument("--json", action="store_true")
    s.add_argument("--mode", choices=list(MODES), default="full")
    s.add_argument("--no-code", action="store_true", help="sans désassemblage (ni références ni opcodes)")
    b = sub.add_parser("batch", help="analyser un dossier, un JSON par binaire")
    b.add_argument("indir"); b.add_argument("outdir")
    b.add_argument("-j", "--jobs", type=int, default=os.cpu_count())
    sg = sub.add_parser("signatures", help="lister les signatures et leur provenance")
    sg.add_argument("--md", action="store_true", help="format Markdown (docs/fiches-signatures.md)")
    a = ap.parse_args(argv)

    if a.cmd == "scan":
        for p in a.binaries:
            res = scan(p, with_code=not a.no_code)
            if a.json:
                res["verdict"] = sorted(predict(res, a.mode))
                print(json.dumps(res, indent=1))
            else:
                _print_human(res, a.mode)
    elif a.cmd == "batch":
        os.makedirs(a.outdir, exist_ok=True)
        files = sorted(os.path.join(a.indir, f) for f in os.listdir(a.indir))
        with ProcessPoolExecutor(a.jobs) as ex:
            for i, (name, t) in enumerate(ex.map(_scan_to_file, [(f, a.outdir, True) for f in files]), 1):
                print(f"[{i}/{len(files)}] {name} {t:.2f}s", flush=True)
    elif a.cmd == "signatures" and a.md:
        print("# Fiches de signatures (générées par `python3 -m cryptodetect signatures --md`)\n")
        print("Chaque signature dit d'où vient la constante et cite sa source primaire. Les valeurs ne sont "
              "jamais recopiées : elles sont recalculées dans `cryptodetect/signatures/` et vérifiées par "
              "`tests/test_signatures.py`.\n")
        fam = None
        for sig in SIGNATURES:
            if sig.family != fam:
                fam = sig.family
                print(f"\n## {fam} — {FAMILIES[fam][0]}\n")
            print(f"### `{sig.id}` — {sig.description}\n\n- **Origine** : {sig.origin}\n"
                  f"- **Source** : {sig.source}\n- **Type** : `{type(sig).__name__}`, confiance **{sig.confidence}**")
            if sig.suppressed_by:
                print(f"- **Ignorée si englobée par** : {', '.join(sig.suppressed_by)}")
            print()
    elif a.cmd == "signatures":
        for sig in SIGNATURES:
            print(f"{sig.id:<18} {sig.family:<11} [{sig.confidence}] {sig.description}\n"
                  f"{'':<18} origine : {sig.origin}\n{'':<18} source  : {sig.source}")
        print(f"\n{len(SIGNATURES)} signatures, {len(FAMILIES)} familles.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
