#!/usr/bin/env python3
"""Temps d'analyse, avec répétitions (l'énoncé exige plusieurs mesures, pas une seule).

Échantillon : toutes les variantes gcc -O2 (dynamiques et statiques) ; R = 5 répétitions par
binaire et par outil ; on rapporte moyenne et écart-type. Attention : sous Docker sur Mac
Apple Silicon, le code x86-64 est ÉMULÉ ; les temps absolus ne valent que pour cette machine,
seule la comparaison entre outils sur la même machine a un sens.
"""
import json
import os
import platform
import statistics
import sys
import time

import yara

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cryptodetect.detector import scan  # noqa: E402

import matplotlib  # noqa: E402
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

R = 5


def measure(fn, path):
    ts = []
    for _ in range(R):
        t0 = time.perf_counter(); fn(path); ts.append(time.perf_counter() - t0)
    return statistics.mean(ts), statistics.stdev(ts)


def main(corpus="build/corpus", out="results"):
    rules = yara.compile(filepath=os.environ.get("FINDCRYPT_RULES", "/opt/findcrypt/findcrypt3.rules"))
    idx = [e for e in json.load(open(os.path.join(corpus, "index.json")))
           if e["status"] == "ok" and e["compiler"] == "gcc" and e["opt"] == "O2"]
    tools = {"constantes seules": lambda p: scan(p, with_code=False),
             "complet (avec désassemblage)": lambda p: scan(p, with_code=True),
             "YARA findcrypt3": lambda p: rules.match(p, timeout=120)}
    res = []
    for i, e in enumerate(idx, 1):
        path = os.path.join(corpus, "bin", e["id"])
        row = dict(id=e["id"], size=e["size"])
        for name, fn in tools.items():
            row[name] = measure(fn, path)
        res.append(row)
        print(f"[{i}/{len(idx)}] {e['id']}", flush=True)
    with open(os.path.join(out, "timing.json"), "w") as f:
        json.dump(dict(machine=platform.machine(), python=platform.python_version(), repeats=R, rows=res), f, indent=1)
    fig, ax = plt.subplots(figsize=(7, 4))
    for name, mk in zip(tools, "os^"):
        ax.errorbar([r["size"] / 2**20 for r in res], [r[name][0] for r in res],
                    yerr=[r[name][1] for r in res], fmt=mk, label=name, capsize=2)
    ax.set_xlabel("taille du binaire strippé (Mio)"); ax.set_ylabel(f"temps (s), moyenne ± écart-type, R={R}")
    ax.set_yscale("log"); ax.legend(fontsize=8); ax.set_title("Coût de l'analyse selon la taille")
    fig.tight_layout(); fig.savefig(os.path.join(out, "figures", "timing.png"), dpi=130)
    with open(os.path.join(out, "timing.md"), "w") as f:
        f.write(f"# Temps d'analyse (R = {R} répétitions, machine {platform.machine()} émulée si Mac ARM)\n\n")
        f.write("| Binaire | Taille (Kio) | " + " | ".join(tools) + " |\n|---|---|" + "---|" * len(tools) + "\n")
        for r in res:
            f.write(f"| `{r['id']}` | {r['size'] // 1024} | " +
                    " | ".join(f"{r[n][0]:.3f} ± {r[n][1]:.3f}" for n in tools) + " |\n")


if __name__ == "__main__":
    main(*sys.argv[1:])
