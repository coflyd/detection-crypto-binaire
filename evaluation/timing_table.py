#!/usr/bin/env python3
"""Turn results/timing.json into the LaTeX paragraph included by the report (report/timing_table.tex),
so that the numbers of the report always come from the last `make timing`."""
import json
import statistics
import sys


def main(src="results/timing.json", dst="report/timing_table.tex"):
    with open(src) as f:
        t = json.load(f)
    rows, tools = t["rows"], ["constants only", "full (with disassembly)", "YARA findcrypt3"]
    big = max(rows, key=lambda r: r["size"])
    small = [r for r in rows if r["size"] < 100 * 1024]
    med = {n: statistics.median(r[n][0] for r in rows) for n in tools}
    ratio = statistics.median(r["constants only"][0] / r["YARA findcrypt3"][0] for r in rows)

    def fr(x, digits=3):
        """French decimal comma, protected for LaTeX math spacing."""
        return f"{x:.{digits}f}".replace(".", "{,}")
    big_name = big["id"].replace("_", "\\_")
    tex = [r"\begin{center}\small",
           r"\begin{tabular}{@{}lccc@{}}\toprule",
           r" & Constantes seules & Complet (+ désassemblage) & YARA findcrypt3 \\\midrule",
           f"Plus gros binaire ({fr(big['size'] / 2**20, 1)} Mio)$^*$ & "
           + " & ".join(f"{fr(big[n][0])} $\\pm$ {fr(big[n][1])} s" for n in tools) + r" \\",
           f"Médiane sur les {len(rows)} binaires & " + " & ".join(f"{fr(med[n])} s" for n in tools) + r" \\",
           f"Médiane, binaires < 100 Kio ({len(small)}) & "
           + " & ".join(f"{fr(statistics.median(r[n][0] for r in small))} s" for n in tools) + r" \\\bottomrule",
           r"\end{tabular}",
           r"\end{center}",
           f"$^*$\\code{{{big_name}}}. Temps moyen $\\pm$ écart-type sur R = {t['repeats']} répétitions, "
           f"variantes \\code{{gcc -O2}} (\\code{{results/timing.md}}). Médiane du rapport constantes / YARA : "
           f"{fr(ratio, 1)}"
           + r". YARA est plus rapide car il compile ses motifs en un automate parcouru une seule fois, "
             r"alors que notre prototype Python fait une recherche par signature. Le désassemblage "
             r"(\code{objdump}) domine le coût du mode complet sur les gros binaires. Ces temps restent "
             r"de l'ordre de la seconde, négligeables devant une analyse manuelle."]
    with open(dst, "w") as f:
        f.write("\n".join(tex) + "\n")
    print("\n".join(tex))


if __name__ == "__main__":
    main(*sys.argv[1:])
