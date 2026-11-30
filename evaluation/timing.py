#!/usr/bin/env python3
"""Analysis time, with repetitions (the assignment asks for several measurements, not one).

Sample: every gcc -O2 variant (dynamic and static); R = 5 repetitions per binary and per tool;
we report mean and standard deviation. Warning: under Docker on an Apple Silicon Mac, x86-64
code is EMULATED; absolute times are only valid for that machine, only the comparison between
tools on the same machine is meaningful.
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
    with open(os.path.join(corpus, "index.json")) as f:
        idx = [e for e in json.load(f) if e["status"] == "ok" and e["compiler"] == "gcc" and e["opt"] == "O2"]
    tools = {"constants only": lambda p: scan(p, with_code=False),
             "full (with disassembly)": lambda p: scan(p, with_code=True),
             "YARA findcrypt3": lambda p: rules.match(p, timeout=120)}
    res = []
    for i, e in enumerate(idx, 1):
        path = os.path.join(corpus, "bin", e["id"])
        row = dict(id=e["id"], size=e["size"])
        for name, fn in tools.items():
            row[name] = measure(fn, path)
        res.append(row)
        print(f"[{i}/{len(idx)}] {e['id']}", flush=True)
    os.makedirs(os.path.join(out, "figures"), exist_ok=True)
    with open(os.path.join(out, "timing.json"), "w") as f:
        json.dump(dict(machine=platform.machine(), python=platform.python_version(), repeats=R, rows=res), f, indent=1)
    fig, ax = plt.subplots(figsize=(7, 4))
    for name, mk in zip(tools, "os^"):
        ax.errorbar([r["size"] / 2**20 for r in res], [r[name][0] for r in res],
                    yerr=[r[name][1] for r in res], fmt=mk, label=name, capsize=2)
    ax.set_xlabel("size of the stripped binary (MiB)"); ax.set_ylabel(f"time (s), mean ± std. dev., R={R}")
    ax.set_yscale("log"); ax.legend(fontsize=8); ax.set_title("Analysis cost versus size")
    fig.tight_layout(); fig.savefig(os.path.join(out, "figures", "timing.png"), dpi=130)
    with open(os.path.join(out, "timing.md"), "w") as f:
        f.write(f"# Analysis time (R = {R} repetitions, machine {platform.machine()}; see results/environment.txt)\n\n")
        f.write("| Binary | Size (KiB) | " + " | ".join(tools) + " |\n|---|---|" + "---|" * len(tools) + "\n")
        for r in res:
            f.write(f"| `{r['id']}` | {r['size'] // 1024} | " +
                    " | ".join(f"{r[n][0]:.3f} ± {r[n][1]:.3f}" for n in tools) + " |\n")


if __name__ == "__main__":
    main(*sys.argv[1:])
