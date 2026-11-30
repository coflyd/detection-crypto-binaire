#!/usr/bin/env python3
"""Evaluation bench: compares the detections with the ground truth and writes results/.

Unit of evaluation: the pair (binary, family). For every binary and every family of
CRYPTO_FAMILIES (CRC is left out of the metrics: it is precisely what must NOT be announced as
cryptography) we have a truth (yes/no) and a prediction (yes/no):
    TP = announced and true, FP = wrongly announced, FN = missed, TN = correctly absent.
    precision = TP / (TP + FP)      recall = TP / (TP + FN)      F1 = harmonic mean

Two ground truths, two questions:
    presence (present): "are the bytes of the primitive in the file?"
    usage    (used)   : "does the program use the primitive?"

Two ways of averaging, because the corpus is unbalanced (statically linked OpenSSL alone
brings 11 families to each of its binaries):
    micro : count TP/FP/FN over every (binary, family) pair, then divide;
    macro : compute precision and recall PER PROGRAM (its 12 variants together), then average
            over programs. Each program weighs the same, whatever its library.

Uncertainty: detection is deterministic; the variability that matters is that of the corpus.
We measure it with a CLUSTER bootstrap: we draw PROGRAMS with replacement (each brings its 12
variants, which are not independent of each other), B = 1000 draws, fixed seed, and report 95 %
intervals (2.5 and 97.5 percentiles). Times are measured separately (evaluation/timing.py).
"""
import argparse
import csv
import json
import os
import random
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cryptodetect.detector import DEFAULT_MARGIN, predict  # noqa: E402
from cryptodetect.families import CRYPTO_FAMILIES  # noqa: E402

import matplotlib  # noqa: E402
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

LABEL = {"constants": "constants", "constants+xref": "constants + references",
         "constants+hw": "constants + opcodes", "constants+xref+hw": "constants + references + opcodes",
         "full": "full (+ imports)", "yara": "YARA findcrypt3"}
# Which systems make sense for which question. The reference filter and the imports are
# evidence of USE: evaluating them against "presence" would count their intended behaviour
# as errors, so they are only evaluated against "usage".
SYSTEMS_FOR = {"present": ["constants", "constants+hw", "yara"],
               "used": ["constants", "constants+xref", "constants+xref+hw", "full", "yara"]}
YARA_FAMILIES = {"AES", "SHA1", "SHA256", "SHA512", "MD5", "CHACHA20", "RSA"}   # covered by findcrypt
TUNING_TRAP, HELDOUT_TRAP = "trap_dead_table", "trap_dead_sha256"
B, SEED = 1000, 42


# ----------------------------------------------------------------------------- loading
def load(corpus, detections, yaradir):
    rows = []
    with open(os.path.join(corpus, "index.json")) as f:
        index = json.load(f)
    for e in index:
        if e["status"] != "ok":
            print(f"WARNING {e['id']} skipped: {e['status']}", file=sys.stderr)
            continue
        with open(os.path.join(detections, e["id"] + ".json")) as f:
            det = json.load(f)
        if "error" in det:          # a binary the detector could not read: report it, do not crash
            print(f"WARNING {e['id']} skipped: {det['error']}", file=sys.stderr)
            continue
        with open(os.path.join(yaradir, e["id"] + ".json")) as f:
            yr = json.load(f)
        rows.append(dict(gt=e, det=det, yara=yr))
    return rows


def prediction(row, system, margin=None):
    if system == "yara":
        return set(row["yara"]["families"]) & set(CRYPTO_FAMILIES)
    return predict(row["det"], system, crypto_only=True, margin=margin)


# ----------------------------------------------------------------------------- metrics
def confusion(rows, system, level, families=CRYPTO_FAMILIES, margin=None):
    c = Counter(TP=0, FP=0, FN=0, TN=0)
    for r in rows:
        truth = set(r["gt"][level]) & set(families)
        pred = prediction(r, system, margin) & set(families)
        c["TP"] += len(truth & pred)
        c["FP"] += len(pred - truth)
        c["FN"] += len(truth - pred)
        c["TN"] += len(set(families) - truth - pred)
    return c


def prf(c):
    """Precision, recall, F1; nan (not a number) when the ratio is undefined (0/0)."""
    p = c["TP"] / (c["TP"] + c["FP"]) if c["TP"] + c["FP"] else float("nan")
    r = c["TP"] / (c["TP"] + c["FN"]) if c["TP"] + c["FN"] else float("nan")
    f = 2 * p * r / (p + r) if p == p and r == r and p + r else float("nan")
    return p, r, f


def _mean(v):
    v = [x for x in v if x == x]
    return sum(v) / len(v) if v else float("nan")


def macro(rows, system, level, families=CRYPTO_FAMILIES):
    """Average over PROGRAMS of the per-program precision and recall."""
    by_prog = defaultdict(list)
    for r in rows:
        by_prog[r["gt"]["program"]].append(r)
    per = [prf(confusion(v, system, level, families)) for v in by_prog.values()]
    return _mean([p for p, _, _ in per]), _mean([r for _, r, _ in per])


def metrics(rows, system, level, families=CRYPTO_FAMILIES):
    p, r, f = prf(confusion(rows, system, level, families))
    mp, mr = macro(rows, system, level, families)
    return dict(precision=p, recall=r, f1=f, macro_precision=mp, macro_recall=mr)


def bootstrap(rows, system, level, families=CRYPTO_FAMILIES):
    """95 % intervals of every metric, by resampling PROGRAMS (clusters) with replacement."""
    rng = random.Random(SEED)
    clusters = defaultdict(list)
    for r in rows:
        clusters[r["gt"]["program"]].append(r)
    progs = sorted(clusters)
    draws = defaultdict(list)
    for _ in range(B):
        sample = []
        for k in range(len(progs)):
            # each drawn copy gets its own name, so that macro() counts it as a separate program
            prog = progs[rng.randrange(len(progs))]
            sample += [dict(r, gt=dict(r["gt"], program=f"{prog}#{k}")) for r in clusters[prog]]
        for key, v in metrics(sample, system, level, families).items():
            draws[key].append(v)

    def ci(v):
        v = sorted(x for x in v if x == x)
        return [v[int(0.025 * len(v))], v[int(0.975 * len(v)) - 1]] if v else [float("nan")] * 2
    return {k: ci(v) for k, v in draws.items()}


def fmt(x):
    return "n/a" if x != x else f"{x:.3f}"


def fmt_ci(m, ci, key):
    return f"{fmt(m[key])} [{fmt(ci[key][0])} ; {fmt(ci[key][1])}]"


# ----------------------------------------------------------------------------- analyses
def table_main(rows, out):
    lines = ["| Truth | Families | System | TP | FP | FN | Precision (micro) [95 % CI] | Recall (micro) [95 % CI] "
             "| F1 | Precision (macro) [95 % CI] | Recall (macro) [95 % CI] |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    out_metrics = {}
    for level in ("present", "used"):
        for fams_name, fams in (("all", CRYPTO_FAMILIES), ("covered by YARA", sorted(YARA_FAMILIES))):
            for s in SYSTEMS_FOR[level]:
                c = confusion(rows, s, level, fams)
                m = metrics(rows, s, level, fams)
                ci = bootstrap(rows, s, level, fams)
                out_metrics[f"{level}|{fams_name}|{s}"] = dict(c, **m, ci=ci)
                lines.append(f"| {level} | {fams_name} | {LABEL[s]} | {c['TP']} | {c['FP']} | {c['FN']} | "
                             f"{fmt_ci(m, ci, 'precision')} | {fmt_ci(m, ci, 'recall')} | {fmt(m['f1'])} | "
                             f"{fmt_ci(m, ci, 'macro_precision')} | {fmt_ci(m, ci, 'macro_recall')} |")
    with open(os.path.join(out, "metrics.json"), "w") as f:
        json.dump(out_metrics, f, indent=1)
    return "\n".join(lines), out_metrics


def per_family(rows, level):
    out = {}
    for fam in CRYPTO_FAMILIES:
        out[fam] = {s: prf(confusion(rows, s, level, [fam])) + (confusion(rows, s, level, [fam]),)
                    for s in ("constants", "constants+hw" if level == "present" else "full", "yara")}
    return out


def by_axis(rows, axis, system, level):
    groups = defaultdict(list)
    for r in rows:
        groups[r["gt"][axis]].append(r)
    return {k: prf(confusion(v, system, level)) for k, v in sorted(groups.items())}


def tp_origin(rows):
    """Where do the true positives (presence, constants) come from? Answers: does the
    compiler/optimisation axis really change the bytes that are detected?"""
    c = Counter()
    for r in rows:
        truth = set(r["gt"]["present"]) & set(CRYPTO_FAMILIES)
        tp = len(truth & prediction(r, "constants"))
        c["rebuilt" if r["gt"]["library_axes"] else "precompiled"] += tp
        c[f"lib={r['gt']['lib']}/{r['gt']['link']}"] += tp
    return c


def margin_sweep(rows):
    margins = [0, 8, 16, 24, 32, 40, 48, 56, 64, 96, 128, 256, 512, 1024]
    tuning = [r for r in rows if r["gt"]["program"] == TUNING_TRAP]
    heldout = [r for r in rows if r["gt"]["program"] == HELDOUT_TRAP]
    res = []
    for m in margins:
        pu, ru, _ = prf(confusion(rows, "constants+xref", "used", margin=m))
        _, rp, _ = prf(confusion(rows, "constants+xref", "present", margin=m))
        res.append(dict(margin=m, used_p=pu, used_r=ru, present_r=rp,
                        tuning_fp=f"{sum('AES' in prediction(r, 'constants+xref', m) for r in tuning)}/{len(tuning)}",
                        heldout_fp=f"{sum('SHA256' in prediction(r, 'constants+xref', m) for r in heldout)}/{len(heldout)}"))
    return res


FN_REASON = {
    "trap_runtime_sbox": "S-box computed at run time",
    "trap_xor_sbox": "S-box masked (XOR)",
    "trap_aesni": "AES-NI: the S-box is inside the processor",
    "sodium_aes256gcm": "libsodium AES-GCM: AES-NI only",
    "bear_aes_ct_cbc": "bitsliced AES (BearSSL aes_ct)",
}


def classify_error(r, fam, kind, level, system):
    """Give a cause to each error. The causes come from the manual analysis of the cases;
    "other" flags a case that is still unexplained."""
    g = r["gt"]
    if kind == "FN":
        if system == "yara" and fam in {"P256", "P384", "SECP256K1", "CURVE25519"}:
            return "findcrypt has no curve rule"
        if system == "yara" and fam == "RSA":
            return "findcrypt RSA rules = 32-bit code patterns of other libraries"
        if system == "yara" and fam == "CHACHA20":
            return "findcrypt salsa20 rule = ASCII string only, not the immediates"
        if system == "yara" and fam in ("SHA256", "MD5"):
            return "findcrypt rule only looks for the initial values (+2 round constants for MD5), not the K/T table"
        if level == "used" and fam not in g["present"]:
            return "primitive inside a shared library (.so), not in the binary"
        if g["program"] in FN_REASON and fam == "AES":
            return FN_REASON[g["program"]]
        if g["lib"] == "mbedtls" and fam == "AES":
            return "mbedTLS: AES tables generated at run time (.bss)"
        if g["program"] in (TUNING_TRAP, HELDOUT_TRAP):
            return "reference filter: table never addressed (intended)"
        if "xref" in system or system == "full":
            return "reference filter: constant not addressed directly"
        return "other (to analyse)"
    if level == "used" and fam in g["present"]:
        return "code linked statically but not called"
    if level == "used" and fam in r["det"].get("imports", {}):
        return "imported API not used by this program"
    if fam == "SHA512" and g["lib"] == "sodium":
        return "BLAKE2b IV = SHA-512 IV"
    if system == "yara" and fam == "SHA256":
        return "SHA256_Constants rule: SHA-256 IV = high halves of the SHA-512/BLAKE2b IV"
    if fam in (r["det"].get("hardware") or {}):
        return "hardware opcodes of a primitive whose software code is not labelled"
    return "other (to analyse)"


def errors(rows, out):
    lines = ["# Error analysis (generated by `make eval`)\n"]
    for level in ("present", "used"):
        for s in SYSTEMS_FOR[level]:
            cats, examples = Counter(), {}
            for r in rows:
                truth = set(r["gt"][level]) & set(CRYPTO_FAMILIES)
                pred = prediction(r, s)
                for kind, fams in (("FN", truth - pred), ("FP", pred - truth)):
                    for fam in fams:
                        key = (kind, fam, classify_error(r, fam, kind, level, s))
                        cats[key] += 1
                        examples.setdefault(key, r["gt"]["id"])
            lines.append(f"\n## Truth \"{level}\", system \"{LABEL[s]}\"\n")
            lines.append("| Type | Family | Cause | Count | Example |\n|---|---|---|---|---|")
            for (kind, fam, why), n in sorted(cats.items(), key=lambda kv: -kv[1]):
                lines.append(f"| {kind} | {fam} | {why} | {n} | `{examples[(kind, fam, why)]}` |")
    with open(os.path.join(out, "errors.md"), "w") as f:
        f.write("\n".join(lines) + "\n")


# ----------------------------------------------------------------------------- figures
def fig_per_family(pf, level, systems, path):
    fams = CRYPTO_FAMILIES
    x = range(len(fams))
    fig, axes = plt.subplots(1, 2, figsize=(12, 4), sharey=True)
    for ax, idx, name in ((axes[0], 0, "Precision"), (axes[1], 1, "Recall")):
        for k, (s, color) in enumerate(zip(systems, ("#3b6ea8", "#6aa84f", "#cc6633"))):
            vals = [pf[f][s][idx] for f in fams]
            ax.bar([i + (k - 1) * 0.27 for i in x], [0 if v != v else v for v in vals], 0.27,
                   label=LABEL[s], color=color)
        ax.set_xticks(list(x)); ax.set_xticklabels(fams, rotation=45, ha="right")
        ax.set_title(f"{name} per family (truth: {level})"); ax.set_ylim(0, 1.05)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=3, fontsize=8, frameon=False)
    fig.text(0.5, 0.11, "Missing bar = undefined (nothing announced, or family absent); "
             "YARA has no rule for RSA (x86-64) nor for any curve.", ha="center", fontsize=7)
    fig.tight_layout(rect=(0, 0.12, 1, 1)); fig.savefig(path, dpi=130); plt.close(fig)


def fig_axis(rows, path):
    """Recall per axis, ONLY on the binaries whose library code follows the axes (own code and
    rebuilt mbedTLS/BearSSL): elsewhere the compiler and optimisation do not touch the constants."""
    sub = [r for r in rows if r["gt"]["library_axes"]]
    fig, axes = plt.subplots(1, 3, figsize=(11, 3.6), sharey=True)
    for ax, axis in zip(axes, ("opt", "compiler", "lib")):
        for k, (s, color) in enumerate((("constants", "#3b6ea8"), ("yara", "#cc6633"))):
            d = by_axis(sub, axis, s, "present")
            keys = list(d)
            ax.bar([i + (k - 0.5) * 0.38 for i in range(len(keys))], [0 if d[q][1] != d[q][1] else d[q][1] for q in keys],
                   0.38, color=color, label=LABEL[s])
            ax.set_xticks(range(len(keys))); ax.set_xticklabels(keys, rotation=30)
        ax.set_title(f"Recall by \"{axis}\""); ax.set_ylim(0, 1.05)
    axes[0].legend(fontsize=8)
    fig.suptitle("Binaries whose crypto code is recompiled for each variant", fontsize=9)
    fig.tight_layout(); fig.savefig(path, dpi=130); plt.close(fig)


def fig_margin(sweep, path):
    fig, ax = plt.subplots(figsize=(7, 4))
    m = [s["margin"] for s in sweep]
    ax.plot(m, [s["used_p"] for s in sweep], "o-", label="precision (truth: usage)")
    ax.plot(m, [s["used_r"] for s in sweep], "s-", label="recall (truth: usage)")
    ax.plot(m, [s["present_r"] for s in sweep], "^--", label="recall (truth: presence)")
    ax.axvline(DEFAULT_MARGIN, color="grey", ls=":", label=f"chosen margin ({DEFAULT_MARGIN} B)")
    ax.set_xscale("symlog", linthresh=16); ax.set_xlim(0, 1100)
    ax.set_xlabel("margin of the reference filter (bytes, linear up to 16 then log)")
    ax.set_ylim(0, 1.05); ax.legend(fontsize=8); ax.set_title("Sensitivity of the filter \"a table is not a call\"")
    fig.tight_layout(); fig.savefig(path, dpi=130); plt.close(fig)


# ----------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="build/corpus")
    ap.add_argument("--detections", default="build/detections")
    ap.add_argument("--yara", default="build/yara")
    ap.add_argument("--out", default="results")
    a = ap.parse_args()
    os.makedirs(os.path.join(a.out, "figures"), exist_ok=True)
    rows = load(a.corpus, a.detections, a.yara)
    print(f"{len(rows)} binaries evaluated")

    main_table, _ = table_main(rows, a.out)
    pf_present, pf_used = per_family(rows, "present"), per_family(rows, "used")
    fig_per_family(pf_present, "presence", ("constants", "constants+hw", "yara"),
                   os.path.join(a.out, "figures", "per_family_present.png"))
    fig_per_family(pf_used, "usage", ("constants", "full", "yara"), os.path.join(a.out, "figures", "per_family_used.png"))
    fig_axis(rows, os.path.join(a.out, "figures", "recall_by_axis.png"))
    sweep = margin_sweep(rows)
    fig_margin(sweep, os.path.join(a.out, "figures", "xref_margin.png"))
    errors(rows, a.out)

    with open(os.path.join(a.out, "per_binary.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "program", "lib", "compiler", "opt", "link", "library_axes", "present", "used",
                    "pred_constants", "pred_constants_hw", "pred_full", "pred_yara", "yara_unmapped_rules"])
        for r in rows:
            g = r["gt"]
            w.writerow([g["id"], g["program"], g["lib"], g["compiler"], g["opt"], g["link"], g["library_axes"],
                        " ".join(g["present"]), " ".join(g["used"]),
                        " ".join(sorted(prediction(r, "constants"))), " ".join(sorted(prediction(r, "constants+hw"))),
                        " ".join(sorted(prediction(r, "full"))), " ".join(sorted(prediction(r, "yara"))),
                        " ".join(r["yara"]["unmapped"])])

    unm = Counter(x for r in rows for x in r["yara"]["unmapped"])
    crc_rows = [r for r in rows if "CRC32" in r["gt"]["present"]]
    crc_ours = sum(1 for r in crc_rows if "CRC32" in predict(r["det"], "constants"))
    crc_yara = sum(1 for r in crc_rows if "CRC32" in r["yara"]["families"])
    neg_rows = [r for r in rows if r["gt"]["role"] == "negative"]
    origin = tp_origin(rows)
    with open(os.path.join(a.out, "summary.md"), "w") as f:
        f.write("# Results (file generated by `make eval`, do not edit)\n\n")
        f.write(f"{len(rows)} binaries, {len(CRYPTO_FAMILIES)} cryptographic families evaluated (CRC left out "
                f"of the metrics), cluster bootstrap over programs B={B}, seed {SEED}.\n"
                "Micro = over every (binary, family) pair; macro = per program, then averaged over programs.\n\n")
        f.write("## Main table\n\n" + main_table + "\n\n")
        for lvl, pf, mid in (("presence", pf_present, "constants+hw"), ("usage", pf_used, "full")):
            f.write(f"## Per family (truth: {lvl})\n\n| Family | constants P / R | {LABEL[mid]} P / R | YARA P / R |\n"
                    "|---|---|---|---|\n")
            for fam in CRYPTO_FAMILIES:
                cells = [f"{fmt(pf[fam][s][0])} / {fmt(pf[fam][s][1])}" for s in ("constants", mid, "yara")]
                f.write(f"| {fam} | " + " | ".join(cells) + " |\n")
            f.write("\n")
        f.write("## Where do the detections come from?\n\n"
                "True positives (truth: presence, system: constants), by origin of the library code:\n\n")
        f.write(f"- code recompiled for each variant (own code, static mbedTLS/BearSSL): **{origin['rebuilt']}**\n"
                f"- precompiled library (Ubuntu's OpenSSL, libsodium...: identical bytes in every variant): "
                f"**{origin['precompiled']}**\n")
        f.write("- detail: " + ", ".join(f"{k}: {v}" for k, v in sorted(origin.items()) if k.startswith("lib=") and v) + "\n\n")
        f.write("## Recall by axis (constants, truth: presence)\n\n"
                "Only the binaries whose crypto code is recompiled for each variant "
                "(`library_axes` = true); for the others the axes do not change the constants.\n\n")
        sub = [r for r in rows if r["gt"]["library_axes"]]
        for axis in ("opt", "compiler", "lib"):
            d = by_axis(sub, axis, "constants", "present")
            f.write(f"- **{axis}**: " + ", ".join(f"{k} P={fmt(v[0])} R={fmt(v[1])}" for k, v in d.items()) + "\n")
        f.write("\n## Reference filter: choice of the margin and held-out check\n\n"
                f"The margin is CHOSEN on `{TUNING_TRAP}` only; `{HELDOUT_TRAP}` was never used to choose it.\n\n"
                f"| margin (B) | P usage | R usage | R presence | FP on {TUNING_TRAP} (tuning) | FP on {HELDOUT_TRAP} (held out) |\n"
                "|---|---|---|---|---|---|\n")
        for s in sweep:
            f.write(f"| {s['margin']} | {fmt(s['used_p'])} | {fmt(s['used_r'])} | {fmt(s['present_r'])} | "
                    f"{s['tuning_fp']} | {s['heldout_fp']} |\n")
        f.write("\n## Negative programs (no cryptography used)\n\n| Program | binaries | binaries where a crypto "
                "family is announced (constants) | (constants + references) | (YARA) |\n|---|---|---|---|---|\n")
        for prog in sorted({r["gt"]["program"] for r in neg_rows}):
            pr = [r for r in neg_rows if r["gt"]["program"] == prog]
            cnt = [sum(1 for r in pr if prediction(r, s)) for s in ("constants", "constants+xref", "yara")]
            f.write(f"| `{prog}` | {len(pr)} | {cnt[0]} | {cnt[1]} | {cnt[2]} |\n")
        f.write(f"\n## CRC: recognised, and never announced as cryptography\n\n"
                f"- binaries containing a CRC-32: {len(crc_rows)}; recognised (family CRC32, not crypto): "
                f"us {crc_ours}/{len(crc_rows)}, YARA {crc_yara}/{len(crc_rows)}\n")
        f.write("\n## YARA rules fired outside our families (noise to sort by hand)\n\n")
        for rule, n in unm.most_common():
            f.write(f"- `{rule}`: {n} binaries\n")
        f.write("\nFigures: `results/figures/`. Detailed errors: `results/errors.md`.\n")
    with open(os.path.join(a.out, "summary.md")) as f:
        print(f.read()[:3000])


if __name__ == "__main__":
    main()
