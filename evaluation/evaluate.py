#!/usr/bin/env python3
"""Banc d'évaluation : confronte les détections à la vérité terrain et produit results/.

Unité d'évaluation : le couple (binaire, famille). Pour chaque binaire et chaque famille de
CRYPTO_FAMILIES (le CRC est exclu des métriques : c'est justement ce qu'on ne veut pas
annoncer comme de la crypto), on a une vérité (oui/non) et une prédiction (oui/non) :
    TP = annoncée et vraie, FP = annoncée à tort, FN = ratée, TN = correctement absente.
    précision = TP / (TP + FP)       rappel = TP / (TP + FN)       F1 = moyenne harmonique

Deux vérités terrain, deux questions :
    présence (present) : « les octets de la primitive sont-ils dans le fichier ? »
    usage    (used)    : « le programme se sert-il de la primitive ? »

Répétitions : la détection est déterministe ; la variabilité qui compte est celle du corpus.
On la mesure par bootstrap PAR GRAPPES : on tire des PROGRAMMES avec remise (chacun apporte ses
12 variantes, qui ne sont pas indépendantes entre elles), B = 1000 tirages, graine fixée, et on
donne des intervalles à 95 % (percentiles 2,5 et 97,5). Les temps sont mesurés à part
(evaluation/timing.py) avec plusieurs répétitions.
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
from cryptodetect.families import CRYPTO_FAMILIES, FAMILIES  # noqa: E402

import matplotlib  # noqa: E402
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

SYSTEMS = ["constants", "constants+xref", "constants+hw", "full", "yara"]
LABEL = {"constants": "constantes", "constants+xref": "constantes + références",
         "constants+hw": "constantes + opcodes", "full": "complet (+réf. +opcodes +imports)",
         "yara": "YARA findcrypt3"}
YARA_FAMILIES = {"AES", "SHA1", "SHA256", "SHA512", "MD5", "CHACHA20", "RSA"}   # couvertes par findcrypt
B, SEED = 1000, 42


# ----------------------------------------------------------------------------- chargement
def load(corpus, detections, yaradir):
    rows = []
    for e in json.load(open(os.path.join(corpus, "index.json"))):
        if e["status"] != "ok":
            continue
        det = json.load(open(os.path.join(detections, e["id"] + ".json")))
        yr = json.load(open(os.path.join(yaradir, e["id"] + ".json")))
        rows.append(dict(gt=e, det=det, yara=yr))
    return rows


def prediction(row, system, margin=None):
    if system == "yara":
        return set(row["yara"]["families"]) & set(CRYPTO_FAMILIES)
    return predict(row["det"], system, crypto_only=True, margin=margin)


# ----------------------------------------------------------------------------- métriques
def confusion(rows, system, level, families=CRYPTO_FAMILIES, margin=None):
    c = Counter()
    for r in rows:
        truth = set(r["gt"][level]) & set(families)
        pred = prediction(r, system, margin) & set(families)
        c["TP"] += len(truth & pred)
        c["FP"] += len(pred - truth)
        c["FN"] += len(truth - pred)
        c["TN"] += len(set(families) - truth - pred)
    return c


def prf(c):
    p = c["TP"] / (c["TP"] + c["FP"]) if c["TP"] + c["FP"] else float("nan")
    r = c["TP"] / (c["TP"] + c["FN"]) if c["TP"] + c["FN"] else float("nan")
    f = 2 * p * r / (p + r) if p == p and r == r and p + r else float("nan")
    return p, r, f


def bootstrap(rows, system, level, families=CRYPTO_FAMILIES):
    rng = random.Random(SEED)
    clusters = defaultdict(list)
    for r in rows:
        clusters[r["gt"]["program"]].append(r)
    progs = sorted(clusters)
    ps, rs = [], []
    for _ in range(B):
        sample = [r for _ in progs for r in clusters[progs[rng.randrange(len(progs))]]]
        p, r, _ = prf(confusion(sample, system, level, families))
        ps.append(p); rs.append(r)

    def ci(v):
        v = sorted(x for x in v if x == x)
        return (v[int(0.025 * len(v))], v[int(0.975 * len(v)) - 1]) if v else (float("nan"),) * 2
    return ci(ps), ci(rs)


def fmt(x):
    return "n/d" if x != x else f"{x:.3f}"


# ----------------------------------------------------------------------------- analyses
def table_main(rows, out):
    lines = ["| Système | Vérité | Familles | TP | FP | FN | Précision [IC 95 %] | Rappel [IC 95 %] | F1 |",
             "|---|---|---|---|---|---|---|---|---|"]
    metrics = {}
    for level in ("present", "used"):
        for fams_name, fams in (("toutes", CRYPTO_FAMILIES), ("couvertes par YARA", sorted(YARA_FAMILIES))):
            for s in SYSTEMS:
                c = confusion(rows, s, level, fams)
                p, r, f = prf(c)
                (pl, ph), (rl, rh) = bootstrap(rows, s, level, fams)
                metrics[f"{level}|{fams_name}|{s}"] = dict(c, precision=p, recall=r, f1=f,
                                                           precision_ci=[pl, ph], recall_ci=[rl, rh])
                lines.append(f"| {LABEL[s]} | {level} | {fams_name} | {c['TP']} | {c['FP']} | {c['FN']} | "
                             f"{fmt(p)} [{fmt(pl)} ; {fmt(ph)}] | {fmt(r)} [{fmt(rl)} ; {fmt(rh)}] | {fmt(f)} |")
    with open(os.path.join(out, "metrics.json"), "w") as f:
        json.dump(metrics, f, indent=1)
    return "\n".join(lines), metrics


def per_family(rows, level):
    out = {}
    for fam in CRYPTO_FAMILIES:
        out[fam] = {s: prf(confusion(rows, s, level, [fam])) + (confusion(rows, s, level, [fam]),)
                    for s in ("constants", "full", "yara")}
    return out


def by_axis(rows, axis, system, level):
    groups = defaultdict(list)
    for r in rows:
        groups[r["gt"][axis]].append(r)
    return {k: prf(confusion(v, system, level)) for k, v in sorted(groups.items())}


def margin_sweep(rows):
    margins = [0, 8, 16, 24, 32, 40, 48, 56, 64, 96, 128, 256, 512, 1024]
    res = []
    for m in margins:
        pu, ru, _ = prf(confusion(rows, "constants+xref", "used", margin=m))
        pp, rp, _ = prf(confusion(rows, "constants+xref", "present", margin=m))
        dead = [r for r in rows if r["gt"]["program"] == "trap_dead_table"]
        dead_fp = sum(1 for r in dead if "AES" in prediction(r, "constants+xref", m))
        res.append(dict(margin=m, used_p=pu, used_r=ru, present_p=pp, present_r=rp,
                        dead_table_fp=f"{dead_fp}/{len(dead)}"))
    return res


FN_REASON = {
    "trap_runtime_sbox": "S-box calculée à l'exécution",
    "trap_xor_sbox": "S-box masquée (XOR)",
    "trap_aesni": "AES-NI : S-box dans le processeur",
    "sodium_aes256gcm": "libsodium AES-GCM : AES-NI uniquement",
    "bear_aes_ct_cbc": "AES bitslicé (BearSSL aes_ct)",
}


def classify_error(r, fam, kind, level, system):
    """Attribue une cause à chaque erreur. Les causes viennent de l'analyse manuelle des cas
    (leçons 2 à 8) ; « autre » signale un cas qu'il reste à expliquer."""
    g = r["gt"]
    if kind == "FN":
        if system == "yara" and fam in {"P256", "P384", "SECP256K1", "CURVE25519"}:
            return "findcrypt n'a aucune règle de courbe"
        if system == "yara" and fam == "RSA":
            return "règles RSA de findcrypt = motifs de code 32 bits d'autres bibliothèques"
        if system == "yara" and fam == "CHACHA20":
            return "règle salsa20 = chaîne ASCII seulement, pas les immédiats"
        if g["program"] in FN_REASON and fam == "AES":
            return FN_REASON[g["program"]]
        if g["lib"] == "mbedtls" and fam == "AES":
            return "mbedTLS : tables AES générées à l'exécution (.bss)"
        if g["program"] == "trap_dead_table":
            return "filtre de références : table jamais adressée (voulu)"
        if level == "used" and fam not in g["present"]:
            return "primitive dans une bibliothèque partagée (.so), pas dans le binaire"
        if "xref" in system or system == "full":
            return "filtre de références : constante non adressée directement"
        return "autre (à analyser)"
    if level == "used" and fam in g["present"]:
        return "code lié statiquement mais non appelé"
    if level == "present" and system == "full" and fam in r["det"].get("imports", {}):
        return "indice d'import (usage) compté contre la vérité « présence »"
    if level == "present" and system == "full" and fam in (r["det"].get("hardware") or {}):
        return "opcodes matériels d'une primitive dont le code logiciel n'est pas étiqueté"
    if fam == "SHA512" and g["lib"] == "sodium":
        return "IV de BLAKE2b = IV de SHA-512"
    if system == "yara" and fam == "SHA256":
        return "règle SHA256_Constants : IV SHA-256 = moitiés hautes de l'IV SHA-512/BLAKE2b"
    return "autre (à analyser)"


def errors(rows, out):
    lines = ["# Analyse des erreurs (générée)\n"]
    for level in ("present", "used"):
        for s in ("constants", "full", "yara"):
            cats = Counter()
            examples = {}
            for r in rows:
                truth = set(r["gt"][level]) & set(CRYPTO_FAMILIES)
                pred = prediction(r, s)
                for kind, fams in (("FN", truth - pred), ("FP", pred - truth)):
                    for fam in fams:
                        key = (kind, fam, classify_error(r, fam, kind, level, s))
                        cats[key] += 1
                        examples.setdefault(key, r["gt"]["id"])
            lines.append(f"\n## Vérité « {level} », système « {LABEL[s]} »\n")
            lines.append("| Type | Famille | Cause | Nombre | Exemple |\n|---|---|---|---|---|")
            for (kind, fam, why), n in sorted(cats.items(), key=lambda kv: -kv[1]):
                lines.append(f"| {kind} | {fam} | {why} | {n} | `{examples[(kind, fam, why)]}` |")
    with open(os.path.join(out, "errors.md"), "w") as f:
        f.write("\n".join(lines) + "\n")


# ----------------------------------------------------------------------------- figures
def fig_per_family(pf, level, path):
    fams = CRYPTO_FAMILIES
    x = range(len(fams))
    fig, axes = plt.subplots(1, 2, figsize=(12, 4), sharey=True)
    for ax, idx, name in ((axes[0], 0, "Précision"), (axes[1], 1, "Rappel")):
        for k, (s, color) in enumerate((("constants", "#3b6ea8"), ("full", "#6aa84f"), ("yara", "#cc6633"))):
            vals = [pf[f][s][idx] for f in fams]
            ax.bar([i + (k - 1) * 0.27 for i in x], [0 if v != v else v for v in vals], 0.27,
                   label=LABEL[s], color=color)
        ax.set_xticks(list(x)); ax.set_xticklabels(fams, rotation=45, ha="right")
        ax.set_title(f"{name} par famille (vérité : {level})"); ax.set_ylim(0, 1.05)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=3, fontsize=8, frameon=False)
    fig.text(0.5, 0.11, "Barre absente = non défini (aucune annonce, ou famille absente) ; "
             "YARA n'a aucune règle pour RSA (x86-64) ni pour les courbes.", ha="center", fontsize=7)
    fig.tight_layout(rect=(0, 0.12, 1, 1)); fig.savefig(path, dpi=130); plt.close(fig)


def fig_axis(rows, path):
    fig, axes = plt.subplots(1, 4, figsize=(14, 3.6), sharey=True)
    for ax, axis in zip(axes, ("opt", "compiler", "link", "lib")):
        for k, (s, color) in enumerate((("constants", "#3b6ea8"), ("yara", "#cc6633"))):
            d = by_axis(rows, axis, s, "present")
            keys = list(d)
            ax.bar([i + (k - 0.5) * 0.38 for i in range(len(keys))], [0 if d[q][1] != d[q][1] else d[q][1] for q in keys],
                   0.38, color=color, label=LABEL[s])
            ax.set_xticks(range(len(keys))); ax.set_xticklabels(keys, rotation=30)
        ax.set_title(f"Rappel selon « {axis} »"); ax.set_ylim(0, 1.05)
    axes[0].legend(fontsize=8)
    fig.tight_layout(); fig.savefig(path, dpi=130); plt.close(fig)


def fig_margin(sweep, path):
    fig, ax = plt.subplots(figsize=(7, 4))
    m = [s["margin"] for s in sweep]
    ax.plot(m, [s["used_p"] for s in sweep], "o-", label="précision (vérité : usage)")
    ax.plot(m, [s["used_r"] for s in sweep], "s-", label="rappel (vérité : usage)")
    ax.plot(m, [s["present_r"] for s in sweep], "^--", label="rappel (vérité : présence)")
    ax.axvline(DEFAULT_MARGIN, color="grey", ls=":", label=f"marge retenue ({DEFAULT_MARGIN} o)")
    ax.set_xscale("symlog", linthresh=16); ax.set_xlim(0, 1100)
    ax.set_xlabel("marge du filtre de références (octets, échelle linéaire puis log au-delà de 16)")
    ax.set_ylim(0, 1.05); ax.legend(fontsize=8); ax.set_title("Sensibilité du filtre « une table n'est pas un appel »")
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
    print(f"{len(rows)} binaires évalués")

    main_table, metrics = table_main(rows, a.out)
    pf_present, pf_used = per_family(rows, "present"), per_family(rows, "used")
    fig_per_family(pf_present, "présence", os.path.join(a.out, "figures", "per_family_present.png"))
    fig_per_family(pf_used, "usage", os.path.join(a.out, "figures", "per_family_used.png"))
    fig_axis(rows, os.path.join(a.out, "figures", "recall_by_axis.png"))
    sweep = margin_sweep(rows)
    fig_margin(sweep, os.path.join(a.out, "figures", "xref_margin.png"))
    errors(rows, a.out)

    with open(os.path.join(a.out, "per_binary.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "program", "lib", "compiler", "opt", "link", "present", "used",
                    "pred_constants", "pred_full", "pred_yara", "yara_unmapped_rules"])
        for r in rows:
            g = r["gt"]
            w.writerow([g["id"], g["program"], g["lib"], g["compiler"], g["opt"], g["link"],
                        " ".join(g["present"]), " ".join(g["used"]),
                        " ".join(sorted(prediction(r, "constants"))), " ".join(sorted(prediction(r, "full"))),
                        " ".join(sorted(prediction(r, "yara"))), " ".join(r["yara"]["unmapped"])])

    unm = Counter(x for r in rows for x in r["yara"]["unmapped"])
    crc_rows = [r for r in rows if "CRC32" in r["gt"]["present"]]
    crc_ours = sum(1 for r in crc_rows if "CRC32" in predict(r["det"], "constants"))
    crc_yara = sum(1 for r in crc_rows if "CRC32" in r["yara"]["families"])
    crc_as_crypto = sum(1 for r in rows if r["gt"]["program"].startswith("neg_") and prediction(r, "constants"))
    with open(os.path.join(a.out, "summary.md"), "w") as f:
        f.write("# Résultats (fichier généré par `make eval`, ne pas éditer)\n\n")
        f.write(f"{len(rows)} binaires, {len(CRYPTO_FAMILIES)} familles crypto évaluées "
                f"(CRC exclu des métriques), bootstrap par programme (grappes) B={B}, graine {SEED}.\n\n")
        f.write("## Tableau principal\n\n" + main_table + "\n\n")
        for lvl, pf in (("présence", pf_present), ("usage", pf_used)):
            f.write(f"## Par famille (vérité : {lvl})\n\n| Famille | constantes P / R | complet P / R | YARA P / R |\n|---|---|---|---|\n")
            for fam in CRYPTO_FAMILIES:
                cells = [f"{fmt(pf[fam][s][0])} / {fmt(pf[fam][s][1])}" for s in ("constants", "full", "yara")]
                f.write(f"| {fam} | " + " | ".join(cells) + " |\n")
            f.write("\n")
        f.write("## Rappel par axe (constantes, vérité : présence)\n\n")
        for axis in ("opt", "compiler", "link", "lib"):
            d = by_axis(rows, axis, "constants", "present")
            f.write(f"- **{axis}** : " + ", ".join(f"{k} P={fmt(v[0])} R={fmt(v[1])}" for k, v in d.items()) + "\n")
        f.write("\n## Sensibilité à la marge du filtre de références\n\n| marge (o) | P usage | R usage | R présence | FP table morte |\n|---|---|---|---|---|\n")
        for s in sweep:
            f.write(f"| {s['margin']} | {fmt(s['used_p'])} | {fmt(s['used_r'])} | {fmt(s['present_r'])} | {s['dead_table_fp']} |\n")
        f.write(f"\n## CRC : reconnu, et jamais annoncé comme de la crypto\n\n"
                f"- binaires contenant un CRC-32 : {len(crc_rows)} ; reconnu (famille CRC32, non crypto) : "
                f"nous {crc_ours}/{len(crc_rows)}, YARA {crc_yara}/{len(crc_rows)}\n"
                f"- témoins négatifs (`neg_*`) où une famille CRYPTO est annoncée à tort : {crc_as_crypto}\n")
        f.write("\n## Règles YARA déclenchées hors de nos familles (bruit à trier)\n\n")
        for rule, n in unm.most_common():
            f.write(f"- `{rule}` : {n} binaires\n")
        f.write("\nFigures : `results/figures/`. Erreurs détaillées : `results/errors.md`.\n")
    print(open(os.path.join(a.out, "summary.md")).read()[:3000])


if __name__ == "__main__":
    main()
