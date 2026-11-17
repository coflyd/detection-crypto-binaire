#!/usr/bin/env python3
"""Statistiques du jeu de données (livrable n°3 de l'énoncé) : volume, distribution, ce que
le corpus contient et ce qu'il ne contient pas. Écrit results/dataset_stats.md."""
import json
import os
import statistics
import sys
from collections import Counter

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cryptodetect.families import ALL_FAMILIES  # noqa: E402

NOT_COVERED = [
    "Architectures autres que x86-64 (ARM, RISC-V...) et formats autres qu'ELF (PE, Mach-O).",
    "Binaires packés, chiffrés ou obfusqués par un outil (UPX, O-LLVM, Tigress, VMProtect).",
    "Implémentations en boîte blanche (white-box AES).",
    "Primitives absentes de nos familles : DES/3DES, Blowfish, Camellia, ARIA (présente dans mbedTLS !), "
    "SM4, Poly1305 et GHASH (non étiquetés), BLAKE2, SHA-3/Keccak, post-quantique (ML-KEM, ML-DSA).",
    "Autres versions de bibliothèques que celles figées (OpenSSL 3.0.13, libsodium 1.0.18, mbedTLS 3.6.8, BearSSL 0.6).",
    "Binaires réels (malwares, micrologiciels) : la vérité terrain n'y est pas connue.",
    "Programmes C++ / Rust / Go (autres conventions de liaison et de nommage).",
]


def main(corpus="build/corpus", out="results"):
    idx = json.load(open(os.path.join(corpus, "index.json")))
    ok = [e for e in idx if e["status"] == "ok"]
    os.makedirs(out, exist_ok=True)
    L = ["# Statistiques du jeu de données (généré par `make eval`)\n"]
    L.append(f"- Programmes sources : **{len({e['program'] for e in idx})}**")
    L.append(f"- Variantes construites : **{len(idx)}** ; compilées et exécutées avec succès : **{len(ok)}**")
    L.append(f"- Vecteurs de test sautés faute d'AES-NI sur la machine : {sum(e.get('kat_skipped', False) for e in ok)}")
    sizes = [e["size"] for e in ok]
    L.append(f"- Taille des binaires strippés : min {min(sizes)/1024:.0f} Kio, médiane "
             f"{statistics.median(sizes)/1024:.0f} Kio, max {max(sizes)/1024:.0f} Kio, total {sum(sizes)/2**20:.1f} Mio\n")
    for axis in ("lib", "role", "compiler", "opt", "link"):
        c = Counter(e[axis] for e in ok)
        L.append(f"**Répartition par {axis}** : " + ", ".join(f"{k} = {v}" for k, v in sorted(c.items())) + "\n")
    L.append("## Familles par binaire\n\n| Famille | binaires où elle est PRÉSENTE | où elle est UTILISÉE |\n|---|---|---|")
    for fam in ALL_FAMILIES:
        L.append(f"| {fam} | {sum(fam in e['present'] for e in ok)} | {sum(fam in e['used'] for e in ok)} |")
    L.append("\n## Programmes\n\n| Programme | Bibliothèque | Rôle | Utilise | Détail |\n|---|---|---|---|---|")
    for p in sorted({e["program"] for e in ok}):
        e = next(x for x in ok if x["program"] == p)
        L.append(f"| `{p}` | {e['lib']} | {e['role']} | {', '.join(e['used']) or '—'} | {e['detail']} |")
    L.append("\n## Ce que le corpus NE contient PAS\n")
    L += [f"- {x}" for x in NOT_COVERED]
    L.append("\n## Reconstruction\n\nLe corpus n'est pas versionné (binaires). `make corpus` le reconstruit à "
             "l'identique dans l'image Docker figée ; `build/corpus/index.json` contient la commande de "
             "compilation et l'empreinte SHA-256 de chaque binaire.")
    with open(os.path.join(out, "dataset_stats.md"), "w") as f:
        f.write("\n".join(L) + "\n")
    print("\n".join(L[:12]))


if __name__ == "__main__":
    main(*sys.argv[1:])
