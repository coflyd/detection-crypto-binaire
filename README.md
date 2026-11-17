# Détection de primitives cryptographiques dans du binaire

Projet n°9 de l'atelier de cryptographie appliquée (ESIEA, 2026). On compile nous-mêmes un corpus
de binaires dont la cryptographie est **connue par construction**, on écrit un détecteur qui
repère les primitives par leurs **invariants** (S-box AES, constantes SHA-2, `"expand 32-byte k"`,
paramètres de courbes…), et on mesure **précision et rappel** face à cette vérité terrain et face
à un outil existant (règles YARA findcrypt).

> **Tu découvres le projet ?** Commence par [`docs/00-COMMENCER-ICI.md`](docs/00-COMMENCER-ICI.md),
> puis [`docs/ROADMAP.md`](docs/ROADMAP.md).

## Périmètre

| | |
|---|---|
| **Format / architecture** | ELF x86-64, liaison statique et dynamique. Pas d'ARM, pas de PE. |
| **Compilateurs** | gcc 13.3, clang 17.0.6 ; `-O0`, `-O2`, `-Os` |
| **Bibliothèques** | OpenSSL 3.0.13, libsodium 1.0.18, mbedTLS 3.6.8, BearSSL 0.6, zlib 1.3 |
| **Familles détectées** | AES, SHA-1, SHA-256/224, SHA-512/384, MD5, ChaCha20/Salsa20, RSA, P-256, P-384, secp256k1, Curve25519/Ed25519 ; CRC-32 reconnu comme **non** cryptographique |
| **Outil de comparaison** | YARA 4.5.0 + `findcrypt3.rules` (commit `044644b`) |

## Démarrage sur une machine vierge

Seul prérequis : **Docker** (Docker Desktop sur macOS/Windows). Tout le reste est dans l'image.

```bash
git clone <url-du-depot> && cd detection-crypto-binaire
make image     # construit l'environnement figé (~10 min la première fois)
make corpus    # 27 programmes x 12 variantes = 324 binaires + vérité terrain (~2 min)
make detect    # notre détecteur + YARA sur tout le corpus (~20 min sur Mac ARM, émulation x86)
make eval      # métriques, figures, statistiques -> results/
make test      # tests unitaires
```
ou `make all`. Sur un Mac Apple Silicon, l'image x86-64 est émulée : c'est plus lent, mais les
binaires et les résultats sont identiques (versions et empreintes figées dans `docker/Dockerfile`).

Analyser un binaire quelconque :
```bash
make shell
python3 -m cryptodetect scan /chemin/vers/binaire           # verdict lisible
python3 -m cryptodetect scan --json /chemin/vers/binaire    # détail machine
python3 -m cryptodetect signatures                          # chaque signature et sa source
```

## Arborescence et emplacement des résultats

```
docker/Dockerfile            environnement figé (versions + empreintes SHA-256 des sources)
Makefile                     point d'entrée : image, corpus, detect, eval, timing, test
corpus/
  src/*.c                    27 programmes (référence, bibliothèques, pièges, témoins négatifs)
  manifest.json              vérité terrain « usage » par construction
  build.py, groundtruth.py   compilation x12 variantes, vérité « présence » par les symboles
cryptodetect/                le détecteur
  signatures/                une famille par fichier ; chaque constante est RECALCULÉE et sourcée
  detector.py                moteur : constantes -> références -> opcodes -> imports
evaluation/                  YARA, métriques, bootstrap, figures, temps, statistiques du jeu
tests/                       21 tests : constantes vs normes, moteur sur données synthétiques
results/                     <- TOUS LES CHIFFRES DU RAPPORT (générés, versionnés)
  summary.md                 tableau principal, par famille, par axe, sensibilité
  errors.md                  chaque faux positif / négatif classé par cause
  dataset_stats.md           statistiques du jeu de données (livrable n°3)
  per_binary.csv             vérité et prédictions pour chaque binaire
  figures/*.png              courbes
  environment.txt            versions exactes, CPU
docs/                        cours pas à pas, feuille de route, fiches de signatures
report/                      rapport LaTeX, bibliographie, audit, brouillons
build/                       (ignoré par git) binaires et sorties brutes, reconstruits par make
```

Les binaires ne sont **pas** versionnés (énoncé §1.2) : `make corpus` les reconstruit à
l'identique ; `build/corpus/index.json` donne la commande de compilation et le SHA-256 de chacun.

## Résultats principaux

Voir [`results/summary.md`](results/summary.md) (généré par `make eval`).

324 binaires, 11 familles crypto ; intervalles à 95 % par bootstrap sur les 27 programmes.

| Question | Nos constantes | + opcodes AES-NI/SHA-NI | YARA findcrypt3 |
|---|---|---|---|
| **Présence** : précision | 1,000 | 1,000 | 0,958 [0,898 ; 1,000] |
| **Présence** : rappel | 0,930 [0,846 ; 0,982] | 0,961 [0,900 ; 1,000] | 0,539 [0,491 ; 0,584] (0,784 sur les familles qu'il couvre) |

Ce qu'il faut en retenir :
* **Constantes = très précis** contre un code non hostile ; l'optimisation (`-O0/-O2/-Os`) et le
  compilateur n'ont **aucun** effet mesurable sur le rappel.
* **Faux négatifs = AES sans table** : AES-NI, AES bitslicé (BearSSL), S-box calculée ou masquée,
  et **mbedTLS 3.6 qui génère ses tables à l'exécution** par défaut. Les opcodes en rattrapent une partie.
* **Présence ≠ usage** : liaison statique d'OpenSSL = 11 familles présentes pour un seul SHA-256
  appelé ; en vérité « usage », la précision tombe entre 0,28 et 0,44 selon l'outil.
* **findcrypt** : pas de règle de courbe ni de RSA x86-64 ; `SHA256_Constants` se déclenche sur
  l'IV de SHA-512/BLAKE2b (18 FP) ; `CRC32_table` écrite en big-endian ne se déclenche jamais.
* **Coût** : YARA est ~2× plus rapide que nos constantes (OpenSSL statique de 5 Mio : 2,36 ± 0,02 s
  contre 4,68 ± 0,03 s ; 7,56 s avec le désassemblage ; R = 5, Mac ARM émulant x86-64). Voir `results/timing.md`.
* Le CRC-32 est reconnu dans 18/18 binaires et n'est **jamais** annoncé comme de la crypto.

Détails : [`results/summary.md`](results/summary.md), [`results/errors.md`](results/errors.md),
[`results/dataset_stats.md`](results/dataset_stats.md), figures dans [`results/figures/`](results/figures/).

## Usage d'assistants de génération de code

Déclaré dans [`AI_USAGE.md`](AI_USAGE.md) (énoncé §1.6) ; audit ligne à ligne dans
[`report/AUDIT.md`](report/AUDIT.md).

## Rendu

Le dépôt de rendu officiel est le **GitLab de l'école** ; ce dépôt GitHub sert au travail.
Échéance : lundi 7 décembre 2026, 8h00 (dernier commit sur la branche par défaut).
