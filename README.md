# Détection de primitives cryptographiques dans du binaire

Projet n°9 de l'atelier de cryptographie appliquée (ESIEA, 2026). Nous compilons nous-mêmes un
corpus de binaires dont la cryptographie est **connue par construction**, nous écrivons un
détecteur qui repère les primitives par leurs **invariants** (S-box AES, constantes SHA-2,
`"expand 32-byte k"`, paramètres de courbes…), et nous mesurons **précision et rappel** face à
cette vérité terrain et face à un outil existant (règles YARA findcrypt).

**Rapport : [`report/rapport.pdf`](report/rapport.pdf).**

## Pour le correcteur : où trouver chaque exigence de l'énoncé

| Exigence | Où |
|---|---|
| §1.2 Rapport PDF | [`report/rapport.pdf`](report/rapport.pdf) (source `report/rapport.tex`) |
| §1.2 Code + documentation pour relancer sur une machine vierge | ce README, section « Démarrage » ; `Makefile` ; `docker/Dockerfile` |
| §1.2 Statistiques du jeu de données (volume, distribution, ce qu'il ne contient pas) | [`results/dataset_stats.md`](results/dataset_stats.md) |
| §1.2 Pas de binaires dans le dépôt | `build/` est ignoré ; `make corpus` reconstruit les 360 binaires |
| §1.3 Problématique et périmètre | rapport, section 1 |
| §1.3 Méthode : matériel, versions, scripts | rapport, section 3 ; [`results/environment.txt`](results/environment.txt) |
| §1.3 Résultats avec répétitions et interprétation | rapport, section 4 ; [`results/summary.md`](results/summary.md) (intervalles bootstrap) ; [`results/timing.md`](results/timing.md) (R = 5) |
| §1.3 Rigueur cryptographique (algorithme, clé, mode, KAT) | rapport, section 6 ; chaque programme de `corpus/src/` vérifie son vecteur de test à la construction |
| §1.4 Modèle d'attaquant explicite | rapport, sections 1 et 5 (A0 non hostile, A1 évasion active) |
| §1.5 Résultat négatif quantifié | rapport, section 5 (AES sans table : 54/54 manqués par les constantes) |
| §1.6 Déclaration de l'usage d'IA + audit ligne à ligne | [`AI_USAGE.md`](AI_USAGE.md), [`report/AUDIT.md`](report/AUDIT.md), rapport section 7 |
| §9.1 Corpus à vérité terrain | `corpus/` (`manifest.json` = usage, `groundtruth.py` = présence) |
| §9.2 Détecteur + origine de chaque constante | `cryptodetect/` ; [`docs/fiches-signatures.md`](docs/fiches-signatures.md) |
| §9.3 Précision, rappel, comparaison YARA, faux positifs | [`results/summary.md`](results/summary.md), [`results/errors.md`](results/errors.md) |
| §9.4 Limites + approche alternative [23] | rapport, section 5 |

## Périmètre

| | |
|---|---|
| **Format / architecture** | ELF x86-64, liaison statique et dynamique. Pas d'ARM, pas de PE. |
| **Compilateurs** | gcc 13.3, clang 17.0.6 ; `-O0`, `-O2`, `-Os` |
| **Bibliothèques** | OpenSSL 3.0.13, libsodium 1.0.18, mbedTLS 3.6.8, BearSSL 0.6, zlib 1.3 ; SQLite 3.45 et libpng 1.6 (témoins non cryptographiques) |
| **Familles détectées** | AES, SHA-1, SHA-256/224, SHA-512/384, MD5, ChaCha20/Salsa20, RSA, P-256, P-384, secp256k1, Curve25519/Ed25519 ; CRC-32 reconnu comme **non** cryptographique |
| **Outil de comparaison** | YARA 4.5.0 + `findcrypt3.rules` (commit `044644b`) |

## Démarrage sur une machine vierge

Seul prérequis : **Docker** (Docker Desktop sur macOS/Windows). Tout le reste est dans l'image.

```bash
git clone <url-du-depot> && cd detection-crypto-binaire
make image     # construit l'environnement figé (~15 min la première fois)
make corpus    # 30 programmes x 12 variantes = 360 binaires + vérité terrain
make detect    # notre détecteur + YARA sur tout le corpus
make eval      # métriques, figures, statistiques -> results/
make test      # 27 tests unitaires
make timing    # mesures de temps répétées (long : ~30 min)
make report    # compile report/rapport.pdf (nécessite latexmk sur la machine)
```
ou `make all` (image, corpus, detect, eval, test). Sur un Mac Apple Silicon, l'image x86-64 est
émulée : c'est plus lent, les binaires et les métriques sont identiques, seuls les temps changent.

Analyser un binaire quelconque :
```bash
make shell
python3 -m cryptodetect scan /chemin/vers/binaire           # verdict lisible
python3 -m cryptodetect scan --json /chemin/vers/binaire    # détail machine
python3 -m cryptodetect signatures                          # chaque signature et sa source
```

### Reproductibilité

L'image de base est désignée par son empreinte et **chaque paquet Ubuntu est installé à une
version exacte** (voir `docker/Dockerfile`). Si Ubuntu retire un jour une de ces versions de ses
miroirs, la construction échoue avec un message explicite : il suffit alors de la reprendre sur
[snapshot.ubuntu.com](https://snapshot.ubuntu.com) à la date de `results/environment.txt`.
Les sources de mbedTLS, BearSSL et des règles YARA sont vérifiées par SHA-256.

## Arborescence

```
docker/Dockerfile            environnement figé (versions exactes + empreintes SHA-256)
Makefile                     point d'entrée : image, corpus, detect, eval, timing, test, report
corpus/
  src/*.c                    30 programmes (référence, bibliothèques, pièges, témoins négatifs)
  manifest.json              vérité terrain « usage » par construction
  build.py, groundtruth.py   compilation x12 variantes, vérité « présence » par les symboles
cryptodetect/                le détecteur
  signatures/                une famille par fichier ; chaque constante est RECALCULÉE et sourcée
  detector.py                moteur : constantes -> références -> opcodes -> imports
evaluation/                  YARA, métriques (micro + macro), bootstrap, figures, temps, statistiques
tests/                       27 tests : constantes vs normes, moteur sur données synthétiques
results/                     <- TOUS LES CHIFFRES DU RAPPORT (générés, versionnés)
  summary.md                 tableau principal, par famille, par axe, filtre de références
  errors.md                  chaque faux positif / négatif classé par cause
  dataset_stats.md           statistiques du jeu de données (livrable n°3)
  per_binary.csv             vérité et prédictions pour chaque binaire
  figures/*.png              courbes
  environment.txt            versions exactes, CPU
docs/                        cours pas à pas, feuille de route, fiches de signatures
report/                      rapport LaTeX + PDF, bibliographie, audit
build/                       (ignoré par git) binaires et sorties brutes, reconstruits par make
```

## Résultats principaux

Voir [`results/summary.md`](results/summary.md). 360 binaires, 11 familles cryptographiques ;
intervalles à 95 % par bootstrap sur les 30 programmes.

| Question | Constantes | + opcodes AES-NI/SHA-NI | YARA findcrypt3 |
|---|---|---|---|
| **Présence** : précision | 1,000 | 1,000 | 0,958 [0,899 ; 1,000] |
| **Présence** : rappel micro | 0,931 [0,844 ; 0,980] | 0,962 [0,896 ; 1,000] | 0,523 [0,468 ; 0,570] |
| **Présence** : rappel macro (par programme) | 0,795 [0,640 ; 0,931] | 0,885 [0,760 ; 1,000] | 0,511 [0,384 ; 0,633] |
| **Usage** : précision (meilleur mode) | 0,441 [0,353 ; 0,562] avec références + opcodes + imports | | 0,361 [0,260 ; 0,484] |

Ce qu'il faut en retenir :
* **Constantes = très précis** contre un code non hostile (0 faux positif, y compris sur SQLite et libpng).
* **Le compilateur et l'optimisation n'ont aucun effet mesurable**, vérifié sur du code de
  bibliothèque **recompilé** à chaque variante (mbedTLS, BearSSL) : rappel 0,810 en `-O0`,
  `-O2` et `-Os`, avec gcc comme avec clang.
* **Faux négatifs = AES sans table** : AES-NI, AES bitslicé (BearSSL), S-box calculée ou masquée,
  et mbedTLS 3.6 qui génère ses tables à l'exécution. Les opcodes en rattrapent 24 sur 54.
* **Une constante identifie une table, pas un algorithme** : dans mbedTLS, la S-box « AES »
  trouvée est celle d'ARIA, qui est la même (RFC 5794).
* **Présence ≠ usage** : la liaison statique d'OpenSSL donne 11 familles présentes pour un seul
  SHA-256 appelé ; en vérité « usage », la précision tombe entre 0,27 et 0,44.
* **findcrypt** : aucune règle de courbe ni de RSA x86-64 ; `SHA256_Constants` se déclenche sur
  l'IV de SHA-512/BLAKE2b (18 FP) ; la règle salsa20 ne voit pas les immédiats.
* Le CRC-32 est reconnu dans 24/24 binaires et n'est **jamais** annoncé comme de la crypto.

## Usage d'assistants de génération de code

Déclaré dans [`AI_USAGE.md`](AI_USAGE.md) (énoncé §1.6) ; audit ligne à ligne dans
[`report/AUDIT.md`](report/AUDIT.md).

## Rendu

Le dépôt de rendu officiel est le **GitLab de l'école** ; ce dépôt GitHub sert au travail.
Échéance : lundi 7 décembre 2026, 8h00 (dernier commit sur la branche par défaut).
