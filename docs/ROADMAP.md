# Feuille de route : du 18 novembre au rendu du 7 décembre 2026

> **Échéance absolue : lundi 7 décembre 2026, 8h00**, dernier commit poussé sur la branche par
> défaut du **GitLab de l'école** (pas GitHub !). Gel interne : **vendredi 4 décembre au soir**.
>
> Rythme proposé : une séance par jour (≈ 2 h) où l'on code ensemble sur la branche `atelier`,
> plus un peu de lecture. Chaque séance a un **objectif vérifiable** (un test qui passe, un
> paragraphe du rapport écrit). Les cases à cocher servent à suivre l'avancement.

## Vue d'ensemble

| Semaine | Thème | Ce qui existe à la fin |
|---|---|---|
| 1 (18–22 nov.) | Binaires + AES + SHA | tu sais lire un ELF, tu as recodé les signatures AES et SHA-2 |
| 2 (23–29 nov.) | Moteur + autres primitives + corpus + évaluation | le détecteur complet tourne sur le corpus, chiffres obtenus |
| 3 (30 nov.–6 déc.) | Limites, rapport, audit, rendu | PDF, audit IA, dépôt GitLab propre |

## Correspondance avec le barème (sur 20)

| Critère | Points | Où on le gagne |
|---|---|---|
| Problématique et périmètre | 3 | J13 : intro du rapport (« ce qu'on cherche à établir / ce qu'on ne traite pas ») |
| État de l'art et sources | 3 | J4, J12 : sources primaires (FIPS, RFC, articles) **discutées**, pas juste citées |
| Méthode et protocole | 5 | J8–J9 : Docker figé, versions, `make all`, vérité terrain expliquée |
| Résultats et analyse | 5 | J10–J11 : tableaux, courbes, intervalles de confiance, **interprétation** |
| Rigueur cryptographique | 2 | J8 : algorithme / taille de clé / mode justifiés pour chaque programme, KAT |
| Forme et reproductibilité | 2 | J15–J16 : test « machine vierge », pas de capture d'écran de terminal |

---

## Semaine 1 — comprendre et recoder les signatures

### J1 · mer. 18 nov. — Prise en main (séance commune)
- [ ] Lire [`00-COMMENCER-ICI.md`](00-COMMENCER-ICI.md) et l'énoncé §9 (sujet.pdf).
- [ ] Installer : Docker Desktop lancé, `make image` (≈ 10 min), `make corpus-quick`.
- [ ] Leçon [01 – binaire et ELF](cours/01-binaire-elf.md) : on ouvre ensemble un binaire du corpus
      avec `readelf`, `objdump`, `xxd` et on **trouve la S-box AES à la main**.
- **Objectif vérifiable** : tu sais dire à quelle adresse se trouve la S-box dans
  `ref_aes128__gcc__O2__static` et pourquoi elle est dans `.rodata`.

### J2 · jeu. 19 nov. — AES de l'intérieur
- [ ] Leçon [02 – AES](cours/02-aes.md) : corps GF(2⁸), inverse, transformation affine, T-tables.
- [ ] Sur `atelier` : coder `gmul`, `ginv`, `sbox`, `inv_sbox`, `te0`, `td0` dans
      `cryptodetect/signatures/aes.py`.
- **Objectif** : `make test ARGS="-k 'aes or gf256 or te0'"` → tout vert.

### J3 · ven. 20 nov. — Les fonctions de hachage
- [ ] Leçon [03 – SHA-2, SHA-1, MD5](cours/03-hachage.md) : « nothing up my sleeve ».
- [ ] Coder `primes`, `icbrt`, `frac_sqrt`, `frac_cbrt`, `md5_t`, `sha1_k` dans `hashes.py`.
- [ ] Vérifier toi-même la relation « moitié haute de SHA-512 = SHA-256 » (test dédié).
- **Objectif** : `make test ARGS="-k 'sha or md5'"` → tout vert.

### J4 · sam. 21 nov. — ChaCha, RSA, courbes, CRC (lecture surtout)
- [ ] Leçon [04 – ChaCha, RSA, courbes, CRC](cours/04-chacha-rsa-courbes-crc.md).
- [ ] Coder `crc_table` et `radix51` ; relire `rsa.py` et `ecc.py` et savoir les expliquer.
- [ ] Rapport : rédiger 1 page « fiches de signatures » à partir de [`fiches-signatures.md`](fiches-signatures.md).
- **Objectif** : `make test` entièrement vert.

### J5 · dim. 22 nov. — Repos / rattrapage
- [ ] Relire les leçons 1 à 4. Noter tes questions pour lundi.

## Semaine 2 — le moteur, le corpus, les chiffres

### J6 · lun. 23 nov. — Le moteur de recherche
- [ ] Leçon [06 – le détecteur](cours/06-detecteur.md), partie 1.
- [ ] Coder les trois `scan()` de `signatures/base.py` : `BytesSig`, `ChunkSig`, `WordSetSig`
      (la fenêtre glissante à deux pointeurs est l'exercice algorithmique du projet).
- **Objectif** : `make test ARGS="-k scanner"` passe. (Ce fichier ne peut se charger
  qu'une fois J2–J4 finies : toutes les signatures sont calculées au démarrage du détecteur.)

### J7 · mar. 24 nov. — Références, opcodes, imports
- [ ] Leçon 06, partie 2 : « une table n'est pas un appel ».
- [ ] Coder `ref_gap` dans `code.py` ; lancer `python3 -m cryptodetect scan` sur 5 binaires et
      **expliquer chaque ligne de sortie**.
- **Objectif** : sur `trap_dead_table`, la S-box sort « NON référencée ».

### J8 · mer. 25 nov. — Corpus et vérité terrain
- [ ] Leçon [05 – corpus et vérité terrain](cours/05-corpus-verite-terrain.md).
- [ ] Relire chaque programme de `corpus/src/` : algorithme, taille de clé, mode, KAT (rigueur crypto).
- [ ] `make corpus` complet (324 binaires).
- [ ] Rapport : section « Corpus » + statistiques (`results/dataset_stats.md`).

### J9 · jeu. 26 nov. — Évaluation
- [ ] Leçon [07 – évaluer un détecteur](cours/07-evaluation.md) : précision, rappel, bootstrap.
- [ ] Coder `confusion` et `prf` dans `evaluation/evaluate.py` ; `make detect && make eval`.
- **Objectif** : tu sais lire chaque ligne de `results/summary.md`.

### J10 · ven. 27 nov. — Analyse des résultats
- [ ] Lire `results/errors.md` : classer chaque faux positif / négatif.
- [ ] Rapport : section « Résultats » avec 3 figures et leur **interprétation** (pas juste les chiffres).

### J11 · sam. 28 nov. — Comparaison YARA + temps
- [ ] Comparer avec findcrypt (bugs trouvés : règle SHA512 qui cherche SHA-256, CRC en big-endian).
- [ ] `make timing` (long, lancer le soir).
- [ ] Rapport : section « Comparaison ».

### J12 · dim. 29 nov. — Limites et littérature
- [ ] Leçon [08 – limites et littérature](cours/08-limites-litterature.md).
- [ ] Lire l'article de Lestringant, Guihéry, Fouque (réf. [23] de l'énoncé) : au moins intro + §3–4.
- [ ] Rapport : section « Limites » avec **modèle d'attaquant explicite**.

## Semaine 3 — rapport, audit, rendu

### J13 · lun. 30 nov. — Introduction, problématique, périmètre
- [ ] Rapport : intro (reprendre `report/brouillons/introduction-etat-de-l-art.md`), problématique, hors-périmètre.

### J14 · mar. 1 déc. — Audit du code assisté par IA (obligatoire, §1.6)
- [ ] Remplir `report/AUDIT.md` : pour chaque fichier listé dans [`../AI_USAGE.md`](../AI_USAGE.md),
      ce que fait chaque bloc, les défauts trouvés, les corrections.
- C'est **l'audit qui est noté** : un défaut trouvé et corrigé rapporte des points.

### J15 · mer. 2 déc. — Test machine vierge
- [ ] Cloner le dépôt dans un dossier neuf, suivre **uniquement** le README, retrouver les mêmes chiffres.

### J16 · jeu. 3 déc. — Relecture complète du rapport
- [ ] Chaque chiffre renvoie à une commande ; chaque source est discutée ; aucune capture de terminal.

### J17 · ven. 4 déc. — GEL INTERNE
- [ ] PDF compilé et commité dans `report/`.
- [ ] Pousser sur le **GitLab de l'école** (`git remote add gitlab …`), vérifier sur l'interface web.

### J18–J19 · 5–6 déc. — Marge de sécurité uniquement

### J20 · lun. 7 déc., 8h00 — Échéance.

---

## Si on prend du retard

Ordre de sacrifice (du moins grave au plus grave) : `make timing` → recodage de `ecc.py` (le
relire suffit) → recodage du moteur (le relire et l'auditer suffit) → … mais **jamais** : le
rapport, l'audit IA, le test machine vierge, le push sur GitLab.
