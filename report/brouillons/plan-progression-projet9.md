# Projet 9 : détection de primitives cryptographiques dans du binaire
## Plan de progression pour un binôme

> **Échéance.** Lundi **7 décembre 2026 à 8h00**. C'est l'horodatage du dernier commit poussé sur la **branche par défaut du dépôt GitLab de l'école** qui fait foi ; rien n'est corrigé après. Le plan démarre le mardi 6 octobre 2026, soit **9 semaines (S1 à S9)**, et vise un **gel interne le vendredi 4 décembre** pour garder le week-end en marge de sécurité.
>
> **Rôles.** Les deux personnes sont notées **A** et **B**. A est « propriétaire » du corpus, de la vérité terrain et des statistiques du jeu de données ; B du moteur du détecteur et du banc d'évaluation. Les signatures sont **réparties par famille entre les deux**, pour que chacun connaisse des primitives « de l'intérieur » (c'est l'esprit du sujet, et l'oral comme le critère « rigueur cryptographique » le vérifieront).

---

## 1. Ce qu'il faut rendre (et ce qui plafonne la note)

Un **dépôt unique** sur le GitLab de l'école, contenant les trois livrables. L'absence de l'un d'eux plafonne la note.

| Livrable | Contenu attendu pour ce sujet | Responsable |
|---|---|---|
| **Rapport PDF** | Démarche, résultats, interprétation ; LaTeX recommandé, sorties de terminal en `listings` ou `minted`, **jamais en capture d'écran** | A + B |
| **Code + documentation** | Détecteur, scripts de construction du corpus, banc d'évaluation, adaptateur YARA ; un README qui permet de **tout relancer sur une machine vierge** | B (moteur), A (scripts de corpus) |
| **Statistiques du jeu de données** | Nombre de binaires, répartition par bibliothèque / optimisation / liaison / compilateur / strip, primitives présentes par binaire, **ce que le corpus ne contient pas** (pas d'ARM, pas de PE si non traité, pas d'obfuscation commerciale…) | A |

**Pas de binaires dans le dépôt.** On pousse les sources des programmes de test, les scripts de compilation, les fichiers de vérité terrain (petits JSON) et les statistiques. Les binaires vont dans un dossier ignoré par `.gitignore`, et le rapport explique comment les reconstituer.

---

## 2. Le barème, traduit en tâches

| Critère (points) | Ce que ça demande concrètement ici | Où dans le plan |
|---|---|---|
| **Problématique et périmètre (3)** | Dire dès l'introduction ce qu'on cherche à établir (ex. : « quelle précision et quel rappel une détection par invariants atteint-elle selon l'optimisation et la liaison, et où échoue-t-elle ? ») et **ce qu'on ne traite pas** (ex. : ARM, PE, primitives post-quantiques, binaires packés) | Phase 0, réécrit en S8 |
| **État de l'art et sources (3)** | Sources **primaires** pour chaque fiche de signature et pour la littérature ; chaque référence citée doit être **discutée** dans le texte | Phases 3b et 5b |
| **Méthode et protocole (5)** | Matériel, OS, versions exactes de gcc/clang et des bibliothèques, options de compilation, scripts ; un autre binôme doit pouvoir refaire les mesures sans nous | Phases 0 et 3a |
| **Résultats et analyse (5)** | Chiffres et courbes, **plusieurs répétitions** plutôt qu'une mesure isolée, puis une interprétation | Phase 4 |
| **Rigueur cryptographique (2)** | Pour chaque programme du corpus : algorithme, taille de clé, mode (AES-128-CBC, AES-256-GCM…), version de la bibliothèque, justifiés ; le code fait ce que le rapport annonce | Phases 1 et 3a |
| **Forme et reproductibilité (2)** | Rapport lisible, dépôt propre, conventions typographiques | Phase 6 |

### Ce qui coûte des points (à vérifier avant le rendu)

- **Code qui n'implémente pas ce que le rapport annonce** : la partie est notée zéro. Si le rapport dit « AES-256-GCM via OpenSSL 3.0.x », le programme de test doit l'appeler vraiment, et la vérité terrain doit le refléter.
- **Mesure sans protocole** : zéro, même si le chiffre est juste. Chaque tableau de résultats renvoie à la commande et à la version qui le produisent.
- **Affirmation de sécurité sans modèle d'attaquant** : zéro. Concerne surtout la partie limites : « l'obfuscation fait échouer la détection » doit préciser contre quel adversaire (auteur de code non hostile, auteur de malware qui cherche activement à échapper aux règles connues, etc.).
- **Captures d'écran de terminal** : chacune coûte des points.
- Correcteur à ne pas énerver : pas de `sudo` systématique dans les scripts, lire et traiter les messages d'erreur.

### Résultat négatif

« Nous n'avons rien trouvé » est acceptable s'il est quantifié. Ici, c'est utile pour les faux négatifs : sur les binaires AES-NI ou bitslicés, dire combien on en a testé, ce qu'on attendait et quelle est la sensibilité de la méthode (rappel mesuré sur les binaires où l'on sait que la primitive est là).

### Assistants de génération de code

Autorisés, mais **à déclarer** (outil et parties concernées) et **le code cryptographique produit doit être audité ligne à ligne dans le rapport** ; c'est l'audit qui est noté, un usage non déclaré est traité comme une fraude. Conseil : tenir dès S1 un fichier `AI_USAGE.md` dans le dépôt où chacun note au fil de l'eau ce qui a été généré et par quel outil (ce plan compris), plutôt que de le reconstituer en décembre. Les programmes de test du corpus qui appellent des bibliothèques crypto et les fiches de signatures sont les parties qui devront être auditées si elles ont été assistées.

---

## 3. Calendrier

| Semaine | Dates | Phase | Jalon |
|---|---|---|---|
| S1 | 6–11 oct. | 0. Cadrage + dépôt GitLab | **J0** (dim. 11 oct.) : conventions figées |
| S1–S2 | 6–18 oct. | 1. Corpus pilote | **J1** (dim. 18 oct.) : ~10 binaires + vérité terrain |
| S2–S4 | 12 oct.–1 nov. | 2. Détecteur v1 | **J2** (dim. 1 nov.) : premier run sur le pilote |
| S3–S5 | 19 oct.–8 nov. | 3. Corpus complet + toutes les signatures | **J3** (dim. 8 nov.) : corpus gelé, fiches relues |
| S6–S7 | 9–22 nov. | 4. Évaluation | **J4** (dim. 22 nov.) : résultats chiffrés |
| S6–S8 | 9–29 nov. | 5. Limites (expériences + littérature) | **J5** (dim. 29 nov.) : section limites rédigée |
| S8–S9 | 23 nov.–6 déc. | 6. Rédaction finale et vérification | **J6** (ven. 4 déc.) : gel interne |
| — | lun. 7 déc. 8h00 | Échéance | dernier commit poussé sur la branche par défaut |

La phase 5b (lecture de la littérature) peut démarrer dès S4, en parallèle : elle ne dépend d'aucun résultat.

---

## Phase 0 : cadrage (S1, A + B ensemble)

- **Dépôt GitLab de l'école** créé dès la S1, avec la branche par défaut définie, `.gitignore` qui exclut le dossier des binaires, et `AI_USAGE.md`.
- **Format cible** : ELF x86-64 en priorité. PE en option (cross-compilation MinGW) ; s'il n'est pas traité, l'annoncer dans le périmètre.
- **Environnement reproductible** : un `Dockerfile` (ou une liste exacte de paquets et versions) qui fixe gcc, clang et les bibliothèques. C'est ce qui répond à « relancer sur une machine vierge » et au critère méthode. Noter aussi le matériel (CPU, présence d'AES-NI/SHA-NI).
- **Langage de l'outil** : Python (`pyelftools` ou `LIEF` pour parser, `capstone` pour désassembler), dépendances figées dans un `requirements.txt`.
- **Format de vérité terrain** (consommé par l'évaluation) : un JSON par binaire, par exemple
  ```json
  {"binary": "aes_openssl_O2_static", "lib": "openssl-3.0.x", "compiler": "gcc-13.x",
   "opt": "O2", "link": "static", "stripped": true,
   "primitives": ["AES-256-GCM", "SHA-256"], "non_crypto": ["CRC-32"],
   "notes": "AES via EVP, implémentation à T-tables"}
  ```
  Algorithme, taille de clé et mode sont explicites : c'est ce que demande le critère « rigueur cryptographique ».
- **Format de sortie du détecteur** : JSON, une ligne par détection : `primitive`, `signature`, `offset`, `section`, `confiance`, `référencée_par_le_code`.
- **Granularité de l'évaluation** : au minimum « primitive présente oui/non » par binaire ; localisation en option.
- **Définition de « présent » en liaison dynamique** : la primitive est-elle dans le binaire ou dans `libcrypto.so` ? Proposition : on étiquette ce qui est *dans le fichier analysé*. À écrire dans le rapport comme choix de périmètre.
- **Brouillon de problématique et de périmètre** (une demi-page), qui sera réécrit en S8 mais oriente tout le reste.

**J0** : dépôt créé, formats et environnement décrits dans le README.

---

## Phase 1 : corpus pilote (S1–S2, responsable A)

Objectif : débloquer B le plus tôt possible.

- 3 ou 4 petits programmes (AES, SHA-256, ChaCha20, signature RSA) liés à **OpenSSL** et à une bibliothèque minimaliste (par exemple `tiny-AES-c` ou Monocypher), en `-O0` et `-O2`, statique et dynamique. Pour chacun, **algorithme, taille de clé et mode** choisis et justifiés en une ligne (ce sera repris tel quel dans le rapport).
- Un **témoin négatif** sans crypto et un programme **CRC seul** (zlib).
- Un script unique (`make corpus` ou équivalent) qui compile tout, sans `sudo`.

**J1** : ~10 binaires reconstructibles + leurs JSON. **Débloque la phase 2.**

---

## Phase 2 : détecteur v1 (S2–S4, responsable B)

- Moteur : chargement ELF, extraction des sections (`.rodata`, `.data`, `.text`), recherche de motifs, sortie JSON.
- Variantes de représentation à gérer dès le départ :
  - **boutisme** et **taille de mot** (32 bits pour SHA-256, 64 bits pour SHA-512) ;
  - **constantes en immédiats** dans `.text` (à `-O2`, les valeurs initiales de SHA-256 apparaissent souvent comme opérandes de `mov`) ;
  - **correspondance partielle** avec seuil.
- Premières signatures : AES (fiche de A, intégrée par B) et SHA-2 (B).
- Documentation d'usage dans le README au fil de l'eau.

**J2** : le détecteur tourne sur le pilote. Premiers chiffres « à la main ».

---

## Phase 3 : corpus complet et toutes les signatures (S3–S5, en parallèle)

### 3a. Corpus complet (A)

| Axe | Valeurs |
|---|---|
| Bibliothèques (versions exactes notées) | OpenSSL, libsodium, mbedTLS, wolfSSL ou Libgcrypt, BearSSL, une implémentation minimale |
| Optimisation | `-O0`, `-O2`, `-Os` (et `-O3` si possible) |
| Liaison | statique / dynamique |
| Compilateur | gcc / clang |
| Symboles | non strippé / strippé |

- **Vérifier la vérité terrain** sur la version non strippée (`nm`, map de liaison `-Wl,-Map=...`) : en statique, l'éditeur de liens peut éliminer ou au contraire tirer du code.
- **Binaires pièges** à inclure volontairement : table AES jamais appelée (code mort), BearSSL `aes_ct` (AES **bitslicé**), OpenSSL avec **AES-NI**, S-box **générée à l'exécution**. Ils servent en phase 5.
- **Statistiques du jeu de données** (livrable 3) générées par script : effectifs par axe, primitives par binaire, tailles, et la liste de ce qui n'est pas couvert.

### 3b. Signatures et fiches (A et B, réparties)

Chaque signature a une fiche qui explique d'où vient la constante, **avec sa source primaire**. Pas de fiche, pas de signature.

| Famille | Resp. | Origine de la constante | Source primaire |
|---|---|---|---|
| AES S-box, S-box inverse, T-tables | A | Inverse dans GF(2⁸) modulo x⁸+x⁴+x³+x+1 puis transformation affine ; S-box inverse = sa réciproque ; T-tables = S-box combinée avec MixColumns | FIPS 197 |
| ChaCha20 / Salsa20 | A | `"expand 32-byte k"` / `"expand 16-byte k"` = constantes de la matrice initiale, **partagées avec Salsa20**, à distinguer par le quart de tour (rotations 16/12/8/7 vs 7/9/13/18) | RFC 8439 ; article de Bernstein sur Salsa20 et ChaCha |
| CRC (non crypto) | A | Polynôme CRC-32 0x04C11DB7 (0xEDB88320 réfléchi), CRC-32C 0x82F63B78, table de 256 entrées dérivée ; classé non cryptographique | Norme d'origine du polynôme (IEEE 802.3 pour CRC-32, RFC 3720 pour CRC-32C) |
| SHA-256 / SHA-224 | B | H₀ = parties fractionnaires des racines carrées des 8 premiers nombres premiers ; K = racines cubiques des 64 premiers ; SHA-224 a ses propres H₀ | FIPS 180-4 |
| SHA-512 / SHA-384 | B | Même construction sur 64 bits, 80 constantes K ; SHA-384 utilise les nombres premiers 9 à 16 pour H₀ | FIPS 180-4 |
| RSA | B | Exposants publics usuels 65537, 3, 17 : **peu spécifiques**, signature contextuelle (module, OID, structure DER) | RFC 8017 (PKCS #1) |
| Courbes normalisées | B | P-256/P-384 (p, a, b, G, n), secp256k1, Curve25519 (p = 2²⁵⁵−19, 121665/121666), Ed25519 (d) ; OID en DER | FIPS 186-5 et SP 800-186, SEC 2, RFC 7748, RFC 8032 |

Chacun relit les fiches de l'autre et doit pouvoir les expliquer à l'oral.

### 3c. Détecteur v2 (B)

- Toutes les familles intégrées.
- **Recherche de références** : la table est-elle adressée par une instruction du code ? Prépare l'analyse « une table n'est pas un appel ».
- Option : remonter de l'offset au symbole quand le binaire n'est pas strippé.

**J3** : corpus gelé (tag git), fiches relues, détecteur v2, statistiques du jeu générées.

---

## Phase 4 : évaluation (S6–S7)

### 4a. Banc d'évaluation (B)

- Script qui confronte sortie et vérité terrain : **précision et rappel par primitive** et globalement, matrice de confusion.
- **Répétitions** (exigées par le barème) : la détection est déterministe, donc on répète sur la variabilité qui compte : plusieurs versions de compilateur, plusieurs versions de chaque bibliothèque, plusieurs graines ou programmes différents pour la même primitive. Donner des intervalles (par exemple par bootstrap sur les binaires) plutôt qu'un chiffre unique. Si des temps d'exécution sont mesurés, plusieurs exécutions avec moyenne et écart-type.
- Ventiler par axe (optimisation, liaison, bibliothèque, strip) et en faire des **courbes**.
- Chaque chiffre du rapport doit être produit par une commande documentée (`make eval` ou équivalent).

### 4b. Outil de comparaison (A)

- Faire tourner un détecteur existant sur le même corpus, par exemple les règles YARA de cryptographie (type `crypto_signatures.yar` du projet Yara-Rules), avec **version et commit exacts** notés ; autres candidats : capa, signsrch, FindCrypt.
- Adaptateur vers le format JSON commun.

### 4c. Analyse des faux positifs et négatifs (A + B)

Chaque erreur classée, avec un exemple du corpus : table jamais référencée (code mort), primitive dans la bibliothèque partagée, CRC pris pour de la crypto, constante courte trouvée par hasard, Salsa20 vs ChaCha20, constantes éclatées par l'optimisation. Puis mesurer ce que le filtre « référencée par le code » apporte en précision et coûte en rappel. **Interpréter**, pas seulement lister.

**J4** : tableaux et courbes, détecteur vs outil existant, catégorisation des erreurs.

---

## Phase 5 : limites (S6–S8)

### 5a. Expériences (A, sur les binaires pièges)

- **AES bitslicé** (BearSSL `aes_ct`), **AES-NI / SHA-NI**, **tables générées à l'exécution**, **obfuscation** (tables XORées, constantes encodées, O-LLVM ou Tigress si disponible).
- Pour chaque cas : nombre de binaires testés, détection attendue, détection obtenue (format « résultat négatif quantifié »).
- Extension peu coûteuse à proposer : rechercher les opcodes `aesenc`, `aesdec`, `sha256rnds2`… dans `.text`.
- **Modèle d'attaquant explicite** pour l'obfuscation : préciser si l'on parle d'un code non hostile compilé normalement ou d'un auteur de malware qui connaît les règles et cherche à les éviter. Sans cela, l'affirmation ne rapporte rien.

### 5b. Approche alternative de la littérature (B, dès S4)

- Lire et **discuter** la référence **[23]** de l'énoncé. Approches complémentaires possibles : relation entrée/sortie sur trace d'exécution (Aligot, Calvet et al., 2012), heuristiques dynamiques (Gröbert et al., 2011), isomorphisme de graphes de flot de données (Lestringant et al., 2015), exécution symbolique (CryptoHunt, Xu et al., 2017). Uniquement les articles eux-mêmes comme sources, pas de billets de blog.
- Dire **ce qu'elle apporterait sur nos faux négatifs**, catégorie par catégorie, et ce qu'elle coûte (exécution nécessaire, couverture, temps).

**J5** : section « Limites » rédigée.

---

## Phase 6 : rédaction finale et vérification (S8–S9)

- **S8** : réécrire l'introduction (problématique et périmètre), assembler les parties rédigées au fil de l'eau, faire la section « usage d'assistants » avec l'**audit ligne à ligne** du code crypto concerné.
- **S9, avant le gel du vendredi 4 décembre** :
  - **test sur machine vierge** : cloner le dépôt dans un conteneur neuf, suivre uniquement le README, reconstruire le corpus et retrouver les mêmes chiffres que le rapport ;
  - vérifier que chaque algorithme, taille de clé, mode et version annoncés dans le rapport correspondent au code ;
  - relire toutes les sorties de terminal (en `listings`/`minted`, aucune capture d'écran) et toutes les références (chacune discutée) ;
  - vérifier que le PDF du rapport est bien **commité dans le dépôt** et qu'aucun binaire n'y est.
- **Week-end des 5–6 décembre** : marge seulement. Dernier push sur la branche par défaut au plus tard le dimanche soir, et vérifier sur l'interface GitLab que le commit y apparaît bien.

**J6** : gel interne vendredi 4 décembre.

---

## Dépendances entre tâches (résumé)

```
J0 cadrage (dépôt, formats JSON, Dockerfile)
 ├─> Phase 1 corpus pilote (A) ──> J1
 │                                  └─> Phase 2 détecteur v1 (B) ──> J2
 ├─> Fiches signatures + sources (A et B) ─────┐
 └─> Corpus complet + statistiques (A) ────────┼─> J3 corpus gelé + détecteur v2
                                               │
J3 ──> Banc d'évaluation (B) ─┐                │
J3 ──> Adaptateur YARA (A) ───┴─> Analyse erreurs (A+B) ──> J4
Binaires pièges (A, phase 3a) ──> Expériences limites (A) ─┐
Lecture [23] (B, dès S4) ──────────────────────────────────┴─> J5 ──> rédaction ──> J6 ──> 7 déc. 8h00
```

Chemin critique : **formats JSON → corpus pilote → détecteur → corpus gelé → évaluation → rédaction**. Un retard sur le corpus pilote bloque B ; c'est la première priorité de A.

---

## Répartition récapitulative

| | A | B |
|---|---|---|
| Cadrage, dépôt, environnement | ensemble | ensemble |
| Corpus, vérité terrain, statistiques du jeu | **responsable** | relit les JSON |
| Fiches signatures + sources primaires | AES, ChaCha/Salsa, CRC | SHA-2, RSA, courbes |
| Détecteur et sa documentation | intègre ses fiches, tests | **responsable du moteur** |
| Évaluation | outil existant (YARA) + adaptateur | **banc de mesure, répétitions, courbes** |
| Faux positifs / négatifs | ensemble | ensemble |
| Limites | expériences + modèle d'attaquant | littérature [23] |
| `AI_USAGE.md` et audit | chacun pour ses parties | chacun pour ses parties |
| Rapport, test machine vierge | ensemble | ensemble |

## Risques à surveiller

- **Dépôt GitLab créé tard** ou branche par défaut mal définie : seul le dernier commit sur la branche par défaut compte. À régler dès J0.
- **Définition de « présent » en liaison dynamique** : à trancher en phase 0.
- **Compilation statique d'OpenSSL** capricieuse : ne pas bloquer le pilote dessus.
- **Corpus modifié après J3** : tout chiffre calculé avant devient faux. Geler avec un tag.
- **Signatures trop larges** (65537, petites constantes) : signaler à faible confiance ou rendre contextuelles.
- **Usage d'assistant non noté au fil de l'eau** : impossible à reconstituer honnêtement en décembre, et un usage non déclaré est traité comme une fraude.
