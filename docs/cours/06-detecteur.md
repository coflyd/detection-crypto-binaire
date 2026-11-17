# Leçon 6 — Le détecteur, pièce par pièce

**Objectif** : savoir expliquer chaque fichier de `cryptodetect/` et recoder le moteur de recherche.
**Code** : `cryptodetect/signatures/base.py`, `detector.py`, `code.py`, `elfio.py`, `imports.py`.

---

## Partie 1 — Chercher des constantes

### 1. Lire le binaire (`elfio.py`)
On garde les sections *chargées en mémoire* (`SHF_ALLOC`) et présentes dans le fichier (pas
`.bss`). Chaque section devient une `Region(nom, adresse, octets, est_du_code)`.

### 2. Trois formes de signature (`signatures/base.py`)

| Type | Cherche | Exemple | Algorithme |
|---|---|---|---|
| `BytesSig` | une suite d'octets exacte | S-box, `"expand 32-byte k"`, DigestInfo | `bytes.find` |
| `ChunkSig` | des morceaux de k mots consécutifs d'une table | K de SHA-256 (k=4), table CRC | compter les morceaux distincts trouvés |
| `WordSetSig` | ≥ m mots distincts d'un ensemble, à moins de W octets les uns des autres | H0 en immédiats, T-tables dupliquées | fenêtre glissante |

**Pourquoi `ChunkSig` plutôt qu'une recherche exacte de la table entière ?** Les implémentations
assembleur dupliquent ou réordonnent les tables (OpenSSL range K256 par lignes de 4 mots répétées
pour AVX2). Chercher des morceaux de 4 mots tolère ça, tout en refusant les mots isolés.

**Pourquoi `WordSetSig` ?** Les immédiats sont éparpillés dans le code entre les octets des
instructions, dans un ordre quelconque. On cherche *chaque* mot, puis la plus petite zone qui en
contient le plus de distincts.

### 3. L'exercice algorithmique : la fenêtre glissante
On a une liste triée de couples `(position, indice_du_mot)`. On veut la fenêtre de largeur ≤ W
qui contient le plus d'indices **distincts**. Deux pointeurs `left`/`right` :
```
pour right de 0 à n-1 :
    ajouter occ[right] au compteur
    tant que pos[right] - pos[left] > W : retirer occ[left], left += 1
    meilleur = max(meilleur, nombre de clés du compteur)
```
Complexité O(n) après le tri. C'est à coder dans `WordSetSig.scan` (branche `atelier`).

### 4. Le niveau de confiance
`high` = improbable par hasard (≥ 32 octets précis) ; `medium` = spécifique mais court ou
partagé (OID RSA) ; `low` = banal ou partagé avec un autre algorithme (65537, IV SHA-2/BLAKE2).
Le verdict par défaut n'annonce que `medium` et plus.

### 5. La suppression (`suppressed_by`)
Un hit SHA-256 H0 entièrement contenu dans un hit SHA-512 H0 est retiré (leçon 3, piège n°1).

## Partie 2 — Une table n'est pas un appel

### 6. Les références (`code.py`)
On désassemble avec `objdump` et on collecte toutes les adresses citées dans les opérandes
(`lea rax,[rip+0x…] # 0x4d02c0`, ou `[rax*4+0x4d02c0]` en non-PIE), plus les pointeurs rangés
dans les sections de données (relocations `R_X86_64_RELATIVE` en PIE).
Pour chaque table trouvée, `ref_gap` = distance à la référence la plus proche avant ou dedans.

* `trap_dead_table` : la S-box n'est citée par aucune instruction → filtrée. ✔
* Mais dans OpenSSL, les paramètres de P-384 sont au milieu d'une structure dont seul le début est
  pointé (en-tête 16 octets + graine 20 octets) : avec une marge nulle, on les déclare « non
  adressés ». Une marge de quelques dizaines d'octets les rattrape… et rattrape aussi la table
  morte, voisine d'une chaîne utilisée. **Expérience** (`results/summary.md`, figure
  `xref_margin.png`) : de 0 à 1024 octets, le rappel « usage » ne bouge pas (0,458), la précision
  « usage » baisse (0,320 → 0,278) et la table morte passe de 0/12 à 9/12 faux positifs.
  → Marge retenue : **0**. La marge n'aide que la vérité « présence », que ce filtre ne vise pas.
* Limite assumée : « adressée par du code » ≠ « exécutée ». OpenSSL statique adresse toutes ses
  tables, même celles que `main` n'atteint jamais. Il faudrait un graphe d'appels depuis `main`.

### 7. Les opcodes matériels
`aesenc`, `aeskeygenassist` (AES-NI), `sha256rnds2` (SHA-NI) : aucune constante mais une
instruction qui ne sert qu'à ça. Ajouté en mode `constants+hw`.

### 8. Les imports (`imports.py`)
En liaison dynamique, le binaire nomme ce qu'il appelle (`EVP_sha256`, `crypto_sign_detached`).
Indice d'**usage**, pas de présence ; limité aux noms qui désignent un algorithme sans ambiguïté.

### 9. Les modes (ablation)
`constants` → `constants+xref` → `constants+hw` → `full`. Comparer les modes montre ce que
chaque idée apporte et coûte : c'est une **expérience**, pas un réglage.

## Exercice final
```bash
python3 -m cryptodetect scan build/corpus/bin/mbed_ecdsa_p256__clang__Os__static
```
Pour chaque ligne : quelle signature, pourquoi cette confiance, pourquoi référencée ou non ?
Comparer à `build/corpus/gt/mbed_ecdsa_p256__clang__Os__static.json`.
