# Leçon 3 — Fonctions de hachage : SHA-2, SHA-1, MD5

**Objectif** : savoir recalculer les constantes de SHA-256/512, SHA-1 et MD5 et comprendre
deux pièges réels : SHA-512 « contient » SHA-256, et BLAKE2 réutilise les IV de SHA-2.
**Sources** : NIST FIPS 180-4 §4.2.2, §4.2.3, §5.3 ; RFC 1321 §3.4 ; RFC 7693 §2.6.
**Code** : `cryptodetect/signatures/hashes.py`, `corpus/src/ref_sha256.c`.

---

## 1. Structure de SHA-256 (Merkle–Damgård)

```
H0 (8 mots fixes) ──▶ [compression(bloc 1)] ──▶ [compression(bloc 2)] ──▶ … ──▶ empreinte
                              ▲ 64 tours, chacun ajoute une constante K[i]
```
Deux jeux de constantes : **H0** (état initial, 8 mots) et **K** (64 mots, un par tour).

## 2. « Nothing up my sleeve »

Si un concepteur choisissait K « au hasard », on pourrait le soupçonner d'avoir caché une faiblesse.
On prend donc des nombres que *personne* n'a pu choisir :

* `H0[i]` = 32 premiers bits de la **partie fractionnaire de √pᵢ**, pᵢ = 8 premiers nombres premiers.
* `K[i]` = 32 premiers bits de la **partie fractionnaire de ∛pᵢ**, pᵢ = 64 premiers nombres premiers.

Exemple : √2 = 1,4142135623… ; partie fractionnaire × 2³² = 1779033703,95… → `0x6a09e667` = H0[0]. ✔

### Calcul exact, sans flottants
`frac(√p) · 2³² = √(p · 2⁶⁴) − ⌊√p⌋·2³²`. Donc
`H0 = isqrt(p << 64) & 0xFFFFFFFF`. Pour la racine cubique, idem avec `p << 96` et une racine
cubique entière (méthode de Newton, fonction `icbrt`). Les flottants (53 bits de mantisse)
suffiraient pour 32 bits mais **pas** pour les constantes 64 bits de SHA-512 : d'où l'arithmétique entière.

### Exercice (branche `atelier`)
Coder `primes`, `icbrt`, `frac_sqrt`, `frac_cbrt` puis `sha256_k()` doit donner `0x428a2f98 … 0xc67178f2`.

## 3. Piège n°1 : SHA-512 contient SHA-256

SHA-512 utilise la même construction sur **64 bits** (80 constantes). Or les 32 bits de poids fort
de `frac(∛2)·2⁶⁴` sont… `frac(∛2)·2³²`. Donc :

```
K512[0] = 0x428a2f98_d728ae22      K256[0] = 0x428a2f98
```
En mémoire (little-endian), la table SHA-512 contient les mots SHA-256 un sur deux. Un détecteur
naïf qui cherche « des mots de K256 proches » annonce SHA-256 dans tout binaire SHA-512.

* Notre parade : chercher K256 par **morceaux de 4 mots consécutifs** (`ChunkSig`) — impossible
  dans une table SHA-512 où ils sont entrelacés — et la règle `suppressed_by`.
* **findcrypt (YARA)**, lui, tombe dans le piège *inverse*. Sa règle `SHA256_Constants` exige
  5 des 8 mots de l'IV de SHA-256, dans n'importe quel ordre et sans contrainte de position. Or
  l'IV de SHA-512 (et donc celui de BLAKE2b) contient ces 8 mots comme moitiés hautes. Résultat
  mesuré : 18 faux positifs SHA-256 sur les binaires libsodium statiques qui ne font pas de
  SHA-256 (`results/errors.md`). À l'inverse, sa règle `SHA512_Constants` (mots de K256 + un mot
  propre à SHA-512, 5 requis) ne se déclenche pas sur une table SHA-256 seule : on l'a **vérifié
  sur le corpus** avant de l'écrire — une hypothèse qu'on n'a pas vérifiée n'a rien à faire dans
  le rapport.

## 4. Piège n°2 : BLAKE2 réutilise les IV de SHA-2

BLAKE2b (RFC 7693 §2.6) a **exactement** le même IV que SHA-512 ; BLAKE2s celui de SHA-256.
libsodium utilise BLAKE2b pour `crypto_generichash` : tout binaire lié statiquement à libsodium
contient l'IV de SHA-512 sans faire de SHA-512. On l'a constaté sur le corpus, d'où la décision :
**H0 seul = confiance basse** ; il faut la table K pour conclure.

## 5. SHA-1 et MD5 (obsolètes, mais partout)

* SHA-1 : `K = ⌊2³⁰·√2⌋, ⌊2³⁰·√3⌋, ⌊2³⁰·√5⌋, ⌊2³⁰·√10⌋` = `5a827999 6ed9eba1 8f1bbcdc ca62c1d6`.
  Attention : RIPEMD-160 partage les trois premières → on exige les quatre.
* MD5 : `T[i] = ⌊2³²·|sin(i+1)|⌋` (radians). Ici le sinus *est* la définition.
* Les IV de MD5 (`67452301 efcdab89 98badcfe 10325476`) sont aussi les 4 premiers de SHA-1 :
  pas discriminants seuls.

## 6. Ce qu'il faut retenir

1. Les constantes de hachage sont dérivées de racines/sinus : on les recalcule exactement.
2. Une constante peut être partagée entre algorithmes (SHA-512/SHA-256, SHA-2/BLAKE2, MD5/SHA-1) :
   la **spécificité** d'une signature se mesure, elle ne se suppose pas.
3. Les « petites » constantes (8 mots) apparaissent en immédiats ; les tables (64/80 mots) en `.rodata`.
