# Leçon 4 — ChaCha20, RSA, courbes elliptiques… et le CRC qui n'est pas de la crypto

**Objectif** : comprendre pourquoi certaines primitives ont des signatures très fortes (ChaCha,
courbes), d'autres presque aucune (RSA), et pourquoi le CRC doit être reconnu pour être *écarté*.
**Sources** : RFC 8439 ; RFC 8017 ; NIST SP 800-186 ; SEC 2 ; RFC 7748 ; RFC 8032 ; IEEE 802.3.

---

## 1. ChaCha20 : une phrase en anglais comme constante

L'état de ChaCha20 est une matrice 4×4 de mots de 32 bits (RFC 8439 §2.3) :
```
"expa"  "nd 3"  "2-by"  "te k"      ← constante
 clé     clé     clé     clé
 clé     clé     clé     clé
 compteur nonce  nonce   nonce
```
Les 16 octets `"expand 32-byte k"` évitent un état tout à zéro et rendent les colonnes
asymétriques. Ils sont **partagés avec Salsa20** (même auteur, D. J. Bernstein) : la constante
identifie la *famille*. Pour distinguer, il faudrait regarder les rotations du quart de tour
(16, 12, 8, 7 pour ChaCha ; 7, 9, 13, 18 pour Salsa) — piste d'amélioration à mentionner.

Formes trouvées dans le corpus : chaîne ASCII en `.rodata` (OpenSSL), 4 immédiats `mov` (libsodium,
notre `ref_chacha20`).

## 2. RSA : l'algorithme sans constante

RSA = exponentiation modulaire `m^e mod n`. `n`, `d`, `p`, `q` changent à chaque clé :
**rien de fixe** dans l'algorithme. Ce qu'on peut trouver :

| Indice | Pourquoi il existe | Spécificité |
|---|---|---|
| Préfixe **DigestInfo** (RFC 8017 §9.2 note 1) | la signature PKCS#1 v1.5 encode `00 01 FF…FF 00 ‖ DigestInfo ‖ H(m)` ; l'en-tête DER est stocké tel quel | **haute** : ne sert qu'à RSA-PKCS#1 v1.5 |
| OID `rsaEncryption` 1.2.840.113549.1.1.1 | identifiant d'algorithme X.509 | moyenne : toute pile X.509 le contient |
| `e = 65537` | 2¹⁶+1 : seulement deux bits à 1 → vérification rapide, tout en évitant les attaques sur petit `e` (Håstad) | **basse** : `0x00010001` est partout |

Conséquence : un RSA « maison » sans PKCS#1 est **indétectable** par constantes. C'est un bon
exemple pour la section Limites.

## 3. Courbes elliptiques : des paramètres publics… sous plusieurs formes

Une courbe = un corps (premier `p`), une équation (`y² = x³ + ax + b`), un point de base `G`
d'ordre `n`. Tout est public et fixe (SP 800-186 pour P-256/P-384, SEC 2 pour secp256k1).

**Le piège : la représentation.** Le même entier peut être stocké :
* en big-endian (tables d'OpenSSL, encodage SEC1/DER) ;
* en little-endian par mots de 32/64 bits (mbedTLS) — mis bout à bout, c'est l'entier en little-endian ;
* en **radix 2⁵¹** (5 morceaux de 51 bits dans des mots 64 bits) pour Curve25519 (libsodium) :
  l'entier n'apparaît *jamais* d'un seul tenant. Il faut découper soi-même (`radix51`) ;
* en **radix 2²⁵·⁵** signé (10 morceaux de 26/25 bits) dans le code « ref10 » repris par OpenSSL.

Les tests vérifient que **G est sur la courbe** et que nos découpages redonnent bien `d` : si on
se trompait d'une constante, le test casserait. C'est ça, « savoir expliquer » une signature.

Pour Ed25519, une signature particulièrement robuste : les 6 constantes de la réduction modulo
l'ordre `L` (`666643, 470296, …`), qui sont `−(L − 2²⁵²)` écrit en base 2²¹. On les retrouve dans
toutes les implémentations dérivées de ref10.

## 4. Le CRC : à reconnaître pour ne PAS l'annoncer

CRC-32 = reste d'une division de polynômes sur F₂. C'est **linéaire** et **sans clé** :
`CRC(a ⊕ b) = CRC(a) ⊕ CRC(b) ⊕ CRC(0)`. Un attaquant peut fabriquer n'importe quel CRC en
résolvant un système linéaire. Ça détecte les erreurs de transmission, ça ne protège de personne.

Mais sa table de 256 mots ressemble à une table crypto ! L'énoncé demande explicitement de ne pas
la confondre. Notre détecteur la reconnaît (famille `CRC32`, marquée « NON CRYPTO ») et
l'évaluation l'exclut des métriques.

**Défaut trouvé dans findcrypt** : la règle `CRC32_table` cherche `00000000 77073096 …` écrit en
**big-endian** ; sur x86 la table est stockée `00000000 96300777 …`. Sur notre corpus elle ne se
déclenche **jamais**, même sur zlib ; findcrypt ne repère le CRC que par sa règle
`CRC32_poly_Constant` (le polynôme `0xEDB88320`). À vérifier dans `build/yara/neg_crc32_zlib*.json`.

## 5. Ce qu'il faut retenir

| Primitive | Force de la signature | Pourquoi |
|---|---|---|
| AES, SHA-2, MD5, ChaCha | très forte | longues tables ou constantes improbables |
| Courbes | forte, si on connaît la représentation | paramètres de 256+ bits |
| RSA | faible | pas de constante algorithmique ; seulement le format (PKCS#1) |
| CRC | forte… mais ce n'est pas de la crypto | il faut l'identifier pour l'écarter |
