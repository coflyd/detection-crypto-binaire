# Leçon 2 — AES de l'intérieur

**Objectif** : comprendre d'où vient *chaque octet* de la S-box AES, assez pour la recalculer
sans la recopier, et savoir pourquoi certaines implémentations n'en ont pas.
**Source primaire** : NIST FIPS 197 (2001, mise à jour 2023), §4 (maths) et §5 (algorithme).
**Code** : `cryptodetect/signatures/aes.py`, `corpus/src/aes128_core.h`.

---

## 1. AES en 30 secondes

AES chiffre un bloc de 16 octets avec une clé de 128, 192 ou 256 bits, en 10, 12 ou 14 tours.
Chaque tour applique à l'état (une matrice 4×4 d'octets) :

| Étape | Rôle | Linéaire ? |
|---|---|---|
| SubBytes | remplace chaque octet par S[octet] | **non** — c'est la seule non-linéarité |
| ShiftRows | décale les lignes | oui |
| MixColumns | mélange chaque colonne | oui |
| AddRoundKey | XOR avec la sous-clé | oui |

Sans la S-box, AES serait un système linéaire : on le casserait par de l'algèbre en quelques
millisecondes. **La S-box est le cœur de la sécurité d'AES**, et c'est aussi notre meilleure signature.

## 2. Les octets sont des polynômes : GF(2⁸)

Un octet `b7 … b0` est vu comme le polynôme `b7·x⁷ + … + b1·x + b0`, à coefficients dans {0,1}.

* **Addition** = XOR (1 + 1 = 0).
* **Multiplication** = produit de polynômes, puis reste de la division par
  `m(x) = x⁸ + x⁴ + x³ + x + 1` (= `0x11b`). Ce polynôme est irréductible : comme un nombre
  premier, il garantit que tout élément non nul a un inverse. On obtient un **corps** à 256 éléments.

Exemple du §4.2 de la norme : `{57} · {83} = {c1}`. Essaie :
```python
from cryptodetect.signatures.aes import gmul
hex(gmul(0x57, 0x83))   # '0xc1'
```

### L'astuce de `xtime`
Multiplier par `x` (= `{02}`) : décaler à gauche ; si le bit 7 était à 1, le résultat dépasse
8 bits, on le réduit en XORant `0x1b`. C'est la fonction `xtime` de `aes128_core.h`.

## 3. Fabriquer la S-box (FIPS 197 §5.1.1)

Pour chaque octet `x` :
1. `b = x⁻¹` dans GF(2⁸) (et `0 ↦ 0`). Calcul : `x²⁵⁴`, car le groupe multiplicatif a 255
   éléments donc `x²⁵⁵ = 1` (petit théorème de Fermat version corps fini).
2. Transformation affine : `s = b ⊕ rotl(b,1) ⊕ rotl(b,2) ⊕ rotl(b,3) ⊕ rotl(b,4) ⊕ 0x63`.

Pourquoi l'inverse ? Il a d'excellentes propriétés contre les cryptanalyses linéaire et
différentielle (Nyberg, 1993). Pourquoi l'affine et `0x63` ? Pour casser la structure algébrique
simple de l'inverse et garantir qu'aucun octet n'est envoyé sur lui-même ni sur son complément
(test `test_aes_sbox_has_no_fixed_point`).

### Exercice (branche `atelier`)
Coder `gmul`, `ginv`, `sbox()` dans `aes.py`. Le test vérifie `S(0x53) = 0xED`, l'exemple de la norme.

## 4. Les T-tables : quand la S-box se déguise

Une implémentation rapide 32 bits fusionne SubBytes + ShiftRows + MixColumns en 4 tables de
256 mots (Daemen & Rijmen, *The Design of Rijndael*, §4.2) :
`Te0[x] = (02·S[x], S[x], S[x], 03·S[x])`. Te0[0] = `c6 63 63 a5`.
Selon la bibliothèque, le mot est stocké tourné (`0xa56363c6`) : on cherche toutes les formes.

## 5. AES sans S-box en mémoire (= nos faux négatifs)

| Implémentation | Pourquoi pas de table | Corpus |
|---|---|---|
| **AES-NI** (Intel 2010) | l'instruction `aesenc` fait un tour complet dans le processeur | `trap_aesni`, `sodium_aes256gcm` |
| **Bitslicée** (Käsper & Schwabe 2009) | la S-box est calculée par un circuit de ~120 portes logiques sur des bits répartis dans des registres ; aucune table → **temps constant** (pas de fuite par le cache) | `bear_aes_ct_cbc` (BearSSL `aes_ct`) |
| **Table générée au démarrage** | la table est en `.bss` (zéros dans le fichier), remplie à l'exécution | `trap_runtime_sbox`, **mbedTLS par défaut** |
| **Table masquée** | stockée XOR une constante | `trap_xor_sbox` |

**Fait marquant trouvé pendant le projet** : mbedTLS 3.6, dans sa configuration par défaut
(`MBEDTLS_AES_ROM_TABLES` non défini), *génère* ses tables AES au premier usage. Un vrai produit,
pas un piège fabriqué, échappe donc à la détection par constantes. Mais dans
`mbed_rsa2048_sign` on trouve quand même une S-box AES… qui appartient à **ARIA** (chiffrement
coréen, RFC 5794) : sa S-box S1 *est* la S-box d'AES. Une constante identifie une *structure
mathématique*, pas forcément *un algorithme*.

## 6. Ce qu'il faut retenir

1. La S-box = inverse dans GF(2⁸) + affine. On sait la recalculer : la signature est *expliquée*.
2. 256 octets précis : probabilité d'apparition par hasard ≈ 2⁻²⁰⁴⁸ → confiance maximale.
3. Mais AES peut tourner sans aucune table : AES-NI, bitslicing, génération au démarrage.

**Pour le rapport** (rigueur crypto) : pour chaque programme AES du corpus, préciser taille de clé
et mode (AES-128 bloc seul ; AES-256-GCM avec IV 96 bits et tag 128 bits ; AES-128-CBC) et le
vecteur de test utilisé (FIPS 197 C.1, GCM test case 14, SP 800-38A F.2.1).
