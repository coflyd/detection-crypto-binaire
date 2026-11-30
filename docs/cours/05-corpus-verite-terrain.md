# Leçon 5 — Corpus et vérité terrain

**Objectif** : comprendre pourquoi « sans vérité terrain, aucune évaluation n'est possible »
(énoncé §9.1), et comment la nôtre est construite sans tricher.
**Code** : `corpus/manifest.json`, `corpus/build.py`, `corpus/groundtruth.py`, `corpus/src/*.c`.

---

## 1. Le plan d'expérience

| Axe | Valeurs | Pourquoi cet axe |
|---|---|---|
| Programme | 30 (base, bibliothèques, pièges, témoins négatifs) | couvrir familles et implémentations |
| Bibliothèque | aucune, zlib, libpng, SQLite, OpenSSL 3.0.13, libsodium 1.0.18, mbedTLS 3.6.8, BearSSL 0.6 | versions imposées par le périmètre |
| Compilateur | gcc 13.3, clang 17.0.6 | les deux grands compilateurs C |
| Optimisation | `-O0`, `-O2`, `-Os` | `-O2` replie des constantes en immédiats |
| Liaison | dynamique, statique | présence de la bibliothèque dans le fichier |

30 × 2 × 3 × 2 = **360 binaires**. Chacun existe en deux exemplaires : avec symboles
(`unstripped/`, seulement pour la vérité) et **strippé** (`bin/`, le seul que voient les détecteurs).

## 2. Rigueur cryptographique : chaque programme prouve ce qu'il fait

L'énoncé (§1.4) : *« si votre code n'implémente pas l'algorithme annoncé, la partie est notée zéro »*.
Chaque programme vérifie donc un **vecteur de test officiel** à l'exécution, et `build.py`
exécute chaque binaire :

| Programme | Algorithme et paramètres | Preuve |
|---|---|---|
| `ref_aes128`, `trap_*` | AES-128, un bloc | FIPS 197 annexe C.1 |
| `ossl_aes256gcm`, `sodium_aes256gcm` | AES-256-GCM, IV 96 bits, tag 128 bits | GCM test case 14 (McGrew–Viega) |
| `mbed_aes128cbc`, `bear_aes_ct_cbc` | AES-128-CBC | NIST SP 800-38A F.2.1 |
| `*_sha256`, `ossl_sha512` | SHA-256, SHA-512 | FIPS 180-4, message « abc » |
| `ref_chacha20` | ChaCha20, clé 256 bits, nonce 96 bits | RFC 8439 §2.4.2 |
| `*_chacha20poly1305` | AEAD ChaCha20-Poly1305 | aller-retour + rejet d'un chiffré altéré |
| `*_rsa2048_sign` | RSA-2048, e = 65537, PKCS#1 v1.5 + SHA-256 | signature puis vérification |
| `*_ecdsa_p256` | ECDSA P-256 + SHA-256 | signature puis vérification |
| `ossl_x25519`, `sodium_ed25519` | X25519, Ed25519 | secret partagé identique ; vérification |
| `neg_crc32_*` | CRC-32 IEEE | valeur de contrôle `cbf43926` |

Justifications à reprendre dans le rapport : RSA-2048 et P-256 = niveau ~112/128 bits,
recommandés par l'ANSSI (RGS B1) et le NIST (SP 800-57) ; IV GCM de 96 bits = taille recommandée
(SP 800-38D §5.2.1.1) ; ces choix n'ont pas d'incidence sur les constantes cherchées, mais le
rapport doit dire ce que fait le code.

## 3. Deux vérités terrain

### « used » : ce que le programme utilise (par construction)
Écrit à la main dans `manifest.json`, avec les usages *indirects* qu'il faut connaître :
le DRBG par défaut d'OpenSSL 3 est un CTR-DRBG fondé sur **AES-256** ; ECDSA d'OpenSSL dérive son
nonce avec **SHA-512** ; l'accumulateur d'entropie de mbedTLS utilise **SHA-512** ; Ed25519 utilise
**SHA-512** (RFC 8032). Un programme « ECDSA » utilise donc quatre familles !

### « present » : ce qui est dans le fichier
On ne peut pas utiliser le détecteur pour fabriquer sa propre vérité (ce serait circulaire).
Source **indépendante** : la table des symboles de la version non strippée (`nm`). Un symbole
`mbedtls_sha256_update` prouve que le code SHA-256 est lié. Plus `own` : ce que *notre* fichier
source implémente (à `-O2`, nos fonctions sont inlinées et n'ont plus de symbole).

Faux amis trouvés en relisant les preuves (`present_evidence` dans `build/corpus/gt/*.json`) :
`sodium_runtime_has_aesni` (tester le CPU n'est pas faire de l'AES), `brainpoolP256r1`
(même taille que P-256, autre courbe). **Relire les preuves fait partie de la méthode.**

## 4. Ce que ça révèle déjà

* Liaison statique d'OpenSSL : un programme qui ne fait qu'un SHA-256 contient **11 familles**.
* Liaison dynamique : **0 famille** présente, même si le programme fait de la crypto.
* → La question « quelle crypto est dans ce binaire ? » a deux sens. Le rapport doit dire lequel
  il mesure à chaque fois.

### Piège découvert : le compilateur peut faire disparaître le code
Première campagne : `neg_crc32_bitwise` compilé par **clang -O2** ne contenait *aucun* CRC.
L'entrée (`"123456789"`) étant constante, clang a exécuté la boucle **à la compilation** et
remplacé tout le calcul par le résultat. « Connu par construction » était donc faux pour 2
variantes sur 12. Correction : rendre la longueur `volatile` (le compilateur ne peut plus
présumer sa valeur). Leçon de méthode : **la vérité terrain se vérifie sur le binaire produit**
(désassemblage, ou KAT exécuté sur une entrée non constante), pas seulement sur le source.

## 5. Limites de la vérité terrain (à écrire dans le rapport)

1. Elle dépend des conventions de nommage des bibliothèques (motifs relus à la main).
2. « Présent » ≠ « exécuté » : on ne trace pas l'exécution.
3. La famille est grossière : AES-128 et AES-256 sont la même famille, ChaCha et Salsa aussi.

**Statistiques du jeu de données** : `results/dataset_stats.md` (livrable n°3 de l'énoncé).
