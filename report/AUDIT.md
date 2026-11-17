# Audit ligne à ligne du code assisté par IA (à remplir — J14)

> C'est **l'audit qui est noté** (énoncé §1.6). Modèle à suivre pour chaque fichier. Un défaut
> trouvé et corrigé rapporte des points ; du code correct qu'on ne sait pas expliquer n'en rapporte pas.

## Modèle

### `chemin/du/fichier` (lignes a–b)
| Lignes | Ce que ça fait | Référence | Vérifié comment | Défaut / remarque |
|---|---|---|---|---|
| 12–18 | … | FIPS 197 §5.1.1 | test `test_aes_sbox_matches_fips197_figure7` | aucun |

---

## `corpus/src/aes128_core.h`
| Lignes | Ce que ça fait | Référence | Vérifié comment | Défaut / remarque |
|---|---|---|---|---|
| `xtime` | | FIPS 197 §4.2.1 | | |
| `aes128_key_expansion` | | FIPS 197 §5.2 | | |
| `aes128_encrypt_block` | | FIPS 197 §5.1 | | accès mémoire dépendant de la clé : pas à temps constant (à justifier) |
| `aes128_selftest` | | FIPS 197 annexe C.1 | | |

## `corpus/src/ref_sha256.c`
_(à remplir : `compress`, `sha256_short` — limite : messages < 56 octets seulement, à signaler)_

## `corpus/src/ref_chacha20.c`
_(à remplir)_

## `corpus/src/trap_aesni.c`
_(à remplir : expansion de clé avec `aeskeygenassist`, ordre des tours)_

## Programmes de bibliothèque (`ossl_*`, `sodium_*`, `mbed_*`, `bear_*`)
_(à remplir : pour chacun, algorithme / clé / mode / padding effectivement demandés à l'API, valeurs
de retour vérifiées, usages indirects déclarés dans `manifest.json` justifiés par le code source de
la bibliothèque)_

## `cryptodetect/signatures/*.py`
_(à remplir : pour chaque fonction de calcul de constante, la formule de la norme et le test qui la valide)_
