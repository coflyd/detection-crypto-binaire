# Résultats (fichier généré par `make eval`, ne pas éditer)

324 binaires, 11 familles crypto évaluées (CRC exclu des métriques), bootstrap par programme (grappes) B=1000, graine 42.

## Tableau principal

| Système | Vérité | Familles | TP | FP | FN | Précision [IC 95 %] | Rappel [IC 95 %] | F1 |
|---|---|---|---|---|---|---|---|---|
| constantes | present | toutes | 714 | 0 | 54 | 1.000 [1.000 ; 1.000] | 0.930 [0.846 ; 0.982] | 0.964 |
| constantes + références | present | toutes | 618 | 0 | 150 | 1.000 [1.000 ; 1.000] | 0.805 [0.721 ; 0.871] | 0.892 |
| constantes + opcodes | present | toutes | 738 | 0 | 30 | 1.000 [1.000 ; 1.000] | 0.961 [0.900 ; 1.000] | 0.980 |
| complet (+réf. +opcodes +imports) | present | toutes | 642 | 108 | 126 | 0.856 [0.804 ; 0.895] | 0.836 [0.771 ; 0.901] | 0.846 |
| YARA findcrypt3 | present | toutes | 414 | 18 | 354 | 0.958 [0.898 ; 1.000] | 0.539 [0.491 ; 0.584] | 0.690 |
| constantes | present | couvertes par YARA | 474 | 0 | 54 | 1.000 [1.000 ; 1.000] | 0.898 [0.782 ; 0.972] | 0.946 |
| constantes + références | present | couvertes par YARA | 462 | 0 | 66 | 1.000 [1.000 ; 1.000] | 0.875 [0.746 ; 0.957] | 0.933 |
| constantes + opcodes | present | couvertes par YARA | 498 | 0 | 30 | 1.000 [1.000 ; 1.000] | 0.943 [0.860 ; 1.000] | 0.971 |
| complet (+réf. +opcodes +imports) | present | couvertes par YARA | 486 | 102 | 42 | 0.827 [0.770 ; 0.870] | 0.920 [0.826 ; 0.989] | 0.871 |
| YARA findcrypt3 | present | couvertes par YARA | 414 | 18 | 114 | 0.958 [0.898 ; 1.000] | 0.784 [0.687 ; 0.852] | 0.863 |
| constantes | used | toutes | 198 | 516 | 234 | 0.277 [0.200 ; 0.396] | 0.458 [0.369 ; 0.534] | 0.346 |
| constantes + références | used | toutes | 198 | 420 | 234 | 0.320 [0.240 ; 0.446] | 0.458 [0.369 ; 0.534] | 0.377 |
| constantes + opcodes | used | toutes | 222 | 516 | 210 | 0.301 [0.224 ; 0.430] | 0.514 [0.443 ; 0.593] | 0.379 |
| complet (+réf. +opcodes +imports) | used | toutes | 330 | 420 | 102 | 0.440 [0.355 ; 0.571] | 0.764 [0.672 ; 0.875] | 0.558 |
| YARA findcrypt3 | used | toutes | 156 | 276 | 276 | 0.361 [0.263 ; 0.490] | 0.361 [0.286 ; 0.438] | 0.361 |
| constantes | used | couvertes par YARA | 174 | 300 | 210 | 0.367 [0.265 ; 0.517] | 0.453 [0.354 ; 0.537] | 0.406 |
| constantes + références | used | couvertes par YARA | 174 | 288 | 210 | 0.377 [0.270 ; 0.532] | 0.453 [0.354 ; 0.537] | 0.411 |
| constantes + opcodes | used | couvertes par YARA | 198 | 300 | 186 | 0.398 [0.293 ; 0.544] | 0.516 [0.435 ; 0.603] | 0.449 |
| complet (+réf. +opcodes +imports) | used | couvertes par YARA | 300 | 288 | 84 | 0.510 [0.409 ; 0.661] | 0.781 [0.688 ; 0.883] | 0.617 |
| YARA findcrypt3 | used | couvertes par YARA | 156 | 276 | 228 | 0.361 [0.263 ; 0.490] | 0.406 [0.318 ; 0.500] | 0.382 |

## Par famille (vérité : présence)

| Famille | constantes P / R | complet P / R | YARA P / R |
|---|---|---|---|
| AES | 1.000 / 0.591 | 0.789 / 0.682 | 1.000 / 0.591 |
| SHA1 | 1.000 / 1.000 | 1.000 / 1.000 | 1.000 / 1.000 |
| SHA256 | 1.000 / 1.000 | 0.636 / 1.000 | 0.824 / 1.000 |
| SHA512 | 1.000 / 1.000 | 0.833 / 1.000 | 1.000 / 1.000 |
| MD5 | 1.000 / 1.000 | 1.000 / 1.000 | 1.000 / 1.000 |
| CHACHA20 | 1.000 / 1.000 | 0.882 / 1.000 | 1.000 / 0.933 |
| RSA | 1.000 / 1.000 | 0.900 / 1.000 | n/d / 0.000 |
| P256 | 1.000 / 1.000 | 1.000 / 1.000 | n/d / 0.000 |
| P384 | 1.000 / 1.000 | 1.000 / 0.222 | n/d / 0.000 |
| SECP256K1 | 1.000 / 1.000 | 1.000 / 0.222 | n/d / 0.000 |
| CURVE25519 | 1.000 / 1.000 | 0.929 / 1.000 | n/d / 0.000 |

## Par famille (vérité : usage)

| Famille | constantes P / R | complet P / R | YARA P / R |
|---|---|---|---|
| AES | 0.615 / 0.308 | 0.842 / 0.615 | 0.615 / 0.308 |
| SHA1 | 0.000 / n/d | 0.000 / n/d | 0.000 / n/d |
| SHA256 | 0.714 / 0.556 | 0.818 / 1.000 | 0.588 / 0.556 |
| SHA512 | 0.500 / 0.500 | 0.583 / 0.700 | 0.500 / 0.500 |
| MD5 | 0.000 / n/d | 0.000 / n/d | 0.000 / n/d |
| CHACHA20 | 0.267 / 0.667 | 0.353 / 1.000 | 0.214 / 0.500 |
| RSA | 0.222 / 0.500 | 0.300 / 0.750 | n/d / 0.000 |
| P256 | 0.222 / 0.500 | 0.222 / 0.500 | n/d / 0.000 |
| P384 | 0.000 / n/d | 0.000 / n/d | n/d / n/d |
| SECP256K1 | 0.000 / n/d | 0.000 / n/d | n/d / n/d |
| CURVE25519 | 0.154 / 0.500 | 0.214 / 0.750 | n/d / 0.000 |

## Rappel par axe (constantes, vérité : présence)

- **opt** : O0 P=1.000 R=0.930, O2 P=1.000 R=0.930, Os P=1.000 R=0.930
- **compiler** : clang P=1.000 R=0.930, gcc P=1.000 R=0.930
- **link** : dynamic P=1.000 R=0.571, static P=1.000 R=0.950
- **lib** : bearssl P=1.000 R=0.500, mbedtls P=1.000 R=0.958, none P=1.000 R=0.571, openssl P=1.000 R=1.000, sodium P=1.000 R=0.909, zlib P=n/d R=n/d

## Sensibilité à la marge du filtre de références

| marge (o) | P usage | R usage | R présence | FP table morte |
|---|---|---|---|---|
| 0 | 0.320 | 0.458 | 0.805 | 0/12 |
| 8 | 0.319 | 0.458 | 0.809 | 3/12 |
| 16 | 0.299 | 0.458 | 0.863 | 3/12 |
| 24 | 0.298 | 0.458 | 0.866 | 5/12 |
| 32 | 0.298 | 0.458 | 0.866 | 5/12 |
| 40 | 0.280 | 0.458 | 0.922 | 6/12 |
| 48 | 0.280 | 0.458 | 0.922 | 6/12 |
| 56 | 0.279 | 0.458 | 0.923 | 7/12 |
| 64 | 0.279 | 0.458 | 0.924 | 8/12 |
| 96 | 0.278 | 0.458 | 0.926 | 9/12 |
| 128 | 0.278 | 0.458 | 0.926 | 9/12 |
| 256 | 0.278 | 0.458 | 0.926 | 9/12 |
| 512 | 0.278 | 0.458 | 0.926 | 9/12 |
| 1024 | 0.278 | 0.458 | 0.926 | 9/12 |

## CRC : reconnu, et jamais annoncé comme de la crypto

- binaires contenant un CRC-32 : 18 ; reconnu (famille CRC32, non crypto) : nous 18/18, YARA 18/18
- témoins négatifs (`neg_*`) où une famille CRYPTO est annoncée à tort : 0

## Règles YARA déclenchées hors de nos familles (bruit à trier)

- `Big_Numbers1` : 198 binaires
- `Big_Numbers3` : 90 binaires
- `RIPEMD160_Constants` : 54 binaires
- `BASE64_table` : 42 binaires
- `BLOWFISH_Constants` : 42 binaires
- `DES_Long` : 42 binaires
- `TEA_DELTA` : 42 binaires
- `WHIRLPOOL_Constants` : 42 binaires
- `Big_Numbers4` : 24 binaires
- `Big_Numbers2` : 12 binaires
- `Big_Numbers5` : 12 binaires
- `DES_sbox` : 12 binaires

Figures : `results/figures/`. Erreurs détaillées : `results/errors.md`.
