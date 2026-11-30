# Audit ligne à ligne du code produit avec un assistant (énoncé §1.6)

> **État : pré-rempli le 27 novembre 2026 avec l'assistant, À RELIRE ET À VÉRIFIER PAR NOUS.**
> L'énoncé note l'audit : chaque ligne « Vérifié comment » doit pouvoir être refaite par nous à
> l'oral (relancer le test, refaire le calcul à la main sur un exemple). Quand vous avez vérifié
> une ligne vous-mêmes, cochez-la dans la colonne ✔ et notez la date.
>
> Ce fichier est reporté (résumé) dans la section « Usage d'assistants de génération de code et
> audit » du rapport.

Légende : **Réf.** = section de la norme ; **Vérifié comment** = vérification indépendante du code
audité ; **Défaut** = problème trouvé (et correction) ou propriété à connaître.

---

## 1. Code cryptographique du corpus (`corpus/src/`)

### `aes128_core.h` — AES-128 « école »

| Lignes | Ce que ça fait | Réf. | Vérifié comment | Défaut / remarque | ✔ |
|---|---|---|---|---|---|
| 12 `xtime` | multiplie par x (= {02}) dans GF(2⁸) : décalage à gauche, puis XOR 0x1b si le bit 7 était à 1 (réduction modulo x⁸+x⁴+x³+x+1) | FIPS 197 §4.2.1 | exemple de la norme : xtime(0x57) = 0xae, xtime(0xae) = 0x47 | aucun | |
| 15–27 `aes128_key_expansion` | 44 mots de 32 bits ; tous les 4 mots : RotWord, SubWord, XOR Rcon ; Rcon multiplié par x à chaque fois | FIPS 197 §5.2 | KAT annexe C.1 (via `aes128_selftest`) | aucun | |
| 29–47 `aes128_encrypt_block` | AddRoundKey initial, puis 10 tours SubBytes, ShiftRows (ligne r décalée de r), MixColumns (sauf dernier tour), AddRoundKey | FIPS 197 §5.1 | KAT annexe C.1 : 69c4e0d8…c55a | **pas à temps constant** : `sbox[s[i]]` est un accès mémoire qui dépend de la clé (attaque par cache, Bernstein 2005). Acceptable ici : sert seulement à produire un binaire de test, ne protège aucun secret | |
| 35–36 ShiftRows | `s[4c+row] = t[4((c+row) mod 4)+row]` : l'état est rangé colonne par colonne | FIPS 197 §5.1.2 | KAT | aucun | |
| 37–42 MixColumns | forme « x = a0⊕a1⊕a2⊕a3 ; a_i ⊕= x ⊕ xtime(a_i⊕a_{i+1}) », équivalente à la multiplication par la matrice circulante (02 03 01 01) | FIPS 197 §5.1.3 | KAT (une erreur ici ferait échouer le vecteur) | aucun | |
| 49–57 `aes128_selftest` | chiffre le vecteur de l'annexe C.1 et compare | FIPS 197 annexe C.1 | exécuté par `make corpus` sur 36 binaires (ref_aes128, trap_runtime_sbox, trap_xor_sbox × 12 variantes) | aucun | |

### `ref_sha256.c` — SHA-256 « école »

| Lignes | Ce que ça fait | Réf. | Vérifié comment | Défaut / remarque | ✔ |
|---|---|---|---|---|---|
| 6–14 `K[64]` | constantes de tour | FIPS 180-4 §4.2.2 | égales à `hashes.sha256_k()` (recalcul par racine cubique entière), test `test_sha256_constants_fips180_4` | aucun | |
| 18–37 `compress` | expansion du message (σ0, σ1), 64 tours (Σ0, Σ1, Ch, Maj), ajout à l'état | FIPS 180-4 §6.2.2 | KAT « abc » = ba7816bf… | aucun | |
| 40–50 `sha256_short` | remplissage d'un **seul** bloc : message, 0x80, zéros, longueur en bits sur 64 bits big-endian | FIPS 180-4 §5.1.1 | KAT « abc » | **défaut trouvé et corrigé** : la longueur n n'était pas vérifiée ; n ≥ 56 écrasait le champ longueur, n > 63 débordait de `blk[64]`. Désormais `if (n > 55) return -1;` | |

### `ref_chacha20.c`

| Lignes | Ce que ça fait | Réf. | Vérifié comment | Défaut / remarque | ✔ |
|---|---|---|---|---|---|
| 7–8 `QR` | quart de tour : add, xor, rotation 16, 12, 8, 7 | RFC 8439 §2.1 | KAT §2.4.2 | macro qui évalue plusieurs fois ses arguments : sans danger ici (arguments sans effet de bord) | |
| 12–26 `chacha20_block` | état = constantes « expand 32-byte k » ‖ clé ‖ compteur ‖ nonce ; 10 doubles tours (colonnes puis diagonales) ; ajout de l'état initial ; sortie little-endian | RFC 8439 §2.3 | KAT §2.4.2 : 16 premiers octets du chiffré 6e2e359a… | seul le premier bloc est vérifié (suffisant pour le corpus) | |

### `trap_aesni.c`, `trap_runtime_sbox.c`, `trap_xor_sbox.c`

| Fichier, lignes | Ce que ça fait | Réf. | Vérifié comment | Défaut / remarque | ✔ |
|---|---|---|---|---|---|
| `trap_aesni.c` 11–17 `expand_step` | `aeskeygenassist` calcule SubWord(RotWord(w))⊕Rcon ; les trois XOR décalés calculent w[i] = w[i−4] ⊕ … | FIPS 197 §5.2 ; Gueron 2010 | KAT C.1 (même chiffré que l'AES logiciel) | test sauté proprement si le CPU n'a pas AES-NI (0 fois sur notre machine) | |
| `trap_aesni.c` 26–32 | 9 × `aesenc` + `aesenclast` | Gueron 2010 | KAT C.1 | aucun | |
| `trap_runtime_sbox.c` 7–24 | S-box calculée : inverse par 254 multiplications (a²⁵⁴ = a⁻¹), puis transformation affine | FIPS 197 §5.1.1 | KAT C.1 | lent (256 × 254 multiplications) mais sans importance | |
| `trap_xor_sbox.c` 7–30 | table stockée XOR 0xA5, démasquée au démarrage ; `volatile` empêche le compilateur de replier le XOR | — | KAT C.1 ; la table masquée = `[v ^ 0xA5 for v in sbox()]` | aucun | |

### Programmes de bibliothèque (`ossl_*`, `sodium_*`, `mbed_*`, `bear_*`)

| Programme | API appelée / paramètres | Vérifié comment | Défaut / remarque | ✔ |
|---|---|---|---|---|
| `ossl_aes256gcm` | `EVP_aes_256_gcm`, clé 256 bits, IV 96 bits, tag 16 octets | KAT GCM test case 14 (McGrew-Viega) | clé et IV nuls : imposés par le vecteur de test, à ne jamais réutiliser en vrai | |
| `ossl_chacha20poly1305` | `EVP_chacha20_poly1305`, nonce 96 bits | aller-retour + rejet d'un chiffré modifié | nonce fixe : acceptable pour un test unique | |
| `ossl_rsa2048_sign` | `EVP_PKEY_Q_keygen("RSA", 2048)`, `EVP_DigestSign` SHA-256 | signature puis vérification | **corrigé** : le bourrage PKCS#1 v1.5 dépendait de la valeur par défaut ; désormais `EVP_PKEY_CTX_set_rsa_padding(..., RSA_PKCS1_PADDING)` explicite | |
| `ossl_ecdsa_p256` | `EVP_PKEY_Q_keygen("EC", "P-256")`, SHA-256 | signature puis vérification | usage indirect déclaré : nonce dérivé avec SHA-512 (`BN_generate_dsa_nonce`), aléa CTR-DRBG AES-256. **À vérifier dans les sources d'OpenSSL 3.0** (`crypto/ec/ecdsa_ossl.c`, `crypto/rand/`) | |
| `ossl_x25519` | 2 paires X25519, dérivation croisée | secrets identiques | — | |
| `sodium_aes256gcm` | `crypto_aead_aes256gcm_*` | KAT GCM test case 14 | n'existe qu'avec AES-NI | |
| `sodium_*` (autres) | ChaCha20-Poly1305 IETF, SHA-256, Ed25519 | KAT ou aller-retour + rejet | Ed25519 utilise SHA-512 (RFC 8032 §5.1.6) | |
| `mbed_aes128cbc` | `mbedtls_aes_setkey_enc` 128, `mbedtls_aes_crypt_cbc`, 1 bloc | KAT SP 800-38A F.2.1 | pas de bourrage (exactement un bloc) | |
| `mbed_rsa2048_sign` / `mbed_ecdsa_p256` | PKCS#1 v1.5 SHA-256 ; ECDSA P-256 ; CTR_DRBG + entropie | signature puis vérification | usage indirect AES (CTR_DRBG) et SHA-512 (accumulateur d'entropie) : **à vérifier dans `library/ctr_drbg.c` et `library/entropy.c`** | |
| `bear_aes_ct_cbc` | `br_aes_ct_cbcenc_*` | KAT SP 800-38A F.2.1 | AES bitslicé : aucune S-box en mémoire | |

---

## 2. Calcul des constantes du détecteur (`cryptodetect/signatures/`)

Principe vérifié pour toutes : **aucune constante n'est recopiée**, chacune est recalculée puis
comparée à la norme par `tests/test_signatures.py` (27 tests au total avec `test_scanner.py`).

| Fichier, fonction | Formule | Réf. | Test qui la valide | Défaut / remarque | ✔ |
|---|---|---|---|---|---|
| `aes.py` `gmul` (17) | multiplication « paysanne russe » dans GF(2⁸), réduction par 0x11b | FIPS 197 §4.2 | `test_gf256_inverse` (0x57·0x83 = 0xc1) | aucun | |
| `aes.py` `ginv` (29) | a⁻¹ = a²⁵⁴ (groupe multiplicatif d'ordre 255), exponentiation rapide ; ginv(0) = 0 | FIPS 197 §5.1.1 | `test_gf256_inverse` (a·a⁻¹ = 1 pour tout a ≠ 0) | aucun | |
| `aes.py` `sbox` (47) | inverse puis affine b⊕rotl1⊕rotl2⊕rotl3⊕rotl4⊕0x63 | FIPS 197 §5.1.1 | `test_aes_sbox_matches_fips197_figure7`, pas de point fixe | aucun | |
| `aes.py` `te0`/`td0` (63, 68) | (02·S, S, S, 03·S) ; (0e·Si, 09·Si, 0d·Si, 0b·Si) | Daemen-Rijmen §4.2 | `test_te0_first_entry` | aucun | |
| `hashes.py` `primes` (28) | division par les premiers déjà trouvés | — | indirect (toutes les constantes SHA) | suffisant pour n ≤ 80 | |
| `hashes.py` `icbrt` (38) | racine cubique entière par Newton, puis ajustement exact | — | `test_sha256_constants_fips180_4`, `test_sha512_…` | aucun | |
| `hashes.py` `frac_sqrt`/`frac_cbrt` (53, 58) | ⌊frac(√p)·2ᵇ⌋ = ⌊√(p·2²ᵇ)⌋ mod 2ᵇ (arithmétique entière exacte) | FIPS 180-4 §4.2 | idem | aucun | |
| `hashes.py` `sha1_k` (69) | ⌊2³⁰·√n⌋ = isqrt(n·2⁶⁰) | FIPS 180-4 §4.2.1 | `test_sha1_and_md5` | aucun | |
| `hashes.py` `md5_t` (72) | ⌊2³²·|sin(i+1)|⌋ en flottant double | RFC 1321 §3.4 | `test_md5_table_complete_rfc1321` (les 64 valeurs) | flottant : risque d'arrondi théorique, écarté par le test complet | |
| `crc.py` `crc_table` (17) | 8 décalages à droite, XOR du polynôme réfléchi si le bit sortant vaut 1 | IEEE 802.3 | `test_crc32_table` (valeur de contrôle CBF43926) | aucun | |
| `ecc.py` constantes | P-256, P-384, secp256k1 : G sur la courbe ; d = −121665/121666 ; √−1 ; limbs ref10 et radix 2⁵¹ | SP 800-186, SEC 2, RFC 7748/8032 | `test_nist_curves_are_consistent`, `test_ed25519_constants` | aucun | |
| `rsa.py` DigestInfo | préfixes DER | RFC 8017 §9.2 note 1 | `test_rsa_digestinfo_sha256_is_der` | aucun | |

---

## 3. Moteur de détection (non cryptographique, défauts trouvés)

| Fichier | Défaut trouvé | Conséquence | Correction | ✔ |
|---|---|---|---|---|
| `detector.py` `scan` | tout hit dans une section exécutable recevait « référencé » d'office, comme un immédiat | les tables qu'OpenSSL range dans `.text` échappaient au filtre de références | `Hit.is_table` : seules les constantes éparses (immédiats) sont référencées par définition ; test `test_immediates_are_not_tables_but_tables_in_code_are` | |
| `base.py` `ChunkSig`, `ecc.py` `CurveSig` | morceaux de table cherchés n'importe où dans la section ; étendue du hit = du premier au dernier | un hit pouvait couvrir des centaines de Kio et être « référencé » par n'importe quelle instruction | recherche dans une fenêtre bornée (`best_window`) ; tests `test_chunks_far_apart_…`, `test_curve_parameters_must_be_close` | |
| `detector.py` `predict` | `--no-code` + mode par défaut : « référencé » vaut `None`, donc tout était filtré | `scan --no-code` n'annonçait jamais rien | ne filtrer que si `referenced is False` ; test `test_no_code_mode_keeps_constants` | |
| `__main__.py` `batch` | une exception sur un fichier arrêtait tout le lot | un fichier non ELF dans le dossier faisait planter `make detect` | erreur capturée par fichier, écrite dans son JSON | |
| `corpus/build.py` | `TimeoutExpired` non capturée | un programme bloqué arrêtait la construction du corpus | capturée, binaire marqué `run_failed` | |
| `code.py` (limite, non corrigée) | en non-PIE, un immédiat numérique dans [lo, hi) est pris pour une adresse | quelques références fictives possibles | signalé dans le rapport (Limites) | |

## 4. Protocole (défauts de méthode trouvés et corrigés)

| Défaut | Correction |
|---|---|
| L'axe compilateur/optimisation ne recompilait aucune bibliothèque : 72 % des détections portaient sur des octets identiques dans toutes les variantes | mbedTLS et BearSSL compilés une fois par compilateur × niveau (Dockerfile) ; analyse par axe restreinte aux binaires concernés |
| Moyenne « micro » seule, dominée par OpenSSL statique | ajout de la moyenne « macro » par programme, avec intervalle bootstrap |
| Marge du filtre réglée et évaluée sur le même piège | piège témoin `trap_dead_sha256`, jamais utilisé pour le réglage |
| Peu de vrais négatifs réalistes | `neg_sqlite`, `neg_png` |
| Versions des paquets Ubuntu non figées | versions exactes dans le Dockerfile |
