# Fiches de signatures (générées par `python3 -m cryptodetect signatures --md`)

Chaque signature dit d'où vient la constante et cite sa source primaire. Les valeurs ne sont jamais recopiées : elles sont recalculées dans `cryptodetect/signatures/` et vérifiées par `tests/test_signatures.py`.


## AES — AES (FIPS 197), toutes tailles de clé et modes

### `aes.sbox` — S-box AES (256 octets)

- **Origine** : Inverse dans GF(2^8) suivi d'une transformation affine (constante 0x63).
- **Source** : NIST FIPS 197 (2001, rév. 2023), §5.1.1 et §5.3.2 ; Daemen & Rijmen, The Design of Rijndael, 2002
- **Type** : `BytesSig`, confiance **high**

### `aes.inv_sbox` — S-box inverse AES (256 octets)

- **Origine** : Permutation réciproque de la S-box, utilisée par le déchiffrement (InvSubBytes).
- **Source** : NIST FIPS 197 (2001, rév. 2023), §5.1.1 et §5.3.2 ; Daemen & Rijmen, The Design of Rijndael, 2002
- **Type** : `BytesSig`, confiance **high**

### `aes.te0` — T-table de chiffrement Te0 (256 mots de 32 bits)

- **Origine** : Fusion SubBytes+MixColumns : colonne (02,01,01,03)·S[x].
- **Source** : NIST FIPS 197 (2001, rév. 2023), §5.1.1 et §5.3.2 ; Daemen & Rijmen, The Design of Rijndael, 2002
- **Type** : `WordSetSig`, confiance **high**

### `aes.td0` — T-table de déchiffrement Td0 (256 mots de 32 bits)

- **Origine** : Fusion InvSubBytes+InvMixColumns : colonne (0e,09,0d,0b)·Si[x].
- **Source** : NIST FIPS 197 (2001, rév. 2023), §5.1.1 et §5.3.2 ; Daemen & Rijmen, The Design of Rijndael, 2002
- **Type** : `WordSetSig`, confiance **high**


## SHA256 — SHA-224 / SHA-256 (FIPS 180-4)

### `sha256.h0` — Valeurs initiales SHA-256 (8 mots)

- **Origine** : Partie fractionnaire de sqrt des 8 premiers nombres premiers (partagées avec BLAKE2s).
- **Source** : NIST FIPS 180-4 (2015), §4.2 et §5.3
- **Type** : `WordSetSig`, confiance **low**
- **Ignorée si englobée par** : sha512.h0

### `sha224.h0` — Valeurs initiales SHA-224 (8 mots)

- **Origine** : 32 bits de poids faible de sqrt des premiers n°9 à 16.
- **Source** : NIST FIPS 180-4 (2015), §4.2 et §5.3
- **Type** : `WordSetSig`, confiance **high**
- **Ignorée si englobée par** : sha384.h0

### `sha256.k` — Table K de SHA-256 (64 mots)

- **Origine** : Partie fractionnaire de cbrt des 64 premiers nombres premiers.
- **Source** : NIST FIPS 180-4 (2015), §4.2 et §5.3
- **Type** : `ChunkSig`, confiance **high**

### `sha256.k_imm` — Constantes K de SHA-256 en immédiats

- **Origine** : Mêmes constantes, encodées dans les instructions d'une boucle déroulée.
- **Source** : NIST FIPS 180-4 (2015), §4.2 et §5.3
- **Type** : `WordSetSig`, confiance **medium**
- **Ignorée si englobée par** : sha512.k, sha512.k_imm


## SHA512 — SHA-384 / SHA-512 (FIPS 180-4)

### `sha512.h0` — Valeurs initiales SHA-512 (8 mots de 64 bits)

- **Origine** : sqrt des 8 premiers nombres premiers, sur 64 bits (partagées avec BLAKE2b).
- **Source** : NIST FIPS 180-4 (2015), §4.2 et §5.3
- **Type** : `WordSetSig`, confiance **low**

### `sha384.h0` — Valeurs initiales SHA-384 (8 mots de 64 bits)

- **Origine** : sqrt des premiers n°9 à 16, sur 64 bits.
- **Source** : NIST FIPS 180-4 (2015), §4.2 et §5.3
- **Type** : `WordSetSig`, confiance **high**

### `sha512.k` — Table K de SHA-512 (80 mots de 64 bits)

- **Origine** : cbrt des 80 premiers nombres premiers, sur 64 bits.
- **Source** : NIST FIPS 180-4 (2015), §4.2 et §5.3
- **Type** : `ChunkSig`, confiance **high**

### `sha512.k_imm` — Constantes K de SHA-512 en immédiats

- **Origine** : Mêmes constantes 64 bits encodées dans les instructions (movabs).
- **Source** : NIST FIPS 180-4 (2015), §4.2 et §5.3
- **Type** : `WordSetSig`, confiance **medium**


## SHA1 — SHA-1 (FIPS 180-4)

### `sha1.k` — Constantes de tour SHA-1 (4 mots)

- **Origine** : floor(2^30·sqrt(2)), sqrt(3), sqrt(5), sqrt(10).
- **Source** : NIST FIPS 180-4 (2015), §4.2 et §5.3
- **Type** : `WordSetSig`, confiance **medium**

### `sha1.iv` — Valeurs initiales SHA-1 (5 mots)

- **Origine** : Motif 0123456789abcdeffedcba9876543210f0e1d2c3 ; les 4 premiers sont ceux de MD5.
- **Source** : NIST FIPS 180-4 (2015), §4.2 et §5.3
- **Type** : `WordSetSig`, confiance **medium**


## MD5 — MD5 (RFC 1321)

### `md5.t` — Table T de MD5 (64 mots)

- **Origine** : floor(2^32·|sin(i+1)|) : sin est la définition même de la constante.
- **Source** : R. Rivest, RFC 1321 (1992), §3.4
- **Type** : `WordSetSig`, confiance **high**


## CHACHA20 — ChaCha20 / Salsa20 (RFC 8439 ; constante partagée)

### `chacha.sigma` — Constante "expand 32-byte k" (16 octets)

- **Origine** : 4 premiers mots de l'état ChaCha/Salsa pour une clé de 256 bits.
- **Source** : RFC 8439 (2018) §2.3 ; D. J. Bernstein, « ChaCha, a variant of Salsa20 », SASC 2008
- **Type** : `BytesSig`, confiance **high**

### `chacha.tau` — Constante "expand 16-byte k" (16 octets)

- **Origine** : Variante pour clé de 128 bits (Salsa20/ChaCha 128).
- **Source** : RFC 8439 (2018) §2.3 ; D. J. Bernstein, « ChaCha, a variant of Salsa20 », SASC 2008
- **Type** : `BytesSig`, confiance **medium**

### `chacha.sigma_imm` — Constante sigma en 4 immédiats 32 bits

- **Origine** : Même constante écrite mot à mot par des mov imm32.
- **Source** : RFC 8439 (2018) §2.3 ; D. J. Bernstein, « ChaCha, a variant of Salsa20 », SASC 2008
- **Type** : `WordSetSig`, confiance **high**


## RSA — RSA (RFC 8017)

### `rsa.digestinfo` — Préfixes DigestInfo PKCS#1 v1.5

- **Origine** : En-tête DER constant de la signature RSA PKCS#1 v1.5 pour chaque hachage.
- **Source** : RFC 8017 (2016) §9.2 note 1, annexe A.1 et A.2.4 ; X.690 (DER)
- **Type** : `BytesSig`, confiance **high**

### `rsa.oid` — OID rsaEncryption (DER)

- **Origine** : Identifiant d'algorithme RSA dans les structures X.509 / PKCS#8.
- **Source** : RFC 8017 (2016) §9.2 note 1, annexe A.1 et A.2.4 ; X.690 (DER)
- **Type** : `BytesSig`, confiance **medium**

### `rsa.e65537_der` — Exposant public 65537 encodé en DER

- **Origine** : INTEGER 02 03 01 00 01 : e = 65537 dans une clé publique sérialisée.
- **Source** : RFC 8017 (2016) §9.2 note 1, annexe A.1 et A.2.4 ; X.690 (DER)
- **Type** : `BytesSig`, confiance **low**

### `rsa.e65537_imm` — Exposant public 65537 en immédiat

- **Origine** : 0x00010001 : trop banal pour conclure seul.
- **Source** : RFC 8017 (2016) §9.2 note 1, annexe A.1 et A.2.4 ; X.690 (DER)
- **Type** : `WordSetSig`, confiance **low**


## P256 — Courbe NIST P-256 / secp256r1 (SP 800-186)

### `ecc.p256` — Paramètres de domaine P-256

- **Origine** : p = 2^256-2^224+2^192+2^96-1 (premier de Solinas), b, n, G.
- **Source** : NIST SP 800-186 (2023) §3.2.1 ; FIPS 186-5
- **Type** : `CurveSig`, confiance **high**


## P384 — Courbe NIST P-384 / secp384r1 (SP 800-186)

### `ecc.p384` — Paramètres de domaine P-384

- **Origine** : p = 2^384-2^128-2^96+2^32-1, b, n, G.
- **Source** : NIST SP 800-186 (2023) §3.2.1 ; FIPS 186-5
- **Type** : `CurveSig`, confiance **high**


## SECP256K1 — Courbe secp256k1 (SEC 2)

### `ecc.secp256k1` — Paramètres de domaine secp256k1

- **Origine** : p = 2^256-2^32-977, y^2 = x^3+7 (courbe de Koblitz), n, G.
- **Source** : Certicom, SEC 2 v2.0 (2010) §2.4.1
- **Type** : `CurveSig`, confiance **high**


## CURVE25519 — Curve25519 / X25519 / Ed25519 (RFC 7748, RFC 8032)

### `ecc.25519` — Constantes Curve25519/Ed25519 (entiers 255 bits)

- **Origine** : p = 2^255-19, d = -121665/121666 mod p, ordre L du sous-groupe.
- **Source** : RFC 7748 (2016) §4.1 ; RFC 8032 (2017) §5.1
- **Type** : `CurveSig`, confiance **high**

### `ecc.25519_fe51` — Constantes Ed25519 en radix 2^51 (fe51)

- **Origine** : d, 2d et sqrt(-1) découpés en 5 limbs de 51 bits (arithmétique 64 bits rapide).
- **Source** : RFC 7748 (2016) §4.1 ; RFC 8032 (2017) §5.1
- **Type** : `WordSetSig`, confiance **high**

### `ecc.25519_ref10` — Constante d d'Ed25519 en radix 2^25.5 (ref10)

- **Origine** : d découpé en 10 limbs signés de 26/25 bits (int32).
- **Source** : RFC 7748 (2016) §4.1 ; RFC 8032 (2017) §5.1
- **Type** : `WordSetSig`, confiance **high**

### `ecc.25519_scred` — Constantes de réduction modulo L (sc_reduce)

- **Origine** : delta = L - 2^252 en base 2^21 ; multiplicateurs immédiats de la réduction des scalaires.
- **Source** : RFC 7748 (2016) §4.1 ; RFC 8032 (2017) §5.1
- **Type** : `WordSetSig`, confiance **medium**


## CRC32 — CRC-32 / CRC-32C : code détecteur d'erreurs, PAS de la crypto

### `crc32.table` — Table CRC-32 (256 mots)

- **Origine** : Restes des octets 0..255 par le polynôme réfléchi 0xEDB88320.
- **Source** : IEEE Std 802.3 (CRC-32) ; RFC 3720 annexe B.4 (CRC-32C) ; Castagnoli et al., IEEE ToC 1993
- **Type** : `ChunkSig`, confiance **high**

### `crc32c.table` — Table CRC-32C (256 mots)

- **Origine** : Restes des octets 0..255 par le polynôme réfléchi 0x82F63B78.
- **Source** : IEEE Std 802.3 (CRC-32) ; RFC 3720 annexe B.4 (CRC-32C) ; Castagnoli et al., IEEE ToC 1993
- **Type** : `ChunkSig`, confiance **high**

### `crc32.poly_imm` — Polynôme CRC-32 réfléchi en immédiat

- **Origine** : 0xEDB88320 utilisé par une implémentation bit à bit.
- **Source** : IEEE Std 802.3 (CRC-32) ; RFC 3720 annexe B.4 (CRC-32C) ; Castagnoli et al., IEEE ToC 1993
- **Type** : `WordSetSig`, confiance **medium**

