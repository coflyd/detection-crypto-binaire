# Statistiques du jeu de données (généré par `make eval`)

- Programmes sources : **27**
- Variantes construites : **324** ; compilées et exécutées avec succès : **324**
- Vecteurs de test sautés faute d'AES-NI sur la machine : 0
- Taille des binaires strippés : min 14 Kio, médiane 352 Kio, max 5121 Kio, total 312.3 Mio

**Répartition par lib** : bearssl = 24, mbedtls = 48, none = 108, openssl = 84, sodium = 48, zlib = 12

**Répartition par role** : base = 36, lib = 180, negatif = 36, piege = 72

**Répartition par compiler** : clang = 162, gcc = 162

**Répartition par opt** : O0 = 108, O2 = 108, Os = 108

**Répartition par link** : dynamic = 162, static = 162

## Familles par binaire

| Famille | binaires où elle est PRÉSENTE | où elle est UTILISÉE |
|---|---|---|
| AES | 132 | 156 |
| SHA1 | 54 | 0 |
| SHA256 | 84 | 108 |
| SHA512 | 60 | 60 |
| MD5 | 54 | 0 |
| CHACHA20 | 90 | 36 |
| RSA | 54 | 24 |
| P256 | 54 | 24 |
| P384 | 54 | 0 |
| SECP256K1 | 54 | 0 |
| CURVE25519 | 78 | 24 |
| CRC32 | 18 | 24 |

## Programmes

| Programme | Bibliothèque | Rôle | Utilise | Détail |
|---|---|---|---|---|
| `bear_aes_ct_cbc` | bearssl | piege | AES | AES-128-CBC bitslicé (aes_ct), KAT SP 800-38A |
| `bear_sha256` | bearssl | lib | SHA256 | SHA-256 |
| `mbed_aes128cbc` | mbedtls | lib | AES | AES-128-CBC, KAT SP 800-38A |
| `mbed_ecdsa_p256` | mbedtls | lib | AES, P256, SHA256, SHA512 | ECDSA P-256 ; CTR_DRBG ; entropie SHA-512 |
| `mbed_rsa2048_sign` | mbedtls | lib | AES, RSA, SHA256, SHA512 | RSA-2048 PKCS#1 v1.5 ; CTR_DRBG (AES-256) ; accumulateur d'entropie SHA-512 |
| `mbed_sha256` | mbedtls | lib | SHA256 | SHA-256 |
| `neg_crc32_bitwise` | none | negatif | CRC32 | CRC-32 bit à bit (polynôme en immédiat) |
| `neg_crc32_zlib` | zlib | negatif | CRC32 | CRC-32 via zlib (table) |
| `neg_none` | none | negatif | — | aucune crypto |
| `ossl_aes256gcm` | openssl | lib | AES | AES-256-GCM, IV 96 bits, tag 128 bits |
| `ossl_chacha20poly1305` | openssl | lib | CHACHA20 | ChaCha20-Poly1305 AEAD, clé 256 bits |
| `ossl_ecdsa_p256` | openssl | lib | AES, P256, SHA256, SHA512 | ECDSA P-256 + SHA-256 ; SHA-512 pour le nonce (BN_generate_dsa_nonce) ; AES via DRBG |
| `ossl_rsa2048_sign` | openssl | lib | AES, RSA, SHA256 | RSA-2048 e=65537, PKCS#1 v1.5 + SHA-256 ; AES via le DRBG CTR par défaut d'OpenSSL 3 |
| `ossl_sha256` | openssl | lib | SHA256 | SHA-256 (EVP_Digest) |
| `ossl_sha512` | openssl | lib | SHA512 | SHA-512 (EVP_Digest) |
| `ossl_x25519` | openssl | lib | AES, CURVE25519 | X25519 ; AES via DRBG pour générer les clés |
| `ref_aes128` | none | base | AES | AES-128 bloc, S-box en table (.rodata), KAT FIPS 197 C.1 |
| `ref_chacha20` | none | base | CHACHA20 | ChaCha20 clé 256 bits, nonce 96 bits, KAT RFC 8439 2.4.2 |
| `ref_sha256` | none | base | SHA256 | SHA-256, table K + H0, KAT FIPS 180-4 'abc' |
| `sodium_aes256gcm` | sodium | piege | AES | AES-256-GCM libsodium : AES-NI uniquement |
| `sodium_chacha20poly1305` | sodium | lib | CHACHA20 | ChaCha20-Poly1305 IETF |
| `sodium_ed25519` | sodium | lib | CURVE25519, SHA512 | Ed25519 (SHA-512 interne, RFC 8032) |
| `sodium_sha256` | sodium | lib | SHA256 | crypto_hash_sha256 |
| `trap_aesni` | none | piege | AES | AES-128 par instructions AES-NI |
| `trap_dead_table` | none | piege | — | S-box présente mais jamais lue (code mort) |
| `trap_runtime_sbox` | none | piege | AES | AES-128, S-box calculée à l'exécution |
| `trap_xor_sbox` | none | piege | AES | AES-128, S-box stockée XOR 0xA5 |

## Ce que le corpus NE contient PAS

- Architectures autres que x86-64 (ARM, RISC-V...) et formats autres qu'ELF (PE, Mach-O).
- Binaires packés, chiffrés ou obfusqués par un outil (UPX, O-LLVM, Tigress, VMProtect).
- Implémentations en boîte blanche (white-box AES).
- Primitives absentes de nos familles : DES/3DES, Blowfish, Camellia, ARIA (présente dans mbedTLS !), SM4, Poly1305 et GHASH (non étiquetés), BLAKE2, SHA-3/Keccak, post-quantique (ML-KEM, ML-DSA).
- Autres versions de bibliothèques que celles figées (OpenSSL 3.0.13, libsodium 1.0.18, mbedTLS 3.6.8, BearSSL 0.6).
- Binaires réels (malwares, micrologiciels) : la vérité terrain n'y est pas connue.
- Programmes C++ / Rust / Go (autres conventions de liaison et de nommage).

## Reconstruction

Le corpus n'est pas versionné (binaires). `make corpus` le reconstruit à l'identique dans l'image Docker figée ; `build/corpus/index.json` contient la commande de compilation et l'empreinte SHA-256 de chaque binaire.
