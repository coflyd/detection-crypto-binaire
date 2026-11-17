# Analyse des erreurs (générée)


## Vérité « present », système « constantes »

| Type | Famille | Cause | Nombre | Exemple |
|---|---|---|---|---|
| FN | AES | S-box calculée à l'exécution | 12 | `trap_runtime_sbox__gcc__O0__dynamic` |
| FN | AES | S-box masquée (XOR) | 12 | `trap_xor_sbox__gcc__O0__dynamic` |
| FN | AES | AES-NI : S-box dans le processeur | 12 | `trap_aesni__gcc__O0__dynamic` |
| FN | AES | libsodium AES-GCM : AES-NI uniquement | 6 | `sodium_aes256gcm__gcc__O0__static` |
| FN | AES | mbedTLS : tables AES générées à l'exécution (.bss) | 6 | `mbed_aes128cbc__gcc__O0__static` |
| FN | AES | AES bitslicé (BearSSL aes_ct) | 6 | `bear_aes_ct_cbc__gcc__O0__static` |

## Vérité « present », système « complet (+réf. +opcodes +imports) »

| Type | Famille | Cause | Nombre | Exemple |
|---|---|---|---|---|
| FP | SHA256 | indice d'import (usage) compté contre la vérité « présence » | 48 | `ossl_sha256__gcc__O0__dynamic` |
| FN | SECP256K1 | filtre de références : constante non adressée directement | 42 | `ossl_aes256gcm__gcc__O0__static` |
| FN | P384 | filtre de références : constante non adressée directement | 42 | `ossl_aes256gcm__gcc__O0__static` |
| FP | AES | indice d'import (usage) compté contre la vérité « présence » | 24 | `ossl_aes256gcm__gcc__O0__dynamic` |
| FN | AES | S-box calculée à l'exécution | 12 | `trap_runtime_sbox__gcc__O0__dynamic` |
| FN | AES | S-box masquée (XOR) | 12 | `trap_xor_sbox__gcc__O0__dynamic` |
| FN | AES | filtre de références : table jamais adressée (voulu) | 12 | `trap_dead_table__gcc__O0__dynamic` |
| FP | SHA512 | indice d'import (usage) compté contre la vérité « présence » | 12 | `ossl_sha512__gcc__O0__dynamic` |
| FP | CHACHA20 | indice d'import (usage) compté contre la vérité « présence » | 12 | `ossl_chacha20poly1305__gcc__O0__dynamic` |
| FP | CURVE25519 | indice d'import (usage) compté contre la vérité « présence » | 6 | `sodium_ed25519__gcc__O0__dynamic` |
| FP | RSA | indice d'import (usage) compté contre la vérité « présence » | 6 | `mbed_rsa2048_sign__gcc__O0__dynamic` |
| FN | AES | AES bitslicé (BearSSL aes_ct) | 6 | `bear_aes_ct_cbc__gcc__O0__static` |

## Vérité « present », système « YARA findcrypt3 »

| Type | Famille | Cause | Nombre | Exemple |
|---|---|---|---|---|
| FN | CURVE25519 | findcrypt n'a aucune règle de courbe | 78 | `ossl_aes256gcm__gcc__O0__static` |
| FN | SECP256K1 | findcrypt n'a aucune règle de courbe | 54 | `ossl_aes256gcm__gcc__O0__static` |
| FN | P256 | findcrypt n'a aucune règle de courbe | 54 | `ossl_aes256gcm__gcc__O0__static` |
| FN | RSA | règles RSA de findcrypt = motifs de code 32 bits d'autres bibliothèques | 54 | `ossl_aes256gcm__gcc__O0__static` |
| FN | P384 | findcrypt n'a aucune règle de courbe | 54 | `ossl_aes256gcm__gcc__O0__static` |
| FP | SHA256 | règle SHA256_Constants : IV SHA-256 = moitiés hautes de l'IV SHA-512/BLAKE2b | 18 | `sodium_chacha20poly1305__gcc__O0__static` |
| FN | AES | S-box calculée à l'exécution | 12 | `trap_runtime_sbox__gcc__O0__dynamic` |
| FN | AES | S-box masquée (XOR) | 12 | `trap_xor_sbox__gcc__O0__dynamic` |
| FN | AES | AES-NI : S-box dans le processeur | 12 | `trap_aesni__gcc__O0__dynamic` |
| FN | CHACHA20 | règle salsa20 = chaîne ASCII seulement, pas les immédiats | 6 | `ref_chacha20__gcc__O0__dynamic` |
| FN | AES | libsodium AES-GCM : AES-NI uniquement | 6 | `sodium_aes256gcm__gcc__O0__static` |
| FN | AES | mbedTLS : tables AES générées à l'exécution (.bss) | 6 | `mbed_aes128cbc__gcc__O0__static` |
| FN | AES | AES bitslicé (BearSSL aes_ct) | 6 | `bear_aes_ct_cbc__gcc__O0__static` |

## Vérité « used », système « constantes »

| Type | Famille | Cause | Nombre | Exemple |
|---|---|---|---|---|
| FP | CHACHA20 | code lié statiquement mais non appelé | 66 | `ossl_aes256gcm__gcc__O0__static` |
| FP | CURVE25519 | code lié statiquement mais non appelé | 66 | `ossl_aes256gcm__gcc__O0__static` |
| FP | SECP256K1 | code lié statiquement mais non appelé | 54 | `ossl_aes256gcm__gcc__O0__static` |
| FP | MD5 | code lié statiquement mais non appelé | 54 | `ossl_aes256gcm__gcc__O0__static` |
| FP | SHA1 | code lié statiquement mais non appelé | 54 | `ossl_aes256gcm__gcc__O0__static` |
| FP | P384 | code lié statiquement mais non appelé | 54 | `ossl_aes256gcm__gcc__O0__static` |
| FN | SHA256 | primitive dans une bibliothèque partagée (.so), pas dans le binaire | 48 | `ossl_sha256__gcc__O0__dynamic` |
| FP | P256 | code lié statiquement mais non appelé | 42 | `ossl_aes256gcm__gcc__O0__static` |
| FP | RSA | code lié statiquement mais non appelé | 42 | `ossl_aes256gcm__gcc__O0__static` |
| FP | AES | code lié statiquement mais non appelé | 30 | `trap_dead_table__gcc__O0__dynamic` |
| FP | SHA512 | code lié statiquement mais non appelé | 30 | `ossl_aes256gcm__gcc__O0__static` |
| FN | SHA512 | primitive dans une bibliothèque partagée (.so), pas dans le binaire | 30 | `ossl_sha512__gcc__O0__dynamic` |
| FN | AES | primitive dans une bibliothèque partagée (.so), pas dans le binaire | 24 | `ossl_aes256gcm__gcc__O0__dynamic` |
| FP | SHA256 | code lié statiquement mais non appelé | 24 | `ossl_aes256gcm__gcc__O0__static` |
| FN | AES | mbedTLS : tables AES générées à l'exécution (.bss) | 24 | `mbed_aes128cbc__gcc__O0__dynamic` |
| FN | AES | S-box calculée à l'exécution | 12 | `trap_runtime_sbox__gcc__O0__dynamic` |
| FN | AES | S-box masquée (XOR) | 12 | `trap_xor_sbox__gcc__O0__dynamic` |
| FN | AES | AES-NI : S-box dans le processeur | 12 | `trap_aesni__gcc__O0__dynamic` |
| FN | CHACHA20 | primitive dans une bibliothèque partagée (.so), pas dans le binaire | 12 | `ossl_chacha20poly1305__gcc__O0__dynamic` |
| FN | RSA | primitive dans une bibliothèque partagée (.so), pas dans le binaire | 12 | `ossl_rsa2048_sign__gcc__O0__dynamic` |
| FN | P256 | primitive dans une bibliothèque partagée (.so), pas dans le binaire | 12 | `ossl_ecdsa_p256__gcc__O0__dynamic` |
| FN | CURVE25519 | primitive dans une bibliothèque partagée (.so), pas dans le binaire | 12 | `ossl_x25519__gcc__O0__dynamic` |
| FN | AES | libsodium AES-GCM : AES-NI uniquement | 12 | `sodium_aes256gcm__gcc__O0__dynamic` |
| FN | AES | AES bitslicé (BearSSL aes_ct) | 12 | `bear_aes_ct_cbc__gcc__O0__dynamic` |

## Vérité « used », système « complet (+réf. +opcodes +imports) »

| Type | Famille | Cause | Nombre | Exemple |
|---|---|---|---|---|
| FP | CHACHA20 | code lié statiquement mais non appelé | 66 | `ossl_aes256gcm__gcc__O0__static` |
| FP | CURVE25519 | code lié statiquement mais non appelé | 66 | `ossl_aes256gcm__gcc__O0__static` |
| FP | MD5 | code lié statiquement mais non appelé | 54 | `ossl_aes256gcm__gcc__O0__static` |
| FP | SHA1 | code lié statiquement mais non appelé | 54 | `ossl_aes256gcm__gcc__O0__static` |
| FP | P256 | code lié statiquement mais non appelé | 42 | `ossl_aes256gcm__gcc__O0__static` |
| FP | RSA | code lié statiquement mais non appelé | 42 | `ossl_aes256gcm__gcc__O0__static` |
| FP | SHA512 | code lié statiquement mais non appelé | 30 | `ossl_aes256gcm__gcc__O0__static` |
| FP | SHA256 | code lié statiquement mais non appelé | 24 | `ossl_aes256gcm__gcc__O0__static` |
| FP | AES | code lié statiquement mais non appelé | 18 | `ossl_sha256__gcc__O0__static` |
| FN | AES | primitive dans une bibliothèque partagée (.so), pas dans le binaire | 18 | `ossl_rsa2048_sign__gcc__O0__dynamic` |
| FN | SHA512 | primitive dans une bibliothèque partagée (.so), pas dans le binaire | 18 | `ossl_ecdsa_p256__gcc__O0__dynamic` |
| FN | AES | S-box calculée à l'exécution | 12 | `trap_runtime_sbox__gcc__O0__dynamic` |
| FN | AES | S-box masquée (XOR) | 12 | `trap_xor_sbox__gcc__O0__dynamic` |
| FN | P256 | primitive dans une bibliothèque partagée (.so), pas dans le binaire | 12 | `ossl_ecdsa_p256__gcc__O0__dynamic` |
| FN | AES | mbedTLS : tables AES générées à l'exécution (.bss) | 12 | `mbed_rsa2048_sign__gcc__O0__dynamic` |
| FP | SECP256K1 | code lié statiquement mais non appelé | 12 | `mbed_rsa2048_sign__gcc__O0__static` |
| FP | P384 | code lié statiquement mais non appelé | 12 | `mbed_rsa2048_sign__gcc__O0__static` |
| FN | RSA | primitive dans une bibliothèque partagée (.so), pas dans le binaire | 6 | `ossl_rsa2048_sign__gcc__O0__dynamic` |
| FN | CURVE25519 | primitive dans une bibliothèque partagée (.so), pas dans le binaire | 6 | `ossl_x25519__gcc__O0__dynamic` |
| FN | AES | AES bitslicé (BearSSL aes_ct) | 6 | `bear_aes_ct_cbc__gcc__O0__static` |

## Vérité « used », système « YARA findcrypt3 »

| Type | Famille | Cause | Nombre | Exemple |
|---|---|---|---|---|
| FP | CHACHA20 | code lié statiquement mais non appelé | 66 | `ossl_aes256gcm__gcc__O0__static` |
| FP | MD5 | code lié statiquement mais non appelé | 54 | `ossl_aes256gcm__gcc__O0__static` |
| FP | SHA1 | code lié statiquement mais non appelé | 54 | `ossl_aes256gcm__gcc__O0__static` |
| FN | SHA256 | primitive dans une bibliothèque partagée (.so), pas dans le binaire | 48 | `ossl_sha256__gcc__O0__dynamic` |
| FP | AES | code lié statiquement mais non appelé | 30 | `trap_dead_table__gcc__O0__dynamic` |
| FP | SHA512 | code lié statiquement mais non appelé | 30 | `ossl_aes256gcm__gcc__O0__static` |
| FN | SHA512 | primitive dans une bibliothèque partagée (.so), pas dans le binaire | 30 | `ossl_sha512__gcc__O0__dynamic` |
| FN | AES | primitive dans une bibliothèque partagée (.so), pas dans le binaire | 24 | `ossl_aes256gcm__gcc__O0__dynamic` |
| FP | SHA256 | code lié statiquement mais non appelé | 24 | `ossl_aes256gcm__gcc__O0__static` |
| FN | RSA | règles RSA de findcrypt = motifs de code 32 bits d'autres bibliothèques | 24 | `ossl_rsa2048_sign__gcc__O0__dynamic` |
| FN | P256 | findcrypt n'a aucune règle de courbe | 24 | `ossl_ecdsa_p256__gcc__O0__dynamic` |
| FN | CURVE25519 | findcrypt n'a aucune règle de courbe | 24 | `ossl_x25519__gcc__O0__dynamic` |
| FN | AES | mbedTLS : tables AES générées à l'exécution (.bss) | 24 | `mbed_aes128cbc__gcc__O0__dynamic` |
| FN | CHACHA20 | règle salsa20 = chaîne ASCII seulement, pas les immédiats | 18 | `ref_chacha20__gcc__O0__dynamic` |
| FP | SHA256 | règle SHA256_Constants : IV SHA-256 = moitiés hautes de l'IV SHA-512/BLAKE2b | 18 | `sodium_chacha20poly1305__gcc__O0__static` |
| FN | AES | S-box calculée à l'exécution | 12 | `trap_runtime_sbox__gcc__O0__dynamic` |
| FN | AES | S-box masquée (XOR) | 12 | `trap_xor_sbox__gcc__O0__dynamic` |
| FN | AES | AES-NI : S-box dans le processeur | 12 | `trap_aesni__gcc__O0__dynamic` |
| FN | AES | libsodium AES-GCM : AES-NI uniquement | 12 | `sodium_aes256gcm__gcc__O0__dynamic` |
| FN | AES | AES bitslicé (BearSSL aes_ct) | 12 | `bear_aes_ct_cbc__gcc__O0__dynamic` |
