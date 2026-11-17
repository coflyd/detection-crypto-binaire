"""Détection par les IMPORTS (binaires liés dynamiquement).

En liaison dynamique, la crypto est dans libcrypto.so / libsodium.so : le binaire lui-même ne
contient aucune constante. Mais il doit nommer les fonctions qu'il appelle (table .dynsym).
Ces noms sont un indice d'USAGE, pas de présence : ils sont mesurés séparément.
Seules les API dont le nom désigne sans ambiguïté un algorithme sont retenues
(EVP_PKEY_Q_keygen(..., "RSA") ne dit rien par son nom : non retenu, c'est une limite).
"""
import re

RULES = [
    (r"^EVP_aes_|^AES_|^crypto_aead_aes256gcm|^mbedtls_aes_|^br_aes_", "AES"),
    (r"^EVP_sha1$|^SHA1|^mbedtls_sha1|^br_sha1", "SHA1"),
    (r"^EVP_sha(224|256)$|^SHA(224|256)|^crypto_hash_sha256|^crypto_auth_hmacsha256|^mbedtls_sha256|^br_sha(224|256)", "SHA256"),
    (r"^EVP_sha(384|512)$|^SHA(384|512)|^crypto_hash_sha512|^crypto_sign|^mbedtls_sha512|^br_sha(384|512)", "SHA512"),
    (r"^EVP_md5$|^MD5|^mbedtls_md5|^br_md5", "MD5"),
    (r"^EVP_chacha20|^crypto_aead_(x)?chacha20|^crypto_stream_(x)?(chacha|salsa)|^crypto_secretbox|^mbedtls_chacha", "CHACHA20"),
    (r"^RSA_|^EVP_PKEY_CTX_set_rsa|^mbedtls_rsa_|^br_rsa", "RSA"),
    (r"^crypto_sign|^crypto_scalarmult|^crypto_box|^crypto_kx|^EVP_PKEY_.*ED25519|^br_ec_c25519", "CURVE25519"),
    (r"^crc32|^crc32_z$", "CRC32"),
]
_COMPILED = [(re.compile(p), f) for p, f in RULES]


def families_from_imports(names):
    out = {}
    for n in names:
        for rx, fam in _COMPILED:
            if rx.search(n):
                out.setdefault(fam, []).append(n)
    return out
