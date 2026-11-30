"""Detection through IMPORTS (dynamically linked binaries).

With dynamic linking the cryptography lives in libcrypto.so / libsodium.so: the binary itself
contains no constant at all. But it must name the functions it calls (.dynsym table). These
names are evidence of USE, not of presence: they are measured separately.
Only APIs whose name unambiguously designates an algorithm are kept
(EVP_PKEY_Q_keygen(..., "RSA") says nothing through its name: not kept, this is a limitation).
"""
import re

RULES = [
    (r"^EVP_aes_|^AES_|^crypto_aead_aes256gcm|^mbedtls_aes_|^br_aes_", "AES"),
    (r"^EVP_sha1$|^SHA1|^mbedtls_sha1|^br_sha1", "SHA1"),
    (r"^EVP_sha(224|256)$|^SHA(224|256)|^crypto_hash_sha256|^crypto_auth_hmacsha256|^mbedtls_sha256|^br_sha(224|256)", "SHA256"),
    # crypto_sign_* is Ed25519, which hashes with SHA-512 internally (RFC 8032 section 5.1.6)
    (r"^EVP_sha(384|512)$|^SHA(384|512)|^crypto_hash_sha512|^crypto_sign|^mbedtls_sha512|^br_sha(384|512)", "SHA512"),
    (r"^EVP_md5$|^MD5|^mbedtls_md5|^br_md5", "MD5"),
    # crypto_secretbox_* is XSalsa20-Poly1305: same family as ChaCha20 in our vocabulary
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
