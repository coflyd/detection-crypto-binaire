"""Families of primitives: the shared vocabulary of the corpus, the detector and the evaluation.
One identifier must mean the same thing everywhere."""

FAMILIES = {
    # id          : (label, is it cryptography?)
    "AES":        ("AES (FIPS 197), every key size and mode", True),
    "SHA1":       ("SHA-1 (FIPS 180-4)", True),
    "SHA256":     ("SHA-224 / SHA-256 (FIPS 180-4)", True),
    "SHA512":     ("SHA-384 / SHA-512 (FIPS 180-4)", True),
    "MD5":        ("MD5 (RFC 1321)", True),
    "CHACHA20":   ("ChaCha20 / Salsa20 (RFC 8439; shared constant)", True),
    "RSA":        ("RSA (RFC 8017)", True),
    "P256":       ("NIST curve P-256 / secp256r1 (SP 800-186)", True),
    "P384":       ("NIST curve P-384 / secp384r1 (SP 800-186)", True),
    "SECP256K1":  ("Curve secp256k1 (SEC 2)", True),
    "CURVE25519": ("Curve25519 / X25519 / Ed25519 (RFC 7748, RFC 8032)", True),
    "CRC32":      ("CRC-32 / CRC-32C: error-detecting code, NOT cryptography", False),
}

CRYPTO_FAMILIES = [f for f, (_, c) in FAMILIES.items() if c]
ALL_FAMILIES = list(FAMILIES)


def is_crypto(family: str) -> bool:
    return FAMILIES[family][1]
