"""AES (FIPS 197). Toutes les tables sont RECALCULÉES ici à partir de leur définition.

S-box : pour chaque octet x, on prend son inverse b = x^-1 dans GF(2^8) = F2[X]/(X^8+X^4+X^3+X+1)
(0 est envoyé sur 0), puis la transformation affine
    s = b xor rotl(b,1) xor rotl(b,2) xor rotl(b,3) xor rotl(b,4) xor 0x63      (FIPS 197 §5.1.1)
L'inverse donne la non-linéarité ; l'affine supprime les points fixes (S(x) != x et != ~x).

T-tables (Daemen & Rijmen, « The Design of Rijndael », §4.2) : une implémentation 32 bits
fusionne SubBytes, ShiftRows et MixColumns en 4 tables de 256 mots :
    Te0[x] = (02·S[x], S[x], S[x], 03·S[x])     Td0[x] = (0e·Si[x], 09·Si[x], 0d·Si[x], 0b·Si[x])
"""
from .base import BytesSig, WordSetSig

SOURCE = "NIST FIPS 197 (2001, rév. 2023), §5.1.1 et §5.3.2 ; Daemen & Rijmen, The Design of Rijndael, 2002"


def gmul(a: int, b: int) -> int:
    """Multiplication dans GF(2^8) modulo x^8+x^4+x^3+x+1 (0x11b)."""
    raise NotImplementedError("Étape J2 — à coder ensemble, voir docs/cours/02-aes.md (solution : git show main:cryptodetect/signatures/aes.py)")


def ginv(a: int) -> int:
    """Inverse multiplicatif : a^254 = a^-1 car le groupe multiplicatif est d'ordre 255."""
    raise NotImplementedError("Étape J2 — à coder ensemble, voir docs/cours/02-aes.md (solution : git show main:cryptodetect/signatures/aes.py)")


def _rotl8(x, s):
    return ((x << s) | (x >> (8 - s))) & 0xFF


def sbox() -> bytes:
    raise NotImplementedError("Étape J2 — à coder ensemble, voir docs/cours/02-aes.md (solution : git show main:cryptodetect/signatures/aes.py)")


def inv_sbox() -> bytes:
    raise NotImplementedError("Étape J2 — à coder ensemble, voir docs/cours/02-aes.md (solution : git show main:cryptodetect/signatures/aes.py)")


def te0() -> list[int]:
    raise NotImplementedError("Étape J2 — à coder ensemble, voir docs/cours/02-aes.md (solution : git show main:cryptodetect/signatures/aes.py)")


def td0() -> list[int]:
    raise NotImplementedError("Étape J2 — à coder ensemble, voir docs/cours/02-aes.md (solution : git show main:cryptodetect/signatures/aes.py)")


def _rot8(w):
    """Rotation d'un octet : Te0 et Te3 ne diffèrent que par une rotation ; certaines
    bibliothèques (OpenSSL asm, mbedTLS FT0) stockent la forme tournée 0xa56363c6."""
    return ((w >> 8) | (w << 24)) & 0xFFFFFFFF


def signatures():
    s, si = sbox(), inv_sbox()
    t, td = te0(), td0()
    return [
        BytesSig("aes.sbox", "AES", "S-box AES (256 octets)",
                 "Inverse dans GF(2^8) suivi d'une transformation affine (constante 0x63).", SOURCE,
                 "high", patterns={"table": s}),
        BytesSig("aes.inv_sbox", "AES", "S-box inverse AES (256 octets)",
                 "Permutation réciproque de la S-box, utilisée par le déchiffrement (InvSubBytes).", SOURCE,
                 "high", patterns={"table": si}),
        WordSetSig("aes.te0", "AES", "T-table de chiffrement Te0 (256 mots de 32 bits)",
                   "Fusion SubBytes+MixColumns : colonne (02,01,01,03)·S[x].", SOURCE, "high",
                   words=t + [_rot8(w) for w in t], width=4, min_hits=48, window=4096),
        WordSetSig("aes.td0", "AES", "T-table de déchiffrement Td0 (256 mots de 32 bits)",
                   "Fusion InvSubBytes+InvMixColumns : colonne (0e,09,0d,0b)·Si[x].", SOURCE, "high",
                   words=td + [_rot8(w) for w in td], width=4, min_hits=48, window=4096),
    ]
