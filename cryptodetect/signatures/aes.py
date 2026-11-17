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
    p = 0
    while b:
        if b & 1:
            p ^= a
        a = ((a << 1) ^ 0x11B) if a & 0x80 else (a << 1)
        b >>= 1
    return p


def ginv(a: int) -> int:
    """Inverse multiplicatif : a^254 = a^-1 car le groupe multiplicatif est d'ordre 255."""
    if a == 0:
        return 0
    r, e, base = 1, 254, a
    while e:
        if e & 1:
            r = gmul(r, base)
        base = gmul(base, base)
        e >>= 1
    return r


def _rotl8(x, s):
    return ((x << s) | (x >> (8 - s))) & 0xFF


def sbox() -> bytes:
    out = []
    for x in range(256):
        b = ginv(x)
        out.append(b ^ _rotl8(b, 1) ^ _rotl8(b, 2) ^ _rotl8(b, 3) ^ _rotl8(b, 4) ^ 0x63)
    return bytes(out)


def inv_sbox() -> bytes:
    s = sbox()
    inv = [0] * 256
    for i, v in enumerate(s):
        inv[v] = i
    return bytes(inv)


def te0() -> list[int]:
    s = sbox()
    return [(gmul(v, 2) << 24) | (v << 16) | (v << 8) | gmul(v, 3) for v in s]


def td0() -> list[int]:
    si = inv_sbox()
    return [(gmul(v, 14) << 24) | (gmul(v, 9) << 16) | (gmul(v, 13) << 8) | gmul(v, 11) for v in si]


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
