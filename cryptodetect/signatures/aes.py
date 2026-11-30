"""AES (FIPS 197). Every table is RECOMPUTED here from its definition, never copied.

S-box: for each byte x, take its inverse b = x^-1 in GF(2^8) = F2[X]/(X^8+X^4+X^3+X+1)
(0 is mapped to 0), then apply the affine transformation
    s = b xor rotl(b,1) xor rotl(b,2) xor rotl(b,3) xor rotl(b,4) xor 0x63      (FIPS 197 5.1.1)
The inversion provides the non-linearity; the affine map removes fixed points (S(x) != x, != ~x).

T-tables (Daemen & Rijmen, "The Design of Rijndael", 4.2): a 32-bit implementation merges
SubBytes, ShiftRows and MixColumns into 4 tables of 256 words:
    Te0[x] = (02*S[x], S[x], S[x], 03*S[x])     Td0[x] = (0e*Si[x], 09*Si[x], 0d*Si[x], 0b*Si[x])
"""
from .base import BytesSig, WordSetSig

SOURCE = "NIST FIPS 197 (2001, updated 2023), sections 5.1.1 and 5.3.2; Daemen & Rijmen, The Design of Rijndael, 2002"


def gmul(a: int, b: int) -> int:
    """Multiplication in GF(2^8) modulo x^8+x^4+x^3+x+1 (0x11b), "Russian peasant" style:
    for each bit of b, add (xor) the current a, then multiply a by x (shift + reduction)."""
    p = 0
    while b:
        if b & 1:
            p ^= a
        a = ((a << 1) ^ 0x11B) if a & 0x80 else (a << 1)
        b >>= 1
    return p


def ginv(a: int) -> int:
    """Multiplicative inverse: a^254 = a^-1 because the multiplicative group has order 255.
    Computed by square-and-multiply. By convention ginv(0) = 0 (FIPS 197 5.1.1)."""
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
    """Rotate a 32-bit word by one byte: Te0 and Te3 only differ by such a rotation; some
    libraries (OpenSSL assembly, mbedTLS FT0) store the rotated form 0xa56363c6."""
    return ((w >> 8) | (w << 24)) & 0xFFFFFFFF


def signatures():
    s, si = sbox(), inv_sbox()
    t, td = te0(), td0()
    return [
        BytesSig("aes.sbox", "AES", "AES S-box (256 bytes)",
                 "Inverse in GF(2^8) followed by an affine transformation (constant 0x63).", SOURCE,
                 "high", patterns={"table": s}),
        BytesSig("aes.inv_sbox", "AES", "AES inverse S-box (256 bytes)",
                 "Inverse permutation of the S-box, used by decryption (InvSubBytes).", SOURCE,
                 "high", patterns={"table": si}),
        WordSetSig("aes.te0", "AES", "Encryption T-table Te0 (256 words of 32 bits)",
                   "SubBytes+MixColumns merged: column (02,01,01,03)*S[x].", SOURCE, "high",
                   words=t + [_rot8(w) for w in t], width=4, min_hits=48, window=4096),
        WordSetSig("aes.td0", "AES", "Decryption T-table Td0 (256 words of 32 bits)",
                   "InvSubBytes+InvMixColumns merged: column (0e,09,0d,0b)*Si[x].", SOURCE, "high",
                   words=td + [_rot8(w) for w in td], width=4, min_hits=48, window=4096),
    ]
