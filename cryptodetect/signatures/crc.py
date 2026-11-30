"""CRC-32 and CRC-32C: detected so that we do NOT mistake them for cryptography.

A CRC is the remainder of a polynomial division in F2[X]: a LINEAR function without any key.
It detects random transmission errors but offers no security against an adversary (any CRC can
be forged by solving a linear system).

Table: T[i] = remainder of i (8 bits) by the polynomial, in "reflected" representation (least
significant bit first), which allows one byte per memory access:
    CRC-32  (IEEE 802.3, zlib, PNG)  : polynomial 0x04C11DB7, reflected 0xEDB88320
    CRC-32C (Castagnoli, iSCSI, ext4): polynomial 0x1EDC6F41, reflected 0x82F63B78
"""
from .base import ChunkSig, WordSetSig

SOURCE = "IEEE Std 802.3 (CRC-32); RFC 3720 appendix B.4 (CRC-32C); Castagnoli et al., IEEE ToC 1993"


def crc_table(poly_reflected: int) -> list[int]:
    """T[i] = CRC of the single byte i: 8 steps of "shift right, xor the polynomial if the
    bit that falls out is 1" (reflected form, least significant bit first)."""
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ (poly_reflected if c & 1 else 0)
        t.append(c)
    return t


def signatures():
    return [
        ChunkSig("crc32.table", "CRC32", "CRC-32 table (256 words)",
                 "Remainders of the bytes 0..255 by the reflected polynomial 0xEDB88320.", SOURCE, "high",
                 words=crc_table(0xEDB88320), width=4, chunk=4, min_chunks=8),
        ChunkSig("crc32c.table", "CRC32", "CRC-32C table (256 words)",
                 "Remainders of the bytes 0..255 by the reflected polynomial 0x82F63B78.", SOURCE, "high",
                 words=crc_table(0x82F63B78), width=4, chunk=4, min_chunks=8),
        WordSetSig("crc32.poly_imm", "CRC32", "Reflected CRC-32 polynomial as an immediate",
                   "0xEDB88320 used by a bit-by-bit implementation.", SOURCE, "medium",
                   words=[0xEDB88320], width=4, min_hits=1, window=4),
    ]
