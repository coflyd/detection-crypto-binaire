"""CRC-32 et CRC-32C : à détecter pour NE PAS les confondre avec de la cryptographie.

Un CRC est le reste d'une division polynomiale dans F2[X] : c'est une fonction LINÉAIRE et
sans clé. Il détecte les erreurs aléatoires de transmission mais n'offre aucune sécurité face à
un adversaire (on peut forger n'importe quel CRC en résolvant un système linéaire).

Table : T[i] = reste de i (8 bits) par le polynôme, en représentation « réfléchie » (bit de poids
faible en tête), ce qui permet de traiter un octet par accès mémoire :
    CRC-32  (IEEE 802.3, zlib, PNG)  : polynôme 0x04C11DB7, réfléchi 0xEDB88320
    CRC-32C (Castagnoli, iSCSI, ext4): polynôme 0x1EDC6F41, réfléchi 0x82F63B78
"""
from .base import ChunkSig, WordSetSig

SOURCE = "IEEE Std 802.3 (CRC-32) ; RFC 3720 annexe B.4 (CRC-32C) ; Castagnoli et al., IEEE ToC 1993"


def crc_table(poly_reflected: int) -> list[int]:
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ (poly_reflected if c & 1 else 0)
        t.append(c)
    return t


def signatures():
    return [
        ChunkSig("crc32.table", "CRC32", "Table CRC-32 (256 mots)",
                 "Restes des octets 0..255 par le polynôme réfléchi 0xEDB88320.", SOURCE, "high",
                 words=crc_table(0xEDB88320), width=4, chunk=4, min_chunks=8),
        ChunkSig("crc32c.table", "CRC32", "Table CRC-32C (256 mots)",
                 "Restes des octets 0..255 par le polynôme réfléchi 0x82F63B78.", SOURCE, "high",
                 words=crc_table(0x82F63B78), width=4, chunk=4, min_chunks=8),
        WordSetSig("crc32.poly_imm", "CRC32", "Polynôme CRC-32 réfléchi en immédiat",
                   "0xEDB88320 utilisé par une implémentation bit à bit.", SOURCE, "medium",
                   words=[0xEDB88320], width=4, min_hits=1, window=4),
    ]
