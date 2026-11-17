"""ChaCha20 / Salsa20 (Bernstein ; RFC 8439 §2.3).

L'état initial 4x4 commence par 4 mots constants qui sont simplement la chaîne ASCII
"expand 32-byte k" lue en little-endian (clé 256 bits ; "expand 16-byte k" pour 128 bits).
Rôle : rendre l'état initial asymétrique et empêcher un état entièrement nul.
La MÊME constante sert à Salsa20 : elle identifie la famille, pas la variante. Les distinguer
demande de regarder le quart de tour (rotations 16/12/8/7 pour ChaCha, 7/9/13/18 pour Salsa).
"""
from .base import BytesSig, WordSetSig

SOURCE = "RFC 8439 (2018) §2.3 ; D. J. Bernstein, « ChaCha, a variant of Salsa20 », SASC 2008"
SIGMA = b"expand 32-byte k"
TAU = b"expand 16-byte k"


def words(s: bytes):
    return [int.from_bytes(s[i:i + 4], "little") for i in range(0, 16, 4)]


def signatures():
    return [
        BytesSig("chacha.sigma", "CHACHA20", "Constante \"expand 32-byte k\" (16 octets)",
                 "4 premiers mots de l'état ChaCha/Salsa pour une clé de 256 bits.", SOURCE, "high",
                 patterns={"ascii": SIGMA}),
        BytesSig("chacha.tau", "CHACHA20", "Constante \"expand 16-byte k\" (16 octets)",
                 "Variante pour clé de 128 bits (Salsa20/ChaCha 128).", SOURCE, "medium",
                 patterns={"ascii": TAU}),
        WordSetSig("chacha.sigma_imm", "CHACHA20", "Constante sigma en 4 immédiats 32 bits",
                   "Même constante écrite mot à mot par des mov imm32.", SOURCE, "high",
                   words=words(SIGMA), width=4, min_hits=4, window=96),
    ]
