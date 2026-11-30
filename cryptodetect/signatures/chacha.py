"""ChaCha20 / Salsa20 (Bernstein; RFC 8439 section 2.3).

The 4x4 initial state starts with 4 constant words that are simply the ASCII string
"expand 32-byte k" read in little-endian (256-bit key; "expand 16-byte k" for 128 bits).
Role: make the initial state asymmetric and prevent an all-zero state.
The SAME constant is used by Salsa20: it identifies the family, not the variant. Telling them
apart requires looking at the quarter-round (rotations 16/12/8/7 for ChaCha, 7/9/13/18 for Salsa).
"""
from .base import BytesSig, WordSetSig

SOURCE = "RFC 8439 (2018) section 2.3; D. J. Bernstein, \"ChaCha, a variant of Salsa20\", SASC 2008"
SIGMA = b"expand 32-byte k"
TAU = b"expand 16-byte k"


def words(s: bytes):
    """The 16-byte string as 4 little-endian 32-bit words (how the cipher state sees it)."""
    return [int.from_bytes(s[i:i + 4], "little") for i in range(0, 16, 4)]


def signatures():
    return [
        BytesSig("chacha.sigma", "CHACHA20", "Constant \"expand 32-byte k\" (16 bytes)",
                 "First 4 words of the ChaCha/Salsa state for a 256-bit key.", SOURCE, "high",
                 patterns={"ascii": SIGMA}),
        BytesSig("chacha.tau", "CHACHA20", "Constant \"expand 16-byte k\" (16 bytes)",
                 "Variant for a 128-bit key (Salsa20/ChaCha with 128-bit key).", SOURCE, "medium",
                 patterns={"ascii": TAU}),
        WordSetSig("chacha.sigma_imm", "CHACHA20", "Constant sigma as 4 32-bit immediates",
                   "Same constant written word by word by mov imm32 instructions.", SOURCE, "high",
                   words=words(SIGMA), width=4, min_hits=4, window=96),
    ]
