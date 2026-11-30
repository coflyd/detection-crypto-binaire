"""Hash functions: SHA-1, SHA-2 (FIPS 180-4) and MD5 (RFC 1321).

All these constants are "nothing up my sleeve" numbers: they are derived from simple
mathematical objects to show that no backdoor is hidden in them. We recompute them here with
exact integer arithmetic (no floating point, except MD5 which is DEFINED with sin()).

  SHA-256 H0[i] : first 32 bits of the fractional part of sqrt(p_i),  p_i = first 8 primes
  SHA-256 K[i]  : first 32 bits of the fractional part of cbrt(p_i),  p_i = first 64 primes
  SHA-512       : same constructions on 64 bits (first 80 primes for K)
  SHA-384 H0    : sqrt of primes number 9 to 16; SHA-224 H0 = LOW 32 bits of those values
  SHA-1 K       : floor(2^30 * sqrt(2|3|5|10))
  MD5 T[i]      : floor(2^32 * |sin(i+1)|), i = 0..63

Important trap found while testing: the high 32 bits of the SHA-512 constants ARE the SHA-256
constants (same root, more precision). A SHA-512 table in memory therefore contains the SHA-256
words. Hence the "suppressed_by" rule and findcrypt's false positive (see docs).
"""
import math
from math import isqrt

from .base import ChunkSig, WordSetSig

SRC_SHA = "NIST FIPS 180-4 (2015), sections 4.2 and 5.3"
SRC_MD5 = "R. Rivest, RFC 1321 (1992), section 3.4"
# BLAKE2: J.-P. Aumasson, M.-J. Saarinen, RFC 7693 (2015) section 2.6 -- IV = SHA-512 / SHA-256 IV.


def primes(n: int) -> list[int]:
    """First n primes, by trial division by the primes already found (enough for n <= 80)."""
    out, k = [], 2
    while len(out) < n:
        if all(k % p for p in out if p * p <= k):
            out.append(k)
        k += 1
    return out


def icbrt(n: int) -> int:
    """Integer cube root (largest x such that x^3 <= n), by Newton's method on integers."""
    x = 1 << ((n.bit_length() + 2) // 3)          # starting point >= the root
    while True:
        y = (2 * x + n // (x * x)) // 3
        if y >= x:
            break
        x = y
    while x ** 3 > n:                             # final adjustment, so the result is exact
        x -= 1
    while (x + 1) ** 3 <= n:
        x += 1
    return x


def frac_sqrt(p: int, bits: int) -> int:
    """floor(frac(sqrt(p)) * 2^bits) = floor(sqrt(p * 2^(2*bits))) mod 2^bits."""
    return isqrt(p << (2 * bits)) & ((1 << bits) - 1)


def frac_cbrt(p: int, bits: int) -> int:
    """floor(frac(cbrt(p)) * 2^bits) = floor(cbrt(p * 2^(3*bits))) mod 2^bits."""
    return icbrt(p << (3 * bits)) & ((1 << bits) - 1)


def sha256_h0():  return [frac_sqrt(p, 32) for p in primes(8)]
def sha256_k():   return [frac_cbrt(p, 32) for p in primes(64)]
def sha512_h0():  return [frac_sqrt(p, 64) for p in primes(8)]
def sha512_k():   return [frac_cbrt(p, 64) for p in primes(80)]
def sha384_h0():  return [frac_sqrt(p, 64) for p in primes(16)[8:]]
def sha224_h0():  return [v & 0xFFFFFFFF for v in sha384_h0()]
def sha1_k():     return [isqrt(n << 60) for n in (2, 3, 5, 10)]          # floor(2^30*sqrt(n))
# MD5 is defined with the real sine function; double precision is enough here because the
# test compares all 64 values with RFC 1321 (tests/test_signatures.py).
def md5_t():      return [int(abs(math.sin(i + 1)) * 2 ** 32) & 0xFFFFFFFF for i in range(64)]

SHA1_IV = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]   # pattern 0123456789abcdef...


def signatures():
    return [
        # --- SHA-256 / SHA-224 ---
        # SHA-256 and SHA-512 H0: LOW confidence, because BLAKE2s/BLAKE2b reuse exactly these
        # initialisation vectors (RFC 7693 section 2.6). False positive observed on libsodium.
        WordSetSig("sha256.h0", "SHA256", "SHA-256 initial values (8 words)",
                   "Fractional part of sqrt of the first 8 primes (shared with BLAKE2s).",
                   SRC_SHA, "low",
                   suppressed_by=["sha512.h0"], words=sha256_h0(), width=4, min_hits=6, window=256),
        WordSetSig("sha224.h0", "SHA256", "SHA-224 initial values (8 words)",
                   "Low 32 bits of sqrt of primes number 9 to 16.", SRC_SHA, "high",
                   suppressed_by=["sha384.h0"], words=sha224_h0(), width=4, min_hits=6, window=256),
        ChunkSig("sha256.k", "SHA256", "SHA-256 K table (64 words)",
                 "Fractional part of cbrt of the first 64 primes.", SRC_SHA, "high",
                 words=sha256_k(), width=4, chunk=4, min_chunks=4),
        WordSetSig("sha256.k_imm", "SHA256", "SHA-256 K constants as immediates",
                   "Same constants, encoded inside the instructions of an unrolled loop.", SRC_SHA,
                   "medium", suppressed_by=["sha512.k", "sha512.k_imm"], words=sha256_k(), width=4,
                   min_hits=24, window=8192),
        # --- SHA-512 / SHA-384 ---
        WordSetSig("sha512.h0", "SHA512", "SHA-512 initial values (8 words of 64 bits)",
                   "sqrt of the first 8 primes, on 64 bits (shared with BLAKE2b).",
                   SRC_SHA, "low",
                   words=sha512_h0(), width=8, min_hits=6, window=512),
        WordSetSig("sha384.h0", "SHA512", "SHA-384 initial values (8 words of 64 bits)",
                   "sqrt of primes number 9 to 16, on 64 bits.", SRC_SHA, "high",
                   words=sha384_h0(), width=8, min_hits=6, window=512),
        ChunkSig("sha512.k", "SHA512", "SHA-512 K table (80 words of 64 bits)",
                 "cbrt of the first 80 primes, on 64 bits.", SRC_SHA, "high",
                 words=sha512_k(), width=8, chunk=2, min_chunks=4),
        WordSetSig("sha512.k_imm", "SHA512", "SHA-512 K constants as immediates",
                   "Same 64-bit constants encoded inside instructions (movabs).", SRC_SHA, "medium",
                   words=sha512_k(), width=8, min_hits=24, window=16384),
        # --- SHA-1 ---
        WordSetSig("sha1.k", "SHA1", "SHA-1 round constants (4 words)",
                   "floor(2^30*sqrt(2)), sqrt(3), sqrt(5), sqrt(10).", SRC_SHA, "medium",
                   words=sha1_k(), width=4, min_hits=4, window=8192),
        WordSetSig("sha1.iv", "SHA1", "SHA-1 initial values (5 words)",
                   "Pattern 0123456789abcdeffedcba9876543210f0e1d2c3; the first 4 are MD5's.",
                   SRC_SHA, "medium", words=SHA1_IV, width=4, min_hits=5, window=256),
        # --- MD5 ---
        WordSetSig("md5.t", "MD5", "MD5 T table (64 words)",
                   "floor(2^32*|sin(i+1)|): sin is the very definition of the constant.", SRC_MD5, "high",
                   words=md5_t(), width=4, min_hits=16, window=8192),
    ]
