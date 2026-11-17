"""Fonctions de hachage : SHA-1, SHA-2 (FIPS 180-4) et MD5 (RFC 1321).

Toutes ces constantes sont des nombres « nothing up my sleeve » : on les dérive d'objets
mathématiques simples pour montrer qu'aucune porte dérobée n'y est cachée. On les recalcule
ici en arithmétique entière exacte (pas de flottants, sauf MD5 qui est DÉFINI avec sin()).

  SHA-256 H0[i] : 32 premiers bits de la partie fractionnaire de sqrt(p_i),  p_i = 8 premiers premiers
  SHA-256 K[i]  : 32 premiers bits de la partie fractionnaire de cbrt(p_i),  p_i = 64 premiers premiers
  SHA-512       : mêmes constructions sur 64 bits (80 premiers premiers pour K)
  SHA-384 H0    : sqrt des premiers n°9 à 16 ; SHA-224 H0 = 32 bits de POIDS FAIBLE de ces valeurs
  SHA-1 K       : floor(2^30 * sqrt(2|3|5|10))
  MD5 T[i]      : floor(2^32 * |sin(i+1)|), i = 0..63

Piège important découvert en testant : les 32 bits de poids fort des constantes SHA-512 SONT
les constantes SHA-256 (même racine, plus de précision). Une table SHA-512 en mémoire contient
donc les mots SHA-256. D'où la règle « suppressed_by » et le faux positif de findcrypt (voir docs).
"""
import math
from math import isqrt

from .base import ChunkSig, WordSetSig

SRC_SHA = "NIST FIPS 180-4 (2015), §4.2 et §5.3"
SRC_MD5 = "R. Rivest, RFC 1321 (1992), §3.4"
# BLAKE2 : J.-P. Aumasson, M.-J. Saarinen, RFC 7693 (2015) §2.6 -- IV = IV de SHA-512 / SHA-256.


def primes(n: int) -> list[int]:
    raise NotImplementedError("Étape J3 — à coder ensemble, voir docs/cours/03-hachage.md (solution : git show main:cryptodetect/signatures/hashes.py)")


def icbrt(n: int) -> int:
    """Racine cubique entière (plus grand x tel que x^3 <= n), par Newton."""
    raise NotImplementedError("Étape J3 — à coder ensemble, voir docs/cours/03-hachage.md (solution : git show main:cryptodetect/signatures/hashes.py)")


def frac_sqrt(p: int, bits: int) -> int:
    """floor(frac(sqrt(p)) * 2^bits) = floor(sqrt(p * 2^(2*bits))) mod 2^bits."""
    raise NotImplementedError("Étape J3 — à coder ensemble, voir docs/cours/03-hachage.md (solution : git show main:cryptodetect/signatures/hashes.py)")


def frac_cbrt(p: int, bits: int) -> int:
    raise NotImplementedError("Étape J3 — à coder ensemble, voir docs/cours/03-hachage.md (solution : git show main:cryptodetect/signatures/hashes.py)")


def sha256_h0():  return [frac_sqrt(p, 32) for p in primes(8)]
def sha256_k():   return [frac_cbrt(p, 32) for p in primes(64)]
def sha512_h0():  return [frac_sqrt(p, 64) for p in primes(8)]
def sha512_k():   return [frac_cbrt(p, 64) for p in primes(80)]
def sha384_h0():  return [frac_sqrt(p, 64) for p in primes(16)[8:]]
def sha224_h0():  return [v & 0xFFFFFFFF for v in sha384_h0()]
def sha1_k():
    raise NotImplementedError("Étape J3 — à coder ensemble, voir docs/cours/03-hachage.md (solution : git show main:cryptodetect/signatures/hashes.py)")
def md5_t():
    raise NotImplementedError("Étape J3 — à coder ensemble, voir docs/cours/03-hachage.md (solution : git show main:cryptodetect/signatures/hashes.py)")

SHA1_IV = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]   # suite 0123456789abcdef...


def signatures():
    return [
        # --- SHA-256 / SHA-224 ---
        # H0 de SHA-256 et SHA-512 : confiance BASSE, car BLAKE2s/BLAKE2b réutilisent exactement
        # ces vecteurs d'initialisation (RFC 7693 §2.6). Faux positif constaté sur libsodium.
        WordSetSig("sha256.h0", "SHA256", "Valeurs initiales SHA-256 (8 mots)",
                   "Partie fractionnaire de sqrt des 8 premiers nombres premiers (partagées avec BLAKE2s).",
                   SRC_SHA, "low",
                   suppressed_by=["sha512.h0"], words=sha256_h0(), width=4, min_hits=6, window=256),
        WordSetSig("sha224.h0", "SHA256", "Valeurs initiales SHA-224 (8 mots)",
                   "32 bits de poids faible de sqrt des premiers n°9 à 16.", SRC_SHA, "high",
                   suppressed_by=["sha384.h0"], words=sha224_h0(), width=4, min_hits=6, window=256),
        ChunkSig("sha256.k", "SHA256", "Table K de SHA-256 (64 mots)",
                 "Partie fractionnaire de cbrt des 64 premiers nombres premiers.", SRC_SHA, "high",
                 words=sha256_k(), width=4, chunk=4, min_chunks=4),
        WordSetSig("sha256.k_imm", "SHA256", "Constantes K de SHA-256 en immédiats",
                   "Mêmes constantes, encodées dans les instructions d'une boucle déroulée.", SRC_SHA,
                   "medium", suppressed_by=["sha512.k", "sha512.k_imm"], words=sha256_k(), width=4,
                   min_hits=24, window=8192),
        # --- SHA-512 / SHA-384 ---
        WordSetSig("sha512.h0", "SHA512", "Valeurs initiales SHA-512 (8 mots de 64 bits)",
                   "sqrt des 8 premiers nombres premiers, sur 64 bits (partagées avec BLAKE2b).",
                   SRC_SHA, "low",
                   words=sha512_h0(), width=8, min_hits=6, window=512),
        WordSetSig("sha384.h0", "SHA512", "Valeurs initiales SHA-384 (8 mots de 64 bits)",
                   "sqrt des premiers n°9 à 16, sur 64 bits.", SRC_SHA, "high",
                   words=sha384_h0(), width=8, min_hits=6, window=512),
        ChunkSig("sha512.k", "SHA512", "Table K de SHA-512 (80 mots de 64 bits)",
                 "cbrt des 80 premiers nombres premiers, sur 64 bits.", SRC_SHA, "high",
                 words=sha512_k(), width=8, chunk=2, min_chunks=4),
        WordSetSig("sha512.k_imm", "SHA512", "Constantes K de SHA-512 en immédiats",
                   "Mêmes constantes 64 bits encodées dans les instructions (movabs).", SRC_SHA, "medium",
                   words=sha512_k(), width=8, min_hits=24, window=16384),
        # --- SHA-1 ---
        WordSetSig("sha1.k", "SHA1", "Constantes de tour SHA-1 (4 mots)",
                   "floor(2^30·sqrt(2)), sqrt(3), sqrt(5), sqrt(10).", SRC_SHA, "medium",
                   words=sha1_k(), width=4, min_hits=4, window=8192),
        WordSetSig("sha1.iv", "SHA1", "Valeurs initiales SHA-1 (5 mots)",
                   "Motif 0123456789abcdeffedcba9876543210f0e1d2c3 ; les 4 premiers sont ceux de MD5.",
                   SRC_SHA, "medium", words=SHA1_IV, width=4, min_hits=5, window=256),
        # --- MD5 ---
        WordSetSig("md5.t", "MD5", "Table T de MD5 (64 mots)",
                   "floor(2^32·|sin(i+1)|) : sin est la définition même de la constante.", SRC_MD5, "high",
                   words=md5_t(), width=4, min_hits=16, window=8192),
    ]
