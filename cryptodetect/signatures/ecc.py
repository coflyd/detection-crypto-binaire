"""Standardised elliptic curves.

A curve is defined by public domain parameters: the field (prime p), the equation (a, b or d),
a base point G = (Gx, Gy) and its order n. Every implementation must know them, hence store
them. What varies is the REPRESENTATION:

* big-endian (OpenSSL's ec_curve.c tables, DER/SEC1 encodings);
* little-endian 32- or 64-bit "limbs" (mbedTLS, assembly code): little-endian limbs laid end
  to end give exactly the little-endian integer;
* radix 2^51 (5 limbs of 51 bits in 64-bit words) for Curve25519/Ed25519 (libsodium "fe51",
  OpenSSL): the integer NEVER appears in one piece.

Confidence rule: a single parameter can be a coincidence (especially p, which is very
structured); two distinct parameters of the same curve close to each other almost never are.
The unit tests check that G lies on the curve: our constants are mutually consistent.
"""
from dataclasses import dataclass, field

from .base import Hit, Signature, WordSetSig, best_window, find_all

SRC_NIST = "NIST SP 800-186 (2023) section 3.2.1; FIPS 186-5"
SRC_SEC2 = "Certicom, SEC 2 v2.0 (2010) section 2.4.1"
SRC_25519 = "RFC 7748 (2016) section 4.1; RFC 8032 (2017) section 5.1"

P256 = dict(
    p=0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,
    b=0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
    n=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
    gx=0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
    gy=0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5, a=-3, size=32)
P384 = dict(
    p=2**384 - 2**128 - 2**96 + 2**32 - 1,
    b=0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef,
    n=0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973,
    gx=0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
    gy=0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f,
    a=-3, size=48)
SECP256K1 = dict(
    p=2**256 - 2**32 - 977, b=7, a=0,
    n=0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141,
    gx=0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
    gy=0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8, size=32)

P25519 = 2**255 - 19
ED25519_D = (-121665 * pow(121666, -1, P25519)) % P25519          # d = -121665/121666 mod p
ED25519_L = 2**252 + 27742317777372353535851937790883648493       # order of the prime subgroup
SQRT_M1 = pow(2, (P25519 - 1) // 4, P25519)                         # a square root of -1 mod p


# Implementations derived from "ref10" (Bernstein et al., Ed25519 reference code) store d as
# 10 SIGNED limbs of alternately 26 and 25 bits (radix 2^25.5). The unit test checks that
# sum(l_i * 2^ceil(25.5 i)) = d mod p: the constant is explained, not copied.
REF10_D = [-10913610, 13857413, -15372611, 6949391, 114729, -8787816, -6275908, -3247719, -18696448, -12055116]
REF10_WEIGHTS = [0, 26, 51, 77, 102, 128, 153, 179, 204, 230]
# Reduction modulo L (ref10's sc_reduce): L = 2^252 + delta, so 2^252 = -delta (mod L), and
# -delta written in base 2^21 is 666643 + 470296*2^21 + 654183*2^42 - 997805*2^63 + 136657*2^84
# - 683901*2^105. Each limb of weight >= 2^252 is "folded back" by 6 multiplications by these.
SC_REDUCE = [666643, 470296, 654183, -997805, 136657, -683901]


def radix51(x: int) -> list[int]:
    """Split x into 5 limbs of 51 bits, least significant first (x = sum l_i * 2^(51 i))."""
    return [(x >> (51 * i)) & ((1 << 51) - 1) for i in range(5)]


@dataclass
class CurveSig(Signature):
    params: dict = field(default_factory=dict)   # name -> integer
    size: int = 32
    skip_alone: tuple = ("p",)                   # parameters too structured to conclude alone

    def scan(self, region):
        occ = []
        for name, v in self.params.items():
            for order, pat in (("BE", v.to_bytes(self.size, "big")), ("LE", v.to_bytes(self.size, "little"))):
                occ += [(pos, (name, order)) for pos in find_all(region.data, pat, limit=16)]
        if not occ:
            return []
        # The parameters of one curve are stored together (one structure): we only count those
        # that fall within 16 parameter sizes of each other.
        _, (start, last) = best_window(occ, 16 * self.size)
        found = sorted({key for pos, key in occ if start <= pos <= last})
        names = {n for n, _ in found}
        if len(names) >= 2:
            conf = "high"
        elif names <= set(self.skip_alone):
            conf = "low"
        else:
            conf = "medium"
        detail = ", ".join(f"{n}({o})" for n, o in found)
        return [Hit(self.id, self.family, conf, region.name, region.vaddr + start, last + self.size - start,
                    f"{len(names)} parameter(s): {detail}", region.is_code, True)]


def signatures():
    def nist(c):
        return {k: c[k] for k in ("p", "b", "n", "gx", "gy")}
    return [
        CurveSig("ecc.p256", "P256", "P-256 domain parameters",
                 "p = 2^256-2^224+2^192+2^96-1 (a Solinas prime), b, n, G.", SRC_NIST,
                 params=nist(P256), size=32),
        CurveSig("ecc.p384", "P384", "P-384 domain parameters",
                 "p = 2^384-2^128-2^96+2^32-1, b, n, G.", SRC_NIST, params=nist(P384), size=48),
        CurveSig("ecc.secp256k1", "SECP256K1", "secp256k1 domain parameters",
                 "p = 2^256-2^32-977, y^2 = x^3+7 (a Koblitz curve), n, G.", SRC_SEC2,
                 params={k: SECP256K1[k] for k in ("p", "n", "gx", "gy")}, size=32),
        CurveSig("ecc.25519", "CURVE25519", "Curve25519/Ed25519 constants (255-bit integers)",
                 "p = 2^255-19, d = -121665/121666 mod p, order L of the prime subgroup.", SRC_25519,
                 params={"p": P25519, "d": ED25519_D, "L": ED25519_L}, size=32),
        WordSetSig("ecc.25519_fe51", "CURVE25519", "Ed25519 constants in radix 2^51 (fe51)",
                   "d, 2d and sqrt(-1) split into 5 limbs of 51 bits (fast 64-bit arithmetic).",
                   SRC_25519, "high",
                   words=radix51(ED25519_D) + radix51(2 * ED25519_D % P25519) + radix51(SQRT_M1),
                   width=8, min_hits=5, window=512),
        WordSetSig("ecc.25519_ref10", "CURVE25519", "Ed25519 constant d in radix 2^25.5 (ref10)",
                   "d split into 10 signed limbs of 26/25 bits (int32).", SRC_25519, "high",
                   words=[v & 0xFFFFFFFF for v in REF10_D], width=4, min_hits=8, window=128),
        WordSetSig("ecc.25519_scred", "CURVE25519", "Reduction constants modulo L (sc_reduce)",
                   "delta = L - 2^252 in base 2^21; immediate multipliers of the scalar reduction.",
                   SRC_25519, "medium",
                   words=[v & 0xFFFFFFFF for v in SC_REDUCE] + [(-v) & 0xFFFFFFFF for v in SC_REDUCE],
                   width=4, min_hits=5, window=8192),
    ]
