"""Courbes elliptiques normalisées.

Une courbe est définie par des paramètres de domaine publics : le corps (premier p), l'équation
(a, b ou d), un point de base G = (Gx, Gy) et son ordre n. Toute implémentation doit les
connaître, donc les stocker. Ce qui varie, c'est la REPRÉSENTATION :

* big-endian (tables d'OpenSSL ec_curve.c, encodages DER/SEC1) ;
* little-endian par « limbs » de 32 ou 64 bits (mbedTLS, code assembleur) : mis bout à bout,
  des limbs little-endian redonnent exactement l'entier en little-endian ;
* radix 2^51 (5 limbs de 51 bits dans des mots de 64 bits) pour Curve25519/Ed25519
  (libsodium « fe51 », OpenSSL) : l'entier n'apparaît JAMAIS d'un seul tenant.

Règle de confiance : un paramètre isolé peut être une coïncidence (surtout p, très structuré) ;
deux paramètres distincts de la même courbe ne le sont presque jamais.
Les tests unitaires vérifient que G est bien sur la courbe : nos constantes sont cohérentes.
"""
from dataclasses import dataclass, field

from .base import Hit, Signature, WordSetSig

SRC_NIST = "NIST SP 800-186 (2023) §3.2.1 ; FIPS 186-5"
SRC_SEC2 = "Certicom, SEC 2 v2.0 (2010) §2.4.1"
SRC_25519 = "RFC 7748 (2016) §4.1 ; RFC 8032 (2017) §5.1"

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
ED25519_L = 2**252 + 27742317777372353535851937790883648493       # ordre du sous-groupe premier
SQRT_M1 = pow(2, (P25519 - 1) // 4, P25519)                         # racine de -1 mod p


# Implémentations dérivées de « ref10 » (Bernstein et al., code de référence Ed25519) :
# d est stocké en 10 limbs SIGNÉS de 26/25 bits alternés (radix 2^25.5). Le test unitaire
# vérifie que sum(l_i * 2^ceil(25.5 i)) = d mod p : la constante est expliquée, pas recopiée.
REF10_D = [-10913610, 13857413, -15372611, 6949391, 114729, -8787816, -6275908, -3247719, -18696448, -12055116]
REF10_WEIGHTS = [0, 26, 51, 77, 102, 128, 153, 179, 204, 230]
# Réduction modulo L (sc_reduce de ref10) : L = 2^252 + delta, donc 2^252 = -delta (mod L), et
# -delta s'écrit en base 2^21 : 666643 + 470296*2^21 + 654183*2^42 - 997805*2^63 + 136657*2^84 - 683901*2^105.
# Chaque limb de poids >= 2^252 est ainsi « replié » par 6 multiplications par ces constantes.
SC_REDUCE = [666643, 470296, 654183, -997805, 136657, -683901]


def radix51(x: int) -> list[int]:
    raise NotImplementedError("Étape J4 — à coder ensemble, voir docs/cours/04-chacha-rsa-courbes-crc.md (solution : git show main:cryptodetect/signatures/ecc.py)")


@dataclass
class CurveSig(Signature):
    params: dict = field(default_factory=dict)   # nom -> entier
    size: int = 32
    skip_alone: tuple = ("p",)                   # paramètres trop structurés pour conclure seuls

    def _patterns(self):
        for name, v in self.params.items():
            yield name, "BE", v.to_bytes(self.size, "big")
            yield name, "LE", v.to_bytes(self.size, "little")

    def scan(self, region):
        found = {}
        for name, order, pat in self._patterns():
            pos = region.data.find(pat)
            if pos != -1 and name not in found:
                found[name] = (pos, order)
        if not found:
            return []
        if len(found) >= 2:
            conf = "high"
        elif set(found) <= set(self.skip_alone):
            conf = "low"
        else:
            conf = "medium"
        start = min(p for p, _ in found.values())
        end = max(p for p, _ in found.values()) + self.size
        detail = ", ".join(f"{n}({o})" for n, (_, o) in sorted(found.items()))
        return [Hit(self.id, self.family, conf, region.name, region.vaddr + start, end - start,
                    f"{len(found)} paramètre(s) : {detail}", region.is_code)]


def signatures():
    def nist(c):
        return {k: c[k] for k in ("p", "b", "n", "gx", "gy")}
    return [
        CurveSig("ecc.p256", "P256", "Paramètres de domaine P-256",
                 "p = 2^256-2^224+2^192+2^96-1 (premier de Solinas), b, n, G.", SRC_NIST,
                 params=nist(P256), size=32),
        CurveSig("ecc.p384", "P384", "Paramètres de domaine P-384",
                 "p = 2^384-2^128-2^96+2^32-1, b, n, G.", SRC_NIST, params=nist(P384), size=48),
        CurveSig("ecc.secp256k1", "SECP256K1", "Paramètres de domaine secp256k1",
                 "p = 2^256-2^32-977, y^2 = x^3+7 (courbe de Koblitz), n, G.", SRC_SEC2,
                 params={k: SECP256K1[k] for k in ("p", "n", "gx", "gy")}, size=32),
        CurveSig("ecc.25519", "CURVE25519", "Constantes Curve25519/Ed25519 (entiers 255 bits)",
                 "p = 2^255-19, d = -121665/121666 mod p, ordre L du sous-groupe.", SRC_25519,
                 params={"p": P25519, "d": ED25519_D, "L": ED25519_L}, size=32),
        WordSetSig("ecc.25519_fe51", "CURVE25519", "Constantes Ed25519 en radix 2^51 (fe51)",
                   "d, 2d et sqrt(-1) découpés en 5 limbs de 51 bits (arithmétique 64 bits rapide).",
                   SRC_25519, "high",
                   words=radix51(ED25519_D) + radix51(2 * ED25519_D % P25519) + radix51(SQRT_M1),
                   width=8, min_hits=5, window=512),
        WordSetSig("ecc.25519_ref10", "CURVE25519", "Constante d d'Ed25519 en radix 2^25.5 (ref10)",
                   "d découpé en 10 limbs signés de 26/25 bits (int32).", SRC_25519, "high",
                   words=[v & 0xFFFFFFFF for v in REF10_D], width=4, min_hits=8, window=128),
        WordSetSig("ecc.25519_scred", "CURVE25519", "Constantes de réduction modulo L (sc_reduce)",
                   "delta = L - 2^252 en base 2^21 ; multiplicateurs immédiats de la réduction des scalaires.",
                   SRC_25519, "medium",
                   words=[v & 0xFFFFFFFF for v in SC_REDUCE] + [(-v) & 0xFFFFFFFF for v in SC_REDUCE],
                   width=4, min_hits=5, window=8192),
    ]
