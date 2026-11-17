"""Chaque constante est recalculée par le code ; ces tests la confrontent aux valeurs publiées
dans la norme. Si un test casse, c'est que notre EXPLICATION de la constante est fausse."""
from cryptodetect.signatures import aes, chacha, crc, ecc, hashes, rsa


# --- AES, FIPS 197 -----------------------------------------------------------------------
def test_aes_sbox_matches_fips197_figure7():
    s = aes.sbox()
    assert s[:8].hex() == "637c777bf26b6fc5"           # première ligne de la figure 7
    assert s[0x53] == 0xED                              # exemple du §5.1.1 : S(53) = ED
    assert s[-1] == 0x16
    assert sorted(s) == list(range(256))                # c'est une permutation


def test_aes_sbox_has_no_fixed_point():
    s = aes.sbox()
    assert all(s[x] != x and s[x] != x ^ 0xFF for x in range(256))   # rôle de la constante 0x63


def test_aes_inverse_sbox():
    s, si = aes.sbox(), aes.inv_sbox()
    assert si[:4].hex() == "52096ad5"
    assert all(si[s[x]] == x for x in range(256))


def test_gf256_inverse():
    for a in range(1, 256):
        assert aes.gmul(a, aes.ginv(a)) == 1
    assert aes.gmul(0x57, 0x83) == 0xC1                 # exemple FIPS 197 §4.2


def test_te0_first_entry():
    assert aes.te0()[0] == 0xC66363A5                   # (02·63, 63, 63, 03·63)
    assert aes.td0()[0] == 0x51F4A750


# --- SHA-2, SHA-1, MD5 ----------------------------------------------------------------------
def test_sha256_constants_fips180_4():
    assert hashes.sha256_h0() == [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
                                  0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
    k = hashes.sha256_k()
    assert len(k) == 64 and k[0] == 0x428A2F98 and k[63] == 0xC67178F2


def test_sha512_constants_and_sha256_relation():
    k512, k256 = hashes.sha512_k(), hashes.sha256_k()
    assert k512[0] == 0x428A2F98D728AE22 and k512[79] == 0x6C44198C4A475817
    # La moitié haute des constantes SHA-512 EST la constante SHA-256 (même racine cubique) :
    assert [v >> 32 for v in k512[:64]] == k256
    assert [v >> 32 for v in hashes.sha512_h0()] == hashes.sha256_h0()


def test_sha384_sha224_iv():
    assert hashes.sha384_h0()[0] == 0xCBBB9D5DC1059ED8
    assert hashes.sha224_h0()[0] == 0xC1059ED8         # 32 bits bas de l'IV de SHA-384


def test_sha1_and_md5():
    assert hashes.sha1_k() == [0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6]
    t = hashes.md5_t()
    assert t[0] == 0xD76AA478 and t[1] == 0xE8C7B756 and t[63] == 0xEB86D391


# --- ChaCha, RSA, CRC -----------------------------------------------------------------------
def test_chacha_sigma_words_rfc8439():
    assert chacha.words(chacha.SIGMA) == [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]


def test_rsa_digestinfo_sha256_is_der():
    di = rsa.DIGESTINFO["sha256"]
    assert di[0] == 0x30 and di[1] == len(di) - 2 + 32  # SEQUENCE dont la longueur inclut le haché
    assert di.endswith(bytes([0x04, 0x20]))             # OCTET STRING de 32 octets


def test_crc32_table():
    t = crc.crc_table(0xEDB88320)
    assert t[1] == 0x77073096 and t[255] == 0x2D02EF8D
    c = 0xFFFFFFFF                                      # valeur de contrôle CRC-32("123456789")
    for b in b"123456789":
        c = (c >> 8) ^ t[(c ^ b) & 0xFF]
    assert c ^ 0xFFFFFFFF == 0xCBF43926


# --- Courbes elliptiques ---------------------------------------------------------------------
def _on_weierstrass(c):
    p = c["p"]
    return (c["gy"] ** 2 - (c["gx"] ** 3 + c["a"] * c["gx"] + c["b"])) % p == 0


def _probably_prime(n):
    return all(pow(a, n - 1, n) == 1 for a in (2, 3, 5, 7, 11, 13))


def test_nist_curves_are_consistent():
    for c in (ecc.P256, ecc.P384, ecc.SECP256K1):
        assert _on_weierstrass(c)                       # G est bien sur la courbe
        assert _probably_prime(c["p"]) and _probably_prime(c["n"])


def test_ed25519_constants():
    p = ecc.P25519
    assert (ecc.ED25519_D * 121666 + 121665) % p == 0     # d = -121665/121666
    assert pow(ecc.SQRT_M1, 2, p) == p - 1                # sqrt(-1)
    assert sum(x << w for x, w in zip(ecc.REF10_D, ecc.REF10_WEIGHTS)) % p == ecc.ED25519_D
    assert sum(c << (21 * i) for i, c in enumerate(ecc.SC_REDUCE)) == -(ecc.ED25519_L - 2 ** 252)
    assert sum(l << (51 * i) for i, l in enumerate(ecc.radix51(ecc.ED25519_D))) == ecc.ED25519_D
