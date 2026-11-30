"""RSA (RFC 8017, PKCS #1 v2.2).

RSA has NO large constant: n, p, q, d are specific to each key. Its invariants are therefore of
two kinds, weighted by how specific they are:

* DigestInfo (RFC 8017 section 9.2, note 1): a PKCS#1 v1.5 signature encodes
      EM = 00 01 FF..FF 00 || DigestInfo(hash OID) || H(m)
  and implementations store the DER prefix of DigestInfo as is. Specific to RSA-PKCS#1 v1.5
  -> high confidence.
* The rsaEncryption OID 1.2.840.113549.1.1.1 encoded in DER -> medium: present in any X.509
  stack, even without RSA code.
* Public exponent e = 65537 = 2^16 + 1 (only two bits set: fast exponentiation, while avoiding
  the small-e attacks of Hastad/Coppersmith). As the immediate 0x00010001 it is extremely common
  -> low confidence, never enough on its own.
"""
from .base import BytesSig, WordSetSig

SOURCE = "RFC 8017 (2016) section 9.2 note 1, appendices A.1 and A.2.4; ITU-T X.690 (DER)"

DIGESTINFO = {  # RFC 8017 section 9.2, note 1
    "sha1":   bytes.fromhex("3021300906052b0e03021a05000414"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}
# 1.2.840.113549.1.1.1 -> 2a 86 48 86 f7 0d 01 01 01 (DER content of the OID)
OID_RSA_ENCRYPTION = bytes.fromhex("2a864886f70d010101")


def signatures():
    return [
        BytesSig("rsa.digestinfo", "RSA", "PKCS#1 v1.5 DigestInfo prefixes",
                 "Constant DER header of an RSA PKCS#1 v1.5 signature, one per hash.", SOURCE,
                 "high", patterns={f"digestinfo_{k}": v for k, v in DIGESTINFO.items()}),
        BytesSig("rsa.oid", "RSA", "rsaEncryption OID (DER)",
                 "RSA algorithm identifier in X.509 / PKCS#8 structures.", SOURCE, "medium",
                 patterns={"oid_rsaEncryption": OID_RSA_ENCRYPTION}),
        BytesSig("rsa.e65537_der", "RSA", "Public exponent 65537 encoded in DER",
                 "INTEGER 02 03 01 00 01: e = 65537 in a serialised public key.", SOURCE, "low",
                 patterns={"der_e65537": bytes.fromhex("0203010001")}),
        WordSetSig("rsa.e65537_imm", "RSA", "Public exponent 65537 as an immediate",
                   "0x00010001: far too common to conclude anything on its own.", SOURCE, "low",
                   words=[65537], width=4, min_hits=1, window=4),
    ]
