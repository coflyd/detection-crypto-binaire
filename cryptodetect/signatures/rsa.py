"""RSA (RFC 8017, PKCS #1 v2.2).

RSA n'a PAS de grande constante : n, p, q, d sont propres à chaque clé. Les invariants sont
donc de deux natures, et il faut les pondérer selon leur spécificité :

* DigestInfo (RFC 8017 §9.2, note 1) : une signature PKCS#1 v1.5 encode
      EM = 00 01 FF..FF 00 || DigestInfo(OID du hachage) || H(m)
  et les implémentations stockent le préfixe DER de DigestInfo tel quel. Spécifique à
  RSA-PKCS#1 v1.5 -> confiance haute.
* OID rsaEncryption 1.2.840.113549.1.1.1 encodé en DER -> moyenne : présent dans toute pile
  X.509, même sans code RSA.
* Exposant public e = 65537 = 2^16 + 1 (deux bits à 1 : exponentiation rapide, tout en évitant
  les attaques sur petit e de Håstad/Coppersmith). En immédiat 0x00010001 : extrêmement banal
  -> confiance basse, jamais suffisant seul.
"""
from .base import BytesSig, WordSetSig

SOURCE = "RFC 8017 (2016) §9.2 note 1, annexe A.1 et A.2.4 ; X.690 (DER)"

DIGESTINFO = {  # RFC 8017 §9.2 note 1
    "sha1":   bytes.fromhex("3021300906052b0e03021a05000414"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}
# 1.2.840.113549.1.1.1 -> 2a 86 48 86 f7 0d 01 01 01 (contenu DER de l'OID)
OID_RSA_ENCRYPTION = bytes.fromhex("2a864886f70d010101")


def signatures():
    return [
        BytesSig("rsa.digestinfo", "RSA", "Préfixes DigestInfo PKCS#1 v1.5",
                 "En-tête DER constant de la signature RSA PKCS#1 v1.5 pour chaque hachage.", SOURCE,
                 "high", patterns={f"digestinfo_{k}": v for k, v in DIGESTINFO.items()}),
        BytesSig("rsa.oid", "RSA", "OID rsaEncryption (DER)",
                 "Identifiant d'algorithme RSA dans les structures X.509 / PKCS#8.", SOURCE, "medium",
                 patterns={"oid_rsaEncryption": OID_RSA_ENCRYPTION}),
        BytesSig("rsa.e65537_der", "RSA", "Exposant public 65537 encodé en DER",
                 "INTEGER 02 03 01 00 01 : e = 65537 dans une clé publique sérialisée.", SOURCE, "low",
                 patterns={"der_e65537": bytes.fromhex("0203010001")}),
        WordSetSig("rsa.e65537_imm", "RSA", "Exposant public 65537 en immédiat",
                   "0x00010001 : trop banal pour conclure seul.", SOURCE, "low",
                   words=[65537], width=4, min_hits=1, window=4),
    ]
