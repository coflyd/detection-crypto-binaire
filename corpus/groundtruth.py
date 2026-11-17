"""Vérité terrain « présence » : quelles primitives sont DANS le fichier ?

On ne peut pas utiliser le détecteur pour fabriquer sa propre vérité terrain (ce serait
circulaire). On utilise donc une source INDÉPENDANTE : la table des symboles de la version
NON strippée du même binaire (mêmes octets de code, symboles en plus). Un symbole local ou
global défini dont le nom désigne une primitive prouve que son code est lié dans le fichier.

Limites (à discuter dans le rapport) :
 * dépend des conventions de nommage des bibliothèques (motifs ci-dessous, relus à la main) ;
 * « présent » != « exécuté » : la liaison statique tire des objets entiers ;
 * ne voit pas la crypto anonyme (fonctions sans symbole parlant) : nos ref_/trap_ sont donc
   nommés explicitement ;
 * une famille peut être présente uniquement sous forme matérielle (AES-NI) : c'est voulu,
   c'est exactement ce que la détection par constantes doit rater.
"""
import re
import subprocess

# Motifs sur les noms de symboles DÉFINIS. Insensibles à la casse.
PATTERNS = {
    "AES":        r"(^|_)aes|rijndael|^FSb$|^RSb$|^FT[0-3]$|^RT[0-3]$|^Te[0-4]$|^Td[0-4]$",
    "SHA1":       r"sha1(?![0-9])|sha_1",
    "SHA256":     r"sha256|sha224|sha2_256",
    "SHA512":     r"sha512|sha384",
    "MD5":        r"md5",
    "CHACHA20":   r"chacha|salsa",
    "RSA":        r"(^|_)rsa(_|$)|^rsa|_rsa",
    "P256":       r"nistz256|nistp256|p256(?!k)|secp256r1|prime256v1|PRIME_256V1",
    "P384":       r"nistp384|p384|secp384r1|NIST_PRIME_384|SECG_PRIME_384",
    "SECP256K1":  r"secp256k1|PRIME_256K1",
    "CURVE25519": r"25519|ed25519|x25519",
    "CRC32":      r"crc32|crc_table|crc_braid",
}
# Faux amis connus, trouvés en relisant les preuves (present_evidence) du corpus :
#  - sondes CPU (sodium_runtime_has_aesni) : tester la présence d'AES-NI n'est pas faire de l'AES ;
#  - courbes Brainpool (brainpoolP256r1) : même taille que P-256, mais AUTRE courbe.
EXCLUDE = re.compile(r"^(_?_?(libc|GLOBAL|IO_|dl_|nss_))|errstr|_str$|^ossl_param|has_aesni|has_pclmul", re.I)
FAMILY_EXCLUDE = {"P256": re.compile("brainpool", re.I), "P384": re.compile("brainpool", re.I)}
_COMPILED = {f: re.compile(p, re.I) for f, p in PATTERNS.items()}


def defined_symbols(path: str) -> list[str]:
    out = subprocess.run(["nm", "--defined-only", "-j", path], capture_output=True, text=True)
    return sorted(set(out.stdout.split())) if out.returncode == 0 else []


def present_families(path: str, max_evidence: int = 5) -> dict:
    """famille -> quelques symboles qui prouvent sa présence."""
    found = {}
    for sym in defined_symbols(path):
        if EXCLUDE.search(sym):
            continue
        for fam, rx in _COMPILED.items():
            if rx.search(sym) and not (fam in FAMILY_EXCLUDE and FAMILY_EXCLUDE[fam].search(sym)):
                ev = found.setdefault(fam, [])
                if len(ev) < max_evidence:
                    ev.append(sym)
    return found
