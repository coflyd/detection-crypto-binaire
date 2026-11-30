"""Ground truth for "presence": which primitives are INSIDE the file?

The detector cannot be used to build its own ground truth (that would be circular). We use an
INDEPENDENT source instead: the symbol table of the UNSTRIPPED build of the same binary (same
code bytes, plus symbols). A defined local or global symbol whose name designates a primitive
proves that its code is linked into the file.

Limitations (discussed in the report):
 * depends on the libraries' naming conventions (patterns below, reviewed by hand);
 * "present" != "executed": static linking pulls whole object files;
 * blind to anonymous cryptography (functions without a meaningful symbol): our ref_/trap_
   programs are therefore declared explicitly in manifest.json ("own");
 * a family may be present only in hardware form (AES-NI): this is intended, it is exactly
   what detection by constants is expected to miss.
"""
import re
import subprocess

# Patterns over the names of DEFINED symbols. Case-insensitive.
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
# Known false friends, found by reviewing the evidence (present_evidence) of the corpus:
#  - CPU probes (sodium_runtime_has_aesni): testing for AES-NI is not doing AES;
#  - Brainpool curves (brainpoolP256r1): same size as P-256, but ANOTHER curve.
EXCLUDE = re.compile(r"^(_?_?(libc|GLOBAL|IO_|dl_|nss_))|errstr|_str$|^ossl_param|has_aesni|has_pclmul", re.I)
FAMILY_EXCLUDE = {"P256": re.compile("brainpool", re.I), "P384": re.compile("brainpool", re.I)}
_COMPILED = {f: re.compile(p, re.I) for f, p in PATTERNS.items()}


def defined_symbols(path: str) -> list[str]:
    out = subprocess.run(["nm", "--defined-only", "-j", path], capture_output=True, text=True)
    return sorted(set(out.stdout.split())) if out.returncode == 0 else []


def present_families(path: str, max_evidence: int = 5) -> dict:
    """family -> a few symbols that prove its presence."""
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
