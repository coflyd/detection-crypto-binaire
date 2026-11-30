#!/usr/bin/env python3
"""Comparison tool: the findcrypt-yara rules (reference [22] of the assignment), pinned commit
in the Dockerfile. They are applied to the same stripped binary as our detector, then every rule
name is mapped to our families.

A rule without an equivalent in our families (Big_Numbers*, BASE64_table, DES...) is not
counted in the metrics but it is kept and counted: it shows the noise an analyst has to sort
by hand.

Usage: python3 evaluation/yara_baseline.py build/corpus/bin build/yara
"""
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import yara

RULES = os.environ.get("FINDCRYPT_RULES", "/opt/findcrypt/findcrypt3.rules")

YARA_TO_FAMILY = {
    "RijnDael_AES": "AES", "RijnDael_AES_CHAR": "AES", "RijnDael_AES_CHAR_inv": "AES",
    "RijnDael_AES_LONG": "AES", "RijnDael_AES_LONG_inv": "AES", "RijnDael_AES_RCON": "AES",
    "SHA1_Constants": "SHA1", "SHA256_Constants": "SHA256", "SHA512_Constants": "SHA512",
    "MD5_Constants": "MD5", "salsa20": "CHACHA20",
    "CRC32_poly_Constant": "CRC32", "CRC32_table": "CRC32", "CRC32_table_lookup": "CRC32",
    "CRC32b_poly_Constant": "CRC32", "CRC32c_poly_Constant": "CRC32",
}
# findcrypt's RSA rules: CODE patterns of specific libraries (often 32-bit).
for prefix in ("OpenSSL_BN_mod_exp", "RsaRef2_", "RsaEuro_", "FGint_RSA", "FGint_Rsa", "CryptoPP_RsaFunction"):
    YARA_TO_FAMILY[prefix] = "RSA"


def family_of(rule: str):
    if rule in YARA_TO_FAMILY:
        return YARA_TO_FAMILY[rule]
    for k, v in YARA_TO_FAMILY.items():
        if rule.startswith(k):
            return v
    return None


def main(indir, outdir, jobs=8):
    """yara-python releases the GIL during match(): threads are enough to parallelise."""
    os.makedirs(outdir, exist_ok=True)
    rules = yara.compile(filepath=RULES)
    files = sorted(os.listdir(indir))

    def one(name):
        path = os.path.join(indir, name)
        t0 = time.perf_counter()
        matches = rules.match(path, timeout=300)
        dt = time.perf_counter() - t0
        names = sorted({m.rule for m in matches})
        fams = sorted({f for f in map(family_of, names) if f})
        res = dict(binary=name, rules=names, families=fams,
                   unmapped=[r for r in names if not family_of(r)], time_s=round(dt, 4))
        with open(os.path.join(outdir, name + ".json"), "w") as f:
            json.dump(res, f, indent=1)
        return name, fams

    with ThreadPoolExecutor(jobs) as ex:
        for i, (name, fams) in enumerate(ex.map(one, files), 1):
            print(f"[{i}/{len(files)}] {name}: {', '.join(fams) or '-'}", flush=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
