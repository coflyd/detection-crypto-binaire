"""Engine tests on synthetic "binaries": we know exactly what we hid in them."""
import random

import pytest

try:   # on the "atelier" branch, this module only loads once steps J2 to J4 are written
    from cryptodetect.detector import SIGNATURES, _apply_suppression, predict
except NotImplementedError as e:
    pytest.skip(f"signatures not written yet: {e}", allow_module_level=True)
from cryptodetect.signatures import aes, chacha, ecc, hashes
from cryptodetect.signatures.base import Region, best_window, words_to_bytes

rng = random.Random(1)


def noise(n):
    return bytes(rng.randrange(256) for _ in range(n))


def scan_blob(blob, is_code=False):
    region = Region(".rodata", 0x1000, blob, is_code)
    return _apply_suppression([h for s in SIGNATURES for h in s.scan(region)])


def families(blob, is_code=False, min_conf="medium"):
    rank = {"low": 0, "medium": 1, "high": 2}
    return {h.family for h in scan_blob(blob, is_code) if rank[h.confidence] >= rank[min_conf]}


def test_random_bytes_trigger_nothing():
    assert families(noise(200_000)) == set()


def test_sbox_anywhere_is_found():
    assert "AES" in families(noise(777) + aes.sbox() + noise(333))


def test_sha256_k_table_little_endian():
    assert families(noise(64) + words_to_bytes(hashes.sha256_k(), 4, "little")) == {"SHA256"}


def test_sha512_table_does_not_imply_sha256():
    """The SHA-512 K table contains the SHA-256 words (high halves) but not as chunks of 4
    consecutive words: we must NOT announce SHA-256."""
    blob = noise(64) + words_to_bytes(hashes.sha512_k(), 8, "little")
    assert families(blob) == {"SHA512"}


def test_sha512_iv_does_not_imply_sha256_iv():
    hits = scan_blob(words_to_bytes(hashes.sha512_h0(), 8, "little"))
    assert "sha256.h0" not in {h.sig_id for h in hits}


def test_chacha_constant_as_immediates():
    """mov dword [rdi], 0x61707865 ; mov dword [rdi+4], 0x3320646e ... (encoding C7 47 xx imm32)."""
    code = b""
    for i, w in enumerate(chacha.words(chacha.SIGMA)):
        code += bytes([0xC7, 0x47, 4 * i]) + w.to_bytes(4, "little")
    assert "CHACHA20" in families(noise(100) + code + noise(100), is_code=True)


def test_masked_sbox_is_not_found():
    masked = bytes(b ^ 0xA5 for b in aes.sbox())
    assert "AES" not in families(noise(100) + masked)


def test_immediates_are_not_tables_but_tables_in_code_are():
    """A table stored in .text (OpenSSL assembly) must still go through the reference filter;
    only scattered immediates are "referenced by definition"."""
    imm = b""
    for i, w in enumerate(chacha.words(chacha.SIGMA)):
        imm += bytes([0xC7, 0x47, 4 * i]) + w.to_bytes(4, "little")
    sparse = [h for h in scan_blob(noise(50) + imm, is_code=True) if h.sig_id == "chacha.sigma_imm"]
    assert sparse and not sparse[0].is_table
    table = words_to_bytes(hashes.sha256_k(), 4, "little")
    dense = [h for h in scan_blob(noise(50) + table, is_code=True) if h.sig_id == "sha256.k_imm"]
    assert dense and dense[0].is_table


def test_chunks_far_apart_do_not_form_one_huge_hit():
    """Half of the SHA-256 table here, the other half 1 MiB further: no single hit may span the
    whole megabyte (it would swallow unrelated references)."""
    k = words_to_bytes(hashes.sha256_k(), 4, "little")
    blob = noise(64) + k[:128] + bytes(1 << 20) + k[128:]
    for h in scan_blob(blob):
        if h.sig_id == "sha256.k":
            assert h.length <= 2 * 256


def test_curve_parameters_must_be_close():
    p256 = ecc.P256
    near = p256["b"].to_bytes(32, "big") + p256["n"].to_bytes(32, "big")
    far = p256["b"].to_bytes(32, "big") + bytes(1 << 16) + p256["n"].to_bytes(32, "big")
    conf = lambda blob: max(h.confidence for h in scan_blob(blob) if h.sig_id == "ecc.p256")
    assert conf(near) == "high"            # two parameters side by side
    assert conf(far) == "medium"           # same two parameters 64 KiB apart: only one counts


def test_best_window_counts_distinct_keys():
    occ = [(0, "a"), (10, "a"), (20, "b"), (1000, "c"), (1005, "d"), (1010, "e")]
    assert best_window(occ, 50) == (3, (1000, 1010))


def test_no_code_mode_keeps_constants():
    """Without disassembly (scan --no-code), "referenced" is unknown (None): the default "full"
    mode must not drop everything because of it."""
    res = dict(hits=[dict(sig="aes.sbox", family="AES", confidence="high", ref_gap=None)],
               n_insn=None, hardware=None, imports={})
    assert predict(res, "full") == {"AES"}
    res_code = dict(res, n_insn=1000)        # with code analysis and no reference: filtered out
    assert predict(res_code, "full") == set()
