"""Tests du moteur sur des « binaires » synthétiques : on sait exactement ce qu'on a caché."""
import random

import pytest

try:   # sur la branche atelier, ce module ne se charge qu'une fois les étapes J2 à J4 codées
    from cryptodetect.detector import SIGNATURES, _apply_suppression
except NotImplementedError as e:
    pytest.skip(f"signatures pas encore codées : {e}", allow_module_level=True)
from cryptodetect.signatures import aes, chacha, hashes
from cryptodetect.signatures.base import Region, words_to_bytes

rng = random.Random(1)


def noise(n):
    return bytes(rng.randrange(256) for _ in range(n))


def families(blob, is_code=False, min_conf="medium"):
    region = Region(".rodata", 0x1000, blob, is_code)
    hits = _apply_suppression([h for s in SIGNATURES for h in s.scan(region)])
    rank = {"low": 0, "medium": 1, "high": 2}
    return {h.family for h in hits if rank[h.confidence] >= rank[min_conf]}


def test_random_bytes_trigger_nothing():
    assert families(noise(200_000)) == set()


def test_sbox_anywhere_is_found():
    assert "AES" in families(noise(777) + aes.sbox() + noise(333))


def test_sha256_k_table_little_endian():
    assert families(noise(64) + words_to_bytes(hashes.sha256_k(), 4, "little")) == {"SHA256"}


def test_sha512_table_does_not_imply_sha256():
    """La table K de SHA-512 contient les mots de SHA-256 (moitiés hautes) mais pas sous
    forme de morceaux de 4 mots consécutifs : on ne doit PAS annoncer SHA-256."""
    blob = noise(64) + words_to_bytes(hashes.sha512_k(), 8, "little")
    assert families(blob) == {"SHA512"}


def test_sha512_iv_does_not_imply_sha256_iv():
    blob = words_to_bytes(hashes.sha512_h0(), 8, "little")
    region = Region(".rodata", 0, blob, False)
    hits = _apply_suppression([h for s in SIGNATURES for h in s.scan(region)])
    assert "sha256.h0" not in {h.sig_id for h in hits}


def test_chacha_constant_as_immediates():
    """mov dword [rdi], 0x61707865 ; mov dword [rdi+4], 0x3320646e ... (encodage C7 47 xx imm32)."""
    code = b""
    for i, w in enumerate(chacha.words(chacha.SIGMA)):
        code += bytes([0xC7, 0x47, 4 * i]) + w.to_bytes(4, "little")
    assert "CHACHA20" in families(noise(100) + code + noise(100), is_code=True)


def test_masked_sbox_is_not_found():
    masked = bytes(b ^ 0xA5 for b in aes.sbox())
    assert "AES" not in families(noise(100) + masked)
