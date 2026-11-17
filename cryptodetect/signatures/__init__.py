"""Registre de toutes les signatures. Ajouter une famille = ajouter un module ici."""
from . import aes, chacha, crc, ecc, hashes, rsa

_MODULES = [aes, hashes, chacha, rsa, ecc, crc]


def all_signatures():
    sigs = [s for m in _MODULES for s in m.signatures()]
    ids = [s.id for s in sigs]
    assert len(ids) == len(set(ids)), "identifiants de signatures en double"
    return sigs
