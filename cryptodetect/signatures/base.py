"""Types de signatures et moteur de recherche.

Trois façons de reconnaître une constante, selon la forme qu'elle prend dans le binaire :

* BytesSig   : une suite d'octets exacte (S-box AES, chaîne "expand 32-byte k", OID DER...).
* ChunkSig   : une TABLE de mots (32/64 bits). On cherche des morceaux de k mots consécutifs et
               on compte combien de morceaux distincts sont présents. Résiste aux tables
               dupliquées ou réordonnées par les implémentations assembleur.
* WordSetSig : un ENSEMBLE de mots qui doivent apparaître proches les uns des autres, dans
               n'importe quel ordre et sans alignement. C'est la forme des constantes
               « immédiates » encodées dans les instructions (mov reg, 0x6a09e667).

Chaque signature porte son explication (origin) et sa source primaire (source) :
une signature qu'on ne sait pas expliquer ne compte pas.
"""
from __future__ import annotations

from dataclasses import dataclass, field

CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}


@dataclass
class Region:
    """Un morceau du binaire chargé en mémoire (une section ELF)."""
    name: str
    vaddr: int
    data: bytes
    is_code: bool


@dataclass
class Hit:
    sig_id: str
    family: str
    confidence: str
    section: str
    vaddr: int          # adresse virtuelle du début de la correspondance
    length: int         # étendue couverte (octets)
    detail: str         # ex. "8/8 mots, little-endian"
    in_code: bool       # trouvé dans une section exécutable (constante immédiate)

    def overlaps(self, other: "Hit") -> bool:
        return self.section == other.section and \
            self.vaddr < other.vaddr + other.length and other.vaddr < self.vaddr + self.length


def _find_all(data: bytes, pat: bytes, limit: int = 4096):
    """Toutes les positions de pat dans data (plafonné pour borner le coût)."""
    out, i = [], data.find(pat)
    while i != -1 and len(out) < limit:
        out.append(i)
        i = data.find(pat, i + 1)
    return out


def words_to_bytes(words, width: int, order: str) -> bytes:
    return b"".join(w.to_bytes(width, order) for w in words)


@dataclass
class Signature:
    id: str
    family: str
    description: str
    origin: str
    source: str
    confidence: str = "high"
    suppressed_by: list = field(default_factory=list)   # ids de signatures qui « englobent » celle-ci

    def scan(self, region: Region) -> list[Hit]:  # pragma: no cover - abstrait
        raise NotImplementedError


@dataclass
class BytesSig(Signature):
    patterns: dict = field(default_factory=dict)        # nom de variante -> octets

    def scan(self, region):
        raise NotImplementedError("Étape J6 — à coder ensemble, voir docs/cours/06-detecteur.md (solution : git show main:cryptodetect/signatures/base.py)")


@dataclass
class ChunkSig(Signature):
    words: list = field(default_factory=list)
    width: int = 4
    chunk: int = 4               # nombre de mots consécutifs par morceau
    min_chunks: int = 4          # nombre de morceaux distincts requis

    def scan(self, region):
        raise NotImplementedError("Étape J6 — à coder ensemble, voir docs/cours/06-detecteur.md (solution : git show main:cryptodetect/signatures/base.py)")


@dataclass
class WordSetSig(Signature):
    words: list = field(default_factory=list)
    width: int = 4
    min_hits: int = 4            # nombre de mots DISTINCTS requis...
    window: int = 512            # ...dans une fenêtre de cette taille (octets)

    def scan(self, region):
        raise NotImplementedError("Étape J6 — à coder ensemble, voir docs/cours/06-detecteur.md (solution : git show main:cryptodetect/signatures/base.py)")
