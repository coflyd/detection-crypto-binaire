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
        hits = []
        for variant, pat in self.patterns.items():
            for pos in _find_all(region.data, pat, limit=16):
                hits.append(Hit(self.id, self.family, self.confidence, region.name,
                                region.vaddr + pos, len(pat), variant, region.is_code))
        return hits


@dataclass
class ChunkSig(Signature):
    words: list = field(default_factory=list)
    width: int = 4
    chunk: int = 4               # nombre de mots consécutifs par morceau
    min_chunks: int = 4          # nombre de morceaux distincts requis

    def scan(self, region):
        hits = []
        n = len(self.words) // self.chunk
        for order in ("little", "big"):
            found = []
            for c in range(n):
                pat = words_to_bytes(self.words[c * self.chunk:(c + 1) * self.chunk], self.width, order)
                pos = region.data.find(pat)
                if pos != -1:
                    found.append(pos)
            if len(found) >= self.min_chunks:
                start, end = min(found), max(found) + self.chunk * self.width
                hits.append(Hit(self.id, self.family, self.confidence, region.name, region.vaddr + start,
                                end - start, f"{len(found)}/{n} morceaux, {order}-endian", region.is_code))
        return hits


@dataclass
class WordSetSig(Signature):
    words: list = field(default_factory=list)
    width: int = 4
    min_hits: int = 4            # nombre de mots DISTINCTS requis...
    window: int = 512            # ...dans une fenêtre de cette taille (octets)

    def scan(self, region):
        hits = []
        for order in ("little", "big"):
            occ = []                                       # (position, indice du mot)
            for idx, w in enumerate(self.words):
                for pos in _find_all(region.data, w.to_bytes(self.width, order), limit=2048):
                    occ.append((pos, idx))
            if len({i for _, i in occ}) < self.min_hits:
                continue
            occ.sort()
            best, best_span, left, counts = 0, None, 0, {}
            for right, (pos, idx) in enumerate(occ):        # fenêtre glissante (deux pointeurs)
                counts[idx] = counts.get(idx, 0) + 1
                while pos - occ[left][0] > self.window:
                    li = occ[left][1]
                    counts[li] -= 1
                    if counts[li] == 0:
                        del counts[li]
                    left += 1
                if len(counts) > best:
                    best, best_span = len(counts), (occ[left][0], pos + self.width)
            if best >= self.min_hits:
                s, e = best_span
                hits.append(Hit(self.id, self.family, self.confidence, region.name, region.vaddr + s,
                                e - s, f"{best}/{len(self.words)} mots dans {self.window} o, {order}-endian",
                                region.is_code))
        return hits
