"""Signature types and the search engine.

There are three ways to recognise a constant, depending on the shape it takes in a binary:

* BytesSig   : an exact byte string (AES S-box, the "expand 32-byte k" string, a DER OID...).
* ChunkSig   : a TABLE of 32/64-bit words. We look for chunks of k consecutive words and count
               how many distinct chunks are present close to each other. This survives tables
               that assembly implementations duplicate or reorder.
* WordSetSig : a SET of words that must appear close to each other, in any order and without
               alignment. This is the shape of "immediate" constants encoded inside
               instructions (mov reg, 0x6a09e667).

Every signature carries its explanation (origin) and its primary source (source):
a signature we cannot explain does not count (assignment, section 9.2).
"""
from __future__ import annotations

from dataclasses import dataclass, field

CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}


@dataclass
class Region:
    """A piece of the binary that is loaded in memory (one ELF section)."""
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
    vaddr: int          # virtual address of the start of the match
    length: int         # covered span (bytes)
    detail: str         # e.g. "8/8 words, little-endian"
    in_code: bool       # found in an executable section
    is_table: bool      # contiguous data (a table) rather than scattered instruction immediates

    def overlaps(self, other: "Hit") -> bool:
        return self.section == other.section and \
            self.vaddr < other.vaddr + other.length and other.vaddr < self.vaddr + self.length


def find_all(data: bytes, pat: bytes, limit: int = 4096) -> list[int]:
    """Every position of pat in data (capped, to bound the cost on huge binaries)."""
    out, i = [], data.find(pat)
    while i != -1 and len(out) < limit:
        out.append(i)
        i = data.find(pat, i + 1)
    return out


def best_window(occ: list[tuple[int, int]], window: int):
    """Sliding window (two pointers) over occurrences.

    occ: list of (position, key). Returns (number of DISTINCT keys, (first position, last position))
    for the window of at most `window` bytes that contains the most distinct keys.
    Cost: O(n log n) for the sort, then O(n): each occurrence enters and leaves the window once.
    """
    occ = sorted(occ)
    best, span, left, counts = 0, None, 0, {}
    for pos, key in occ:
        counts[key] = counts.get(key, 0) + 1
        while pos - occ[left][0] > window:          # shrink from the left until it fits
            k = occ[left][1]
            counts[k] -= 1
            if counts[k] == 0:
                del counts[k]
            left += 1
        if len(counts) > best:
            best, span = len(counts), (occ[left][0], pos)
    return best, span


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
    suppressed_by: list = field(default_factory=list)   # ids of signatures that "contain" this one

    def scan(self, region: Region) -> list[Hit]:  # pragma: no cover - abstract
        raise NotImplementedError


@dataclass
class BytesSig(Signature):
    patterns: dict = field(default_factory=dict)        # variant name -> bytes

    def scan(self, region):
        hits = []
        for variant, pat in self.patterns.items():
            for pos in find_all(region.data, pat, limit=16):
                hits.append(Hit(self.id, self.family, self.confidence, region.name,
                                region.vaddr + pos, len(pat), variant, region.is_code, True))
        return hits


@dataclass
class ChunkSig(Signature):
    words: list = field(default_factory=list)
    width: int = 4
    chunk: int = 4               # number of consecutive words per chunk
    min_chunks: int = 4          # number of distinct chunks required...
    # ...within this many bytes (0 = twice the table size). Without this bound, chunks found
    # hundreds of KiB apart would form one huge "hit" that almost any reference falls into,
    # which would defeat the "is the table referenced?" filter.
    window: int = 0

    def scan(self, region):
        hits = []
        n = len(self.words) // self.chunk
        size = self.chunk * self.width
        window = self.window or 2 * len(self.words) * self.width
        for order in ("little", "big"):
            occ = []
            for c in range(n):
                pat = words_to_bytes(self.words[c * self.chunk:(c + 1) * self.chunk], self.width, order)
                occ += [(pos, c) for pos in find_all(region.data, pat, limit=64)]
            if len({c for _, c in occ}) < self.min_chunks:
                continue
            found, (start, last) = best_window(occ, window)
            if found >= self.min_chunks:
                hits.append(Hit(self.id, self.family, self.confidence, region.name, region.vaddr + start,
                                last + size - start, f"{found}/{n} chunks, {order}-endian",
                                region.is_code, True))
        return hits


@dataclass
class WordSetSig(Signature):
    words: list = field(default_factory=list)
    width: int = 4
    min_hits: int = 4            # number of DISTINCT words required...
    window: int = 512            # ...within a window of this many bytes

    def scan(self, region):
        hits = []
        for order in ("little", "big"):
            occ = []                                       # (position, word index)
            for idx, w in enumerate(self.words):
                occ += [(pos, idx) for pos in find_all(region.data, w.to_bytes(self.width, order), limit=2048)]
            if len({i for _, i in occ}) < self.min_hits:
                continue
            best, (s, last) = best_window(occ, self.window)
            if best >= self.min_hits:
                e = last + self.width
                # Dense = the words sit next to each other: a table stored in memory, even when it
                # lives in .text (OpenSSL's assembly keeps its tables there).
                # Sparse = words separated by opcode bytes: real instruction immediates.
                dense = best * self.width >= 0.9 * (e - s)
                hits.append(Hit(self.id, self.family, self.confidence, region.name, region.vaddr + s,
                                e - s, f"{best}/{len(self.words)} words within {self.window} B, {order}-endian",
                                region.is_code, dense))
        return hits
