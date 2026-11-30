"""Engine: applies every signature to an ELF file and returns a verdict per family.

Processing chain (each step can be switched off to measure what it brings):
    1. constants  : signatures over the loaded sections   -> "the bytes are there"
    2. references : is the table addressed by some code?   -> "... and something reads them"
    3. opcodes    : AES-NI / SHA-NI                         -> crypto without any constant
    4. imports    : names of dynamic APIs                   -> crypto inside a .so
"""
import hashlib
import time

from . import code as code_analysis
from .elfio import ElfInfo
from .families import is_crypto
from .imports import families_from_imports
from .signatures import all_signatures
from .signatures.base import CONFIDENCE_RANK

SIGNATURES = all_signatures()
SIG_BY_ID = {s.id: s for s in SIGNATURES}

# Default margin of the reference filter (bytes before the constant). It is chosen on ONE trap
# of the corpus (trap_dead_table) and then checked on a second trap that was never used to choose
# it (trap_dead_sha256): see results/summary.md, "Reference filter".
DEFAULT_MARGIN = 0

MODES = {
    # mode name           : (threshold, reference filter, opcodes, imports)
    "constants":            ("medium", False, False, False),
    "constants+xref":       ("medium", True,  False, False),
    "constants+hw":         ("medium", False, True,  False),
    "constants+xref+hw":    ("medium", True,  True,  False),
    "full":                 ("medium", True,  True,  True),
}


def _apply_suppression(hits):
    """Drop a hit that lies inside a hit of a more specific signature (e.g. SHA-256 H0 found
    inside SHA-512 H0, of which it is only the high half)."""
    by_sig = {}
    for h in hits:
        by_sig.setdefault(h.sig_id, []).append(h)
    kept = []
    for h in hits:
        if any(h.overlaps(o) for sid in SIG_BY_ID[h.sig_id].suppressed_by for o in by_sig.get(sid, [])):
            continue
        kept.append(h)
    return kept


def scan(path: str, with_code: bool = True) -> dict:
    t0 = time.perf_counter()
    elf = ElfInfo(path)
    hits = []
    for region in elf.regions:
        for sig in SIGNATURES:
            hits.extend(sig.scan(region))
    hits = _apply_suppression(hits)

    facts = None
    if with_code:
        lo = min(r.vaddr for r in elf.regions)
        hi = max(r.vaddr + len(r.data) for r in elf.regions)
        facts = code_analysis.analyze(path, lo, hi, elf.data_pointers)

    out_hits = []
    for h in hits:
        if facts is None:
            gap = None
        elif h.in_code and not h.is_table:
            gap = 0     # scattered immediates are INSIDE instructions: referenced by definition
        else:
            gap = facts.ref_gap(h.vaddr, h.length)   # a table, even one stored in .text
        out_hits.append(dict(sig=h.sig_id, family=h.family, confidence=h.confidence, section=h.section,
                             vaddr=hex(h.vaddr), length=h.length, detail=h.detail, in_code=h.in_code,
                             is_table=h.is_table, ref_gap=gap))

    families = summarize(out_hits, DEFAULT_MARGIN if with_code else None)

    with open(path, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    return dict(binary=path, sha256=digest, static=elf.is_static, pie=elf.is_pie,
                hits=out_hits, families=families,
                hardware=facts.hw if facts else None,
                n_insn=facts.n_insn if facts else None,
                imports=families_from_imports(elf.imports),
                time_s=round(time.perf_counter() - t0, 4))


def summarize(hits, margin):
    """Aggregate hits per family: highest confidence, and "referenced" if a hit of confidence
    >= medium has a reference less than `margin` bytes before it (None = no code analysis)."""
    families = {}
    for h in hits:
        f = families.setdefault(h["family"], dict(confidence="low", referenced=False, signatures=[],
                                                  crypto=is_crypto(h["family"])))
        if CONFIDENCE_RANK[h["confidence"]] > CONFIDENCE_RANK[f["confidence"]]:
            f["confidence"] = h["confidence"]
        if margin is None:
            f["referenced"] = None
        elif CONFIDENCE_RANK[h["confidence"]] >= CONFIDENCE_RANK["medium"] and \
                h["ref_gap"] is not None and h["ref_gap"] <= margin:
            f["referenced"] = True
        if h["sig"] not in f["signatures"]:
            f["signatures"].append(h["sig"])
    return families


def predict(result: dict, mode: str = "full", crypto_only: bool = False, margin: int = None) -> set:
    """Turn a raw result into the set of announced families, according to the mode.
    margin: overrides the margin of the reference filter (sensitivity experiment)."""
    threshold, use_xref, use_hw, use_imports = MODES[mode]
    if margin is None:
        margin = DEFAULT_MARGIN
    # always re-aggregate from the stored distances: a JSON stays valid if the margin changes
    fams = summarize(result["hits"], margin if result.get("n_insn") is not None else None)
    out = set()
    for fam, info in fams.items():
        if CONFIDENCE_RANK[info["confidence"]] < CONFIDENCE_RANK[threshold]:
            continue
        # referenced is None when the binary was scanned without disassembly (--no-code):
        # unknown, so we do not drop the family (otherwise --no-code would never report anything).
        if use_xref and info["referenced"] is False:
            continue
        out.add(fam)
    if use_hw and result.get("hardware"):
        out |= set(result["hardware"])
    if use_imports:
        out |= set(result.get("imports", {}))
    if crypto_only:
        out = {f for f in out if is_crypto(f)}
    return out
