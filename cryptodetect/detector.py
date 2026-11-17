"""Moteur : applique toutes les signatures à un ELF et rend un verdict par famille.

Chaîne de traitement (chaque étape est désactivable pour mesurer ce qu'elle apporte) :
    1. constantes   : signatures sur les sections chargées      -> « les octets sont là »
    2. références   : la table est-elle adressée par du code ?  -> « ... et quelqu'un les lit »
    3. opcodes      : AES-NI / SHA-NI                            -> crypto sans constante
    4. imports      : noms d'API dynamiques                      -> crypto dans une .so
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

# Marge par défaut du filtre de références (octets avant la constante). Choisie par
# l'expérience de sensibilité (results/summary.md, figures/xref_margin.png) : avec 0, la table
# morte n'est jamais retenue (0/12) et la précision « usage » est la meilleure, sans perte de
# rappel « usage ». Une marge plus grande ne sert qu'à la vérité « présence » (paramètres de
# courbes au milieu d'une structure OpenSSL), que ce filtre n'a pas vocation à servir.
DEFAULT_MARGIN = 0

MODES = {
    # nom du mode       : (seuil, filtre références, opcodes, imports)
    "constants":          ("medium", False, False, False),
    "constants+xref":     ("medium", True,  False, False),
    "constants+hw":       ("medium", False, True,  False),
    "full":               ("medium", True,  True,  True),
}


def _apply_suppression(hits):
    """Retire un hit englobé par un hit d'une signature plus spécifique (ex. SHA-256 H0
    trouvé à l'intérieur des H0 de SHA-512, dont il n'est que la moitié haute)."""
    by_sig = {}
    for h in hits:
        by_sig.setdefault(h.sig_id, []).append(h)
    sup = {s.id: s.suppressed_by for s in SIGNATURES}
    kept = []
    for h in hits:
        if any(h.overlaps(o) for sid in sup.get(h.sig_id, []) for o in by_sig.get(sid, [])):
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
        # un immédiat est DANS une instruction : il est « référencé » par définition (écart 0)
        gap = 0 if h.in_code else (facts.ref_gap(h.vaddr, h.length) if facts else None)
        out_hits.append(dict(sig=h.sig_id, family=h.family, confidence=h.confidence, section=h.section,
                             vaddr=hex(h.vaddr), length=h.length, detail=h.detail, in_code=h.in_code,
                             ref_gap=gap))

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
    """Agrège les hits par famille : confiance max, et « référencée » si un hit de confiance
    >= medium a une référence à moins de `margin` octets (None = pas d'analyse de code)."""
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
    """Transforme un résultat brut en ensemble de familles annoncées, selon le mode.
    margin : surcharge la marge du filtre de références (expérience de sensibilité)."""
    threshold, use_xref, use_hw, use_imports = MODES[mode]
    if margin is None:
        margin = DEFAULT_MARGIN
    # on ré-agrège toujours depuis les distances stockées : le JSON reste valable si la marge change
    fams = summarize(result["hits"], margin if result.get("n_insn") is not None else None)
    out = set()
    for fam, info in fams.items():
        if CONFIDENCE_RANK[info["confidence"]] < CONFIDENCE_RANK[threshold]:
            continue
        if use_xref and not info["referenced"]:
            continue
        out.add(fam)
    if use_hw and result.get("hardware"):
        out |= set(result["hardware"])
    if use_imports:
        out |= set(result.get("imports", {}))
    if crypto_only:
        out = {f for f in out if is_crypto(f)}
    return out
