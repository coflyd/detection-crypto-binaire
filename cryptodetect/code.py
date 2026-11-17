"""Analyse du code machine (désassemblage par objdump, GNU binutils).

Deux questions auxquelles les constantes seules ne répondent pas :

1. « Une table n'est pas un appel » : une table trouvée en .rodata est-elle au moins
   ADRESSÉE par une instruction ? On collecte toutes les adresses qui apparaissent dans les
   opérandes (lea rip-relatif, déplacements absolus en non-PIE) et on regarde si l'une tombe
   dans la table ou juste avant (une instruction peut viser la base d'un bloc de tables).
   Limite assumée : « adressée » ne veut pas dire « exécutée » (code mort lié statiquement).

2. Instructions matérielles : AES-NI (Gueron, Intel 2010) et SHA-NI (Intel 2013) font le calcul
   dans le processeur ; aucune S-box ni table K n'est en mémoire. Seul l'opcode les trahit.
"""
import re
import subprocess
from dataclasses import dataclass, field

HW_MNEMONICS = {
    "AES": {"aesenc", "aesenclast", "aesdec", "aesdeclast", "aeskeygenassist", "aesimc",
            "vaesenc", "vaesenclast", "vaesdec", "vaesdeclast", "vaeskeygenassist", "vaesimc"},
    "SHA256": {"sha256rnds2", "sha256msg1", "sha256msg2"},
    "SHA1": {"sha1rnds4", "sha1nexte", "sha1msg1", "sha1msg2"},
}
_MN2FAM = {m: f for f, ms in HW_MNEMONICS.items() for m in ms}
_HEX = re.compile(r"0x([0-9a-f]{4,16})")
_COMMENT = re.compile(r"#\s*(?:0x)?([0-9a-f]+)")   # binutils 2.42 écrit "# 0x4d02c0"


@dataclass
class CodeFacts:
    hw: dict = field(default_factory=dict)        # famille -> {mnémonique: nombre}
    refs: list = field(default_factory=list)      # adresses référencées, triées
    n_insn: int = 0

    def ref_gap(self, start: int, length: int, cap: int = 4096):
        """Distance (octets) entre le début de la correspondance et la référence la plus proche
        qui tombe AVANT ou DANS [start, start+length). 0 = référence à l'intérieur ;
        None = aucune référence dans les `cap` octets précédents.
        Pourquoi une distance et pas un booléen : une instruction peut viser le DÉBUT d'une
        structure qui contient la constante (ex. OpenSSL ec_curve.c : en-tête de 16 octets +
        graine, puis p, a, b...). Le seuil acceptable (« marge ») est un paramètre que
        l'évaluation fait varier, au lieu de le fixer à l'aveugle."""
        import bisect
        i = bisect.bisect_right(self.refs, start + length - 1) - 1   # plus grande ref <= fin
        if i < 0:
            return None
        r = self.refs[i]
        if r >= start:
            return 0
        return start - r if start - r <= cap else None


def analyze(path: str, lo: int, hi: int, data_pointers=()) -> CodeFacts:
    """Désassemble toutes les sections exécutables. lo/hi bornent les adresses plausibles.
    data_pointers : adresses trouvées dans des pointeurs stockés en données (tables d'indirection)."""
    proc = subprocess.run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn", "-w", path],
                          capture_output=True, text=True, errors="replace", check=True)
    facts, refs = CodeFacts(), set(data_pointers)
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 2 or not parts[0].rstrip().endswith(":"):
            continue
        facts.n_insn += 1
        insn = parts[1]
        mnem = insn.split(" ", 1)[0]
        fam = _MN2FAM.get(mnem)
        if fam:
            facts.hw.setdefault(fam, {}).setdefault(mnem, 0)
            facts.hw[fam][mnem] += 1
        for m in _COMMENT.finditer(insn):
            refs.add(int(m.group(1), 16))
        ops = insn.split("#", 1)[0]
        for m in _HEX.finditer(ops):
            v = int(m.group(1), 16)
            if lo <= v < hi:
                refs.add(v)
    facts.refs = sorted(refs)
    return facts
