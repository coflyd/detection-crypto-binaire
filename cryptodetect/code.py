"""Machine code analysis (disassembly with objdump, GNU binutils).

Two questions that constants alone cannot answer:

1. "A table is not a call": is a table found in the binary at least ADDRESSED by an
   instruction? We collect every address that appears in an operand (RIP-relative lea, absolute
   displacement in non-PIE code) and check whether one falls inside the table or just before it
   (an instruction may target the start of a block of tables).
   Accepted limitation: "addressed" does not mean "executed" (statically linked dead code).

2. Hardware instructions: AES-NI (Gueron, Intel 2010) and SHA-NI (Intel 2013) do the work inside
   the processor; no S-box and no K table is in memory. Only the opcode gives them away.
"""
import bisect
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
_COMMENT = re.compile(r"#\s*(?:0x)?([0-9a-f]+)")   # binutils 2.42 writes "# 0x4d02c0"


@dataclass
class CodeFacts:
    hw: dict = field(default_factory=dict)        # family -> {mnemonic: count}
    refs: list = field(default_factory=list)      # referenced addresses, sorted
    n_insn: int = 0

    def ref_gap(self, start: int, length: int, cap: int = 4096):
        """Distance (bytes) between the start of the match and the closest reference that falls
        BEFORE or INSIDE [start, start+length). 0 = a reference inside;
        None = no reference within the `cap` preceding bytes.
        Why a distance and not a boolean: an instruction may target the START of a structure
        that contains the constant (e.g. OpenSSL ec_curve.c: 16-byte header + seed, then p, a,
        b...). The acceptable threshold ("margin") is a parameter that the evaluation varies,
        instead of fixing it blindly."""
        i = bisect.bisect_right(self.refs, start + length - 1) - 1   # largest ref <= end
        if i < 0:
            return None
        r = self.refs[i]
        if r >= start:
            return 0
        return start - r if start - r <= cap else None


def analyze(path: str, lo: int, hi: int, data_pointers=()) -> CodeFacts:
    """Disassemble every executable section. lo/hi bound the plausible addresses.
    data_pointers: addresses found in pointers stored in data (indirection tables)."""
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
        for m in _COMMENT.finditer(insn):          # objdump's resolved target of a RIP-relative operand
            refs.add(int(m.group(1), 16))
        ops = insn.split("#", 1)[0]
        # Limitation: in non-PIE code, a numeric immediate that happens to fall inside [lo, hi)
        # is indistinguishable from an absolute address and counts as a reference.
        for m in _HEX.finditer(ops):
            v = int(m.group(1), 16)
            if lo <= v < hi:
                refs.add(v)
    facts.refs = sorted(refs)
    return facts
