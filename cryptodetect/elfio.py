"""Reading an ELF file: which sections are loaded in memory, and which symbols are imported.

An ELF file (System V ABI) is split into sections: .text (code), .rodata (constants),
.data (initialised variables), .bss (zeros, absent from the file)... Cryptographic constants
almost always live in .rodata (tables) or in .text (instruction immediates, or tables that
assembly code keeps next to itself).
We only read the sections that are loaded (SHF_ALLOC) and present in the file (not NOBITS).
Limitation: we rely on the section headers; a binary whose section headers were removed
(sstrip, some packers) is rejected with an explicit error.
"""
from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile

from .signatures.base import Region


class ElfInfo:
    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as f:
            elf = ELFFile(f)
            if elf["e_machine"] != "EM_X86_64":
                raise ValueError(f"{path}: architecture {elf['e_machine']} is out of scope (x86-64 only)")
            self.is_pie = elf["e_type"] == "ET_DYN"
            self.regions: list[Region] = []
            for sec in elf.iter_sections():
                flags = sec["sh_flags"]
                if not flags & SH_FLAGS.SHF_ALLOC or sec["sh_type"] == "SHT_NOBITS" or sec["sh_size"] == 0:
                    continue
                self.regions.append(Region(sec.name, sec["sh_addr"], sec.data(),
                                           bool(flags & SH_FLAGS.SHF_EXECINSTR)))
            if not self.regions:
                raise ValueError(f"{path}: no loadable section (section headers removed?)")
            self.imports = self._imports(elf)
            self.data_pointers = self._data_pointers(elf)
            self.is_static = elf.get_section_by_name(".interp") is None

    @staticmethod
    def _imports(elf) -> list[str]:
        """Undefined dynamic symbols = functions requested from shared libraries."""
        dynsym = elf.get_section_by_name(".dynsym")
        if dynsym is None:
            return []
        return sorted({s.name.split("@")[0] for s in dynsym.iter_symbols()
                       if s.name and s["st_shndx"] == "SHN_UNDEF"})

    def _data_pointers(self, elf) -> set:
        """Addresses stored in data: a table may only be read through a pointer (algorithm
        descriptor structure, function table...).
        Non-PIE: the value is written as is in .data*; PIE: it is the addend of the
        R_X86_64_RELATIVE relocations (the loader adds the base address to it)."""
        lo = min(r.vaddr for r in self.regions)
        hi = max(r.vaddr + len(r.data) for r in self.regions)
        out = set()
        for r in self.regions:
            if r.is_code or not r.name.startswith((".data", ".init_array", ".fini_array", ".got")):
                continue
            mv = memoryview(r.data)[: len(r.data) // 8 * 8].cast("Q")
            out.update(v for v in mv if lo <= v < hi)
        rela = elf.get_section_by_name(".rela.dyn")
        if rela is not None:
            for rel in rela.iter_relocations():
                if rel["r_info_type"] == 8:              # R_X86_64_RELATIVE
                    out.add(rel["r_addend"])
        return out
