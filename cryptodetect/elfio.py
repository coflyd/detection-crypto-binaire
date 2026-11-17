"""Lecture d'un ELF : quelles sections sont chargées en mémoire, et quels symboles sont importés.

Un ELF (System V ABI) est découpé en sections : .text (code), .rodata (constantes),
.data (variables initialisées), .bss (zéros, absent du fichier)... Les constantes crypto
vivent presque toujours dans .rodata (tables) ou dans .text (immédiats des instructions).
On ne lit QUE les sections chargées (SHF_ALLOC) et présentes dans le fichier (pas NOBITS).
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
                raise ValueError(f"{path}: architecture {elf['e_machine']} hors périmètre (x86-64 seulement)")
            self.is_pie = elf["e_type"] == "ET_DYN"
            self.regions: list[Region] = []
            for sec in elf.iter_sections():
                flags = sec["sh_flags"]
                if not flags & SH_FLAGS.SHF_ALLOC or sec["sh_type"] == "SHT_NOBITS" or sec["sh_size"] == 0:
                    continue
                self.regions.append(Region(sec.name, sec["sh_addr"], sec.data(),
                                           bool(flags & SH_FLAGS.SHF_EXECINSTR)))
            self.imports = self._imports(elf)
            self.data_pointers = self._data_pointers(elf)
            self.is_static = elf.get_section_by_name(".interp") is None

    @staticmethod
    def _imports(elf) -> list[str]:
        """Symboles dynamiques non définis = fonctions demandées aux bibliothèques partagées."""
        dynsym = elf.get_section_by_name(".dynsym")
        if dynsym is None:
            return []
        return sorted({s.name.split("@")[0] for s in dynsym.iter_symbols()
                       if s.name and s["st_shndx"] == "SHN_UNDEF"})

    def _data_pointers(self, elf) -> set:
        """Adresses rangées dans des données : une table peut n'être lue qu'au travers d'un
        pointeur (structure de description d'algorithme, tableau de fonctions...).
        Non-PIE : la valeur est écrite telle quelle dans .data* ; PIE : elle est dans l'addend
        des relocations R_X86_64_RELATIVE (le chargeur l'ajoute à l'adresse de base)."""
        lo = min((r.vaddr for r in self.regions), default=0)
        hi = max((r.vaddr + len(r.data) for r in self.regions), default=0)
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

    def code_ranges(self):
        return [(r.vaddr, r.vaddr + len(r.data)) for r in self.regions if r.is_code]
