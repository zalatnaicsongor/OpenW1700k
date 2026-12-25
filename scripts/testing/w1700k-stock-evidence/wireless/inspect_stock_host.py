#!/usr/bin/env python3
"""Static inspection of ordinary VLAN setup and Ethernet host-receive functions.
Disassemble named functions with Capstone using ELF relocations to resolve calls.
No code execution, patching or analysis of security enforcement internals."""
import sys
import capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

def inspect(path, names):
    with open(path,"rb") as f:
        e=ELFFile(f)
        assert e["e_machine"]=="EM_AARCH64" and e["e_type"]=="ET_REL"
        table=e.get_section_by_name(".symtab")
        targets=[table.get_symbol_by_name(n)[0] for n in names]
        sections={s["st_shndx"] for s in targets}
        reloc={}
        for sec in e.iter_sections():
            if not isinstance(sec,RelocationSection) or sec["sh_info"] not in sections:
                continue
            for r in sec.iter_relocations():
                sym=table.get_symbol(r["r_info_sym"])
                reloc[(sec["sh_info"],r["r_offset"])]=sym.name
        dis=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM)
        print(path,"capstone",capstone.__version__)
        for sym in targets:
            si=sym["st_shndx"]
            sec=e.get_section(si)
            addr=sym["st_value"]
            data=sec.data()[addr:addr+sym["st_size"]]
            print(f"\n{sym.name}: {sec.name}+0x{addr:x}, {len(data)} bytes")
            for ins in dis.disasm(data,addr):
                if ins.mnemonic.startswith("bl"):
                    target=reloc.get((si,ins.address)) or "indirect callback"
                    print(f"{ins.address:x}: {ins.mnemonic} {target}")

if __name__=="__main__":
    inspect(sys.argv[1],["UniCmdVLANUpdate","VlanRxPolicyToFw","ConfigVlanRxPolicy",
        "APMloVlanParamProcessed","announce_or_forward_802_3_pkt","RtmpOsVLANInsertTag",
        "announce_802_3_packet","RtmpOsPktRcvHandle"])
