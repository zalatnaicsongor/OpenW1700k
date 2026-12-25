#!/usr/bin/env python3
"""Static AArch64 ET_REL disassembly with symbol/section relocation annotations.
Uses Capstone 5 + pyelftools. Does not execute input files."""
import argparse
from collections import defaultdict
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
ap=argparse.ArgumentParser(); ap.add_argument('elf'); ap.add_argument('pattern', nargs='+'); a=ap.parse_args()
import re
matcher=re.compile('(?:'+'|'.join(a.pattern)+')$')
with open(a.elf,'rb') as f:
 e=ELFFile(f)
 assert e['e_machine']=='EM_AARCH64' and e['e_type']=='ET_REL'
 syms=e.get_section_by_name('.symtab')
 rels=defaultdict(list); labels={}; locs=defaultdict(list)
 for sym in syms.iter_symbols():
  if isinstance(sym['st_shndx'],int):
   locs[(sym['st_shndx'],sym['st_value'])].append(sym)
   if sym['st_info']['type']=='STT_FUNC' and sym.name:
    labels[(sym['st_shndx'],sym['st_value'])]=sym.name
 for sec in e.iter_sections():
  if not isinstance(sec,RelocationSection):continue
  sl=e.get_section(sec['sh_link']); tid=sec['sh_info']
  for rel in sec.iter_relocations():
   sym=sl.get_symbol(rel['r_info_sym']); name=sym.name
   idx=sym['st_shndx']; add=rel['r_addend'] if rel.is_RELA() else 0
   extra=''
   if isinstance(idx,int) and sym['st_info']['type']=='STT_SECTION':
    nsec=e.get_section(idx); name=nsec.name
    found=[s for s in locs.get((idx,add),[]) if s.name and not s.name.startswith('$')]
    if found:extra=' ['+', '.join(s.name for s in found)+']'
    elif nsec.name.startswith('.rodata') and 0<=add<nsec['sh_size']:
     d=nsec.data()[add:add+96].split(b'\0')[0]
     if d and all(32<=x<=126 or x in (9,10,13) for x in d):extra=' '+repr(d.decode('ascii'))
   rels[(tid,rel['r_offset'])].append(f'{name}{"+%#x"%add if add else ""}{extra}')
 md=Cs(CS_ARCH_ARM64,CS_MODE_ARM); md.skipdata=True
 for sym in syms.iter_symbols():
  idx=sym['st_shndx']; off=sym['st_value']; size=sym['st_size']
  if not (sym['st_info']['type']=='STT_FUNC' and isinstance(idx,int) and size and matcher.fullmatch(sym.name)):continue
  sec=e.get_section(idx);data=sec.data()[off:off+size]
  print(f'\n{sym.name}: {sec.name}+0x{off:x} ({size} bytes)')
  for ins in md.disasm(data,off):
   ann=rels.get((idx,ins.address),[])
   if not ann and ins.mnemonic.startswith('b'):
    for match in re.findall(r'#0x([0-9a-f]+)$',ins.op_str):
     target=int(match,16); symname=labels.get((idx,target))
     if symname:ann=[symname]
   print(f'  {ins.address:06x} {ins.bytes.hex()}  {ins.mnemonic:8} {ins.op_str:35} '+ '; '.join(ann))
