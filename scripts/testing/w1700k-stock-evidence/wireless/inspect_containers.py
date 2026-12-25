#!/usr/bin/env python3
"""Read only public outer RAM-image metadata and record provenance. No code execution,
decryption, deobfuscation, signature analysis, or changes to the images."""
from pathlib import Path
import hashlib, json, struct, sys

def inspect(path):
    d=path.read_bytes()
    out=dict(file=path.name,size=len(d),sha256=hashlib.sha256(d).hexdigest())
    if "patch" in path.name.lower():
        out["format"]="ROM patch container (not RAM image trailer)"
        out["build_date"]=d[:16].decode("ascii",errors="replace").rstrip("\0")
        return out
    size_trailer=36
    size_region=40
    if len(d)<size_trailer:
        raise ValueError(f"{path}: truncated image")
    h=struct.unpack_from("<7B10s15sI", d, len(d)-size_trailer)
    n=h[2]
    off=len(d)-size_trailer-n*size_region
    if not n or off<0: raise ValueError(f"{path}: invalid region table")
    out.update(format="mt7996/connac RAM container",format_version=h[3],
               build_date=h[8].decode("ascii",errors="replace").rstrip("\0"),region_count=n)
    regions=[]; pos=0
    for i in range(n):
        _,_,_,addr,length,features=struct.unpack_from("<III4xIIB15x",d,off+i*size_region)
        if length>off-pos: raise ValueError(f"{path}: region exceeds data extent")
        regions.append(dict(index=i,address=hex(addr),bytes=length,file_offset=hex(pos),
                            protected=bool(features&1)))
        pos+=length
    out.update(regions=regions,all_regions_protected=all(r["protected"] for r in regions))
    return out

if __name__=="__main__":
    print(json.dumps([inspect(Path(x)) for x in sys.argv[1:]],indent=2))
