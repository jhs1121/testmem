"""Hidden/private vault media repair and controlled export."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

TOKENS=("secret","safebox","safe_box","vault","private","privacy","hidden","gallery_secret","/safe/","/secret/")
EXTENSIONS={".jpg",".jpeg",".png",".gif",".mp4",".mov",".bin",""}
SIGNATURES=(
    (b"\xff\xd8\xff","jpg"),
    (b"\x89PNG\r\n\x1a\n","png"),
    (b"GIF8","gif"),
    (b"\x00\x00\x00\x18ftyp","mp4"),
    (b"\x00\x00\x00\x20ftyp","mp4"),
    (b"\x00\x00\x00\x1cftyp","mp4"),
)


def magic_type(data:bytes)->str:
    for sig,ext in SIGNATURES:
        if data.startswith(sig):return ext
    if len(data)>=12 and data[4:8]==b"ftyp":return "mp4"
    return ""


def repair_candidates(data:bytes)->list[tuple[bytes,str,str]]:
    current=magic_type(data)
    if current:return [(data,current,"already-valid-magic")]
    output=[];limit=len(data)
    # Whole-file single-byte XOR: key is inferred independently from several
    # signatures, then the first bytes must exactly authenticate the plaintext.
    for sig,ext in SIGNATURES:
        if len(data)<len(sig):continue
        key=data[0]^sig[0]
        decoded=bytes(byte^key for byte in data)
        if decoded.startswith(sig):
            output.append((decoded,ext,f"single-byte-xor-0x{key:02x}"))
            break
    # First-byte corruption: brute force only byte zero until a known magic emerges.
    for replacement in range(256):
        if replacement==data[0]:continue
        candidate=bytes([replacement])+data[1:]
        ext=magic_type(candidate)
        if ext:
            output.append((candidate,ext,f"first-byte-restored-0x{replacement:02x}"))
            break
    return output


def scan_vault_media_files(files:list[Path],root_path:Path,output_dir:Path,max_files:int=200,max_bytes:int=100*1024*1024)->list[dict[str,Any]]:
    rows=[];count=0;root_is_file=root_path.is_file();export_root=output_dir/"vault_media_repair"
    for path in files:
        if count>=max_files:break
        if not path.is_file() or path.suffix.lower() not in EXTENSIONS:continue
        try:
            relative=path.name if root_is_file else path.relative_to(root_path).as_posix();size=path.stat().st_size
        except OSError:continue
        lowered=relative.lower().replace("\\","/")
        if not any(token in lowered for token in TOKENS) or size<8 or size>max_bytes:continue
        count+=1
        try:data=path.read_bytes()
        except OSError:continue
        row={"record_type":"mobile_private_vault_media","source_file":relative,"size_bytes":size,"source_sha256":hashlib.sha256(data).hexdigest(),"manual_next_step":"Private/vault media candidate. Repairs are accepted only when known plaintext magic authenticates the transformation; filename and app database still require manual correlation before attribution."}
        candidates=repair_candidates(data)
        if candidates:
            repaired,ext,method=candidates[0];digest=hashlib.sha256(repaired).hexdigest();export_root.mkdir(parents=True,exist_ok=True)
            safe=re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[-130:]
            target=export_root/(digest[:16]+"_"+safe+"."+ext);target.write_bytes(repaired)
            row.update({"repair_method":method,"repaired_path":str(target),"repaired_sha256":digest,"repaired_type":ext})
        else:row["repair_error"]="no authenticated magic repair candidate"
        rows.append(row)
    return rows
