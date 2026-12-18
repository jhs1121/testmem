"""WeChat 4.x segmented .dat media decryption.

Independent implementation of the publicly documented layout: six-byte magic,
little-endian AES/plain XOR segment lengths, AES-128-ECB+PKCS7 head, plaintext
middle, and single-byte-XOR tail. Keys derive from kvcomm statistic filename
codes plus the account wxid.
"""
from __future__ import annotations

import hashlib
import re
import struct
from pathlib import Path
from typing import Any

IMAGE_MAGIC=b"\x07\x08\x56\x32\x08\x07"
CODE_PATTERN=re.compile(r"^key_(\d+)_.+\.statistic$")
WXID_PATTERN=re.compile(r"wxid_[A-Za-z0-9_-]+",re.I)


def guess_extension(data: bytes) -> str:
    signatures=((b"\xff\xd8\xff","jpg"),(b"\x89PNG\r\n\x1a\n","png"),(b"GIF8","gif"),(b"wxgf","wxgf"),(b"RIFF","webp"),(b"BM","bmp"))
    for sig,ext in signatures:
        if data.startswith(sig):return ext
    return "bin"


def derive_image_key(code: int,wxid: str) -> tuple[bytes,int]:
    digest=hashlib.md5((str(code)+wxid).encode("utf-8")).hexdigest()
    return digest[:16].encode("ascii"),code&0xff


def unpad_pkcs7(data: bytes) -> bytes|None:
    if not data:return None
    pad=data[-1]
    if 1<=pad<=16 and data[-pad:]==bytes([pad])*pad:return data[:-pad]
    return None

IMG_END_MARK=((b"\xff\xd8",b"\xff\xd9"),(b"\x89PNG\r\n\x1a\n",b"\x49\x45\x4e\x44\xae\x42\x60\x82"))


def strip_container_footer(plain: bytes) -> tuple[bytes,int]:
    for start,end in IMG_END_MARK:
        if not plain.startswith(start) or len(plain)<=len(end):continue
        if plain.endswith(end):return plain,0
        index=plain.rfind(end)
        if index>0 and len(plain)-index-len(end)<=32:return plain[:index+len(end)],len(plain)-index-len(end)
    return plain,0


def decrypt_wechat4_dat(data: bytes,aes_key: bytes,xor_key: int) -> tuple[bytes|None,str,str,int]:
    from Crypto.Cipher import AES
    if not data.startswith(IMAGE_MAGIC):return None,"","not-wechat4-magic",0
    if len(data)<16:return None,"","incomplete-header",0
    aes_len,xor_len=struct.unpack("<II",data[6:14]);body=data[15:]
    aes_block_len=aes_len+16
    if len(body)<aes_block_len+xor_len:return None,"",f"length-mismatch:aes={aes_len},xor={xor_len},body={len(body)}",0
    head=unpad_pkcs7(AES.new(aes_key,AES.MODE_ECB).decrypt(body[:aes_block_len]))
    if head is None:return None,"","pkcs7-authentication-failed",0
    middle_end=len(body)-xor_len
    plain=head+body[aes_block_len:middle_end]+bytes(byte^xor_key for byte in body[middle_end:])
    plain,footer_bytes=strip_container_footer(plain)
    return plain,guess_extension(plain),"",footer_bytes


def collect_wechat4_key_material(files: list[Path],root_path: Path,max_files:int=2000) -> dict[str,Any]:
    root_is_file=root_path.is_file();codes=set();wxids=set();sources=[]
    for path in files[:max_files]:
        try:relative=path.name if root_is_file else path.relative_to(root_path).as_posix()
        except Exception:relative=path.name
        normalized=relative.replace("\\","/")
        match=CODE_PATTERN.match(path.name)
        if match:
            codes.add(int(match.group(1)));sources.append({"kind":"code","value":match.group(1),"source":relative})
        for wxid in WXID_PATTERN.findall(normalized):
            wxids.add(wxid);sources.append({"kind":"wxid","value":wxid,"source":relative})
        if path.name.lower() in {"config.json","account.json","user.json"}:
            try:
                text=path.read_text(encoding="utf-8",errors="ignore")[:200000]
                for wxid in WXID_PATTERN.findall(text):wxids.add(wxid);sources.append({"kind":"wxid","value":wxid,"source":relative})
            except Exception:pass
    return {"codes":sorted(codes),"wxids":sorted(wxids),"sources":sources[:200]}


def scan_wechat4_dat_files(files: list[Path],root_path: Path,output_dir: Path,max_files:int=300,max_key_attempts:int=80) -> list[dict[str,Any]]:
    material=collect_wechat4_key_material(files,root_path)
    rows=[];decoded_dir=output_dir/"wechat4_dat_decoded";root_is_file=root_path.is_file();tried=0;attempts=0;resolved:dict[tuple[int,str],tuple[bytes,int]]={}
    for path in files:
        if tried>=max_files:break
        if path.suffix.lower()!=".dat":continue
        try:
            data=path.read_bytes()
            relative=path.name if root_is_file else path.relative_to(root_path).as_posix()
        except OSError:continue
        if not data.startswith(IMAGE_MAGIC):continue
        tried+=1
        row={"record_type":"wechat4_dat_media","source_file":relative,"source_sha256":hashlib.sha256(data).hexdigest(),"source_size":len(data),"manual_next_step":"WeChat 4.x segmented media container. Recover code from key_<code>_*.statistic and wxid account context; AES PKCS7 plus known image magic validate successful decryption."}
        xor_key=data[-2]^0xff if len(data)>=2 else -1
        matching=[code for code in material["codes"] if code&0xff==xor_key]
        row["code_candidates"]=matching[:20];row["wxid_candidates"]=material["wxids"][:20]
        decrypted=False;errors=[]
        for code in matching[:20]:
            for wxid in material["wxids"][:20]:
                if attempts>=max_key_attempts:break
                attempts+=1
                key=resolved.get((code,wxid)) or derive_image_key(code,wxid);resolved[(code,wxid)]=key
                plain,ext,error,footer_bytes=decrypt_wechat4_dat(data,*key)
                if error:errors.append(error);continue
                if plain is None or ext=="bin":errors.append("plaintext-magic-not-recognized");continue
                digest=hashlib.sha256(plain).hexdigest();decoded_dir.mkdir(parents=True,exist_ok=True)
                safe=re.sub(r"[^A-Za-z0-9_.-]+","_",path.name)[:90]
                target=decoded_dir/f"{digest[:16]}_{safe}.{ext}";target.write_bytes(plain)
                # wxgf is a WeChat HEVC container; expose the embedded video bitstream too.
                hevc_path=""
                if ext=="wxgf":
                    for marker in (b"\x00\x00\x00\x01\x40\x01",b"\x00\x00\x01\x40\x01"):
                        index=plain.find(marker)
                        if index>=0:
                            hevc_path=str(decoded_dir/f"{digest[:16]}_{safe}.hevc");Path(hevc_path).write_bytes(plain[index:]);break
                row.update({"decrypted":True,"decoded_path":str(target),"decoded_sha256":digest,"decoded_size":len(plain),"decoded_type":ext,"footer_trimmed_bytes":footer_bytes,"image_complete":bool((ext=="jpg" and plain.endswith(b"\xff\xd9")) or (ext=="png" and plain.endswith(b"\x49\x45\x4e\x44\xae\x42\x60\x82"))),"hevc_stream":hevc_path,"code":code,"xor_key_hex":hex(key[1]),"aes_key_sha256":hashlib.sha256(key[0]).hexdigest(),"wxid":wxid,"manual_next_step":"Open the decoded media. Decryption is authenticated structurally by AES PKCS7 and plaintext magic; correlate wxid/code/source path/hash with the message database manually. AES key bytes are not recorded."})
                decrypted=True;break
            if decrypted or attempts>=max_key_attempts:break
        if not decrypted:
            row["decrypted"]=False;row["last_decrypt_error"]=errors[0] if errors else "no matching code/wxid key candidates"
        rows.append(row)
    return rows
