from __future__ import annotations

import io
import json
import tarfile
import zlib
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence, import_evidence
from .jobs import create_job, update_job

MAX_PAYLOAD_BYTES = 2 * 1024 * 1024 * 1024
MAX_FILES = 50000


def java_checksum_secret(key: bytes) -> bytes:
    """Encode key bytes as Java's sign-extended chars, then UTF-8 for PBKDF2."""
    text="".join(chr(b if b<0x80 else 0xff00|b) for b in key)
    return text.encode("utf-8")


def android_backup_password_candidates(password: str | None = None) -> list[tuple[str, str]]:
    import os,re
    candidates=[]
    if password:candidates.append(("api",password))
    for index,value in enumerate(re.split(r"[\n,;]+",os.environ.get("MACDFIR_ANDROID_BACKUP_PASSWORDS",""))):
        value=value.strip()
        if value:candidates.append((f"environment[{index}]",value))
    for value in ("1234","12345","123456","password","Password"):
        candidates.append(("common_acquisition_default",value))
    unique=[];seen=set()
    for source,value in candidates:
        if value not in seen:seen.add(value);unique.append((source,value))
    return unique


def unlock_android_backup_keyblob(version: int,user_salt: bytes,checksum_salt: bytes,rounds: int,user_iv: bytes,key_blob: bytes,password: str) -> tuple[bytes,bytes,str] | None:
    """Return (payload key, IV, KDF variant) when the password authenticates."""
    import hashlib
    from Crypto.Cipher import AES  # type: ignore
    regimes=["utf8"]+(["8bit"] if version==1 else [])
    for regime in regimes:
        secret=password.encode("utf-8") if regime=="utf8" else bytes(ord(ch)&0xff for ch in password)
        user_key=hashlib.pbkdf2_hmac("sha1",secret,user_salt,rounds,32)
        try:
            blob=AES.new(user_key,AES.MODE_CBC,iv=user_iv).decrypt(key_blob)
            pad=blob[-1]
            if not (1<=pad<=16) or blob[-pad:]!=bytes([pad])*pad:continue
            blob=blob[:-pad]
            parts=[];cursor=0
            for _ in range(3):
                if cursor>=len(blob):raise ValueError("short key blob")
                length=blob[cursor];cursor+=1
                parts.append(blob[cursor:cursor+length]);cursor+=length
            iv,key,checksum=parts
            checksum_secret=java_checksum_secret(key) if regime=="utf8" else bytes(ord(ch)&0xff for ch in "".join(chr(b if b<0x80 else 0xff00|b) for b in key))
            computed=hashlib.pbkdf2_hmac("sha1",checksum_secret,checksum_salt,rounds,32)
            if computed==checksum and len(key)==32 and len(iv)==16:return key,iv,regime
        except Exception:
            continue
    return None


def parse_android_backup(path: Path, password: str | None = None) -> tuple[dict[str, Any], bytes]:
    raw = path.read_bytes()
    if not raw.startswith(b"ANDROID BACKUP\n"):
        raise ValueError("不是标准 Android .ab 备份文件")
    cursor = len(b"ANDROID BACKUP\n")
    def line() -> bytes:
        nonlocal cursor
        newline=raw.find(b"\n",cursor,cursor+4096)
        if newline<0:raise ValueError("Android 备份头部不完整")
        value=raw[cursor:newline];cursor=newline+1;return value
    try:
        version=int(line())
    except ValueError as exc:raise ValueError("Android 备份版本号无效") from exc
    compression=line().decode("ascii","replace")
    encryption=line().decode("ascii","replace")
    header:dict[str, Any]={"version":str(version),"compression":compression,"encryption":encryption}
    payload=raw[cursor:]
    if encryption == "AES-256":
        try:
            user_salt=bytes.fromhex(line().decode());checksum_salt=bytes.fromhex(line().decode());rounds=int(line());user_iv=bytes.fromhex(line().decode());key_blob=bytes.fromhex(line().decode())
        except Exception as exc:raise ValueError(f"Android AES-256 备份加密头部无效：{exc}") from exc
        if not (1<=rounds<=1_000_000):raise ValueError(f"Android 备份 PBKDF2 轮数异常：{rounds}")
        payload=raw[cursor:]
        header.update({"encrypted_payload_sha256":__import__('hashlib').sha256(payload).hexdigest(),"pbkdf2_rounds":rounds})
        unlocked=None
        for source,candidate in android_backup_password_candidates(password):
            unlocked_pair=unlock_android_backup_keyblob(version,user_salt,checksum_salt,rounds,user_iv,key_blob,candidate)
            if unlocked_pair:
                key,iv,kdf_variant=unlocked_pair;unlocked=(source,kdf_variant);break
        if not unlocked:
            header["password_candidates_tried"]=len(android_backup_password_candidates(password))
            raise ValueError("Android 备份已 AES-256 加密；请通过 MACDFIR_ANDROID_BACKUP_PASSWORDS 提供密码（密码不会写入案件/产物）")
        from Crypto.Cipher import AES  # type: ignore
        if len(payload)%16:
            raise ValueError("Android 备份加密载荷长度不是 AES 块大小的倍数（可能截断）")
        payload=AES.new(key,AES.MODE_CBC,iv=iv).decrypt(payload)
        pad=payload[-1] if payload else 0
        if not (1<=pad<=16) or payload[-pad:]!=bytes([pad])*pad:
            raise ValueError("Android 备份解密后 PKCS7 padding 无效（密码或文件可能不匹配）")
        payload=payload[:-pad]
        header.update({"decrypted":True,"password_source":unlocked[0],"kdf_variant":unlocked[1],"decrypted_payload_sha256":__import__('hashlib').sha256(payload).hexdigest(),"passwords_redacted":True})
    elif encryption != "none":
        raise ValueError(f"未知 Android 备份加密模式：{encryption}")
    if compression == "1":
        decompressor = zlib.decompressobj()
        try:
            payload = decompressor.decompress(payload, MAX_PAYLOAD_BYTES)
            payload += decompressor.flush()
        except zlib.error as exc:
            raise ValueError(f"Android 备份压缩数据损坏：{exc}") from exc
    elif compression != "0":
        raise ValueError(f"未知 Android 备份压缩模式：{compression}")
    return header, payload


def safe_extract_tar(payload: bytes, destination: Path, max_files: int = MAX_FILES, max_bytes: int = MAX_PAYLOAD_BYTES) -> tuple[int, int, int]:
    destination.mkdir(parents=True, exist_ok=True)
    extracted = 0
    skipped = 0
    total_bytes = 0
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as archive:
        for member in archive:
            if member.isdir():
                continue
            name = member.name.replace("\\", "/")
            parts = [part for part in name.split("/") if part not in {"", ".", ".."}]
            if not parts or member.issym() or member.islnk() or member.isdev():
                skipped += 1
                continue
            if extracted >= max_files or total_bytes + member.size > max_bytes:
                skipped += 1
                continue
            target = destination.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            source = archive.extractfile(member)
            if source is None:
                skipped += 1
                continue
            completed = True
            with target.open("wb") as output:
                while True:
                    chunk = source.read(1024 * 1024)
                    if not chunk:
                        break
                    output.write(chunk)
                    total_bytes += len(chunk)
                    if total_bytes > max_bytes:
                        target.unlink(missing_ok=True)
                        skipped += 1
                        completed = False
                        break
            if completed:
                extracted += 1
    return extracted, skipped, total_bytes


def extract_android_backup(case_path: str, evidence_id: int, timeout: int = 900) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "android:extract_backup", evidence_id)
    update_job(conn, job_id, status="running", progress=20, message="解析 Android backup 头部")
    case_root = Path(case_path).expanduser().resolve()
    output_dir = case_root / "artifacts" / f"job_{job_id}"
    content_dir = output_dir / "content"
    try:
        header, payload = parse_android_backup(path)
        update_job(conn, job_id, progress=50, message=f"解包 Android backup tar（{len(payload)} bytes）")
        extracted, skipped, total_bytes = safe_extract_tar(payload, content_dir)
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="Android backup 解包失败", error=str(exc)[-2000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-2000:]}
    summary = {**header, "payload_bytes": len(payload), "extracted_files": extracted, "skipped_entries": skipped, "extracted_bytes": total_bytes}
    (output_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    child = None
    if extracted:
        child = import_evidence(case_path, str(content_dir), f"Android backup 解包内容 #{evidence_id}")
    result = {"output_dir": str(output_dir), "content_root": str(content_dir), "summary": summary, "child_evidence_id": child["id"] if child else None, "child_evidence_type": child["evidence_type"] if child else None}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，提取 {extracted} 个文件", result=result)
    audit(conn, "android.extract_backup", {"job_id": job_id, "extracted": extracted, "bytes": total_bytes})
    return {"job_id": job_id, "status": "completed", **result}
