"""Mobile Opus voice-note controlled decode/export."""
from __future__ import annotations

import hashlib
import re
import subprocess
import json
from pathlib import Path
from typing import Any


def scan_mobile_opus_files(files:list[Path],root_path:Path,output_dir:Path,max_files:int=100,max_bytes:int=100*1024*1024,timeout:int=30)->list[dict[str,Any]]:
    rows=[];count=0;root_is_file=root_path.is_file();export_root=output_dir/"opus_voice_exports"
    for path in files:
        if count>=max_files:break
        if path.suffix.lower()!=".opus":continue
        try:
            relative=path.name if root_is_file else path.relative_to(root_path).as_posix();size=path.stat().st_size
        except OSError:continue
        if size<16 or size>max_bytes:continue
        count+=1
        try:data=path.read_bytes()
        except OSError:continue
        digest=hashlib.sha256(data).hexdigest()
        row={"record_type":"mobile_opus_voice_file","source_file":relative,"size_bytes":size,"sha256":digest,"manual_next_step":"Opus voice-note source preserved and decoded with ffmpeg when available. Treat ffmpeg output as a derived rendering, not original evidence; correlate source path/name/timestamps with chat database rows before attribution."}
        export_root.mkdir(parents=True,exist_ok=True)
        safe=re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[-130:]
        source_copy=export_root/(digest[:16]+"_"+safe)
        if not source_copy.exists():source_copy.write_bytes(data)
        wav=export_root/(digest[:16]+"_"+safe+".wav")
        try:
            probe=subprocess.run(["ffprobe","-v","error","-print_format","json","-show_format","-show_streams",str(source_copy)],capture_output=True,text=True,timeout=timeout)
            if probe.returncode==0:
                try:
                    info=json.loads(probe.stdout or "{}")
                    stream=next((item for item in info.get("streams") or [] if item.get("codec_type")=="audio"),{})
                    row["audio_metadata"]={"codec":stream.get("codec_name",""),"sample_rate":stream.get("sample_rate",""),"channels":stream.get("channels",""),"duration_seconds":stream.get("duration") or (info.get("format") or {}).get("duration",""),"bit_rate":stream.get("bit_rate") or (info.get("format") or {}).get("bit_rate","")}
                except Exception:pass
            completed=subprocess.run(["ffmpeg","-hide_banner","-loglevel","error","-y","-i",str(source_copy),str(wav)],capture_output=True,text=True,timeout=timeout)
            row["ffmpeg_returncode"]=completed.returncode
            if completed.returncode==0 and wav.exists():
                wav_data=wav.read_bytes();row.update({"source_copy_path":str(source_copy),"wav_path":str(wav),"wav_size_bytes":len(wav_data),"wav_sha256":hashlib.sha256(wav_data).hexdigest(),"decode_method":"ffmpeg opus-to-wav derived rendering"})
                spectrogram=export_root/(digest[:16]+"_"+safe+".spectrogram.png")
                spec_run=subprocess.run(["ffmpeg","-hide_banner","-loglevel","error","-y","-i",str(wav),"-lavfi","showspectrumpic=s=1024x512:legend=1",str(spectrogram)],capture_output=True,text=True,timeout=timeout)
                if spec_run.returncode==0 and spectrogram.exists():
                    spec_data=spectrogram.read_bytes();row.update({"spectrogram_path":str(spectrogram),"spectrogram_sha256":hashlib.sha256(spec_data).hexdigest(),"spectrogram_method":"ffmpeg showspectrumpic 1024x512 derived rendering"})
                else:row["spectrogram_error"]=(spec_run.stderr or spec_run.stdout or "ffmpeg spectrogram failed")[:300]
            else:row["decode_error"]=(completed.stderr or completed.stdout or "ffmpeg failed")[:500]
        except Exception as exc:row["decode_error"]=str(exc)[:500]
        rows.append(row)
    return rows
