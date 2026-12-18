#!/usr/bin/env python3
"""Lucky Defense Lab desktop engine. Offline, read-only analysis by default."""
from __future__ import annotations
import argparse, hashlib, json, os, re, shutil, struct, sys, zipfile
from collections import Counter
from pathlib import Path

TEXT_EXT = {".json",".xml",".txt",".yaml",".yml",".csv",".ini",".cfg",".config",".properties",".md"}
INTEREST = re.compile(r"unit|monster|skill|summon|gacha|upgrade|combat|damage|addressable|catalog|metadata|manifest|config|level|stage", re.I)
URL = re.compile(rb"https?://[^\s\x00\"'<>]{5,240}", re.I)
SECRET = re.compile(rb"(?i)(api[_-]?key|client[_-]?secret|access[_-]?token|password|private[_-]?key)\s*[:=]\s*[\"']?[A-Za-z0-9_./+\\=-]{12,}")
STRINGS = re.compile(rb"[ -~]{5,}")

def sha256(path: Path) -> str:
    h=hashlib.sha256()
    with path.open("rb") as f:
        for b in iter(lambda:f.read(1024*1024), b""): h.update(b)
    return h.hexdigest()

def classify(name: str) -> str:
    n=name.lower()
    if n.endswith(".dex"): return "Android DEX"
    if n.endswith(".so"): return "Native library"
    if "global-metadata.dat" in n: return "IL2CPP metadata"
    if n.endswith((".bundle",".assetbundle")): return "Unity bundle"
    if "catalog" in n: return "Addressables catalog"
    if n.endswith(".apk"): return "APK"
    if n.endswith(".json"): return "JSON"
    if n.endswith((".png",".jpg",".jpeg",".webp",".ktx",".astc")): return "Texture/image"
    if n.endswith((".wav",".ogg",".mp3",".bank")): return "Audio"
    if n.endswith((".fbx",".obj",".gltf",".glb")): return "3D model"
    if n.endswith((".xml",".txt",".csv",".yaml",".yml",".ini",".cfg")): return "Text/config"
    return "Other/binary"

def archive_inventory(path: Path):
    rows=[]
    with zipfile.ZipFile(path) as z:
        for i in z.infolist():
            if i.is_dir(): continue
            rows.append({"path":i.filename,"size":i.file_size,"compressed":i.compress_size,
                         "crc32":f"{i.CRC:08x}","type":classify(i.filename)})
    return rows

def scan_archive(path: Path):
    rows=archive_inventory(path); findings=[]; endpoints=set(); secret_files=[]; strings=[]
    types=Counter(r["type"] for r in rows)
    names=[r["path"] for r in rows]
    for name in names:
        low=name.lower()
        if "libil2cpp.so" in low: findings.append(("INFO","IL2CPP native binary","Found "+name))
        if "global-metadata.dat" in low: findings.append(("INFO","IL2CPP metadata","Found "+name))
        if "emulatordetector" in low: findings.append(("INFO","Emulator detection component","Found "+name+"; presence alone does not establish behavior."))
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            if info.is_dir() or info.file_size > 8*1024*1024: continue
            if classify(info.filename) not in {"JSON","Text/config","Android DEX"} and not any(k in info.filename.lower() for k in ("manifest","catalog","config")): continue
            try: data=z.read(info)
            except Exception: continue
            for m in URL.findall(data): endpoints.add(m.decode("utf-8","replace"))
            if SECRET.search(data): secret_files.append(info.filename)
            if classify(info.filename) in {"JSON","Text/config"}:
                sample=data[:2_000_000].decode("utf-8","ignore")
                if INTEREST.search(info.filename): strings.append({"file":info.filename,"preview":sample[:1200]})
                if re.search(r"(?i)usesCleartextTraffic\s*=\s*[\"']?true|cleartextTrafficPermitted\s*=\s*[\"']?true",sample):
                    findings.append(("HIGH","Cleartext configuration indicator",info.filename))
    if secret_files: findings.append(("REVIEW","Possible embedded secret pattern",", ".join(secret_files[:30])+"; manually verify and redact before sharing."))
    if endpoints: findings.append(("REVIEW","Endpoint strings",f"{len(endpoints)} endpoint strings; inspect whether sensitive traffic uses TLS."))
    if not findings: findings.append(("INFO","No known indicators matched","Static scanning is incomplete and cannot certify safety."))
    return {"file":str(path),"bytes":path.stat().st_size,"sha256":sha256(path),"entries":len(rows),
            "types":dict(types),"findings":[{"severity":a,"title":b,"detail":c} for a,b,c in findings],
            "endpoints":sorted(endpoints)[:300],"secret_pattern_files":secret_files,
            "interesting_files":[r for r in rows if INTEREST.search(r["path"])][:1000],
            "inventory":rows}

def safe_extract(archive: Path, destination: Path):
    destination=destination.resolve(); count=0
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            target=(destination/info.filename).resolve()
            if target != destination and destination not in target.parents: raise ValueError("Unsafe archive path: "+info.filename)
            if info.is_dir(): target.mkdir(parents=True,exist_ok=True); continue
            target.parent.mkdir(parents=True,exist_ok=True)
            with z.open(info) as src, target.open("wb") as dst: shutil.copyfileobj(src,dst)
            count+=1
    return count

def scan_folder(root: Path):
    result=[]
    for p in root.rglob("*"):
        if p.is_file():
            try: result.append({"path":str(p.relative_to(root)),"size":p.stat().st_size,"sha256":sha256(p),"type":classify(p.name)})
            except (OSError,PermissionError): pass
    return result

def compare(a,b):
    A={x["path"]:x for x in a}; B={x["path"]:x for x in b}
    return {"added":sorted(B.keys()-A.keys()),"removed":sorted(A.keys()-B.keys()),
            "changed":[p for p in sorted(A.keys()&B.keys()) if (A[p]["size"],A[p].get("sha256"))!=(B[p]["size"],B[p].get("sha256"))]}

def write_json(obj,out):
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(obj,indent=2,ensure_ascii=False),encoding="utf-8")

def main():
    ap=argparse.ArgumentParser(description="Lucky Defense Lab — offline desktop analysis engine")
    sub=ap.add_subparsers(dest="cmd",required=True)
    for cmd in ("scan","inventory"):
        p=sub.add_parser(cmd); p.add_argument("archive",type=Path); p.add_argument("-o","--output",type=Path)
    p=sub.add_parser("extract"); p.add_argument("archive",type=Path); p.add_argument("destination",type=Path)
    p=sub.add_parser("folder"); p.add_argument("directory",type=Path); p.add_argument("-o","--output",type=Path)
    p=sub.add_parser("compare"); p.add_argument("before",type=Path); p.add_argument("after",type=Path); p.add_argument("-o","--output",type=Path)
    args=ap.parse_args()
    if args.cmd=="scan": result=scan_archive(args.archive)
    elif args.cmd=="inventory": result=archive_inventory(args.archive)
    elif args.cmd=="extract":
        n=safe_extract(args.archive,args.destination); result={"extracted_files":n,"destination":str(args.destination.resolve())}
    elif args.cmd=="folder": result=scan_folder(args.directory)
    else:
        a=scan_folder(args.before) if args.before.is_dir() else archive_inventory(args.before)
        b=scan_folder(args.after) if args.after.is_dir() else archive_inventory(args.after)
        result=compare(a,b)
    if getattr(args,"output",None): write_json(result,args.output); print("Wrote",args.output)
    else: print(json.dumps(result,indent=2,ensure_ascii=False))

if __name__=="__main__": main()
