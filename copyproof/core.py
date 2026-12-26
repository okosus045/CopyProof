"""Read-only folder inventories and portable SHA-256 manifest comparison."""
from __future__ import annotations

import hashlib
import json
import ntpath
import os
import re
import stat
import threading
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any,Callable

MAX_ENTRIES=100_000
MAX_DEPTH=64
MAX_JSON=128*1024*1024
CHUNK=1024*1024
HEX=re.compile(r"^[0-9a-f]{64}$")
RESERVED=re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\..*)?$",re.I)
Progress=Callable[[str,int,int],None]
class Cancelled(RuntimeError):pass

def cancel_check(event:threading.Event|None):
    if event is not None and event.is_set():raise Cancelled("Verification cancelled")

def reparse(s:os.stat_result)->bool:
    return bool(getattr(s,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400))

def safe_root(path:Path)->Path:
    original=Path(os.path.abspath(path))
    # Refuse symlinks/reparse points in any explicitly selected path segment.
    for p in (original,*original.parents):
        st=p.lstat()
        if stat.S_ISLNK(st.st_mode) or reparse(st):raise ValueError("Select a real folder, not a link/reparse path.")
    if not stat.S_ISDIR(original.stat().st_mode):raise ValueError("Select a folder.")
    return original

def safe_name(name:str)->bool:
    if not isinstance(name,str) or not name or len(name)>4096 or "\\" in name or "\x00" in name:
        return False
    if name.startswith("/") or ntpath.splitdrive(name)[0]:return False
    return all(x not in {"",".",".."} for x in name.split("/")) and all(ch.isprintable() for ch in name)

def portable_name(name:str)->bool:
    return all(not p.endswith(("."," ")) and not RESERVED.fullmatch(p) and not any(ch in '<>:"|?*' for ch in p) for p in name.split("/"))

def key_of(name:str)->str:
    return "/".join(unicodedata.normalize("NFC",x).casefold().rstrip(". ") for x in name.split("/"))

def now()->str:return datetime.now(timezone.utc).isoformat(timespec="seconds")
def tidy(s:str)->str:return "".join(c if c.isprintable() else "�" for c in s[:4096])

def stream_hash(path:Path,initial:os.stat_result,event:threading.Event|None,pulse:Callable[[int],None])->str:
    flags=os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)
    fd=os.open(path,flags)
    with os.fdopen(fd,"rb") as file:
        first=os.fstat(file.fileno())
        if not stat.S_ISREG(first.st_mode) or reparse(first) or (first.st_dev,first.st_ino)!=(initial.st_dev,initial.st_ino):
            raise OSError("File changed before scan")
        if (first.st_size,first.st_mtime_ns)!=(initial.st_size,initial.st_mtime_ns):
            raise OSError("File changed before scan")
        digest=hashlib.sha256();count=0
        while True:
            cancel_check(event)
            data=file.read(CHUNK)
            if not data:break
            count+=len(data)
            if count>initial.st_size:raise OSError("File grew during scan")
            digest.update(data);pulse(len(data))
        last=os.fstat(file.fileno())
    path_end=path.lstat()
    if (count!=initial.st_size or last.st_mtime_ns!=initial.st_mtime_ns or
        last.st_size!=initial.st_size or (path_end.st_dev,path_end.st_ino,path_end.st_size,path_end.st_mtime_ns)!=(initial.st_dev,initial.st_ino,initial.st_size,initial.st_mtime_ns)
        or stat.S_ISLNK(path_end.st_mode) or reparse(path_end)):
        raise OSError("File changed during scan")
    return digest.hexdigest()

def inventory(path:Path,event:threading.Event|None=None,progress:Progress|None=None)->dict[str,Any]:
    root=safe_root(path)
    entries:dict[str,dict[str,Any]]={}
    issues:list[dict[str,str]]=[]
    complete=True;visited=0;read_bytes=0
    queue:list[tuple[Path,int]]=[(root,0)]
    portable:dict[str,str]={}
    def issue(code:str,name:str,message:str):
        shown=tidy(name)
        if shown.startswith(("/","\\")) or ntpath.splitdrive(shown)[0]:shown="./"+shown
        issues.append({"code":code,"path":shown,"message":message})
    def pulse(name:str,delta:int=0):
        nonlocal read_bytes
        read_bytes+=delta
        if progress:progress(name,visited,read_bytes)
    while queue:
        cancel_check(event)
        folder,depth=queue.pop()
        relative=folder.relative_to(root).as_posix()
        if depth>MAX_DEPTH:
            issue("depth-limit",relative,"Maximum directory depth reached")
            complete=False;continue
        try:
            fs=folder.lstat()
            if stat.S_ISLNK(fs.st_mode) or reparse(fs):
                issue("link",relative,"Directory became a link");complete=False;continue
            with os.scandir(folder) as listing:
                for item in listing:
                    cancel_check(event)
                    if visited>=MAX_ENTRIES:
                        issue("entry-limit","","Inventory entry limit reached");complete=False;queue.clear();break
                    visited+=1
                    file=Path(item.path);name=file.relative_to(root).as_posix()
                    pulse(name)
                    if not safe_name(name):
                        issue("unsafe-path",name,"Name cannot be represented safely in a portable manifest")
                        complete=False;continue
                    if not portable_name(name):
                        issue("nonportable-name",name,"Name may not transfer to Windows-compatible filesystems");complete=False
                    canonical=key_of(name);previous=portable.get(canonical)
                    if previous is not None and previous!=name:
                        issue("portable-collision",name,"Case/Unicode/Windows path collision with "+tidy(previous));complete=False
                    portable[canonical]=name
                    try:s=item.stat(follow_symlinks=False)
                    except OSError:
                        entries[name]={"path":name,"kind":"unknown","status":"unreadable"}
                        issue("unreadable",name,"File metadata unavailable");complete=False;continue
                    if stat.S_ISLNK(s.st_mode) or reparse(s):
                        entries[name]={"path":name,"kind":"link","status":"skipped"}
                        issue("link",name,"Symbolic link or reparse point skipped");complete=False;continue
                    if stat.S_ISDIR(s.st_mode):
                        entries[name]={"path":name,"kind":"directory","status":"ok"}
                        queue.append((file,depth+1));continue
                    if not stat.S_ISREG(s.st_mode):
                        entries[name]={"path":name,"kind":"special","status":"skipped"}
                        issue("special",name,"Non-regular entry skipped");complete=False;continue
                    try:
                        digest=stream_hash(file,s,event,lambda n: pulse(name,n))
                        entries[name]={"path":name,"kind":"file","status":"ok","size":s.st_size,"sha256":digest}
                    except OSError:
                        entries[name]={"path":name,"kind":"file","status":"unreadable","size":s.st_size}
                        issue("unreadable",name,"File unreadable or changed during hashing");complete=False
        except OSError:
            issue("unreadable",relative,"Directory enumeration unavailable");complete=False
    return {"schema":1,"algorithm":"sha256","created_utc":now(),"complete":complete,
            "entries":sorted(entries.values(),key=lambda x:x["path"]),"issues":issues}

def validate_manifest(raw:Any)->dict[str,Any]:
    if not isinstance(raw,dict) or raw.get("schema")!=1 or raw.get("algorithm")!="sha256":
        raise ValueError("Unsupported manifest schema or algorithm")
    if type(raw.get("complete")) is not bool:raise ValueError("Invalid manifest completeness")
    timestamp=raw.get("created_utc")
    if not isinstance(timestamp,str) or len(timestamp)>40:raise ValueError("Invalid manifest timestamp")
    parsed=datetime.fromisoformat(timestamp)
    if parsed.tzinfo is None:raise ValueError("Manifest timestamp must include time zone")
    rows=raw.get("entries")
    if not isinstance(rows,list) or len(rows)>MAX_ENTRIES:raise ValueError("Invalid manifest entries")
    entries={}
    for row in rows:
        if not isinstance(row,dict) or not safe_name(row.get("path")):raise ValueError("Unsafe path in manifest")
        name=row["path"]
        if name in entries:raise ValueError("Duplicate manifest path")
        kind,status=row.get("kind"),row.get("status")
        if kind not in {"directory","file","link","special","unknown"} or status not in {"ok","unreadable","skipped"}:
            raise ValueError("Invalid entry kind/status")
        if status=="ok" and kind not in {"directory","file"}:raise ValueError("Invalid verified entry")
        item={"path":name,"kind":kind,"status":status}
        if kind=="file" and "size" in row:
            size=row["size"]
            if type(size) is not int or not 0<=size<2**63:raise ValueError("Invalid manifest file size")
            item["size"]=size
        if kind=="file" and status=="ok":
            digest=row.get("sha256")
            if "size" not in item or not isinstance(digest,str) or not HEX.fullmatch(digest):raise ValueError("Invalid file digest")
            item["sha256"]=digest
        entries[name]=item
    issues=raw.get("issues",[])
    if not isinstance(issues,list) or len(issues)>MAX_ENTRIES*2:raise ValueError("Invalid manifest issues")
    clean_issues=[]
    for item in issues:
        if not isinstance(item,dict) or any(not isinstance(item.get(k),str) for k in ("path","code","message")):
            raise ValueError("Invalid manifest issue")
        issue_path=item["path"]
        # Issue paths may describe invalid names, so keep local scanner's sanitized
        # display value, but never dereference it.
        if len(issue_path)>4096 or issue_path.startswith(("/","\\")) or ntpath.splitdrive(issue_path)[0]:raise ValueError("Unexpected absolute issue path")
        clean_issues.append({"path":tidy(issue_path),"code":tidy(item["code"])[:80],"message":tidy(item["message"])[:512]})
    complete=raw["complete"] and not clean_issues and all(row["status"]=="ok" for row in entries.values())
    keys={}
    for name in entries:
        canon=key_of(name)
        if not portable_name(name):complete=False
        if canon in keys and keys[canon]!=name:complete=False
        keys[canon]=name
        # Inventory cannot have a file masquerading as a parent folder.
        parts=name.split("/")
        for i in range(1,len(parts)):
            parent="/".join(parts[:i])
            if parent not in entries or entries[parent]["kind"]!="directory":
                raise ValueError("Manifest contains missing or non-directory parent")
    return {"schema":1,"algorithm":"sha256","created_utc":timestamp,"complete":complete,
            "entries":sorted(entries.values(),key=lambda x:x["path"]),"issues":clean_issues}

def load_manifest(path:Path)->dict[str,Any]:
    with path.open("rb") as file:
        data=file.read(MAX_JSON+1)
    if len(data)>MAX_JSON:raise ValueError("Manifest exceeds size limit")
    return validate_manifest(json.loads(data))

def _remove_owned_output(path:Path,owned_fd:int|None)->bool:
    """Best-effort cleanup; never unlink an output of uncertain identity."""
    if owned_fd is None:return False
    try:
        existing=path.lstat();owned=os.fstat(owned_fd)
        if (not existing.st_ino or not owned.st_ino
            or (existing.st_dev,existing.st_ino)!=(owned.st_dev,owned.st_ino)
            or not stat.S_ISREG(existing.st_mode) or reparse(existing)):
            return False
        path.unlink()
        return True
    except FileNotFoundError:return True
    except OSError:return False

def save_new(data:dict[str,Any],path:Path):
    content=json.dumps(data,ensure_ascii=False,indent=2,allow_nan=False)+"\n"
    if len(content.encode("utf-8"))>MAX_JSON:raise ValueError("Export exceeds size limit")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    owned_fd=None
    try:
        owned_fd=os.dup(fd)
        out=os.fdopen(fd,"w",encoding="utf-8",newline="\n")
        fd=None
        with out:out.write(content)
    except BaseException as exc:
        if not _remove_owned_output(path,owned_fd):
            raise OSError("Export failed; output identity/cleanup could not be verified. No uncertain file was removed.") from exc
        raise
    finally:
        if fd is not None:os.close(fd)
        if owned_fd is not None:os.close(owned_fd)

def compare(source:dict[str,Any],dest:dict[str,Any])->dict[str,Any]:
    # Validate externally provided manifests rather than trusting their contents.
    source=validate_manifest(source);dest=validate_manifest(dest)
    left={x["path"]:x for x in source["entries"]};right={x["path"]:x for x in dest["entries"]}
    differences=[];matched_files=0;matched_dirs=0;verified_bytes=0
    for name in sorted(left.keys()|right.keys()):
        a=left.get(name);b=right.get(name);kind=""
        if a is None:
            kind="extra" if source["complete"] else "unknown-source"
        elif b is None:
            kind="missing" if dest["complete"] else "unknown-destination"
        elif a["status"]!="ok" or b["status"]!="ok":
            kind="unverified"
        elif a["kind"]!=b["kind"]:
            kind="type-mismatch"
        elif a["kind"]=="directory":
            matched_dirs+=1;continue
        elif a["kind"]=="file":
            if b["size"]<a["size"]:kind="truncated"
            elif b["size"]>a["size"]:kind="size-mismatch"
            elif a["sha256"]!=b["sha256"]:kind="hash-mismatch"
            else:
                matched_files+=1;verified_bytes+=a["size"];continue
        differences.append({"path":name,"kind":kind,"source":a,"destination":b})
    return {"schema":1,"algorithm":"sha256","source_created_utc":source["created_utc"],
            "destination_created_utc":dest["created_utc"],"complete":source["complete"] and dest["complete"],
            "matched_files":matched_files,"matched_directories":matched_dirs,"verified_bytes":verified_bytes,
            "differences":differences,"source_issues":source["issues"],"destination_issues":dest["issues"],
            "result":"match" if source["complete"] and dest["complete"] and not differences else "not-verified",
            "warning":"Hashes verify observed file content, not manifest authenticity, filesystem metadata, or future modifications."}

def compare_folders(source:Path,dest:Path,event:threading.Event|None=None,progress:Progress|None=None)->dict[str,Any]:
    a=safe_root(source);b=safe_root(dest)
    if a==b or a in b.parents or b in a.parents:
        raise ValueError("Source and destination must be distinct, non-overlapping folders.")
    return compare(inventory(a,event,lambda name,n,size:progress("Source / "+name,n,size) if progress else None),
                   inventory(b,event,lambda name,n,size:progress("Destination / "+name,n,size) if progress else None))

def render(report:dict[str,Any])->str:
    out=[f"CopyProof | {report['result'].upper()}",
         f"Matched files: {report['matched_files']} | Matched dirs: {report['matched_directories']} | Verified bytes: {report['verified_bytes']}",
         f"Findings: {len(report['differences'])} | Inventory {'complete' if report['complete'] else 'PARTIAL'}"]
    for row in report["differences"]:
        out.append(f"{row['kind'].upper()} | {row['path']}")
        a,b=row.get("source") or {},row.get("destination") or {}
        if "size" in a or "size" in b:out.append(f"  size: {a.get('size')} -> {b.get('size')}")
    for label in ("source","destination"):
        for note in report[label+"_issues"]:out.append(f"{label.upper()} {note['code']}: {note['path']} | {note['message']}")
    out.append(report["warning"])
    return "\n".join(out)+"\n"
