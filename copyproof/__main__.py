from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from . import __version__
from .core import inventory,compare,compare_folders,load_manifest,save_new,render

def main(argv=None):
    cmd=argparse.ArgumentParser(description="CopyProof — verify copied folders locally")
    cmd.add_argument("--version",action="version",version=__version__)
    sub=cmd.add_subparsers(dest="mode",required=True)
    capture=sub.add_parser("manifest",help="Create a portable source manifest")
    capture.add_argument("source",type=Path);capture.add_argument("output",type=Path)
    verify=sub.add_parser("verify",help="Verify destination against trusted manifest")
    verify.add_argument("manifest",type=Path);verify.add_argument("destination",type=Path)
    direct=sub.add_parser("compare",help="Compare two folders")
    direct.add_argument("source",type=Path);direct.add_argument("destination",type=Path)
    for p in (verify,direct):
        p.add_argument("--json",action="store_true")
        p.add_argument("--output",type=Path)
    args=cmd.parse_args(argv)
    try:
        if args.output and args.output.exists():raise FileExistsError("Output exists; choose a different path")
        if args.mode=="manifest":
            snap=inventory(args.source);save_new(snap,args.output)
            print(f"Manifest saved: {len(snap['entries'])} entries; {'complete' if snap['complete'] else 'partial'}")
            return 0 if snap["complete"] else 2
        report=compare_folders(args.source,args.destination) if args.mode=="compare" else compare(load_manifest(args.manifest),inventory(args.destination))
        if args.output:save_new(report,args.output)
        print(json.dumps(report,ensure_ascii=False,indent=2) if args.json else render(report),end="\n" if args.json else "")
        return 0 if report["result"]=="match" else 2
    except (OSError,ValueError,RuntimeError) as exc:
        print(f"CopyProof: {exc}",file=sys.stderr);return 1
if __name__=="__main__":raise SystemExit(main())
