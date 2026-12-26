import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from copyproof.core import inventory,compare,compare_folders,load_manifest,save_new,validate_manifest,Cancelled

class CopyProofTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name).resolve()
        self.a=self.root/"source";self.b=self.root/"destination";self.a.mkdir();self.b.mkdir()
    def tearDown(self):self.temp.cleanup()
    def put(self,root,name,data):
        p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
    def result(self):return compare_folders(self.a,self.b)
    def kinds(self):return {x["kind"] for x in self.result()["differences"]}
    def test_equal(self):
        for root in (self.a,self.b):
            self.put(root,"папка/файл.txt",b"hello")
            (root/"empty").mkdir()
        r=self.result()
        self.assertEqual(r["result"],"match");self.assertEqual(r["matched_files"],1);self.assertEqual(r["matched_directories"],2)
    def test_empty_files(self):
        for root in (self.a,self.b):self.put(root,"empty",b"")
        self.assertEqual(self.result()["result"],"match")
    def test_missing_extra_truncated_mismatch(self):
        self.put(self.a,"missing",b"x");self.put(self.b,"extra",b"x")
        self.put(self.a,"short",b"longer");self.put(self.b,"short",b"l")
        self.put(self.a,"mismatch",b"abc");self.put(self.b,"mismatch",b"abd")
        self.assertEqual(self.kinds(),{"missing","extra","truncated","hash-mismatch"})
    def test_longer_destination(self):
        self.put(self.a,"x",b"a");self.put(self.b,"x",b"ab")
        self.assertEqual(self.kinds(),{"size-mismatch"})
    def test_type_mismatch(self):
        (self.a/"thing").mkdir();self.put(self.b,"thing",b"x")
        self.assertEqual(self.kinds(),{"type-mismatch"})
    def test_empty_dir_missing(self):
        (self.a/"empty").mkdir()
        self.assertEqual(self.kinds(),{"missing"})
    @unittest.skipIf(os.name=="nt","reserved names cannot be created on ordinary Windows filesystems")
    def test_nonportable_name(self):
        self.put(self.a,"CON.txt",b"x")
        m=inventory(self.a)
        self.assertFalse(m["complete"]);self.assertEqual(m["issues"][0]["code"],"nonportable-name")
    def test_manifest_no_absolute(self):
        self.put(self.a,"sub/x",b"hello")
        m=inventory(self.a)
        self.assertNotIn(str(self.a),json.dumps(m))
        row=m["entries"][1]
        self.assertEqual(row["sha256"],hashlib.sha256(b"hello").hexdigest())
    def test_export_import_verify(self):
        self.put(self.a,"file",b"abc");self.put(self.b,"file",b"abc")
        p=self.root/"copy.manifest.json";save_new(inventory(self.a),p)
        self.assertEqual(compare(load_manifest(p),inventory(self.b))["result"],"match")
    def test_no_overwrite(self):
        p=self.root/"existing.json";p.write_text("unchanged")
        with self.assertRaises(FileExistsError):save_new(inventory(self.a),p)
        self.assertEqual(p.read_text(),"unchanged")
    def test_cleanup_does_not_remove_replaced_destination(self):
        from unittest import mock
        path=self.root/"race.json";real_fdopen=os.fdopen;replaced=[]
        class FailingWriter:
            def __init__(self,fd,*args,**kwargs):self.file=real_fdopen(fd,*args,**kwargs)
            def __enter__(self):return self
            def __exit__(self,*args):self.file.close()
            def write(self,text):
                path.unlink();path.write_bytes(b"FOREIGN-SYNTHETIC");replaced.append(True)
                raise OSError("synthetic write failure")
        with mock.patch('copyproof.core.os.fdopen',side_effect=FailingWriter):
            with self.assertRaises(OSError):save_new(inventory(self.a),path)
        if not replaced:self.skipTest("Host prevents replacement of open output handle")
        self.assertEqual(path.read_bytes(),b"FOREIGN-SYNTHETIC")
    def test_unproven_output_identity_is_not_removed(self):
        from copyproof.core import _remove_owned_output
        path=self.root/"foreign.json";path.write_bytes(b"FOREIGN")
        self.assertFalse(_remove_owned_output(path,None));self.assertEqual(path.read_bytes(),b"FOREIGN")
    def test_traversal_manifest(self):
        m=inventory(self.a);m["entries"]=[{"path":"../outside","kind":"file","status":"ok","size":1,"sha256":"0"*64}]
        with self.assertRaises(ValueError):validate_manifest(m)
    def test_abs_manifest(self):
        m=inventory(self.a);m["entries"]=[{"path":"C:/bad","kind":"file","status":"ok","size":1,"sha256":"0"*64}]
        with self.assertRaises(ValueError):validate_manifest(m)
    def test_bad_hash(self):
        m=inventory(self.a);m["entries"]=[{"path":"x","kind":"file","status":"ok","size":1,"sha256":"bad"}]
        with self.assertRaises(ValueError):validate_manifest(m)
    def test_duplicate_path(self):
        m=inventory(self.a);row={"path":"x","kind":"directory","status":"ok"}
        m["entries"]=[row,row]
        with self.assertRaises(ValueError):validate_manifest(m)
    def test_symlink_skipped(self):
        try:(self.a/"link").symlink_to(self.b,target_is_directory=True)
        except (OSError,NotImplementedError):self.skipTest("symlinks unsupported")
        r=self.result();self.assertFalse(r["complete"]);self.assertNotEqual(r["result"],"match")
        self.assertEqual(r["source_issues"][0]["code"],"link")
    def test_same_folder(self):
        with self.assertRaises(ValueError):compare_folders(self.a,self.a)
    def test_nested_folders(self):
        child=self.a/"child";child.mkdir()
        with self.assertRaises(ValueError):compare_folders(self.a,child)
    def test_partial_destination_not_definitive_missing(self):
        self.put(self.a,"file",b"x")
        b=inventory(self.b);b["complete"]=False
        self.assertEqual(compare(inventory(self.a),b)["differences"][0]["kind"],"unknown-destination")
    def test_partial_source_not_definitive_extra(self):
        self.put(self.b,"file",b"x")
        a=inventory(self.a);a["complete"]=False
        self.assertEqual(compare(a,inventory(self.b))["differences"][0]["kind"],"unknown-source")
    def test_cancel(self):
        e=threading.Event();e.set()
        with self.assertRaises(Cancelled):inventory(self.a,e)
    def test_progress(self):
        self.put(self.a,"file",b"abc")
        updates=[];inventory(self.a,progress=lambda *x:updates.append(x))
        self.assertEqual(updates[-1][2],3)
    def test_cli(self):
        for root in (self.a,self.b):self.put(root,"file",b"x")
        r=subprocess.run([sys.executable,"-m","copyproof","compare",str(self.a),str(self.b),"--json"],cwd=Path(__file__).resolve().parents[1],capture_output=True,text=True)
        self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(json.loads(r.stdout)["result"],"match")
    def test_cli_manifest_then_verify(self):
        self.put(self.a,"file",b"x");self.put(self.b,"file",b"y")
        p=self.root/"portable.json"
        cwd=Path(__file__).resolve().parents[1]
        r=subprocess.run([sys.executable,"-m","copyproof","manifest",str(self.a),str(p)],cwd=cwd,capture_output=True,text=True)
        self.assertEqual(r.returncode,0,r.stderr)
        r=subprocess.run([sys.executable,"-m","copyproof","verify",str(p),str(self.b),"--json"],cwd=cwd,capture_output=True,text=True)
        self.assertEqual(r.returncode,2,r.stderr);self.assertEqual(json.loads(r.stdout)["differences"][0]["kind"],"hash-mismatch")
if __name__=="__main__":unittest.main()
