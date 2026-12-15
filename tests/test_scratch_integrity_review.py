import unittest
import hashlib
import io
import json
import tarfile
import tempfile
from pathlib import Path
from deployment.scratch_integrity_review import assess, saved_image_inventory, verify_oci_binding

class ScratchIntegrityTests(unittest.TestCase):
    def test_same_source(self):
        row={"kind":"file","sha256":"a","mode":420,"uid":0,"gid":0}
        r=assess({"/x":row},{"/x":row},{"/x":row},[{"path":"/x","sha256":"a"}])
        self.assertEqual(r["status"],"FILESYSTEM_COMPARISON_PASSED")
        self.assertFalse(r["release_authorized"])
    def test_tampering_and_metadata_change(self):
        row={"kind":"file","sha256":"a","mode":420}
        changed={**row,"sha256":"b"}
        r=assess({"/x":row},{"/x":changed},{"/x":{**changed,"mode":511}},
                 [{"path":"/x","sha256":"a"}])
        self.assertEqual(r["manifest_mismatches"],["/x"])
        self.assertEqual(r["repeat_filesystem_differences"],["/x"])
        self.assertEqual(r["status"],"FILESYSTEM_COMPARISON_REQUIRES_REVIEW")
    def test_unexpected_file_and_source_difference(self):
        row={"kind":"file","sha256":"a"}
        r=assess({}, {"/x":row,"/extra":row},{"/x":row,"/extra":row},
                 [{"path":"/x","sha256":"a"}])
        self.assertEqual(r["unexpected_non_directory_paths"],["/extra"])
        self.assertEqual(r["source_content_differences"],["/x"])
    def test_duplicate_manifest_rejected(self):
        with self.assertRaises(ValueError):
            assess({}, {}, {}, [{"path":"/x","sha256":"a"}]*2)

    def test_runtime_paths_are_not_excluded_from_image(self):
        row={"kind":"file","sha256":"a"}
        r=assess({"/x":row},{"/x":row,"/dev/console":row,"/etc/mtab":row},
                 {"/x":row,"/dev/console":row,"/etc/mtab":row},
                 [{"path":"/x","sha256":"a"}])
        self.assertEqual(r["unexpected_non_directory_paths"],["/dev/console","/etc/mtab"])

    def test_saved_image_hash_binding(self):
        def add(tar,name,data):
            info=tarfile.TarInfo(name)
            info.size=len(data)
            tar.addfile(info,io.BytesIO(data))
        layer=io.BytesIO()
        with tarfile.open(fileobj=layer,mode="w") as tar:
            add(tar,"x",b"fixture")
        raw=layer.getvalue()
        config=json.dumps({"rootfs":{"diff_ids":["sha256:"+hashlib.sha256(raw).hexdigest()]}}).encode()
        ident="sha256:"+hashlib.sha256(config).hexdigest()
        with tempfile.TemporaryDirectory() as temp:
            archive=Path(temp)/"image.tar"
            with tarfile.open(archive,"w") as tar:
                add(tar,"manifest.json",json.dumps([{"Config":"config.json","Layers":["layer.tar"]}]).encode())
                add(tar,"config.json",config)
                add(tar,"layer.tar",raw)
            self.assertEqual(saved_image_inventory(archive,ident)["/x"]["sha256"],hashlib.sha256(b"fixture").hexdigest())
            with self.assertRaisesRegex(ValueError,"missing saved image member: index.json"):
                saved_image_inventory(archive,"sha256:"+"0"*64)

    def test_oci_manifest_and_index_binding(self):
        blobs={}
        def make(data,kind):
            d="sha256:"+hashlib.sha256(data).hexdigest()
            blobs["blobs/sha256/"+d[7:]]=data
            return {"digest":d,"size":len(data),"mediaType":kind}
        def obj(data,kind):
            return make(json.dumps(data).encode(),kind)
        config=b'{"rootfs":{}}'
        cfg=make(config,"application/vnd.oci.image.config.v1+json")
        layer=make(b"layer","application/vnd.oci.image.layer.v1.tar")
        blobs["layer.tar"]=b"layer"
        manifest=obj({"config":cfg,"layers":[layer]},"application/vnd.oci.image.manifest.v1+json")
        index=obj({"manifests":[manifest]},"application/vnd.oci.image.index.v1+json")
        blobs["index.json"]=json.dumps({"manifests":[index]}).encode()
        read=blobs.__getitem__
        self.assertEqual(verify_oci_binding(read,index["digest"],config,["layer.tar"]),
                         [index["digest"],manifest["digest"]])
        self.assertEqual(verify_oci_binding(read,"sha256:"+"0"*64,config,["layer.tar"],manifest["digest"])[-1],manifest["digest"])
        with self.assertRaises(ValueError):
            verify_oci_binding(read,"sha256:"+"0"*64,config,["layer.tar"])
        blobs["layer.tar"]=b"wrong"
        with self.assertRaises(ValueError):
            verify_oci_binding(read,index["digest"],config,["layer.tar"])

    def test_saved_oci_archive_end_to_end(self):
        def add(tar,name,data):
            info=tarfile.TarInfo(name)
            info.size=len(data)
            tar.addfile(info,io.BytesIO(data))
        blobs={}
        def descriptor(raw,kind):
            d="sha256:"+hashlib.sha256(raw).hexdigest()
            blobs["blobs/sha256/"+d[7:]]=raw
            return {"digest":d,"size":len(raw),"mediaType":kind}
        layer=io.BytesIO()
        with tarfile.open(fileobj=layer,mode="w") as tar:
            add(tar,"x",b"fixture")
        raw=layer.getvalue()
        layer_desc=descriptor(raw,"application/vnd.oci.image.layer.v1.tar")
        diff=layer_desc["digest"]
        config=descriptor(json.dumps({"rootfs":{"diff_ids":[diff]}}).encode(),
                          "application/vnd.oci.image.config.v1+json")
        manifest=descriptor(json.dumps({"config":config,"layers":[layer_desc]}).encode(),
                            "application/vnd.oci.image.manifest.v1+json")
        index=descriptor(json.dumps({"manifests":[manifest]}).encode(),
                         "application/vnd.oci.image.index.v1+json")
        path=lambda d:"blobs/sha256/"+d["digest"][7:]
        with tempfile.TemporaryDirectory() as temp:
            archive=Path(temp)/"image.tar"
            with tarfile.open(archive,"w") as tar:
                for name,data in blobs.items():
                    add(tar,name,data)
                add(tar,"index.json",json.dumps({"manifests":[index]}).encode())
                add(tar,"manifest.json",json.dumps([{"Config":path(config),"Layers":[path(layer_desc)]}]).encode())
            rows=saved_image_inventory(archive,index["digest"],platform_id=manifest["digest"],expected_diff_ids=[diff])
            self.assertEqual(rows["/x"]["sha256"],hashlib.sha256(b"fixture").hexdigest())
            with self.assertRaises(ValueError):
                saved_image_inventory(archive,index["digest"],expected_diff_ids=["sha256:"+"0"*64])
            with self.assertRaises(ValueError):
                saved_image_inventory(archive,"sha256:"+"0"*64)
