import base64
import gzip
import io
import json
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest
from deployment import phase20_archive_identity as a
from quantedge.experiment_registry import digest

class ArchiveIdentityTests(unittest.TestCase):
    def fixture(self,root,compressed=False,wrong_layer=False):
        layer=b"fixed layer bytes";layer_id=a.sha(layer)
        config={"architecture":"amd64","os":"linux","created":"fixture-time","config":{"User":"10001:10001","Entrypoint":["python"]},"rootfs":{"type":"layers","diff_ids":[layer_id]}}
        raw=json.dumps(config,separators=(",",":")).encode();local="sha256:"+"1"*64
        inspect=[{"Id":local,"Architecture":"amd64","Os":"linux","Created":"fixture-time","Config":config["config"],"RootFS":{"Type":"layers","Layers":[layer_id]}}]
        path=root/"image.tar"
        data=b"wrong" if wrong_layer else layer
        if compressed:data=gzip.compress(data)
        with tarfile.open(path,"w") as tar:
            for name,content in (("manifest.json",json.dumps([{"Config":"config.json","Layers":["layer.tar"]}]).encode()),("config.json",raw),("layer.tar",data)):
                info=tarfile.TarInfo(name);info.size=len(content);tar.addfile(info,io.BytesIO(content))
        s={"config":base64.b64encode(raw).decode(),"imageID":a.sha(raw),"manifestDigest":"sha256:"+"2"*64,"layers":[{"digest":layer_id}]}
        return path,inspect,local,{"Metadata":{"ImageID":a.sha(raw),"DiffIDs":[layer_id]}},{"source":{"metadata":s}},{"source":{"target":dict(s)}}
    def test_distinct_config_ids_with_verified_layers(self):
        for compressed in (False,True):
            with TemporaryDirectory() as tmp:
                p,i,local,t,s,g=self.fixture(Path(tmp),compressed)
                r=a.witness(p,i,local)
                self.assertNotEqual(r["local_image_id"],r["archive_config_id"])
                self.assertEqual(a.bind(r,i,local,r["archive_sha256"],t,s,g)["local_image_id"],local)
                t["Metadata"]["ImageID"]=local
                with self.assertRaises(ValueError):a.bind(r,i,local,r["archive_sha256"],t,s,g)
    def test_modified_layer_denied(self):
        with TemporaryDirectory() as tmp:
            p,i,local,*_=self.fixture(Path(tmp),wrong_layer=True)
            with self.assertRaisesRegex(ValueError,"layer content"):a.witness(p,i,local)
    def test_modified_runtime_config_denied(self):
        with TemporaryDirectory() as tmp:
            p,i,local,*_=self.fixture(Path(tmp));i[0]["Config"]={"User":"root"}
            with self.assertRaisesRegex(ValueError,"runtime config"):a.witness(p,i,local)
    def test_resealed_witness_mismatch_denied(self):
        with TemporaryDirectory() as tmp:
            p,i,local,t,s,g=self.fixture(Path(tmp));r=a.witness(p,i,local)
            r["runtime_config_sha256"]="0"*64;r["sha256"]=digest({k:v for k,v in r.items() if k!="sha256"})
            with self.assertRaises(ValueError):a.bind(r,i,local,r["archive_sha256"],t,s,g)
