from datetime import date, datetime, timezone
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile
import json
import unittest

from quantedge.market_data import ArchiveSpec, parse_archive, retain, download


def fixture(spec, change=lambda x:x, member=None):
    start = int(datetime.combine(spec.day, datetime.min.time(), tzinfo=timezone.utc).timestamp()) * spec.unit
    step = 3600 * spec.unit
    rows = [[str(start+i*step),'10','12','9','11','3',str(start+(i+1)*step-1),'33','2','1','11','0'] for i in range(24)]
    rows = change(rows)
    out = BytesIO()
    with ZipFile(out,'w') as z:
        z.writestr(member or spec.filename[:-4]+'.csv', '\n'.join(','.join(r) for r in rows))
    payload = out.getvalue()
    return payload, (sha256(payload).hexdigest()+'  '+spec.filename+'\n').encode()


class MarketDataTests(unittest.TestCase):
    def setUp(self):
        self.spec = ArchiveSpec('BTCUSDT','1h',date(2024,12,31))

    def test_both_timestamp_eras(self):
        for day in (date(2024,12,31),date(2025,1,1)):
            spec = ArchiveSpec('BTCUSDT','1h',day)
            rows = parse_archive(spec,*fixture(spec))
            self.assertEqual(len(rows),24)
            self.assertEqual(rows[0].open_time.date(),day)
            self.assertEqual(rows[-1].end_time.hour,0)

    def test_checksum_mismatch(self):
        a,b=fixture(self.spec)
        with self.assertRaises(ValueError): parse_archive(self.spec,a+b'x',b)

    def test_checksum_wrong_name(self):
        a,b=fixture(self.spec)
        with self.assertRaises(ValueError): parse_archive(self.spec,a,b.replace(b'BTC',b'ETH'))

    def test_missing_duplicate_reversed(self):
        for change in (lambda r:r[:-1],lambda r:r[:1]+r,lambda r:r[::-1],lambda r:r[:5]+r[6:]):
            with self.subTest(change=change), self.assertRaises(ValueError):
                parse_archive(self.spec,*fixture(self.spec,change))

    def test_bad_fields(self):
        for index,value in ((0,'1'),(6,'1'),(2,'8'),(3,'0'),(5,'-1'),(9,'4'),(8,'0'),(4,'NaN'),(4,'1e5'),(10,'34')):
            def mutate(r):
                r[0][index]=value
                return r
            with self.subTest(index=index,value=value), self.assertRaises(ValueError):
                parse_archive(self.spec,*fixture(self.spec,mutate))

    def test_zip_path(self):
        with self.assertRaises(ValueError): parse_archive(self.spec,*fixture(self.spec,member='../bad.csv'))

    def test_allowlist(self):
        for sym,interval in (('../BTC','1h'),('BTCUSDT','1mo'),('XRPUSDT','1h')):
            with self.assertRaises(ValueError): ArchiveSpec(sym,interval,date(2025,1,1))

    def test_download_fixed_public_urls(self):
        a,b=fixture(self.spec)
        calls=[]
        def fetch(url,limit):
            calls.append(url)
            return b if url.endswith('.CHECKSUM') else a
        self.assertEqual(download(self.spec,fetch),(a,b))
        self.assertEqual(calls,[self.spec.url+'.CHECKSUM',self.spec.url])

    def test_custody_and_idempotency(self):
        a,b=fixture(self.spec)
        with TemporaryDirectory() as root:
            path=retain(self.spec,a,b,root)
            self.assertEqual(path,retain(self.spec,a,b,root))
            m=json.loads((path/'manifest.json').read_text())
            self.assertEqual(m['dataset_id'],path.name)
            self.assertEqual(m['normalized_sha256'],sha256((path/'candles.jsonl').read_bytes()).hexdigest())
            self.assertIsNone(m['historical_receipt_time'])
            (path/'candles.jsonl').write_text('tampered')
            with self.assertRaises(ValueError): retain(self.spec,a,b,root)

    def test_bad_archive_not_published(self):
        with TemporaryDirectory() as root:
            with self.assertRaises(ValueError): retain(self.spec,*fixture(self.spec,lambda r:r[:-1]),root)
            self.assertEqual(list(Path(root).iterdir()),[])
