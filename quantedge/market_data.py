"""Read-only historical spot data; no account or order endpoints."""
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from hashlib import sha256
from io import BytesIO, TextIOWrapper
from pathlib import Path
from urllib.request import build_opener, HTTPRedirectHandler, Request
from zipfile import ZipFile, BadZipFile
import argparse
import csv
import json
import re
import tempfile
import os

D = Decimal
UTC = timezone.utc
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
CUTOVER = date(2025, 1, 1)
INTERVALS = {'1m': 60, '5m': 300, '15m': 900, '1h': 3600, '4h': 14400, '1d': 86400}
# Research allowlist, not evidence of listing status or historical tick/lot rules.
ASSETS = {'BTCUSDT': ('BTC', 'USDT'), 'ETHUSDT': ('ETH', 'USDT')}
HOST = 'https://data.binance.vision'
MAX_BYTES = 16 * 1024 * 1024
MAX_CSV = 32 * 1024 * 1024

@dataclass(frozen=True)
class ArchiveSpec:
    symbol: str
    interval: str
    day: date

    def __post_init__(self):
        if self.symbol not in ASSETS or self.interval not in INTERVALS or type(self.day) is not date:
            raise ValueError('Unsupported research instrument, interval or date')
        if self.day < date(2017, 1, 1):
            raise ValueError('Date outside supported archive era')

    @property
    def filename(self):
        return f'{self.symbol}-{self.interval}-{self.day.isoformat()}.zip'

    @property
    def url(self):
        return f'{HOST}/data/spot/daily/klines/{self.symbol}/{self.interval}/{self.filename}'

    @property
    def unit(self):
        return 1000 if self.day < CUTOVER else 1000000

@dataclass(frozen=True)
class Candle:
    instrument: str
    interval: str
    open_time: datetime
    end_time: datetime  # exclusive; earliest theoretical feature availability, not observed receipt
    open: D
    high: D
    low: D
    close: D
    volume: D
    quote_volume: D
    trades: int
    taker_base_volume: D
    taker_quote_volume: D

    def record(self):
        return {k: (v.isoformat() if isinstance(v, datetime) else str(v) if isinstance(v, D) else v)
                for k, v in vars(self).items()}


def _integer(s):
    if not re.fullmatch(r'[0-9]{1,20}', s):
        raise ValueError('Invalid unsigned integer')
    return int(s)


def _decimal(s):
    # Reject exponents, nonfinite values and unreasonable input lengths.
    if len(s) > 64 or not re.fullmatch(r'[0-9]+(?:\.[0-9]+)?', s):
        raise ValueError('Invalid decimal')
    try:
        return D(s)
    except InvalidOperation as exc:
        raise ValueError('Invalid decimal') from exc


def _checksum(checksum, name):
    if len(checksum) > 4096:
        raise ValueError('Oversized checksum')
    try:
        parts = checksum.decode('ascii').strip().split()
    except UnicodeError as exc:
        raise ValueError('Invalid checksum encoding') from exc
    if len(parts) != 2 or not re.fullmatch(r'[0-9a-fA-F]{64}', parts[0]) or parts[1].lstrip('*') != name:
        raise ValueError('Invalid checksum or filename')
    return parts[0].lower()


def parse_archive(spec, payload, checksum):
    """Strict full UTC-day import. Missing or duplicate bars reject the entire dataset."""
    return _parse_span(spec, payload, checksum, 1)


def _parse_span(spec, payload, checksum, days):
    if type(days) is not int or not 1 <= days <= 31:
        raise ValueError('Invalid archive span')
    if len(payload) > MAX_BYTES or sha256(payload).hexdigest() != _checksum(checksum, spec.filename):
        raise ValueError('Archive digest mismatch or oversized payload')
    seconds = INTERVALS[spec.interval]
    expected_count = days * 86400 // seconds
    midnight = datetime.combine(spec.day, datetime.min.time(), tzinfo=UTC)
    start = (midnight - EPOCH).days * 86400 * spec.unit
    rows = []
    try:
        with ZipFile(BytesIO(payload)) as archive:
            files = archive.infolist()
            if len(files) != 1 or files[0].filename != spec.filename[:-4] + '.csv' or files[0].file_size > MAX_CSV:
                raise ValueError('Unexpected archive member or size')
            with archive.open(files[0]) as raw, TextIOWrapper(raw, encoding='ascii', newline='') as stream:
                for row in csv.reader(stream):
                    i = len(rows)
                    if len(row) != 12 or i >= expected_count:
                        raise ValueError('Invalid field count or extra candle')
                    opened = start + i * seconds * spec.unit
                    if _integer(row[0]) != opened or _integer(row[6]) != opened + seconds * spec.unit - 1:
                        raise ValueError(f'{spec.filename}: row {i+1}, expected open {opened} and close {opened + seconds * spec.unit - 1}, observed {_integer(row[0])} and {_integer(row[6])}')
                    o, h, l, c, v = map(_decimal, row[1:6])
                    q, n = _decimal(row[7]), _integer(row[8])
                    tb, tq = _decimal(row[9]), _decimal(row[10])
                    _decimal(row[11])
                    if not (0 < l <= min(o, c) <= max(o, c) <= h and tb <= v and tq <= q):
                        raise ValueError('Invalid OHLC or volume relationship')
                    if n == 0 and (v != 0 or q != 0):
                        raise ValueError('Nonzero volume without trades')
                    t = midnight + timedelta(seconds=i * seconds)
                    rows.append(Candle('binance:spot:' + spec.symbol, spec.interval, t,
                                       t + timedelta(seconds=seconds), o,h,l,c,v,q,n,tb,tq))
    except (BadZipFile, UnicodeError, csv.Error, RuntimeError, NotImplementedError) as exc:
        raise ValueError('Unreadable archive') from exc
    if len(rows) != expected_count:
        raise ValueError('Incomplete UTC archive span')
    return tuple(rows)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('Unexpected redirect')


def _get(url, limit):
    opener = build_opener(_NoRedirect())
    with opener.open(Request(url, headers={'User-Agent':'QuantEdge-research/0.0.2'}), timeout=30) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError('Response exceeds limit')
    return data


def download(spec, fetch=_get):
    from .admission import protect_dates
    protect_dates(spec.day,spec.day)
    if spec.day >= datetime.now(UTC).date():
        raise ValueError('Only completed UTC days may be downloaded')
    checksum = fetch(spec.url + '.CHECKSUM', 4096)
    payload = fetch(spec.url, MAX_BYTES)
    return payload, checksum


def retain(spec, payload, checksum, root):
    from .admission import protect_dates
    protect_dates(spec.day,spec.day)
    """Validate before publishing a content-addressed dataset. Never overwrite an existing version."""
    rows = parse_archive(spec, payload, checksum)
    normalized = ''.join(json.dumps(r.record(), sort_keys=True, separators=(',', ':')) + '\n' for r in rows).encode()
    manifest = {'schema_version': 1, 'source_url': spec.url, 'instrument': rows[0].instrument,
                'interval': spec.interval, 'day_utc': spec.day.isoformat(), 'rows': len(rows),
                'timestamp_unit': 'ms' if spec.unit == 1000 else 'us', 'raw_sha256': sha256(payload).hexdigest(),
                'normalized_sha256': sha256(normalized).hexdigest(), 'coverage_start': rows[0].open_time.isoformat(),
                'coverage_end_exclusive': rows[-1].end_time.isoformat(),
                'historical_receipt_time': None, 'availability_semantics': 'bar end is theoretical lower bound only',
                'tick_lot_metadata': None, 'zero_volume_rows': sum(r.volume == 0 for r in rows),
                'qualification': 'STRUCTURAL_ONLY'}
    identity = sha256(json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    root = Path(root)
    marker = root / 'backup-manifest.json'
    if marker.exists() or marker.is_symlink():
        raise PermissionError('offline archive snapshot cannot publish data')
    root.mkdir(parents=True, exist_ok=True)
    target = root / identity
    with tempfile.TemporaryDirectory(dir=root, prefix='.staging-') as stage:
        staging = Path(stage) / 'dataset'
        staging.mkdir()
        files = {'source.zip':payload, 'source.CHECKSUM':checksum, 'candles.jsonl':normalized,
                 'manifest.json':(json.dumps(dict(manifest, dataset_id=identity), sort_keys=True, indent=2)+'\n').encode()}
        for name, content in files.items():
            (staging / name).write_bytes(content)
        try:
            os.rename(staging, target)
        except OSError:
            if not target.is_dir() or target.is_symlink() or any(not (target / n).is_file() or (target/n).is_symlink() or (target/n).read_bytes() != v for n,v in files.items()):
                raise ValueError('Existing dataset custody mismatch')
    return target


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('symbol', choices=ASSETS)
    p.add_argument('interval', choices=INTERVALS)
    p.add_argument('day', type=date.fromisoformat)
    p.add_argument('--archive', type=Path)
    p.add_argument('--checksum', type=Path)
    p.add_argument('--download', action='store_true')
    p.add_argument('--output', type=Path, default=Path('data/historical'))
    args = p.parse_args()
    if args.download:
        if args.archive or args.checksum:
            p.error('Choose download or local archive/checksum')
    elif not (args.archive and args.checksum):
        p.error('Provide --archive and --checksum, or explicitly use --download')
    spec = ArchiveSpec(args.symbol, args.interval, args.day)
    if args.download:
        payload, checksum = download(spec)
    else:
        with args.archive.open('rb') as f:
            payload = f.read(MAX_BYTES + 1)
        with args.checksum.open('rb') as f:
            checksum = f.read(4097)
    print(retain(spec, payload, checksum, args.output))

if __name__ == '__main__':
    main()
