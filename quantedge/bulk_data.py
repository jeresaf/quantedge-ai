"""Bounded, resumable historical research acquisition; no trading endpoints."""
import argparse
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
import re
import sqlite3
import time
from urllib.error import HTTPError, URLError
import json

from .market_data import ASSETS, INTERVALS, ArchiveSpec, download, retain, parse_archive, MAX_BYTES

from .supervisor_lock import ownership

MAX_DAYS = 3660


def _read(path, limit):
    if path.is_symlink() or not path.is_file():
        raise ValueError('Missing or unsafe custody file')
    with path.open('rb') as stream:
        value = stream.read(limit + 1)
    if len(value) > limit:
        raise ValueError('Oversized custody file')
    return value


def verified_snapshot(root, spec, identity):
    from .admission import protect_dates
    protect_dates(spec.day,spec.day)
    if not isinstance(identity, str) or not re.fullmatch('[0-9a-f]{64}', identity):
        raise ValueError('Invalid dataset identity')
    target = root / identity
    if target.is_symlink() or not target.is_dir():
        raise ValueError('Dataset missing or unsafe')
    payload = _read(target / 'source.zip', MAX_BYTES)
    checksum = _read(target / 'source.CHECKSUM', 4096)
    # retain validates all four files when an equivalent version already exists.
    # Verify the identity *before* calling retain, so a bad pointer cannot publish a new version.
    from hashlib import sha256
    manifest_bytes = _read(target / 'manifest.json', 16384)
    normalized = _read(target / 'candles.jsonl', 64 * 1024 * 1024)
    manifest = json.loads(manifest_bytes)
    if not isinstance(manifest, dict) or manifest.pop('dataset_id', None) != identity:
        raise ValueError('Invalid manifest identity')
    if sha256(json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode()).hexdigest() != identity:
        raise ValueError('Manifest digest mismatch')
    if (manifest.get('source_url') != spec.url or manifest.get('raw_sha256') != sha256(payload).hexdigest()
            or manifest.get('normalized_sha256') != sha256(normalized).hexdigest()):
        raise ValueError('Dataset provenance or content mismatch')
    # Regenerate the expected manifest independently from the original archive.
    from tempfile import TemporaryDirectory
    with TemporaryDirectory() as temp:
        expected = retain(spec, payload, checksum, temp)
        if expected.name != identity:
            raise ValueError('Dataset normalization or provenance changed')
        for name, captured in (('source.zip', payload), ('source.CHECKSUM', checksum),
                               ('candles.jsonl', normalized), ('manifest.json', manifest_bytes)):
            if (expected / name).read_bytes() != captured:
                raise ValueError('Custody mismatch')
    return target, parse_archive(spec, payload, checksum)


def verify(root, spec, identity):
    return verified_snapshot(root, spec, identity)[0]


def acquire(spec, fetch, attempts, sleep):
    for i in range(attempts):
        try:
            return fetch(spec)
        except HTTPError as exc:
            if exc.code not in (408, 500, 502, 503, 504) or i == attempts - 1:
                raise
        except (URLError, TimeoutError, ConnectionError):
            if i == attempts - 1:
                raise
        sleep(min(2 ** i, 8))


def collect(symbol, interval, start, end, root, *, attempts=3, fetch=download, sleep=time.sleep):
    """Inclusive UTC range. Successfully committed days resume with full custody checks.

    No partial collection is marked complete. A pinned day cannot silently change versions.
    Only retry transient transport failures, not malformed data or permanent HTTP errors.
    """
    if type(start) is not date or type(end) is not date or not 0 <= (end-start).days < MAX_DAYS:
        raise ValueError('Invalid or oversized date range')
    if end >= datetime.now(timezone.utc).date():
        raise ValueError('Only completed UTC days may be collected')
    if type(attempts) is not int or not 1 <= attempts <= 5:
        raise ValueError('Attempts must be between 1 and 5')
    ArchiveSpec(symbol, interval, start)
    from .admission import protect_dates
    protect_dates(start,end)
    root = Path(root)
    if root.is_symlink():
        raise ValueError('unsafe archive root')
    marker = root / 'backup-manifest.json'
    if marker.exists() or marker.is_symlink():
        raise PermissionError('offline archive snapshot cannot acquire data')
    root.mkdir(parents=True, exist_ok=True)
    with ownership(root.resolve()):
        return _collect_owned(symbol, interval, start, end, root, attempts=attempts, fetch=fetch, sleep=sleep)


def _collect_owned(symbol, interval, start, end, root, *, attempts=3, fetch=download, sleep=time.sleep):
    # Internal entry point: caller holds archive ownership for the entire cycle.
    if type(start) is not date or type(end) is not date or not 0 <= (end-start).days < MAX_DAYS:
        raise ValueError('Invalid or oversized date range')
    if end >= datetime.now(timezone.utc).date():
        raise ValueError('Only completed UTC days may be collected')
    if type(attempts) is not int or not 1 <= attempts <= 5:
        raise ValueError('Attempts must be between 1 and 5')
    ArchiveSpec(symbol, interval, start)
    from .admission import protect_dates
    protect_dates(start,end)
    root = Path(root)
    marker = root / 'backup-manifest.json'
    if marker.exists() or marker.is_symlink():
        raise PermissionError('offline archive snapshot cannot acquire data')
    catalog = root / 'catalog.sqlite3'
    if catalog.is_symlink() or (catalog.exists() and not catalog.is_file()):
        raise ValueError('unsafe archive catalog')
    db = sqlite3.connect(catalog, timeout=30)
    records = []
    rate_limited = False
    try:
        with db:
            db.execute('''CREATE TABLE IF NOT EXISTS archive_pin (
                symbol TEXT NOT NULL, interval TEXT NOT NULL, day TEXT NOT NULL,
                dataset_id TEXT NOT NULL, PRIMARY KEY(symbol, interval, day))''')
        for i in range((end-start).days+1):
            day = start + timedelta(days=i)
            spec = ArchiveSpec(symbol, interval, day)
            key = (symbol, interval, day.isoformat())
            entry = {'day': key[2]}
            try:
                row = db.execute('SELECT dataset_id FROM archive_pin WHERE symbol=? AND interval=? AND day=?', key).fetchone()
                if row:
                    path = verify(root, spec, row[0])
                    entry.update(status='REUSED_VERIFIED', dataset_id=path.name)
                elif rate_limited:
                    raise ValueError('Acquisition deferred after HTTP rate limit')
                else:
                    payload, checksum = acquire(spec, fetch, attempts, sleep)
                    path = retain(spec, payload, checksum, root)
                    with db:
                        db.execute('INSERT OR IGNORE INTO archive_pin VALUES (?,?,?,?)', (*key, path.name))
                        pinned = db.execute('SELECT dataset_id FROM archive_pin WHERE symbol=? AND interval=? AND day=?', key).fetchone()
                        if pinned != (path.name,):
                            raise ValueError('Concurrent source version conflict')
                    entry.update(status='ACQUIRED', dataset_id=path.name)
            except (ValueError, OSError, sqlite3.Error) as exc:
                if isinstance(exc, HTTPError) and exc.code in (418, 429):
                    rate_limited = True
                entry.update(status='FAILED', error=f'{type(exc).__name__}: {exc}')
            records.append(entry)
    finally:
        db.close()
    return {'schema_version': 1, 'symbol': symbol, 'interval': interval,
            'start_utc': start.isoformat(), 'end_utc_inclusive': end.isoformat(),
            'complete': all(r['status'] != 'FAILED' for r in records),
            'qualification': 'STRUCTURAL_ONLY', 'days': records}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('symbol', choices=ASSETS)
    parser.add_argument('interval', choices=INTERVALS)
    parser.add_argument('start', type=date.fromisoformat)
    parser.add_argument('end', type=date.fromisoformat)
    parser.add_argument('--download', action='store_true', required=True)
    parser.add_argument('--output', type=Path, default=Path('data/historical'))
    parser.add_argument('--attempts', type=int, default=3)
    args = parser.parse_args()
    report = collect(args.symbol, args.interval, args.start, args.end, args.output, attempts=args.attempts)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
