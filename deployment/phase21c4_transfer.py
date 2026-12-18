"""Public-only, bounded audit evidence handoff; not a private-key backup.

The recipient must obtain trust, checkpoint and archive SHA-256 pins from an
authenticated independent channel. An archive's own manifest is not authority.
"""
import argparse
import os
from pathlib import Path
import stat
import tempfile
import zipfile

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o

FILES = ("trust.json", "pinned-checkpoint.json",
         "sink-a/public.pem", "sink-a/events.jsonl",
         "sink-b/public.pem", "sink-b/events.jsonl",
         "witness/public.pem", "witness/checkpoint.json")
LIMIT = 2 * o.MAX_BYTES + 32768
require = b.require


def verify_public(source, trust_pin, checkpoint_pin, event_check):
    result = o.verify_export(source, trust_pin, checkpoint_pin, event_check)
    # The rotation profile also proves linked generation semantics, not just
    # individually valid signed records. Keep the earlier profile unchanged.
    from deployment.phase21c5_events import validate, history
    if event_check is validate:
        pins = o.json_strict(o.regular(source / "trust.json", 4096))
        tail = history(o.events(o.load_log(source / "sink-a", "sink-a", pins["sink-a"], validate)))
        result = dict(result, classification="PHASE21C5_PUBLIC_SIGNED_ROTATION_HISTORY_VERIFIED_ONLY",
                      rotation_generation=tail["generation"], rotation_phase=tail["phase"],
                      binding_sha256=tail["binding_sha256"])
    return result


def pack(source, archive, trust_pin, checkpoint_pin, event_check=o.validate_event):
    verify_public(source, trust_pin, checkpoint_pin, event_check)
    require(not archive.exists(), "archive must be new")
    with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_STORED) as out:
        for name in FILES:
            data = o.regular(source / name)
            info = zipfile.ZipInfo(name)
            info.external_attr = (stat.S_IFREG | 0o600) << 16
            out.writestr(info, data)
    with archive.open("rb") as f:
        os.fsync(f.fileno())
    fd = os.open(archive.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return b.sha(o.regular(archive, LIMIT))


def receive(archive, target, archive_pin, trust_pin, checkpoint_pin, event_check=o.validate_event):
    require(o.hexval(archive_pin) and o.hexval(trust_pin) and o.hexval(checkpoint_pin), "external pins required")
    raw = o.regular(archive, LIMIT)
    require(b.sha(raw) == archive_pin, "archive pin mismatch")
    require(not target.exists() and not target.is_symlink(), "fresh recovery target required")
    import io
    # Stage in the same private destination parent. Publish only after all
    # signatures, full chains, and externally pinned checkpoint are verified.
    parent = o.private(target.parent)
    with tempfile.TemporaryDirectory(prefix=".receive-", dir=parent) as tmp:
        stage = Path(tmp) / "verified"
        stage.mkdir(mode=0o700)
        with zipfile.ZipFile(io.BytesIO(raw)) as src:
            entries = src.infolist()
            require(len(entries) == len(FILES) and {e.filename for e in entries} == set(FILES), "archive inventory")
            require(sum(e.file_size for e in entries) <= LIMIT, "archive expansion limit")
            for entry in entries:
                require(entry.compress_type == zipfile.ZIP_STORED and not entry.flag_bits & 1 and
                        stat.S_ISREG(entry.external_attr >> 16) and 0 <= entry.file_size <= o.MAX_BYTES,
                        "unsafe archive entry")
                path = stage / entry.filename
                path.parent.mkdir(mode=0o700, exist_ok=True)
                data = src.read(entry)
                require(len(data) == entry.file_size, "archive entry size mismatch")
                with path.open("xb") as f:
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
        result = verify_public(stage, trust_pin, checkpoint_pin, event_check)
        for directory in (*[stage / n for n in o.NAMES], stage):
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        # One trusted recipient owner, no concurrent writers to its private path.
        require(not target.exists() and not target.is_symlink(), "recovery target appeared")
        os.rename(stage, target)
        fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("pack", "receive"))
    p.add_argument("archive", type=Path)
    p.add_argument("directory", type=Path)
    p.add_argument("--archive-pin")
    p.add_argument("--rotation", action="store_true")
    p.add_argument("--trust-pin", required=True)
    p.add_argument("--checkpoint-pin", required=True)
    args = p.parse_args()
    from deployment.phase21c4_audit import validator
    check = validator(args.rotation)
    if args.action == "pack":
        result = {"archive_sha256": pack(args.directory, args.archive, args.trust_pin, args.checkpoint_pin, check)}
    else:
        result = receive(args.archive, args.directory, args.archive_pin, args.trust_pin, args.checkpoint_pin, check)
    print(b.canonical(result).decode())


if __name__ == "__main__":
    main()
