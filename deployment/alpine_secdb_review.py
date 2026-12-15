"""Distribution advisory feed inventory only; no vulnerability clearance."""
import hashlib
import json
import sys
from pathlib import Path
from datetime import datetime, timezone

def review(installed, feeds):
    packages = {}
    for block in installed.split("\n\n"):
        if not block.strip():
            continue
        fields = {line[0]: line[2:] for line in block.splitlines()
                  if len(line)>2 and line[1]==":"}
        name, version = fields["P"], fields["V"]
        if name in packages:
            raise ValueError("duplicate installed package")
        packages[name] = {"version":version, "origin":fields.get("o",name)}
    if not packages:
        raise ValueError("empty installed inventory")
    origins = {p["origin"] for p in packages.values()}
    advisory_rows = []
    feed_status = {}
    for channel in ("main","community"):
        raw = feeds.get(channel)
        if raw is None:
            feed_status[channel] = {"status":"UNAVAILABLE"}
            continue
        try:
            data = json.loads(raw)
            if data.get("distroversion") != "v3.25" or data.get("reponame") != channel:
                raise ValueError("unexpected distribution or repository")
            rows = data["packages"]
            if not isinstance(rows,list) or not rows:
                raise ValueError("empty feed")
            seen = set()
            for row in rows:
                pkg = row["pkg"]
                name = pkg["name"]
                if name in seen:
                    raise ValueError("duplicate advisory package")
                seen.add(name)
                fixes = pkg.get("secfixes",{})
                if not isinstance(fixes,dict):
                    raise ValueError("invalid advisory fixes")
                for version, ids in fixes.items():
                    if not isinstance(ids,list) or not all(isinstance(i,str) for i in ids):
                        raise ValueError("invalid advisory identifiers")
                if name in origins:
                    advisory_rows.append({"channel":channel,"origin":name,"secfixes":fixes})
            feed_status[channel] = {"status":"PARSED","sha256":hashlib.sha256(raw).hexdigest(),
                                    "package_count":len(rows)}
        except (ValueError,KeyError,TypeError,AttributeError):
            feed_status[channel] = {"status":"INVALID","sha256":hashlib.sha256(raw).hexdigest()}
            advisory_rows = [r for r in advisory_rows if r["channel"] != channel]
    matched = {r["origin"] for r in advisory_rows}
    return {"classification":"ALPINE_ADVISORY_INVENTORY_ONLY","feeds":feed_status,
            "installed_packages":packages,"matched_origins":sorted(matched),
            "unmatched_origins":sorted(origins-matched),"advisories":advisory_rows,
            "version_comparison":"NOT_PERFORMED","coverage":"UNVERIFIED",
            "release_authorized":False,"production_admission":False}

def main(root):
    root = Path(root)
    installed = (root/"apk-installed.txt").read_bytes()
    feeds = {}
    for channel in ("main","community"):
        path = root/f"secdb-{channel}.json"
        if path.is_file() and path.stat().st_size <= 33554432:
            feeds[channel] = path.read_bytes()
    result = review(installed.decode(),feeds)
    result["installed_sha256"] = hashlib.sha256(installed).hexdigest()
    result["observed_at"] = datetime.now(timezone.utc).isoformat()
    (root/"secdb-review.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k not in ("advisories","installed_packages")},sort_keys=True))

if __name__ == "__main__":
    main(sys.argv[1])
