"""Bounded real loader/import probes inside disposable restricted scratch."""
import hashlib
import importlib
import importlib.machinery
import json
import os
import re
import subprocess
import sys
from pathlib import Path

if __package__:
    from .scratch_loader_review import parse_loader_targets
else:
    from scratch_loader_review import parse_loader_targets

def fingerprint(path):
    with open(path,"rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()

def observe_loader_targets(output):
    """Resolve reported paths inside this image, including symlinks and dot segments."""
    observations={}
    for target in sorted(set(parse_loader_targets(output).values())):
        try:
            canonical=os.path.realpath(target,strict=True)
            if not Path(canonical).is_file():
                raise ValueError("loader target is not a file")
            observations[target]={"canonical_path":canonical,"sha256":fingerprint(canonical)}
        except (OSError,ValueError) as exc:
            observations[target]={"error":str(exc)}
    return observations

def module_name(path):
    if not path.startswith("/usr/local/lib/python3.13/lib-dynload/"):
        return None
    name=Path(path).name
    for suffix in importlib.machinery.EXTENSION_SUFFIXES:
        if name.endswith(suffix):
            name=name[:-len(suffix)]
            if re.fullmatch("[A-Za-z_][A-Za-z0-9_]*",name):
                return name
    raise ValueError("unexpected native extension name: "+path)

CHILD="""import importlib,json,os,sys
m=importlib.import_module(sys.argv[1])
paths=set()
with open('/proc/self/maps') as f:
    for line in f:
        fields=line.rstrip().split(None,5)
        if len(fields)==6 and fields[5].startswith('/'):
            paths.add(os.path.realpath(fields[5]))
print(json.dumps({'module_file':os.path.realpath(m.__file__), 'mapped_paths':sorted(paths)}))
"""

def probe(native):
    rows={r["path"]:r for r in native["native_files"]}
    modules=[]
    for path,row in sorted(rows.items()):
        name=module_name(path)
        if name is None:
            continue
        result={"path":path,"module":name,"sha256":fingerprint(path)}
        try:
            r=subprocess.run([sys.executable,"-I","-B","-c",CHILD,name],capture_output=True,text=True,timeout=20)
            result.update(returncode=r.returncode,stderr=r.stderr[-4000:])
            if r.returncode==0:
                result.update(json.loads(r.stdout.splitlines()[-1]))
        except (subprocess.TimeoutExpired,ValueError,IndexError) as exc:
            result.update(error=str(exc),returncode=None)
        modules.append(result)
    executables=[]
    for command in (sys.executable,"/usr/bin/openssl"):
        path=os.path.realpath(command)
        row=rows[path]
        loader=row["interpreter"]
        if not loader:
            raise ValueError("expected dynamic executable interpreter")
        r=subprocess.run([loader,"--list",path],capture_output=True,text=True,timeout=20)
        output=r.stdout+r.stderr
        executables.append({"path":path,"sha256":fingerprint(path),"interpreter":loader,
                            "returncode":r.returncode,"output":output,
                            "observed_targets":observe_loader_targets(output) if r.returncode==0 else {}})
    return {"classification":"RESTRICTED_LOADER_PROBE_ONLY","modules":modules,"executables":executables,
            "native_review_sha256":fingerprint(sys.argv[1]),
            "uid":os.getuid(),"network_interfaces":sorted(os.listdir("/sys/class/net"))}

if __name__=="__main__":
    print(json.dumps(probe(json.loads(Path(sys.argv[1]).read_text())),sort_keys=True))
