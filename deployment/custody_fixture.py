"""Disposable qualification keys only, never operator key provisioning."""
import re
import subprocess

RECIPIENT = re.compile(r"age1[023456789acdefghjklmnpqrstuvwxyz]{58}")

def classic_key(path):
    # Older age releases only generate classic keys. New releases expose
    # -pq and default to hybrid keys; explicitly select the existing format.
    help_result = subprocess.run(["age-keygen", "-help"], capture_output=True,
                                 text=True, timeout=10)
    if help_result.returncode not in (0, 2):
        raise RuntimeError("unable to inspect age-keygen options")
    help_text = help_result.stdout + help_result.stderr
    args = ["age-keygen"]
    if re.search(r"(?m)^\s*-pq(?:[=\s]|$)", help_text):
        args.append("-pq=false")
    subprocess.run([*args, "-o", str(path)], check=True,
                   capture_output=True, timeout=10)
    path.chmod(0o600)
    recipient = subprocess.check_output(["age-keygen", "-y", str(path)],
                                        text=True, timeout=10).strip()
    if not RECIPIENT.fullmatch(recipient):
        raise ValueError("fixture requires classic X25519 recipient")
    return recipient
