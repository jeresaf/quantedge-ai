"""Local POSIX advisory lock; not distributed or authenticated identity."""
from contextlib import contextmanager
import fcntl
import os
import stat

@contextmanager
def ownership(root):
    path = root / "scheduler.lock"
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_mode & 0o077:
            raise PermissionError("unsafe supervisor lock")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("supervisor already active") from None
        yield
    finally:
        os.close(fd)
