"""Cross-platform blocking exclusive file locks (POSIX flock / Windows msvcrt)."""
from __future__ import annotations

import errno
import sys

if sys.platform == "win32":
    import msvcrt

    def lock_exclusive(f) -> None:
        # LK_LOCK retries ~10s then raises OSError; loop for blocking semantics.
        f.seek(0)
        while True:
            try:
                msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)
                return
            except OSError as e:
                if e.errno != errno.EDEADLOCK:
                    raise

    def unlock(f) -> None:
        f.seek(0)
        msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def lock_exclusive(f) -> None:
        fcntl.flock(f, fcntl.LOCK_EX)

    def unlock(f) -> None:
        fcntl.flock(f, fcntl.LOCK_UN)
