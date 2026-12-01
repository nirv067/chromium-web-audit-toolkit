import errno
import importlib
import multiprocessing as mp
import sys
import time
import types

import pytest

from chromium_audit import locking


def _hold(path, ready, release):
    with open(path, "a") as f:
        locking.lock_exclusive(f)
        ready.set()
        release.wait(10)
        locking.unlock(f)


def _try_lock(path, acquired):
    with open(path, "a") as f:
        locking.lock_exclusive(f)
        acquired.set()
        locking.unlock(f)


@pytest.mark.skipif(sys.platform == "win32", reason="posix flock path")
def test_second_process_blocks_until_unlock(tmp_path):
    ctx = mp.get_context("spawn")
    path = str(tmp_path / "x.lock")
    ready, release, acquired = ctx.Event(), ctx.Event(), ctx.Event()
    holder = ctx.Process(target=_hold, args=(path, ready, release))
    holder.start()
    assert ready.wait(10)
    waiter = ctx.Process(target=_try_lock, args=(path, acquired))
    waiter.start()
    time.sleep(0.5)
    assert not acquired.is_set()  # blocked while held
    release.set()
    assert acquired.wait(10)  # released -> acquired
    holder.join(10)
    waiter.join(10)


def test_unlock_allows_relock(tmp_path):
    with open(tmp_path / "y.lock", "a") as f:
        locking.lock_exclusive(f)
        locking.unlock(f)
        locking.lock_exclusive(f)
        locking.unlock(f)


def test_windows_branch_retries_on_oserror(tmp_path, monkeypatch):
    calls = []
    fake = types.SimpleNamespace(LK_LOCK=1, LK_UNLCK=0)

    def locking_fn(fd, mode, nbytes):
        calls.append((mode, nbytes))
        if mode == fake.LK_LOCK and calls.count((fake.LK_LOCK, 1)) == 1:
            raise OSError(errno.EDEADLOCK, "timeout")

    fake.locking = locking_fn
    monkeypatch.setitem(sys.modules, "msvcrt", fake)
    monkeypatch.setattr(sys, "platform", "win32")
    win = importlib.reload(locking)
    try:
        with open(tmp_path / "w.lock", "a") as f:
            win.lock_exclusive(f)
            win.unlock(f)
        assert calls == [(1, 1), (1, 1), (0, 1)]
    finally:
        monkeypatch.undo()
        importlib.reload(locking)
