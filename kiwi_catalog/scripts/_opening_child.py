# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""Fixed child entry point for opening_pair, invoked by absolute path under Python -I."""

import importlib
import os
import stat
import sys
from pathlib import Path
from threading import Thread


def _watch_parent() -> None:
    # Only the launcher holds the write end. No messages or secrets on stdin.
    # If it dies even when idle, neither service should survive unsupervised.
    try:
        os.read(0, 1)
    finally:
        os._exit(1)


def main() -> int:
    if not sys.flags.isolated or not stat.S_ISFIFO(os.fstat(0).st_mode):
        return 2
    Thread(target=_watch_parent, daemon=True).start()
    # Resolve both roles from the launcher's own package, never a working
    # directory, PYTHONPATH, user site or a second copy on the interpreter path.
    here = Path(__file__).resolve(strict=True).parent
    sys.path.insert(0, str(here.parent.parent))
    role = sys.argv.pop(1)
    if role not in ("signer", "worker"):
        return 2
    service = importlib.import_module("kiwi_catalog.scripts.opening_" + role)
    if not service.__file__ or Path(service.__file__).resolve(strict=True) != here / ("opening_" + role + ".py"):
        return 2
    return service.main()


if __name__ == "__main__":
    sys.exit(main())
