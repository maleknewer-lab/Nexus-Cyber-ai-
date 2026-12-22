"""
Where scan history and false-positive marks live on disk.

They describe weaknesses of real products, so the default is the user's home
directory rather than the repository: nothing can be committed by accident, and
the data survives replacing the code folder with a newer copy.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

ENV_VAR = "NEXUS_DATA_DIR"


def data_dir(override: str | Path | None = None) -> Path:
    """``override``, else ``$NEXUS_DATA_DIR``, else ``~/.nexus-cyber-ai``."""
    chosen = override or os.environ.get(ENV_VAR)
    return Path(chosen).expanduser() if chosen else Path.home() / ".nexus-cyber-ai"


def write_private(path: Path, text: str) -> None:
    """Write atomically, readable by the owner only (where the OS supports it)."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")  # created 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
