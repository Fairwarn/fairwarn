"""Report output: stdout and required-file atomic publication."""

import os
import sys
import tempfile
from pathlib import Path


def write_report(destination: str, text: str) -> None:
    if destination == "-":
        sys.stdout.write(text)
        return
    path = Path(destination)
    fd, temp_name = tempfile.mkstemp(dir=path.parent, prefix=".fairwarn-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(temp_name, path)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
