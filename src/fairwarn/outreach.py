import os
from datetime import UTC
from pathlib import Path
from uuid import uuid4

from fairwarn.comparison import requested_key
from fairwarn.models import ScanReport


def write_outreach(path: Path, report: ScanReport, text: str) -> None:
    if path == Path("-") or not all(
        hasattr(os, name) for name in ("O_NOFOLLOW", "O_DIRECTORY", "link")
    ):
        raise OSError("Atomic outreach publication unavailable")
    header = (
        f"Target: {requested_key(report).host} | "
        f"Scanned at: {report.scanned_at_utc.astimezone(UTC).isoformat()} | "
        f"Fairwarn: {report.fairwarn_version}"
    )
    draft = text.rstrip("\n")
    temporary = f".fairwarn-outreach-{uuid4().hex}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fd = os.open(temporary, flags, 0o600, dir_fd=directory)
        try:
            try:
                with os.fdopen(fd, "w", encoding="utf-8", newline="\n", closefd=False) as handle:
                    handle.write(f"{header}\n\n{draft}\n")
            finally:
                os.close(fd)
            os.link(
                temporary,
                path.name,
                src_dir_fd=directory,
                dst_dir_fd=directory,
                follow_symlinks=False,
            )
        except NotImplementedError:
            raise OSError("Atomic outreach publication unavailable") from None
        finally:
            os.unlink(temporary, dir_fd=directory)
    finally:
        os.close(directory)
