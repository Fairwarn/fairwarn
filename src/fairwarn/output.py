"""Report output: stdout and required-file atomic publication, plus batch output."""

import os
import stat
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Self

from fairwarn.errors import FairwarnError

_READ_CHUNK = 65536
_INDEX_NAME = "index.html"
_REPORT_MODE = 0o600


def write_report(destination: str, contents: str | bytes) -> None:
    if destination == "-":
        if isinstance(contents, bytes):
            stream = getattr(sys.stdout, "buffer", None)
            if stream is None:
                raise FairwarnError("PDF output requires a binary stdout stream")
            stream.write(contents)
            stream.flush()
        else:
            sys.stdout.write(contents)
        return
    path = Path(destination)
    fd, temp_name = tempfile.mkstemp(dir=path.parent, prefix=".fairwarn-", suffix=".tmp")
    try:
        if isinstance(contents, bytes):
            with os.fdopen(fd, "wb") as binary_file:
                binary_file.write(contents)
        else:
            with os.fdopen(fd, "w", encoding="utf-8") as text_file:
                text_file.write(contents)
        os.replace(temp_name, path)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


@dataclass(frozen=True)
class ProtectedInput:
    """A local input pinned by resolved path and the identity actually read."""

    path: Path
    identity: tuple[int, int]  # st_dev, st_ino of the opened file


def _require_dirfd_support() -> None:
    missing = [
        flag
        for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC", "O_EXCL", "O_NONBLOCK")
        if not hasattr(os, flag)
    ]
    for func in (os.open, os.stat, os.unlink):
        if func not in os.supports_dir_fd:
            missing.append(func.__name__)
    if missing:
        raise FairwarnError(
            "This platform does not support the pinned-descriptor file operations "
            f"Fairwarn batch requires: {', '.join(sorted(set(missing)))}"
        )


def _identity(info: os.stat_result) -> tuple[int, int]:
    return (info.st_dev, info.st_ino)


def _write_all(fd: int, contents: bytes, name: str) -> None:
    view = memoryview(contents)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError(f"Short write while writing {name}")
        view = view[written:]


class BatchOutput:
    """Exclusive, descriptor-pinned writer for one batch output directory.

    The directory descriptor is pinned once and every write happens through a
    relative basename against it, so path swaps and ancestor renames cannot
    redirect a report. index.html is reserved first and stays open until
    cleanup; reports are created with O_EXCL|O_NOFOLLOW and never clobber an
    input file.
    """

    def __init__(self, directory: Path, protected: tuple[ProtectedInput, ...]) -> None:
        self.path = directory
        self._protected = protected
        self._dir_fd: int | None = None
        self._compare_dir: Path | None = None
        self._index_fd: int | None = None
        self._index_written = False

    def __enter__(self) -> Self:
        _require_dirfd_support()
        # The comparison root is captured once, before anything on the live
        # pathname can be swapped; later collision checks append the basename
        # to it and never re-resolve the tree.
        compare_dir = self.path.resolve()
        candidate = compare_dir / _INDEX_NAME
        for protected in self._protected:
            if candidate == protected.path:
                raise FairwarnError(f"output {_INDEX_NAME} would overwrite input {protected.path}")
        flags = (
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            dir_fd = os.open(self.path, flags)
        except OSError as exc:
            reason = exc.strerror or "could not open output directory"
            raise FairwarnError(f"Invalid output directory {self.path}: {reason}") from None
        self._dir_fd = dir_fd
        self._compare_dir = compare_dir
        try:
            reserved = os.open(
                _INDEX_NAME,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                _REPORT_MODE,
                dir_fd=dir_fd,
            )
        except OSError as exc:
            self._close()
            reason = exc.strerror or "could not reserve index.html"
            raise FairwarnError(f"Could not reserve index.html in {self.path}: {reason}") from None
        self._index_fd = reserved
        try:
            created = os.fstat(reserved)
            for protected in self._protected:
                if _identity(created) == protected.identity:
                    raise FairwarnError(
                        f"output {_INDEX_NAME} would overwrite input {protected.path}"
                    )
        except BaseException:
            # Setup never completed, so __exit__ will not run: drop the
            # reservation while it is still the file created, and release both
            # descriptors even if the identity lookup stays unavailable.
            self._unlink_reservation()
            self._close()
            raise
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        if self._dir_fd is not None and self._index_fd is not None and not self._index_written:
            # Publication never completed: drop the reservation.
            self._unlink_reservation()
        self._close()

    def _unlink_reservation(self) -> None:
        """Remove the reservation only while it is still the file created."""
        if self._dir_fd is None or self._index_fd is None:
            return
        try:
            current = os.stat(_INDEX_NAME, dir_fd=self._dir_fd, follow_symlinks=False)
            created = os.fstat(self._index_fd)
            if _identity(current) == _identity(created):
                os.unlink(_INDEX_NAME, dir_fd=self._dir_fd)
        except OSError:
            pass

    def write_report(self, name: str, contents: bytes) -> None:
        fd = self._create_exclusive(name)
        try:
            created = os.fstat(fd)
            for protected in self._protected:
                if _identity(created) == protected.identity:
                    raise FairwarnError(f"output {name} would overwrite input {protected.path}")
            _write_all(fd, contents, name)
        except BaseException:
            self._unlink_created(name, fd)
            raise
        finally:
            os.close(fd)

    def write_index(self, contents: bytes) -> None:
        if self._index_fd is None:
            raise FairwarnError("Output directory is not open")
        _write_all(self._index_fd, contents, _INDEX_NAME)
        self._index_written = True

    def _create_exclusive(self, name: str) -> int:
        if not name or "/" in name or name in {".", ".."} or "\0" in name:
            raise FairwarnError(f"Invalid report file name {name!r}")
        if len(name.encode("utf-8")) > 255:
            raise FairwarnError(f"Report file name {name!r} is too long")
        dir_fd, compare_dir = self._require_pinned()
        # Only an input at the candidate's own captured path blocks the write;
        # an unrelated file elsewhere with the same basename is not a collision.
        # The basename joins the captured root lexically and is never resolved
        # against the live tree, so renames and recreated symlinks cannot sway
        # the check away from the pinned directory.
        candidate = compare_dir / name
        for protected in self._protected:
            if candidate == protected.path:
                raise FairwarnError(f"output {name} would overwrite input {protected.path}")
        try:
            return os.open(
                name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                _REPORT_MODE,
                dir_fd=dir_fd,
            )
        except FileExistsError:
            raise FairwarnError(f"Report file {name} already exists") from None
        except OSError as exc:
            reason = exc.strerror or "could not create report file"
            raise FairwarnError(f"Could not create report file {name}: {reason}") from None

    def _unlink_created(self, name: str, fd: int) -> None:
        if self._dir_fd is None:
            return
        try:
            created = os.fstat(fd)
            current = os.stat(name, dir_fd=self._dir_fd, follow_symlinks=False)
            if _identity(current) == _identity(created):
                os.unlink(name, dir_fd=self._dir_fd)
        except OSError:
            pass

    def _require_pinned(self) -> tuple[int, Path]:
        if self._dir_fd is None or self._compare_dir is None:
            raise FairwarnError("Output directory is not open")
        return self._dir_fd, self._compare_dir

    def _close(self) -> None:
        index_fd, self._index_fd = self._index_fd, None
        dir_fd, self._dir_fd = self._dir_fd, None
        for fd in (index_fd, dir_fd):
            if fd is None:
                continue
            try:
                os.close(fd)
            except OSError:
                pass


def _bounded_read(path: Path, limit: int, kind: str) -> tuple[bytes, tuple[int, int]]:
    """Open nonblocking, require a regular file, and read at most limit bytes."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        reason = exc.strerror or "could not open file"
        raise FairwarnError(f"Invalid {kind} {path}: {reason}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise FairwarnError(f"Invalid {kind} {path}: not a regular file")
        identity = _identity(info)
        chunks: list[bytes] = []
        size = 0
        while True:
            # Never ask for more than the remaining allowance plus one byte, so
            # an oversized file cannot pull a whole extra chunk past the cap.
            chunk = os.read(fd, min(_READ_CHUNK, limit - size + 1))
            if not chunk:
                break
            size += len(chunk)
            if size > limit:
                raise FairwarnError(f"Invalid {kind} {path}: file exceeds the size limit")
            chunks.append(chunk)
    finally:
        os.close(fd)
    return b"".join(chunks), identity


def read_bounded_regular_file(path: Path, limit: int, kind: str) -> tuple[bytes, ProtectedInput]:
    """Read one bounded regular file and pin its path and identity."""
    data, identity = _bounded_read(path, limit, kind)
    return data, ProtectedInput(path.resolve(), identity)
