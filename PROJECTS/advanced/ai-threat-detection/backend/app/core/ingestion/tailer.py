"""
©AngelaMos | 2026
tailer.py

Follows the nginx access log and queues every new line for the pipeline

LogTailer runs one asyncio task that looks for new lines every
POLL_INTERVAL_SECONDS. It polls because inotify events do not cross every kind
of Docker mount. When the queue is full, the tailer waits, and the lines stay
in the file. The offset only moves past lines that were queued, and is saved
together with the inode of the file, so the next start continues there. The
very first start begins at the end of the log

nginx writes to a renamed log until it is told to reopen it. The tailer
therefore stays with the open file until that one has not grown for a whole
interval and the file at the log path has lines. After a restart it looks for
the saved inode among the log and its rotated files, reads on from there, and
follows the same way. A file that is shorter than the offset was truncated in
place, and is read from its start

A log that cannot be read is looked for again with every poll, and is_reading
is False meanwhile. Only a regular file is taken for a log. Docker fills a new
volume from the nginx image, which has a link to /dev/stdout in place of the
log. Until that nginx starts and creates one, the link would lead to the output
of the backend itself

The file is read on the event loop. nginx has just written the lines, so they
come from the page cache, and a read of READ_BYTES takes less time than passing
it to a thread

Connects to:
  factory.py              - started and stopped in lifespan, with
                             settings.nginx_log_path
  api/health              - is_reading for the readiness probe
  core/ingestion/pipeline - feeds pipeline.raw_queue
  core/log_config         - Throttle for repeated warnings
"""

import asyncio
import json
import logging
import os
import stat
from pathlib import Path

from app.core.log_config import Throttle


logger = logging.getLogger(__name__)

POLL_INTERVAL_SECONDS = 2.0
READ_BYTES = 262_144


class LogTailer:
    """
    Queues each line of a log once, across rotations and restarts
    """
    def __init__(
        self,
        log_path: str,
        queue: asyncio.Queue[str | None],
        position_path: Path | None = None,
    ) -> None:
        self._path = Path(log_path)
        self._queue = queue
        self._position_path = position_path
        self._file: int | None = None
        self._inode: int | None = None
        self._offset = 0
        self._task: asyncio.Task[None] | None = None
        self._throttle = Throttle()
        self.is_reading = False

    def start(self) -> None:
        """
        Begin at the saved position, or at the current end of the log
        """
        self._inode, self._offset = self._load_position() or self._end_of_log()
        self._save_position()
        self._task = asyncio.create_task(self._follow(), name = "tailer")
        logger.info("LogTailer started — watching %s", self._path)

    async def stop(self) -> None:
        """
        Stop reading, leaving lines that are not queued yet to the next start
        """
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions = True)
        if self._file is not None:
            os.close(self._file)
            self._file = None
        logger.info("LogTailer stopped")

    async def _follow(self) -> None:
        """
        Queue new lines, and move on to the next file after a rotation
        """
        while True:
            try:
                if not await self._queue_new_lines() and self._open_next():
                    await self._queue_new_lines()
                self.is_reading = True
            except OSError as exc:
                self.is_reading = False
                self._warn("Cannot read the log, trying again: %s", exc)
            await asyncio.sleep(POLL_INTERVAL_SECONDS)

    async def _queue_new_lines(self) -> bool:
        """
        Queue the lines after the offset, and return whether there were any
        """
        found = False
        while lines := self._read_lines():
            found = True
            try:
                for line in lines:
                    if text := line.decode("utf-8", errors = "replace").strip("\r\n"):
                        await self._queue.put(text)
                    self._offset += len(line)
            finally:
                self._save_position()
        return found

    def _read_lines(self) -> list[bytes]:
        """
        Complete lines after the offset, READ_BYTES of them or a longer one.
        A file that cannot be read is replaced by the one the log is in now
        """
        if self._file is None:
            return []
        try:
            if os.fstat(self._file).st_size < self._offset:
                logger.info("%s was truncated, reading it from the start", self._path)
                self._offset = 0

            size = READ_BYTES
            data = os.pread(self._file, size, self._offset)
            while b"\n" not in data and len(data) == size:
                size *= 2
                data = os.pread(self._file, size, self._offset)
        except OSError:
            self._resume()
            raise
        return data[: data.rfind(b"\n") + 1].splitlines(keepends = True)

    def _open_next(self) -> bool:
        """
        Open the file that comes after the current one, and return whether
        there is one yet
        """
        if self._file is None:
            self._resume()
            return True

        status = _regular_file(self._path)
        if status.st_ino == self._inode or status.st_size == 0:
            return False
        self._open(self._path, offset = 0)
        return True

    def _resume(self) -> None:
        """
        Open the file the position is in, which may have been renamed
        """
        for path in self._path.parent.iterdir():
            if (path.name.startswith(self._path.name) and path.exists()
                    and path.stat().st_ino == self._inode):
                self._open(path, self._offset)
                return

        last_inode = self._inode
        self._open(self._path, offset = 0)
        if last_inode is not None:
            logger.warning(
                "The log file read last is gone, lines written to it since are lost"
            )

    def _open(self, path: Path, offset: int) -> None:
        """
        Switch to a file, keeping the current one if that fails
        """
        _regular_file(path)
        file = os.open(path, os.O_RDONLY)
        if self._file is not None:
            os.close(self._file)
        self._file = file
        self._inode = os.fstat(file).st_ino
        self._offset = offset
        self._save_position()
        self.is_reading = True
        if self._throttle.allows(f"reading {path}"):
            logger.info("Reading %s from offset %d", path, offset)

    def _end_of_log(self) -> tuple[int | None, int]:
        """
        Inode and size of the log, or no inode if it does not exist yet
        """
        try:
            status = _regular_file(self._path)
        except OSError:
            return None, 0
        return status.st_ino, status.st_size

    def _load_position(self) -> tuple[int | None, int] | None:
        """
        Inode and offset the last run saved
        """
        if self._position_path is None:
            return None
        try:
            saved = json.loads(self._position_path.read_text(encoding = "utf-8"))
            return saved["inode"], saved["offset"]
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def _save_position(self) -> None:
        """
        Replace the saved inode and offset in one step
        """
        if self._position_path is None:
            return
        partial = self._position_path.with_suffix(".tmp")
        try:
            self._position_path.parent.mkdir(parents = True, exist_ok = True)
            partial.write_text(
                json.dumps({
                    "inode": self._inode,
                    "offset": self._offset
                }),
                encoding = "utf-8",
            )
            partial.replace(self._position_path)
        except OSError as exc:
            self._warn("Cannot save the position in the log: %s", exc)

    def _warn(self, message: str, reason: OSError) -> None:
        """
        Log a failure that may repeat with every poll
        """
        if self._throttle.allows(message):
            logger.warning(message, reason)


def _regular_file(path: Path) -> os.stat_result:
    """
    Status of a file that can be a log. Opening a pipe could block for good
    """
    status = path.stat()
    if not stat.S_ISREG(status.st_mode):
        raise OSError(f"{path} is not a regular file")
    return status
