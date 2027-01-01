"""
©AngelaMos | 2026
test_tailer.py

Tests that the tailer delivers every log line exactly once,
through rotations, restarts, and backlogs

Every test runs the real LogTailer on real files. Rotations
are played the way logrotate and nginx do them: rename and
reopen, with nginx still writing to the renamed file for a
while, and copytruncate. Restarts start a second tailer with
the position file the first one left, after changes to the
log in between. The queue is kept small where the test is
about backpressure. is_reading has to be False exactly while
the log cannot be read

Connects to:
  core/ingestion/tailer - LogTailer
"""

import asyncio
import errno
import json
import logging
import os
import shutil
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from unittest import mock

import pytest

from app.core.ingestion import tailer as tailer_module
from app.core.ingestion.tailer import LogTailer


POLL_SECONDS = 0.02
SETTLE_SECONDS = 0.2
TIMEOUT_SECONDS = 10


@pytest.fixture(autouse = True)
def quick_polls(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Look for new lines more often than in production
    """
    monkeypatch.setattr(tailer_module, "POLL_INTERVAL_SECONDS", POLL_SECONDS)


@pytest.fixture
def log(tmp_path: Path) -> Path:
    """
    An empty access log in a directory of its own
    """
    path = tmp_path / "nginx" / "access.log"
    path.parent.mkdir()
    path.touch()
    return path


@pytest.fixture
def position(tmp_path: Path) -> Path:
    """
    Where the tailer keeps its position between two runs
    """
    return tmp_path / "position.json"


@asynccontextmanager
async def _tailing(
    log: Path,
    position: Path | None = None,
    queue_size: int = 0,
) -> AsyncIterator[asyncio.Queue[str | None]]:
    """
    Run a tailer and yield the queue it fills
    """
    queue: asyncio.Queue[str | None] = asyncio.Queue(queue_size)
    tailer = LogTailer(str(log), queue, position)
    tailer.start()
    try:
        yield queue
    finally:
        async with asyncio.timeout(TIMEOUT_SECONDS):
            await tailer.stop()


async def _next(
    queue: asyncio.Queue[str | None],
    count: int = 1,
) -> list[str | None]:
    """
    The next lines, or fewer if they do not come
    """
    lines: list[str | None] = []
    with suppress(TimeoutError):
        async with asyncio.timeout(TIMEOUT_SECONDS):
            while len(lines) < count:
                lines.append(await queue.get())
    return lines


async def _received(queue: asyncio.Queue[str | None],
                    expected: int) -> list[str | None]:
    """
    The expected number of lines, and any that should not have come
    """
    lines = await _next(queue, expected)
    await asyncio.sleep(SETTLE_SECONDS)
    while not queue.empty():
        lines.append(queue.get_nowait())
    return lines


def _append(log: Path, *lines: str) -> None:
    """
    Add lines to the end of a file, creating it if it is missing
    """
    with log.open("a") as file:
        file.write("".join(f"{line}\n" for line in lines))


def _rename(log: Path) -> Path:
    """
    Move the log out of the way, as logrotate does
    """
    return log.rename(log.with_name("access.log.1"))


def _numbered(name: str, count: int) -> list[str]:
    """
    Lines that can be told apart
    """
    return [f"{name}-{i}" for i in range(count)]


def _warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    """
    Text of every warning logged so far
    """
    return [
        record.getMessage()
        for record in caplog.records
        if record.levelno == logging.WARNING
    ]


async def test_rotation_within_one_poll(log: Path) -> None:
    """
    Lines on both sides of a rotation arrive once and in order
    """
    async with _tailing(log) as queue:
        _append(log, "old-1")
        _rename(log)
        _append(log, *_numbered("new", 5))
        before = await _received(queue, 6)
        _append(log, "last")
        after = await _received(queue, 1)

    assert before == ["old-1", *_numbered("new", 5)]
    assert after == ["last"]


async def test_renamed_file_is_followed_until_nginx_reopens(log: Path) -> None:
    """
    nginx keeps writing to the renamed file until it is told to reopen
    """
    async with _tailing(log) as queue:
        with log.open("a") as nginx:
            _rename(log)
            log.touch()
            assert await _received(queue, 0) == []
            nginx.write("late\n")
            nginx.flush()
            late = await _received(queue, 1)
        _append(log, "new")
        new = await _received(queue, 1)

    assert (late, new) == (["late"], ["new"])


async def test_renamed_file_is_finished_before_the_new_one(log: Path) -> None:
    """
    Some nginx workers reopen the log earlier than others. Here the slow one
    writes its next line whenever the last one was delivered
    """
    late = _numbered("late", 10)
    received: list[str | None] = []
    async with _tailing(log) as queue:
        with log.open("a", buffering = 1) as nginx:
            _rename(log)
            _append(log, "new")
            for line in late:
                nginx.write(f"{line}\n")
                received += await _next(queue)
        received += await _received(queue, 1)

    assert received == [*late, "new"]


async def test_new_file_is_read_without_waiting_for_another_write(log: Path) -> None:
    """
    Lines that are in the new file when it appears are delivered
    """
    async with _tailing(log) as queue:
        _rename(log)
        assert await _received(queue, 0) == []
        _append(log, "new-1", "new-2")
        received = await _received(queue, 2)

    assert received == ["new-1", "new-2"]


async def test_truncated_file_is_read_from_its_start(log: Path) -> None:
    """
    logrotate's copytruncate empties the file under the tailer
    """
    async with _tailing(log) as queue:
        _append(log, *_numbered("old", 200))
        old = await _received(queue, 200)
        shutil.copy(log, log.with_name("access.log.1"))
        os.truncate(log, 0)
        _append(log, *_numbered("new", 20))
        new = await _received(queue, 20)

    assert old == _numbered("old", 200)
    assert new == _numbered("new", 20)


async def test_restart_reads_what_was_written_meanwhile(
    log: Path,
    position: Path,
) -> None:
    """
    A stopped tailer continues at the line it stopped at
    """
    async with _tailing(log, position) as queue:
        _append(log, "seen")
        assert await _received(queue, 1) == ["seen"]
    _append(log, "missed")

    async with _tailing(log, position) as queue:
        assert await _received(queue, 1) == ["missed"]


async def test_restart_reads_a_backlog_at_once(
    log: Path,
    position: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Lines that are waiting at the start do not wait for the second poll
    """
    async with _tailing(log, position):
        pass
    _append(log, "missed")

    monkeypatch.setattr(tailer_module, "POLL_INTERVAL_SECONDS", 3600)
    async with _tailing(log, position) as queue:
        assert await _next(queue) == ["missed"]


async def test_restart_after_a_run_without_traffic(log: Path, position: Path) -> None:
    """
    The first start skips what is in the log, and remembers where that ended
    """
    _append(log, "before the first start")
    async with _tailing(log, position) as queue:
        assert await _received(queue, 0) == []
    _append(log, "missed")

    async with _tailing(log, position) as queue:
        assert await _received(queue, 1) == ["missed"]


async def test_restart_after_a_rotation(log: Path, position: Path) -> None:
    """
    The rotated file is finished before the new one is started
    """
    async with _tailing(log, position) as queue:
        _append(log, "seen")
        assert await _received(queue, 1) == ["seen"]
    _append(log, "missed-1")
    _rename(log)
    _append(log, "missed-2", "missed-3")

    async with _tailing(log, position) as queue:
        missed = await _received(queue, 3)
        _append(log, "live")
        live = await _received(queue, 1)

    assert missed == ["missed-1", "missed-2", "missed-3"]
    assert live == ["live"]


async def test_restart_after_the_rotated_file_is_gone(
    log: Path,
    position: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Without the file it stopped in, the tailer takes all of the new one and
    says that lines may be lost
    """
    async with _tailing(log, position) as queue:
        _append(log, "seen")
        assert await _received(queue, 1) == ["seen"]
    rotated = _rename(log)
    with rotated.open():
        rotated.unlink()
        _append(log, "missed-1", "missed-2")

    async with _tailing(log, position) as queue:
        missed = await _received(queue, 2)

    assert missed == ["missed-1", "missed-2"]
    assert "lines written to it since are lost" in _warnings(caplog)[0]


async def test_log_created_after_the_start(log: Path) -> None:
    """
    A log that does not exist yet is read from its first line
    """
    log.unlink()
    async with _tailing(log) as queue:
        assert await _received(queue, 0) == []
        _append(log, "first", "second")
        received = await _received(queue, 2)

    assert received == ["first", "second"]


async def test_backlog_larger_than_the_queue(log: Path, position: Path) -> None:
    """
    The tailer waits for the pipeline instead of dropping lines
    """
    async with _tailing(log, position):
        pass
    lines = _numbered("line", 5000)
    _append(log, *lines)

    async with _tailing(log, position, queue_size = 100) as queue:
        received = await _received(queue, len(lines))

    assert received == lines
    assert json.loads(position.read_text())["offset"] == log.stat().st_size


async def test_stop_with_a_full_queue(log: Path, position: Path) -> None:
    """
    The saved position covers the lines in the queue and none after them
    """
    lines = _numbered("line", 100)
    async with _tailing(log, position, queue_size = 10) as queue:
        _append(log, *lines)
        await asyncio.sleep(SETTLE_SECONDS)
        assert queue.full()
    first = [queue.get_nowait() for _ in range(queue.qsize())]

    async with _tailing(log, position) as queue:
        rest = await _received(queue, 90)

    assert first == lines[: 10]
    assert rest == lines[10 :]


async def test_line_written_in_two_parts(log: Path) -> None:
    """
    A line is delivered once it is complete
    """
    async with _tailing(log) as queue:
        with log.open("a") as nginx:
            nginx.write("GET /search")
            nginx.flush()
            assert await _received(queue, 0) == []
            nginx.write("?q=shoes\n")
        received = await _received(queue, 1)

    assert received == ["GET /search?q=shoes"]


async def test_line_longer_than_one_read(
    log: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    nginx can be configured to accept requests of any length, and one of them
    must not hold up the lines behind it
    """
    monkeypatch.setattr(tailer_module, "READ_BYTES", 16)
    lines = ["before", "x" * 1000, "after"]
    async with _tailing(log) as queue:
        _append(log, *lines)
        received = await _received(queue, 3)

    assert received == lines


@pytest.mark.parametrize("content", ["", "null", "[]", '{"inode": 1}'])
async def test_unusable_position_file_counts_as_a_first_start(
    log: Path,
    position: Path,
    content: str,
) -> None:
    """
    A position file that cannot be understood does not keep the backend down
    """
    position.write_text(content)
    _append(log, "before the first start")
    async with _tailing(log, position) as queue:
        _append(log, "new")
        assert await _received(queue, 1) == ["new"]


async def test_lines_arrive_although_the_position_cannot_be_saved(
    log: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    A volume that cannot be written to costs the position, not the detection
    """
    (tmp_path / "file").touch()
    lines = _numbered("line", 3)
    async with _tailing(log, tmp_path / "file" / "position.json") as queue:
        _append(log, *lines)
        received = await _received(queue, 3)

    assert received == lines
    assert len(_warnings(caplog)) == 1
    assert "Cannot save the position" in _warnings(caplog)[0]


@pytest.mark.skipif(os.geteuid() == 0, reason = "root can read every file")
async def test_unreadable_log_is_retried(
    log: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Missing permission is reported once, not with every poll, and does not
    end the tailer
    """
    log.chmod(0)
    async with _tailing(log) as queue:
        assert await _received(queue, 0) == []
        log.chmod(0o600)
        _append(log, "readable")
        received = await _received(queue, 1)

    assert received == ["readable"]
    assert len(_warnings(caplog)) == 1
    assert f"Permission denied: '{log}'" in _warnings(caplog)[0]


async def _reading(tailer: LogTailer, expected: bool) -> None:
    """
    Wait until the tailer says that it can read the log, or that it cannot
    """
    async with asyncio.timeout(TIMEOUT_SECONDS):
        while tailer.is_reading is not expected:
            await asyncio.sleep(POLL_SECONDS)


async def test_waiting_for_the_pipeline_counts_as_reading(
    log: Path,
    position: Path,
) -> None:
    """
    A backlog that fills the queue is not a log that cannot be read
    """
    async with _tailing(log, position):
        pass
    _append(log, *_numbered("line", 10))

    tailer = LogTailer(str(log), asyncio.Queue(1), position)
    tailer.start()
    await _reading(tailer, True)
    await tailer.stop()


@pytest.mark.skipif(os.geteuid() == 0, reason = "root can read every file")
async def test_unreadable_log_after_a_rotation_is_noticed(log: Path) -> None:
    """
    logrotate can create the new log for a group the backend is not in. Once
    it may read the log, it says so before it is through with it
    """
    queue: asyncio.Queue[str | None] = asyncio.Queue(1)
    tailer = LogTailer(str(log), queue)
    tailer.start()
    await _reading(tailer, True)

    _rename(log)
    log.touch(0o200)
    lines = _numbered("new", 5)
    _append(log, *lines)
    await _reading(tailer, False)

    log.chmod(0o600)
    await _reading(tailer, True)
    assert await _next(queue, 5) == lines
    await tailer.stop()


async def test_read_error_that_passes_costs_no_line(
    log: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    A log on a network volume can fail for a moment, and be rotated before it
    can be read again
    """
    queue: asyncio.Queue[str | None] = asyncio.Queue()
    tailer = LogTailer(str(log), queue)
    tailer.start()
    _append(log, "before")
    before = await _received(queue, 1)

    with monkeypatch.context() as broken:
        broken.setattr(os, "pread", mock.Mock(side_effect = OSError("I/O error")))
        _append(log, "missed-1")
        await _reading(tailer, False)
        _rename(log)
        _append(log, "missed-2")

    missed = await _received(queue, 2)
    await tailer.stop()

    assert before == ["before"]
    assert missed == ["missed-1", "missed-2"]


async def test_file_that_is_lost_for_good_is_given_up(
    log: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    An open file that was deleted on the server of a network volume never
    works again. The log that takes its place does
    """
    caplog.set_level(logging.INFO)
    lost = log.stat().st_ino
    pread = os.pread

    def fail_for_the_lost_file(file: int, size: int, offset: int) -> bytes:
        """
        Fail for the lost file the way a network volume does, and read any other
        """
        if os.fstat(file).st_ino == lost:
            raise OSError(errno.ESTALE, os.strerror(errno.ESTALE))
        return pread(file, size, offset)

    queue: asyncio.Queue[str | None] = asyncio.Queue()
    tailer = LogTailer(str(log), queue)
    tailer.start()
    await _reading(tailer, True)
    monkeypatch.setattr(os, "pread", fail_for_the_lost_file)
    await _reading(tailer, False)
    await asyncio.sleep(SETTLE_SECONDS)
    announced = [r for r in caplog.records if r.getMessage().startswith("Reading ")]

    log.rename(log.with_name("deleted"))
    _append(log, "new-1", "new-2")
    received = await _received(queue, 2)
    await tailer.stop()

    assert received == ["new-1", "new-2"]
    assert len(announced) == 1


@pytest.fixture
def output_of_the_container() -> Iterator[Path]:
    """
    What /dev/stdout is in a container, a pipe that Docker reads
    """
    read_end, write_end = os.pipe()
    yield Path(f"/dev/fd/{write_end}")
    os.close(read_end)
    os.close(write_end)


@pytest.mark.parametrize("link_comes_first", [False, True])
async def test_link_of_the_nginx_image_is_not_the_log(
    link_comes_first: bool,
    log: Path,
    output_of_the_container: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    A new volume holds a link to /dev/stdout, copied from the nginx image,
    until nginx starts and creates a log
    """
    log.unlink()
    queue: asyncio.Queue[str | None] = asyncio.Queue()
    tailer = LogTailer(str(log), queue)
    if link_comes_first:
        log.symlink_to(output_of_the_container)
        tailer.start()
    else:
        tailer.start()
        await asyncio.sleep(SETTLE_SECONDS)
        log.symlink_to(output_of_the_container)
    await asyncio.sleep(SETTLE_SECONDS)
    assert not tailer.is_reading

    log.unlink()
    _append(log, "first", "second")
    received = await _received(queue, 2)
    await tailer.stop()

    assert received == ["first", "second"]
    assert not [warning for warning in _warnings(caplog) if "are lost" in warning]


async def test_link_in_place_of_the_next_log_is_noticed(
    log: Path,
    output_of_the_container: Path,
) -> None:
    """
    The renamed file is still open, but nginx has no log to go on with
    """
    queue: asyncio.Queue[str | None] = asyncio.Queue()
    tailer = LogTailer(str(log), queue)
    tailer.start()
    await _reading(tailer, True)
    _rename(log)
    log.symlink_to(output_of_the_container)
    await _reading(tailer, False)

    log.unlink()
    _append(log, "new")
    received = await _received(queue, 1)
    await tailer.stop()

    assert received == ["new"]
