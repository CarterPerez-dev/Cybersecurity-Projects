"""
ⒸAngelaMos | 2026
capture_file.py

Finds out whether a capture file was read to its end

A pcap file does not say how many packets it holds, and Scapy stops without an
error when the file is cut off, when compressed data is damaged, or when a block
makes no sense. Half of the traffic then looks like all of it. CaptureFile sits
between Scapy and the file. Every record starts with its own length, so it can
follow from one record to the next and knows whether the last one is complete.

It looks at the bytes while they pass by and reads nothing a second time. That is
why it works for a pipe too, compressed or not.

Key exports:
  CaptureFile - Readable file for Scapy's PcapReader, with is_complete() for the time after
  READ_ERRORS - Everything that Scapy, gzip, and the disk raise for a file they cannot read

Connects to:
  constants.py - imports GZIP_MAGIC, PcapLayout, PcapngLayout
  analyzer.py - reads every capture file through CaptureFile
"""

import zlib
from collections.abc import Callable
from gzip import GzipFile
from io import BufferedReader

from scapy.error import Scapy_Exception

from netanal.constants import GZIP_MAGIC, PcapLayout, PcapngLayout


READ_ERRORS = (OSError, EOFError, zlib.error, Scapy_Exception)


class CaptureFile:
    """
    Capture file that follows the lengths stored in it while it is read
    """
    def __init__(self, file: BufferedReader) -> None:
        """
        Unpack the file if it is compressed, and expect its first header
        """
        is_compressed = file.peek(len(GZIP_MAGIC)).startswith(GZIP_MAGIC)
        self._file: BufferedReader | GzipFile = (
            GzipFile(fileobj = file) if is_compressed else file
        )
        self._little_endian = False
        self._header = b""
        self._header_size = PcapngLayout.BLOCK_HEADER_SIZE
        self._get_body_size: Callable[[bytes], int] = self._start_file
        self._body_left = 0

    def read(self, size: int) -> bytes:
        """
        Read up to size bytes, and find out where in a record they end
        """
        data = self._file.read(size)
        self._follow(data)
        return data

    def seek(self, _position: int) -> int:
        """
        Refuse to start again, which Scapy asks for if compressed data was packed twice
        """
        raise Scapy_Exception("Not a supported capture file")

    def is_complete(self) -> bool:
        """
        Check that nothing is left to read and that the last record has all its bytes
        """
        try:
            has_more = bool(self._file.read(1))
        except READ_ERRORS:
            return False
        return not (has_more or self._header or self._body_left)

    def _follow(self, data: bytes) -> None:
        """
        Move on by the bytes that were read, from one header to the next
        """
        while data:
            if self._body_left:
                step = min(self._body_left, len(data))
                self._body_left -= step
            else:
                step = self._header_size - len(self._header)
                self._header += data[: step]
                if len(self._header) == self._header_size:
                    self._body_left = self._get_body_size(self._header)
                    self._header = b""
            data = data[step :]

    def _start_file(self, header: bytes) -> int:
        """
        Recognize the format, and get the size of what follows the first header
        """
        if header.startswith(PcapngLayout.MAGIC):
            self._get_body_size = self._start_block
            return self._start_block(header)

        self._little_endian = header.startswith(PcapLayout.LITTLE_ENDIAN_MAGICS)
        self._header_size = PcapLayout.RECORD_HEADER_SIZE
        self._get_body_size = self._start_packet
        return PcapLayout.FILE_HEADER_SIZE - len(header)

    def _start_packet(self, header: bytes) -> int:
        """
        Get the size of the packet behind a record header of a pcap file
        """
        return self._decode(header[PcapLayout.PACKET_LENGTH])

    def _start_block(self, header: bytes) -> int:
        """
        Get the size of the rest of a pcapng block, whose length counts its header
        """
        if header.startswith(PcapngLayout.MAGIC):
            self._little_endian = header.endswith(PcapngLayout.LITTLE_ENDIAN_MAGIC)
        return self._decode(header[PcapngLayout.BLOCK_LENGTH]) - len(header)

    def _decode(self, field: bytes) -> int:
        """
        Decode a length in the byte order of the file
        """
        return int.from_bytes(field, "little" if self._little_endian else "big")


__all__ = [
    "READ_ERRORS",
    "CaptureFile",
]
