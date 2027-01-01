"""
©AngelaMos | 2026
native_probes.py

Runs the C probes as ordinary functions in the test process

compile_probes() drops the kernel headers, puts kernel_stub.h in their place and
builds all tracers as one shared library. The ctypes classes have to match the
structs they stand for in kernel_stub.h, and Mount the one in common.c. The BPF
verifier plays no part here, so a kernel may still reject a probe that passes.

Key exports:
  NativeProbes - enter() fires one probe, directory() builds a path with mounts
  compile_probes() - Builds the library with the given C compiler

Connects to:
  kernel_stub.h - the fake kernel below the probes
  loader.py - build_program() and compiler_flags()
  processor.py - parse_raw_event() turns the records into events
"""
from __future__ import annotations

import ctypes
import re
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from src.config import TASK_COMM_LEN
from src.loader import build_program, compiler_flags
from src.processor import RawEvent, TracerEvent, parse_raw_event


STUB_DIR = Path(__file__).parent
STUB_OPEN_FD = 3
STUB_RECORD_BYTES = 4096
SYSCALL_ARGS = 6


class Dentry(ctypes.Structure):
    """
    One path component as the stub kernel stores it
    """
    _fields_ = [
        ("d_parent",
         ctypes.c_void_p),
        ("name",
         ctypes.c_char_p),
    ]


class Mount(ctypes.Structure):
    """
    One mounted filesystem, laid out like struct mount in common.c
    """
    _fields_ = [
        ("mnt_hash",
         ctypes.c_void_p * 2),
        ("mnt_parent",
         ctypes.c_void_p),
        ("mnt_mountpoint",
         ctypes.c_void_p),
        ("mnt_root",
         ctypes.c_void_p),
    ]


class KernelPath(ctypes.Structure):
    """
    A directory as struct path describes it
    """
    _fields_ = [
        ("mnt",
         ctypes.c_void_p),
        ("dentry",
         ctypes.c_void_p),
    ]


class Context(ctypes.Structure):
    """
    The process and clocks the stub kernel reports to a probe
    """
    _fields_ = [
        ("ktime_ns",
         ctypes.c_uint64),
        ("boot_ns",
         ctypes.c_uint64),
        ("pidns_dev",
         ctypes.c_uint64),
        ("pidns_ino",
         ctypes.c_uint64),
        ("tgid",
         ctypes.c_uint32),
        ("ppid",
         ctypes.c_uint32),
        ("uid",
         ctypes.c_uint32),
        ("gid",
         ctypes.c_uint32),
        ("comm",
         ctypes.c_char * TASK_COMM_LEN),
        ("cwd",
         KernelPath),
        ("open_fd",
         KernelPath),
        ("socket_type",
         ctypes.c_uint32),
    ]


def compile_probes(compiler: str, build_dir: Path) -> Path:
    """
    Build every probe as a host shared library on top of the stub kernel
    """
    program = re.sub(r"(?m)^#include .*$", "", build_program("all"))
    source = build_dir / "probes.c"
    source.write_text(f'#include "kernel_stub.h"\n{program}')
    library = build_dir / "probes.so"
    subprocess.run(
        [
            compiler,
            "-std=gnu11",
            "-shared",
            "-fPIC",
            "-w",
            f"-I{STUB_DIR}",
            *compiler_flags(),
            "-o",
            str(library),
            str(source),
        ],
        check = True,
    )
    return library


class NativeProbes:
    """
    Fires the eBPF probes as ordinary C functions
    """
    def __init__(self, library: Path) -> None:
        """
        Start from a clean process whose working directory is the root
        """
        self._library = ctypes.CDLL(str(library))
        self._submitted = ctypes.c_uint32.in_dll(self._library, "stub_submitted")
        self._records = ctypes.c_char.in_dll(self._library, "stub_records")
        self._alive: list[Any] = []
        self.context = Context.in_dll(self._library, "stub_context")
        ctypes.memset(ctypes.addressof(self.context), 0, ctypes.sizeof(Context))
        self.context.cwd = self.directory("/")
        self.context.open_fd = self.directory("/")

    @property
    def syscalls(self) -> list[str]:
        """
        Name every syscall the program hooks on this architecture
        """
        hooked = re.findall(
            r"TRACEPOINT_PROBE\(syscalls, sys_enter_(\w+)\)",
            build_program("all"),
        )
        return [name for name in hooked if hasattr(self._library, self._symbol(name))]

    @property
    def ring_pages(self) -> int:
        """
        Return the ring buffer size the program asks BCC for
        """
        return ctypes.c_uint64.in_dll(self._library, "stub_ring_pages").value

    @property
    def record_bytes(self) -> int:
        """
        Return the size of the record a probe reserved last
        """
        return ctypes.c_uint64.in_dll(self._library, "stub_record_bytes").value

    def enter(self, syscall: str, *args: int | bytes) -> list[TracerEvent]:
        """
        Fire one syscall's probe and parse whatever it submits
        """
        words = (ctypes.c_uint64 * SYSCALL_ARGS)()
        for index, arg in enumerate(args):
            if isinstance(arg, bytes):
                arg = ctypes.addressof(self._keep(ctypes.create_string_buffer(arg)))
            words[index] = arg
        self._submitted.value = 0
        getattr(self._library, self._symbol(syscall))(words)

        first = ctypes.addressof(self._records)
        return [
            parse_raw_event(
                None,
                first + index * STUB_RECORD_BYTES,
                ctypes.sizeof(RawEvent),
            ) for index in range(self._submitted.value)
        ]

    def directory(self, path: str, mounts: Sequence[str] = ()) -> KernelPath:
        """
        Build the dentry and mount chain the kernel keeps for a directory
        """
        boot_root = self._filesystem_root()
        boot_mount = self._keep(Mount(mnt_root = ctypes.addressof(boot_root)))
        boot_mount.mnt_parent = ctypes.addressof(boot_mount)
        mount, dentry = self._mount_on(boot_mount, boot_root)
        walked = ""
        for name in filter(None, path.split("/")):
            walked += f"/{name}"
            dentry = self._keep(
                Dentry(d_parent = ctypes.addressof(dentry),
                       name = name.encode())
            )
            for _ in range(list(mounts).count(walked)):
                mount, dentry = self._mount_on(mount, dentry)
        return KernelPath(
            mnt = ctypes.addressof(mount) + Mount.mnt_root.offset,
            dentry = ctypes.addressof(dentry),
        )

    def _mount_on(self, parent: Mount, mountpoint: Dentry) -> tuple[Mount, Dentry]:
        """
        Mount a new filesystem on a directory and return it with its root
        """
        root = self._filesystem_root()
        mount = self._keep(
            Mount(
                mnt_parent = ctypes.addressof(parent),
                mnt_mountpoint = ctypes.addressof(mountpoint),
                mnt_root = ctypes.addressof(root),
            )
        )
        return mount, root

    def _filesystem_root(self) -> Dentry:
        """
        Create a root dentry, which is its own parent
        """
        root = self._keep(Dentry(name = b"/"))
        root.d_parent = ctypes.addressof(root)
        return root

    def _keep(self, memory: Any) -> Any:
        """
        Hold a reference for as long as the kernel stub points to it
        """
        self._alive.append(memory)
        return memory

    @staticmethod
    def _symbol(syscall: str) -> str:
        """
        Return the function name TRACEPOINT_PROBE gives a syscall's probe
        """
        return f"tracepoint__syscalls__sys_enter_{syscall}"
