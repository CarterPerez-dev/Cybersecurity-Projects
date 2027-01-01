"""
ⒸAngelaMos | 2026
replay.py

Prepared frames in place of live traffic, so capture tests need no privileges

Scapy reads an interface through the socket classes in conf.L2listen and
conf.L2socket, which open a raw socket and need root or CAP_NET_RAW. FrameSocket
takes their place and delivers prepared frames over a socket pair. The capture
engine and Scapy's own sniffing loop run unchanged on top of it, and so does the
CLI except for its permission check, which install() replaces.

Run as a module, it starts the netanal CLI on an endless stream of frames for
the tests that need a capture in a process of its own.

Key exports:
  FrameSocket - Capture socket that delivers prepared frames
  InterfaceIsDown - Capture socket that cannot be opened
  install() - Makes Scapy open a FrameSocket for every interface
  LINK - Ethernet header between two local hosts
  HTTPS_FRAME - One TCP segment to port 443 between two IPv4 hosts
  ARP_WITHOUT_ADDRESSES - ARP frame that declares addresses of length zero

Connects to:
  conftest.py - installs FrameSocket for tests that capture in the test process
  test_analyzer.py, test_capture.py, test_cli.py - build their frames on LINK
  test_cli.py - runs this module in a subprocess
"""

import contextlib
import errno
import itertools
import os
import socket
import threading
import time

from scapy.config import conf
from scapy.data import MTU
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import ARP, Ether
from scapy.supersocket import SuperSocket

from netanal import main as cli


LINK = Ether(src = "02:00:00:00:00:01", dst = "02:00:00:00:00:02")
CLIENT_TO_SERVER = IP(src = "10.0.0.1", dst = "10.0.0.2")
HTTPS_FRAME = bytes(LINK / CLIENT_TO_SERVER / TCP(sport = 50000, dport = 443))
ARP_WITHOUT_ADDRESSES = bytes(LINK / ARP(plen = 0, psrc = b"", pdst = b""))


class FrameSocket(SuperSocket):
    """
    Capture socket that delivers prepared frames instead of network traffic
    """
    frames = ()
    interval = 0.0
    opened_with = None

    def __init__(self, **options):
        """
        Open the socket pair and start sending the frames
        """
        FrameSocket.opened_with = options
        self.ins, self._sender = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.outs = None
        threading.Thread(target = self._send_frames, daemon = True).start()

    def _send_frames(self):
        """
        Send every frame, or stop early once the capture closes its end
        """
        with contextlib.suppress(OSError):
            for frame in self.frames:
                self._sender.send(frame)
                time.sleep(self.interval)

    def recv_raw(self, x = MTU):
        """
        Hand Scapy one frame with its link type and arrival time
        """
        return Ether, self.ins.recv(x), time.time()


class InterfaceIsDown(FrameSocket):
    """
    Capture socket on an interface that is switched off
    """
    def __init__(self, **_options):
        """
        Fail the way the kernel does when the interface is down
        """
        raise OSError(errno.ENETDOWN, os.strerror(errno.ENETDOWN))


def install(source = FrameSocket, patch = setattr):
    """
    Make Scapy open the given socket class for every interface
    """
    patch(conf, "L2listen", source)
    patch(conf, "L2socket", source)
    patch(cli, "check_capture_permissions", lambda: (True, "Frames come from a test"))


def main():
    """
    Run the netanal CLI on an endless stream of frames
    """
    FrameSocket.frames = itertools.repeat(HTTPS_FRAME)
    FrameSocket.interval = 0.001
    install()
    cli.app()


if __name__ == "__main__":
    main()
