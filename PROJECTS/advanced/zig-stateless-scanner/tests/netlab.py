"""
©AngelaMos | 2026
netlab.py

A small network inside this machine that the end-to-end tests scan

Every test gets a Lab: the scanner sits in a network namespace of its own, and
behind a veth pair a router owns the targets. Making one takes the rights of root,
which zig build e2e gets from a user namespace.

Key exports:
  Lab, LabCase - the network, and a test case that runs the scanner in it
  Capture, Probe - what has arrived at the other end, and the fields of a probe
  Tun - a TUN or TAP device that can be slower than the scanner

Connects to:
  run.py - fills SCANNER with the paths of the two scanners
  test_routing.py, test_results.py, test_transmit.py - each test is a LabCase
  test_banners.py, test_cli.py, test_xdp.py - and so is each test in these
"""

import contextlib
import dataclasses
import fcntl
import functools
import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest

SBIN = "/usr/sbin:/sbin:/usr/bin:/bin"
PROGRAMS = ("ip", "nft", "openssl", "setpriv")

HOST_IP = "9.9.9.1"
ROUTER_IP = "9.9.9.254"
SILENT_GATEWAY = "9.9.8.254"
UNOWNED_IP = "9.9.9.77"
TARGET_IP = "11.1.1.8"
LIVE_NET = "11.1.8.0/24"
SILENT_NET = "11.1.4.0/22"
REJECTING_NET = "11.1.2.0/28"

ICMP_UNREACHABLE = {
    0: "net-unreachable",
    1: "host-unreachable",
    2: "prot-unreachable",
    3: "port-unreachable",
    9: "net-prohibited",
    10: "host-prohibited",
    13: "admin-prohibited",
}

HOST_IP6 = "2600:1::1"
UNOWNED_IP6 = "2600:1::77"
ROUTER_IP6 = "2600:1::fe"
TARGET_IP6 = "2600:2::8"

ETH_P_IP = 0x0800
TCP_END_OF_OPTIONS = 0
TCP_NO_OPERATION = 1
TCP_TIMESTAMPS = 8
IFF_TUN = 0x0001
IFF_TAP = 0x0002
IFF_NO_PI = 0x1000
TUNSETIFF = 0x400454CA

VFS_CAP_REVISION_2_EFFECTIVE = 0x02000001
CAP_NET_ADMIN = 12
CAP_NET_RAW = 13

NO_CAPS = ("setpriv", "--bounding-set=-all", "--inh-caps=-all")
FILE_CAPS_ONLY = ("setpriv", "--securebits=+noroot,+noroot_locked", "--inh-caps=-all")

SCANNER = {"default": "", "xdp": ""}


@dataclasses.dataclass
class Result:
    """
    What one run of the scanner printed and returned
    """
    code: int
    out: str
    err: str

    def state(self, port, host = TARGET_IP):
        """
        The state printed for a host and port in the results table
        """
        cells = rf"{re.escape(host)}\s*\u2502\s*{port}\s*\u2502\s*(\w+)"
        row = re.search(cells, self.out)
        return row.group(1) if row else None

    @property
    def summary(self):
        """
        The line that counts what was sent and what came back
        """
        lines = [line for line in self.err.splitlines() if "\u2192" in line]
        return lines[-1] if lines else ""


@dataclasses.dataclass
class Probe:
    """
    The fields of a captured TCP or UDP probe that the tests look at
    """
    dst_mac: str
    src: str
    dst: str
    dport: int
    ttl: int
    ip_id: int
    options: dict

    @classmethod
    def decode(cls, raw):
        """
        Decode an Ethernet frame that carries TCP or UDP over IPv4
        """
        l4 = 14 + (raw[14] & 15) * 4
        is_tcp = raw[23] == socket.IPPROTO_TCP
        return cls(
            dst_mac = raw[0 : 6].hex(":"),
            src = socket.inet_ntoa(raw[26 : 30]),
            dst = socket.inet_ntoa(raw[30 : 34]),
            dport = int.from_bytes(raw[l4 + 2 : l4 + 4]),
            ttl = raw[22],
            ip_id = int.from_bytes(raw[18 : 20]),
            options = tcp_options(raw[l4 :]) if is_tcp else {}
        )

    @property
    def ts_val(self):
        """
        The sender's TCP timestamp, None when the probe carries none
        """
        stamps = self.options.get(TCP_TIMESTAMPS)
        return int.from_bytes(stamps[: 4]) if stamps else None


class Capture:
    """
    Every IPv4 probe that arrives at the far ends of the lab's links

    The scanner sends past the packet taps of its own interfaces, so only the
    receiving side can tell whether a frame has left
    """
    def __init__(self, lab):
        self.seen = []
        self.taps = []
        for ifname, namespace in lab.far_ends:
            with lab.inside(namespace):
                tap = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
            lab.cleanups.append(tap.close)
            tap.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            tap.bind((ifname, ETH_P_IP))
            tap.setblocking(False)
            self.taps.append(tap)

    def probes(self):
        """
        What has arrived so far
        """
        for tap in self.taps:
            with contextlib.suppress(BlockingIOError):
                while True:
                    raw = tap.recv(2048)
                    if raw[23] in (socket.IPPROTO_TCP, socket.IPPROTO_UDP):
                        self.seen.append(Probe.decode(raw))
        return self.seen


class Tun:
    """
    A TUN or TAP device, read at a fixed rate so it can stand in for a slow card
    """
    def __init__(self, name, mode, address, frames_per_ms = 100):
        self.fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
        request = struct.pack("16sH22x", name.encode(), mode | IFF_NO_PI)
        fcntl.ioctl(self.fd, TUNSETIFF, request)
        ip(f"addr add {address} dev {name}")
        ip(f"link set {name} up")
        self.tcp_frames = 0
        self.frames_per_ms = frames_per_ms
        self.stopping = threading.Event()
        self.reader = threading.Thread(target = self.drain, daemon = True)
        self.reader.start()

    def drain(self):
        """
        Take a bounded number of frames each millisecond
        """
        while not self.stopping.wait(0.001):
            with contextlib.suppress(BlockingIOError):
                for _ in range(self.frames_per_ms):
                    raw = os.read(self.fd, 2048)
                    self.tcp_frames += raw[12 : 14] == b"\x08\x00" and raw[23] == 6

    def close(self):
        """
        Stop reading and remove the device
        """
        self.stopping.set()
        self.reader.join()
        os.close(self.fd)


class Lab:
    """
    A scanner namespace joined by a veth pair to a router that owns the targets

    Every address is public because the scanner never probes reserved ranges.
    Nothing can leave: each lab starts in a new network namespace with no
    link to the machine it runs on
    """
    def __init__(self):
        os.unshare(os.CLONE_NEWNET)
        self.cleanups = []
        self.far_ends = []
        self.home = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
        self.cleanups.append(lambda: os.close(self.home))
        ip("link set lo up")
        self.router = self.namespace()
        self.pair("veth0", "veth1", self.router)
        ip(f"addr add {HOST_IP}/24 dev veth0")
        ip(f"route add default via {ROUTER_IP} dev veth0")
        with self.inside(self.router):
            ip(f"addr add {ROUTER_IP}/24 dev veth1")
            ip(f"addr add {TARGET_IP}/32 dev lo")
            ip(f"route add local {LIVE_NET} dev lo")
            ip(f"route add blackhole {SILENT_NET}")
            sysctl("ipv4/ip_forward", 1)
            sysctl("ipv4/icmp_ratelimit", 0)
            self.gateway_mac = mac_of("veth1")

    def namespace(self):
        """
        Create an empty network namespace and return a descriptor for it
        """
        os.unshare(os.CLONE_NEWNET)
        fd = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
        self.cleanups.append(lambda: os.close(fd))
        ip("link set lo up")
        os.setns(self.home, os.CLONE_NEWNET)
        return fd

    @contextlib.contextmanager
    def inside(self, namespace):
        """
        Run a block of code in another namespace
        """
        os.setns(namespace, os.CLONE_NEWNET)
        try:
            yield
        finally:
            os.setns(self.home, os.CLONE_NEWNET)

    def pair(self, near, far, namespace):
        """
        Join this namespace to another one with a veth pair that is up
        """
        ip(f"link add {near} type veth peer name {far}")
        ip(f"link set {far} netns /proc/{os.getpid()}/fd/{namespace}")
        with self.inside(namespace):
            ip(f"link set {far} up")
        bring_up(near)
        self.far_ends.append((far, namespace))

    def add_ipv6(self):
        """
        Give the scanner, the router and the target IPv6 addresses
        """
        ip(f"addr add {HOST_IP6}/64 dev veth0 nodad")
        with self.inside(self.router):
            ip(f"addr add {ROUTER_IP6}/64 dev veth1 nodad")
            ip(f"addr add {TARGET_IP6}/128 dev lo nodad")
            sysctl("ipv6/conf/all/forwarding", 1)
        ip(f"-6 route add default via {ROUTER_IP6} dev veth0")

    def reject_by_code(self):
        """
        Make the router answer probes to 11.1.2.x with ICMP unreachable code x
        """
        with self.inside(self.router):
            ip(f"route add {REJECTING_NET} via {HOST_IP}")
            nft("add table ip lab")
            nft("add chain ip lab routed { type filter hook forward priority 0 ; }")
            for code, name in ICMP_UNREACHABLE.items():
                rule = f"ip daddr 11.1.2.{code} reject with icmp {name}"
                nft(f"add rule ip lab routed {rule}")
            nft("add rule ip lab routed drop")

    def silence_gateway(self):
        """
        Move the default route to a gateway that discards every frame
        """
        self.pair("veth2", "veth3", self.namespace())
        ip("addr add 9.9.8.1/24 dev veth2")
        ip(f"route replace default via {SILENT_GATEWAY} dev veth2")

    def make_noise(self):
        """
        Send the scanner 25,000 large datagrams a second until the lab closes
        """
        stop = threading.Event()
        with self.inside(self.router):
            noise = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

        def talk():
            """
            Send 50 datagrams every two milliseconds until the lab closes
            """
            with noise, contextlib.suppress(OSError):
                while not stop.wait(0.002):
                    for _ in range(50):
                        noise.sendto(bytes(1400), (HOST_IP, 9))

        talker = threading.Thread(target = talk, daemon = True)
        talker.start()
        self.cleanups.append(talker.join)
        self.cleanups.append(stop.set)

    def listen(self, port, answer = None, family = socket.AF_INET):
        """
        Open a TCP port on the router, answer(conn) serves each connection
        """
        with self.inside(self.router):
            server = socket.create_server(("", port), family = family, backlog = 1024)
        self.cleanups.append(server.close)
        if answer is None:
            return

        def attend(conn):
            """
            Answer one connection and close it, even if it breaks off in between
            """
            with conn, contextlib.suppress(OSError):
                conn.settimeout(8)
                answer(conn)

        def serve():
            """
            Give every connection a thread of its own
            """
            with contextlib.suppress(OSError):
                while True:
                    conn, _ = server.accept()
                    visit = functools.partial(attend, conn)
                    threading.Thread(target = visit, daemon = True).start()

        threading.Thread(target = serve, daemon = True).start()

    def echo(self, port):
        """
        Send every UDP datagram that reaches a port of the target back
        """
        with self.inside(self.router):
            server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            server.bind((TARGET_IP, port))
        self.cleanups.append(server.close)

        def serve():
            """
            Send every datagram back to where it came from
            """
            with contextlib.suppress(OSError):
                while True:
                    server.sendto(*server.recvfrom(2048))

        threading.Thread(target = serve, daemon = True).start()

    def tun(self, *args):
        """
        Add a TUN or TAP device that goes away with the lab
        """
        device = Tun(*args)
        self.cleanups.append(device.close)
        return device

    def close(self):
        """
        Release everything this lab opened, newest first
        """
        for cleanup in reversed(self.cleanups):
            cleanup()


class LabCase(unittest.TestCase):
    """
    A test that gets its own lab
    """
    build = "default"

    def setUp(self):
        """
        Build a lab that is closed again after the test
        """
        self.lab = Lab()
        self.addCleanup(self.lab.close)

    def scratch(self, parent = None):
        """
        A directory that is removed after the test
        """
        folder = tempfile.TemporaryDirectory(dir = parent)
        self.addCleanup(folder.cleanup)
        return folder.name

    def zingela(self, command, prefix = (), stdout = subprocess.PIPE, **kwargs):
        """
        Run the scanner to the end and collect its output
        """
        argv = [*prefix, SCANNER[self.build], *command.split()]
        done = subprocess.run(
            argv,
            stdin = subprocess.DEVNULL,
            stdout = stdout,
            stderr = subprocess.PIPE,
            text = True,
            timeout = 60,
            check = False,
            **kwargs
        )
        return Result(done.returncode, done.stdout, done.stderr)

    def start(self, command, **kwargs):
        """
        Start the scanner and leave it running
        """
        argv = [SCANNER[self.build], *command.split()]
        process = subprocess.Popen(
            argv,
            stdin = subprocess.DEVNULL,
            stdout = subprocess.PIPE,
            stderr = subprocess.PIPE,
            text = True,
            **kwargs
        )
        self.addCleanup(process.wait)
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.stderr.close)
        self.addCleanup(process.kill)
        return process

    def with_file_caps(self):
        """
        Copy the scanner and grant it what the installer grants

        The copy stays beside the original. /tmp is often mounted with
        nosuid, and there the kernel ignores capabilities on files
        """
        scanner = os.path.abspath(SCANNER[self.build])
        copy = os.path.join(self.scratch(os.path.dirname(scanner)), "zingela")
        shutil.copy(scanner, copy)
        os.chmod(copy, 0o755)
        bits = 1 << CAP_NET_ADMIN | 1 << CAP_NET_RAW
        caps = struct.pack("<5I", VFS_CAP_REVISION_2_EFFECTIVE, bits, bits, 0, 0)
        os.setxattr(copy, "security.capability", caps)
        return copy

    def wait_until(self, ready, seconds = 10):
        """
        Poll until a condition holds, fail when it never does
        """
        deadline = time.monotonic() + seconds
        while not ready():
            self.assertLess(time.monotonic(), deadline, "timed out")
            time.sleep(0.01)


def tool(name, command):
    """
    Run a network tool in the current namespace and return what it printed
    """
    argv = [shutil.which(name, path = SBIN), *command.split()]
    done = subprocess.run(argv, capture_output = True, text = True, check = False)
    if done.returncode != 0:
        raise RuntimeError(f"{name} {command}: {done.stderr.strip()}")
    return done.stdout


ip = functools.partial(tool, "ip")
nft = functools.partial(tool, "nft")


def tcp_options(segment):
    """
    The options of a TCP segment by kind, in the order they were sent
    """
    found = {}
    header_len = (segment[12] >> 4) * 4
    rest = segment[20 : header_len]
    while rest and rest[0] != TCP_END_OF_OPTIONS:
        length = 1 if rest[0] == TCP_NO_OPERATION else rest[1]
        found[rest[0]] = rest[2 : length]
        rest = rest[length :]
    return found


def bring_up(ifname):
    """
    Set an interface up and wait until the kernel says it can carry traffic
    """
    ip(f"link set {ifname} up")
    while "state DOWN" in ip(f"link show {ifname}"):
        time.sleep(0.005)


def sysctl(name, value):
    """
    Set a network sysctl of the current namespace
    """
    with open(f"/proc/sys/net/{name}", "w", encoding = "ascii") as knob:
        knob.write(str(value))


def mac_of(ifname):
    """
    The hardware address of an interface
    """
    return re.search(r"link/ether (\S+)", ip(f"link show {ifname}")).group(1)


def sent(summary):
    """
    The number of frames a run says it sent
    """
    return int(re.search(r"sent ([\d,]+) ", summary).group(1).replace(",", ""))


def counter(ifname, name):
    """
    One statistics counter of an interface in the current namespace
    """
    fields = {"rx_packets": 1, "tx_packets": 9}
    with open("/proc/thread-self/net/dev", encoding = "ascii") as table:
        for line in table:
            device, _, numbers = line.partition(":")
            if device.strip() == ifname:
                return int(numbers.split()[fields[name]])
    raise LookupError(ifname)


def packet_sockets(ifname):
    """
    The rows of the kernel's packet socket table that belong to an interface
    """
    index = str(socket.if_nametoindex(ifname))
    with open("/proc/thread-self/net/packet", encoding = "ascii") as table:
        rows = [line.split() for line in table.readlines()[1 :]]
    return [row for row in rows if row[4] == index]


def packet_protocols(ifname):
    """
    The protocols that packet sockets on an interface receive, 0 is none
    """
    return {int(row[3], 16) for row in packet_sockets(ifname)}


def queued_bytes(ifname):
    """
    The memory that unread frames take in every packet socket of an interface, by inode
    """
    return {int(row[8]): int(row[6]) for row in packet_sockets(ifname)}
