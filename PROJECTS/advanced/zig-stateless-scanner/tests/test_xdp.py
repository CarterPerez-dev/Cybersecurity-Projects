"""
©AngelaMos | 2026
test_xdp.py

Tests for the AF_XDP backend in copy mode

They run the scanner that was built with -Dxdp. Its frames lie in locked memory,
which the kernel limits for each user. Three of the tests set that limit, with room
for two scans, for one and for none. Zero-copy mode takes a network card whose
driver can do it, and no interface of a lab has one, so nothing here tests it.

Tests:
  CopyMode - answers arrive, a scan waits for the memory of one that is ending, a
    limit without room is named, and only frames that have left are counted

Connects to:
  netlab.py - LabCase, and a TAP device that takes no frames at first
  afxdp.zig - Backend, the code under test
  packet_io.zig - goes back to AF_PACKET when there is no room
"""

import resource
import threading
import time

import netlab
from netlab import TARGET_IP, LabCase, sent

TARGET = f"--target {TARGET_IP}/32"
BLAST = "tx --backend xdp --target 13.0.0.0/16 --count 20000"
DEFAULT_MEMLOCK = 8 << 20
ROOM_FOR_ONE_SCAN = 6 << 20
TOO_LITTLE_MEMLOCK = 1 << 20


def lock_at_most(limit):
    """
    Build a hook that sets the locked memory limit of a child process
    """
    return lambda: resource.setrlimit(resource.RLIMIT_MEMLOCK, (limit, limit))


class CopyMode(LabCase):
    """
    The AF_XDP backend in the mode that works on every driver
    """
    build = "xdp"

    def test_a_scan_through_af_xdp_gets_its_answers(self):
        self.lab.listen(80)
        usual = lock_at_most(DEFAULT_MEMLOCK)
        for backend in ("auto", "xdp"):
            for attempt in range(3):
                with self.subTest(backend, attempt = attempt):
                    ran = self.zingela(
                        f"scan {TARGET} --ports 80,81 --backend {backend}",
                        preexec_fn = usual
                    )
                    self.assertIn("using AF_XDP (copy", ran.err)
                    self.assertEqual(ran.state(80), "OPEN", ran.err)
                    self.assertEqual(ran.state(81), "CLOSED", ran.err)

    def test_a_scan_waits_for_the_memory_of_one_that_is_ending(self):
        self.lab.listen(80)
        limit = lock_at_most(ROOM_FOR_ONE_SCAN)
        ending = self.start(
            f"scan {TARGET} --backend xdp --wait 60000",
            preexec_fn = limit
        )
        self.assertTrue(any("using AF_XDP" in line for line in ending.stderr))
        threading.Timer(0.2, ending.kill).start()
        ran = self.zingela(f"scan {TARGET} --backend xdp", preexec_fn = limit)
        self.assertEqual(ran.code, 0, ran.err)
        self.assertEqual(ran.state(80), "OPEN", ran.err)

    def test_a_memory_limit_that_leaves_no_room_is_named(self):
        tight = lock_at_most(TOO_LITTLE_MEMLOCK)
        for command in ("scan", "tx"):
            with self.subTest(command):
                ran = self.zingela(
                    f"{command} {TARGET} --backend xdp",
                    preexec_fn = tight
                )
                self.assertEqual(ran.code, 1, ran.out + ran.err)
                self.assertIn("ulimit -l", ran.err)
        ran = self.zingela(f"scan {TARGET}", preexec_fn = tight)
        self.assertIn("ulimit -l", ran.err)
        self.assertIn("using AF_PACKET", ran.err)
        self.assertEqual(ran.code, 0)

    def test_every_frame_reported_as_sent_has_left(self):
        before = netlab.counter("lo", "tx_packets")
        ran = self.zingela(f"{BLAST} --iface lo --rate 10000")
        self.assertEqual(sent(ran.out), 20000, ran.err)
        self.assertEqual(netlab.counter("lo", "tx_packets") - before, 20000)

    def test_frames_a_full_device_throws_away_are_not_counted_as_sent(self):
        tap = self.lab.tun("tap0", netlab.IFF_TAP, "9.9.7.1/24", 0)
        pins = f"--iface tap0 --gw-mac {self.lab.gateway_mac}"
        ran = self.zingela(f"{BLAST} --rate 1000000 {pins}")
        tap.frames_per_ms = 100
        self.wait_until(lambda: tap.tcp_frames >= sent(ran.out))
        time.sleep(0.2)
        self.assertEqual(tap.tcp_frames, sent(ran.out))
        self.assertEqual(ran.code, 1, ran.err)
        self.assertIn("lower --rate", ran.err)
