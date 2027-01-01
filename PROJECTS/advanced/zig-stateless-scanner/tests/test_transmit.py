"""
©AngelaMos | 2026
test_transmit.py

Tests for the frames that a scan sends: how many, what they look like, how fast

The number of frames that the scanner reports is compared with a counter of the
kernel or with what has arrived at the other end of the link. The Linux template is
compared with a SYN of the running kernel, so a new kernel can make that test fail.

Tests:
  Counting - a device slower than the rate, and a link that goes down
  Fingerprint - TTL, IP ID, timestamp and options of the OS templates
  Pacing - the average rate with and without jitter, and --count with decoys

Connects to:
  netlab.py - LabCase, Capture, counter(), and a TAP device as the slow one
  tx.zig, ratelimit.zig - send and pace
  template.zig, afpacket.zig - build the frame and hand it to the kernel
"""

import re
import socket

import netlab
from netlab import SILENT_NET, TARGET_IP, Capture, LabCase, ip, sent

TARGET = f"--target {TARGET_IP}/32"


class Counting(LabCase):
    """
    A frame counts as sent when it has left the interface
    """
    def test_a_device_slower_than_the_rate_still_gets_every_frame(self):
        tap = self.lab.tun("tap0", netlab.IFF_TAP, "9.9.7.1/24")
        pins = f"--iface tap0 --gw-mac {self.lab.gateway_mac}"
        ran = self.zingela(
            f"tx --target 13.0.0.0/16 --rate 5000000 --count 20000 {pins}"
        )
        self.assertEqual(sent(ran.out), 20000)
        self.assertEqual(ran.code, 0)
        self.wait_until(lambda: tap.tcp_frames >= 20000)

    def test_a_link_that_goes_down_leaves_the_scan_incomplete(self):
        for command in ("scan", "tx"):
            with self.subTest(command):
                netlab.bring_up("veth0")
                ip(f"route replace default via {netlab.ROUTER_IP}")
                before = netlab.counter("veth0", "tx_packets")
                running = self.start(f"{command} --target {SILENT_NET} --rate 100")
                self.wait_for_frames(before + 20)
                ip("link set veth0 down")
                left = netlab.counter("veth0", "tx_packets") - before
                said = running.stdout.read() + running.stderr.read()
                self.assertEqual(running.wait(), 1, said)
                self.assertRegex(said, r"incomplete: \d+ of 1024 .* went down")
                summary = [
                    line for line in said.splitlines() if " on veth0 in " in line
                ]
                self.assertLessEqual(sent(summary[-1]), left)

    def test_the_sending_socket_receives_nothing(self):
        self.start(f"tx --target {SILENT_NET} --rate 100")
        self.wait_for_frames(netlab.counter("veth0", "tx_packets") + 5)
        self.assertEqual(netlab.packet_protocols("veth0"), {0})

    def wait_for_frames(self, count):
        """
        Wait until the interface has sent a number of frames
        """
        self.wait_until(lambda: netlab.counter("veth0", "tx_packets") >= count)


class Fingerprint(LabCase):
    """
    A probe with an OS template looks like a connection attempt of that system
    """
    def probe_with(self, command):
        """
        Run a command and return the frames it put on the wire
        """
        seen = Capture(self.lab)
        ran = self.zingela(f"{command} --authorized-scan")
        self.assertEqual(ran.code, 0, ran.err)
        self.wait_until(lambda: len(seen.probes()) >= 2)
        return seen.probes()

    def test_the_ttl_the_ip_id_and_the_timestamp_are_filled_in(self):
        for name, ttl in (("linux", 64), ("windows", 128), ("macos", 64)):
            with self.subTest(name):
                command = f"tx {TARGET} --ports 81,82 --os-template {name}"
                probes = self.probe_with(command)
                self.assertEqual({probe.ttl for probe in probes}, {ttl})
                self.assertNotIn(0, [probe.ip_id for probe in probes])
                stamps = {probe.ts_val for probe in probes}
                self.assertEqual(len(stamps), 1)
                self.assertEqual(stamps == {None}, name == "windows")
                self.assertNotIn(0, stamps)

    def test_the_linux_template_matches_what_this_kernel_sends(self):
        self.lab.listen(80)
        probes = self.probe_with(f"tx {TARGET} --ports 81,82 --os-template linux")
        seen = Capture(self.lab)
        socket.create_connection((TARGET_IP, 80), 5).close()
        self.wait_until(seen.probes)
        genuine = seen.probes()[0]
        for probe in probes:
            self.assertEqual(probe.ttl, genuine.ttl)
            self.assertEqual(list(probe.options), list(genuine.options))

    def test_a_banner_grab_keeps_the_ttl_of_its_template(self):
        self.lab.listen(80, lambda conn: conn.sendall(b"HTTP/1.0 200 OK\r\n\r\n"))
        probes = self.probe_with(f"scan {TARGET} --banners --os-template windows")
        self.assertGreaterEqual(len(probes), 3)
        self.assertEqual({probe.ttl for probe in probes}, {128})


class Pacing(LabCase):
    """
    The requested rate is the rate on the wire
    """
    def test_the_average_rate_is_kept_with_and_without_jitter(self):
        for jitter in ("", "--authorized-scan --jitter poisson"):
            for rate in (1000, 10000):
                with self.subTest(jitter, rate = rate):
                    options = f"--iface lo --rate {rate} --count {rate * 2} {jitter}"
                    ran = self.zingela(f"tx --target 13.0.0.0/16 {options}")
                    pps = int(re.search(r"\((\d+) pps\)", ran.out).group(1))
                    self.assertGreater(pps, rate * 0.8)
                    self.assertLess(pps, rate * 1.2)

    def test_count_is_a_number_of_targets_not_of_frames(self):
        seen = Capture(self.lab)
        decoys = "--authorized-scan --decoys 9.9.9.50,9.9.9.51"
        ran = self.zingela(f"tx --target {SILENT_NET} --count 3 {decoys}")
        self.assertEqual(sent(ran.out), 9)
        self.assertEqual(ran.code, 0)
        self.wait_until(lambda: len(seen.probes()) >= 9)
        self.assertEqual(len(seen.probes()), 9)
        self.assertEqual(len({probe.dst for probe in seen.probes()}), 3)
