"""
©AngelaMos | 2026
test_results.py

Tests that a scan reports what the network answers, and fails when it cannot

The router of the lab gives real answers, so its kernel decides what a closed or a
rejected port sends back. Results that cannot be written are an error, and an
answer that finds no room in the receive buffer has to be counted as dropped.

Tests:
  Classification - all scan types, UDP, connect(), ICMP errors, silence, evasion
  ConnectReach - no route, broadcast addresses, too few file descriptors
  Recording - a full disk, a reader that is gone, memory while results stream
  Reception - answers at a high rate, after a pause, beyond the receive buffer

Connects to:
  netlab.py - LabCase, Capture, and what the kernel says about its sockets
  classify.zig, rx.zig, connect.zig, output.zig - read answers, write results
"""

import os
import re
import resource
import signal
import socket
import time

import netlab
from netlab import HOST_IP, TARGET_IP, TARGET_IP6, Capture, LabCase, ip, sent

TARGET = f"--target {TARGET_IP}/32"
CLOSED = '"state":"closed"'
SCAN_TYPES = ("syn", "fin", "null", "xmas", "maimon", "ack", "window")
OPEN_PORTS_ANSWER = ("syn", "ack", "window")
IGNORE_EVERY_ARP_REQUEST = 8
DATAGRAM = 1400
MORE_THAN_THE_RECEIVE_BUFFER = 40 << 20
MOST_BYTES_PER_ANSWER = 16
MANY_PORTS = range(1000, 1200)
BUSY_SCAN = f"--target {netlab.LIVE_NET} --ports {','.join(map(str, MANY_PORTS))} --json"
EVERY_ANSWER = 256 * len(MANY_PORTS)
ENOUGH_ANSWERS = EVERY_ANSWER * 0.7
ATTEMPTS_ON_A_BUSY_MACHINE = 3


def scan_type(name):
    """
    The options that select a scan type
    """
    return f"--authorized-scan --scan-type {name}"


def descriptor_limit(soft, hard):
    """
    Set how many file descriptors a child process may hold
    """
    resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def file_size_limit(size):
    """
    Make every write beyond a file size fail in a child process
    """
    resource.setrlimit(resource.RLIMIT_FSIZE, (size, size))


def peak_memory(pid):
    """
    The most memory that a running process has held at once, in bytes
    """
    with open(f"/proc/{pid}/status", encoding = "ascii") as status:
        return int(re.search(r"VmHWM:\s+(\d+) kB", status.read()).group(1)) * 1024


class Classification(LabCase):
    """
    What the network answers is what the scan reports
    """
    def test_an_icmp_unreachable_error_means_filtered(self):
        self.lab.reject_by_code()
        for name in (*SCAN_TYPES, "udp"):
            options = "--udp" if name == "udp" else scan_type(name)
            ran = self.zingela(
                f"scan --target {netlab.REJECTING_NET} --ports 53 --wait 500 {options}"
            )
            for code in netlab.ICMP_UNREACHABLE:
                port_closed = name == "udp" and code == 3
                with self.subTest(name, code = code):
                    state = ran.state(53, f"11.1.2.{code}")
                    self.assertEqual(state, "CLOSED" if port_closed else "FILTERED")

    def test_ports_that_stay_silent_are_counted(self):
        silent = netlab.SILENT_NET.replace("/22", "/28")
        for name in SCAN_TYPES:
            meaning = "filtered" if name in OPEN_PORTS_ANSWER else "open|filtered"
            for decoys in ("", "--decoys 9.9.9.50,9.9.9.51"):
                with self.subTest(name, decoys = decoys):
                    options = f"{scan_type(name)} {decoys}"
                    ran = self.zingela(f"scan --target {silent} --wait 100 {options}")
                    self.assertIn(f" {meaning} (no response) 16\n", ran.err)
                    self.assertIn(f" {name.upper()} on veth0 ", ran.summary)
        ran = self.zingela(f"scan --target {silent} --wait 100 --udp --ports 53")
        self.assertIn(" open|filtered (no response) 16\n", ran.err)

    def test_a_udp_port_is_open_when_it_answers(self):
        self.lab.echo(53)
        ran = self.zingela(f"scan {TARGET} --udp --ports 53,123")
        self.assertEqual((ran.state(53), ran.state(123)), ("OPEN", "CLOSED"), ran.err)

    def test_a_connect_scan_needs_no_privileges(self):
        self.lab.add_ipv6()
        for host, bits, family in ((TARGET_IP, 32, socket.AF_INET),
                                   (TARGET_IP6, 128, socket.AF_INET6)):
            with self.subTest(host):
                self.lab.listen(80, family = family)
                command = f"scan --connect --target {host}/{bits} --ports 80,81"
                ran = self.zingela(command, prefix = netlab.NO_CAPS)
                states = (ran.state(80, host), ran.state(81, host))
                self.assertEqual(states, ("OPEN", "CLOSED"), ran.err)

    def test_evasion_options_do_not_change_the_results(self):
        self.lab.listen(80)
        for option in ("--os-template linux",
                       "--os-template windows",
                       "--os-template macos",
                       "--jitter poisson",
                       "--source-port-rotation",
                       "--decoys 9.9.9.50",
                       "--suppress-rst"):
            with self.subTest(option):
                options = f"--ports 80,81 --wait 500 --authorized-scan {option}"
                ran = self.zingela(f"scan {TARGET} {options}")
                states = (ran.state(80), ran.state(81))
                self.assertEqual(states, ("OPEN", "CLOSED"), ran.err)

    def test_every_scan_type_reads_the_answers_of_a_live_host(self):
        self.lab.listen(80)
        for name, when_open, when_closed in (("syn", "OPEN", "CLOSED"),
                                             ("fin", None, "CLOSED"),
                                             ("null", None, "CLOSED"),
                                             ("xmas", None, "CLOSED"),
                                             ("maimon", "CLOSED", "CLOSED"),
                                             ("ack", "UNFILTERED", "UNFILTERED"),
                                             ("window", "CLOSED", "CLOSED")):
            with self.subTest(name):
                options = f"--ports 80,81 --wait 500 {scan_type(name)}"
                ran = self.zingela(f"scan {TARGET} {options}")
                states = (ran.state(80), ran.state(81))
                self.assertEqual(states, (when_open, when_closed), ran.err)
                silent = " open|filtered (no response) 1\n" in ran.err
                self.assertEqual(silent, when_open is None, ran.err)

    def test_silent_ipv6_ports_are_counted(self):
        self.lab.add_ipv6()
        with self.lab.inside(self.lab.router):
            ip("-6 route add blackhole 2600:4::/64")
        ran = self.zingela("scan --target 2600:4::/126 --wait 100")
        self.assertIn(" filtered (no response) 4\n", ran.err)


class ConnectReach(LabCase):
    """
    A connect scan reports the targets it has probed and counts the others
    """
    def test_a_range_without_a_route_is_not_probed(self):
        ip("route add unreachable 13.0.0.0/30")
        for family, target in (("IPv4", "13.0.0.0/30"), ("IPv6", "2600:4::/126")):
            with self.subTest(family):
                ran = self.zingela(f"scan --connect --target {target}")
                self.assertEqual((ran.code, ran.out), (1, ""), ran.err)
                self.assertIn("4 of 4 targets were not probed", ran.err)
                self.assertIn("no route", ran.err)

    def test_the_reachable_part_of_a_range_is_reported(self):
        ip("route add prohibit 11.1.8.4/30")
        ran = self.zingela("scan --connect --target 11.1.8.0/29 --json")
        self.assertEqual(ran.out.count(CLOSED), 4, ran.err)
        self.assertEqual(len(ran.out.splitlines()), 4)
        self.assertIn("4 of 8 targets were not probed", ran.err)
        self.assertEqual(ran.code, 1)

    def test_a_broadcast_address_is_left_out(self):
        ran = self.zingela(f"scan --connect --target {netlab.ROUTER_IP}/31 --ports 81")
        self.assertEqual(ran.state(81, netlab.ROUTER_IP), "CLOSED", ran.err)
        self.assertIsNone(ran.state(81, "9.9.9.255"))
        self.assertIn("1 target(s) at a broadcast address", ran.err)
        self.assertEqual(ran.code, 0, ran.err)
        ran = self.zingela("scan --connect --target 9.9.9.255/32")
        self.assertEqual((ran.code, ran.out), (1, ""), ran.err)

    def test_a_low_descriptor_limit_does_not_change_the_results(self):
        with self.lab.inside(self.lab.router):
            ip("route add blackhole 11.1.9.0/24")
        options = "--concurrency 1024 --connect-timeout 300 --rate 100000 --json"
        ran = self.zingela(
            f"scan --connect --target 11.1.8.0/23 {options}",
            preexec_fn = lambda: descriptor_limit(64, 64)
        )
        live = [line for line in ran.out.splitlines() if '"11.1.8.' in line]
        self.assertEqual(len(live), 256, ran.err)
        self.assertEqual(sum(CLOSED in line for line in live), 256, ran.err)
        self.assertIn("ulimit -n", ran.err)
        self.assertEqual(ran.code, 0, ran.err)

    def test_a_soft_descriptor_limit_is_raised_as_far_as_allowed(self):
        ran = self.zingela(
            f"scan --connect {TARGET} --concurrency 1024",
            preexec_fn = lambda: descriptor_limit(64, 4096)
        )
        self.assertIn("concurrency 1024 ", ran.err)
        self.assertNotIn("ulimit -n", ran.err)


class Recording(LabCase):
    """
    A scan that cannot record its results fails, and memory does not hold them
    """
    def test_results_that_cannot_be_written_are_an_error(self):
        self.lab.listen(80)
        for command in ("scan", "scan --connect"):
            for options in ("--json", ""):
                with self.subTest(command, options = options):
                    with open("/dev/full", "wb") as full:
                        ran = self.zingela(
                            f"{command} {TARGET} --ports 80,81 {options}",
                            stdout = full
                        )
                    self.assertEqual(ran.code, 1, ran.err)
                    self.assertIn("NoSpaceLeft", ran.err)
                    self.assertIn("1 open  1 closed", ran.summary)

    def test_a_service_line_that_cannot_be_written_is_an_error(self):
        self.lab.listen(80, lambda conn: conn.sendall(b"HTTP/1.0 200 OK\r\n\r\n"))
        command = f"scan {TARGET} --banners --json"
        port_line = self.zingela(command).out.partition("\n")[0] + "\n"
        with open(os.path.join(self.scratch(), "results"), "wb") as results:
            ran = self.zingela(
                command,
                stdout = results,
                preexec_fn = lambda: file_size_limit(len(port_line)),
                restore_signals = False
            )
        self.assertEqual(ran.code, 1, ran.err)
        self.assertIn("FileTooBig", ran.err)

    def test_a_scan_ends_early_when_nobody_reads_its_results(self):
        for command in ("scan --wait 60000",
                        "scan --wait 60000 --banners",
                        "scan --connect"):
            with self.subTest(command):
                began = time.monotonic()
                scan = self.start(
                    f"{command} --target {netlab.LIVE_NET} --rate 50 --json"
                )
                scan.stdout.close()
                said = scan.stderr.read()
                self.assertLess(time.monotonic() - began, 40)
                ran = netlab.Result(scan.wait(), "", said)
                self.assertEqual(ran.code, 1, said)
                self.assertIn("BrokenPipe", said)
                self.assertLess(sent(ran.summary), 256)

    def test_streamed_answers_do_not_pile_up_in_memory(self):
        for command in ("scan --wait 5000", "scan --connect --concurrency 8"):
            with self.subTest(command):
                growth = self.memory_growth(f"{command} {BUSY_SCAN} --rate 20000")
                self.assertLess(growth, MOST_BYTES_PER_ANSWER)

    def memory_growth(self, command):
        """
        The bytes of memory that each answer costs between the first and the last tenth
        """
        scan = self.start(command)
        early, late = EVERY_ANSWER // 10, EVERY_ANSWER * 9 // 10
        for _ in range(early):
            scan.stdout.readline()
        before = peak_memory(scan.pid)
        for _ in range(late - early):
            scan.stdout.readline()
        return (peak_memory(scan.pid) - before) / (late - early)


class Reception(LabCase):
    """
    No answer is lost on the way to the results without being counted
    """
    def test_a_fast_scan_keeps_most_of_the_answers(self):
        for _ in range(ATTEMPTS_ON_A_BUSY_MACHINE):
            ran = self.zingela(f"scan {BUSY_SCAN} --rate 100000")
            kept = ran.out.count(CLOSED)
            if kept >= ENOUGH_ANSWERS:
                break
        self.assertGreaterEqual(kept, ENOUGH_ANSWERS, ran.err)

    def test_every_answer_is_reported_or_counted_as_dropped(self):
        before = netlab.counter("veth0", "rx_packets")
        ran = self.zingela(f"scan {BUSY_SCAN} --rate 200000")
        answers = netlab.counter("veth0", "rx_packets") - before
        dropped = re.search(r"the kernel dropped (\d+)", ran.err)
        accounted = ran.out.count(CLOSED) + int(dropped.group(1) if dropped else 0)
        self.assertGreater(accounted, answers * 0.999, ran.err)

    def test_answers_that_arrive_in_time_are_read_however_late_the_scanner_runs(self):
        mac = netlab.mac_of("veth0")
        pins = f"--iface veth0 --gw-mac {self.lab.gateway_mac}"
        netlab.sysctl("ipv4/conf/veth0/arp_ignore", IGNORE_EVERY_ARP_REQUEST)
        seen = Capture(self.lab)
        scan = self.start(
            f"scan {TARGET} --ports 81,82,83,84 --wait 2000 --json {pins}"
        )
        self.wait_until(lambda: len(seen.probes()) == 4)
        time.sleep(0.2)
        scan.send_signal(signal.SIGSTOP)
        with self.lab.inside(self.lab.router):
            ip(f"neigh replace {HOST_IP} lladdr {mac} dev veth1")
        time.sleep(2.2)
        scan.send_signal(signal.SIGCONT)
        self.assertEqual(scan.stdout.read().count(CLOSED), 4)

    def test_frames_beyond_a_large_receive_buffer_are_counted(self):
        with self.lab.inside(self.lab.router):
            flood = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(flood.close)
        plain = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        self.addCleanup(plain.close)
        plain.bind(("veth0", netlab.ETH_P_IP))
        scan = self.start(f"scan {TARGET} --wait 1000 --json")
        while "scan  target" not in scan.stderr.readline():
            pass
        scan.send_signal(signal.SIGSTOP)
        for _ in range(MORE_THAN_THE_RECEIVE_BUFFER // DATAGRAM):
            flood.sendto(bytes(DATAGRAM), (HOST_IP, 9))
        queued = netlab.queued_bytes("veth0")
        scan.send_signal(signal.SIGCONT)
        usual = queued.pop(os.fstat(plain.fileno()).st_ino)
        self.assertGreater(max(queued.values()), usual * 1.5)
        self.assertRegex(scan.stderr.read(), r"the kernel dropped \d+ received frames")
