"""
©AngelaMos | 2026
test_cli.py

Tests for the command line: what is refused, what is printed, and the exit status

A command with a mistake may not send a single probe, which the tests check at the
other end of the link. The exit status is 2 for such a mistake and 1 for a scan
that could not run.

Tests:
  Options - both spellings, mistakes, options a mode cannot honor, and --help
  Safeguards - the warning about a high rate, and forged source addresses
  ExitStatus - reserved ranges, a missing capability, a backend not compiled in
  Redirection, Dashboard - a file loses no line, and a terminal gets a live view

Connects to:
  netlab.py - LabCase, Capture, and NO_CAPS to take every capability away
  options.zig, stealth.zig, output.zig - check the options and print the results
"""

import contextlib
import os
import pty
import re
import shlex
import shutil
import subprocess

import netlab
from netlab import SILENT_NET, TARGET_IP, Capture, LabCase, ip

TARGET = f"--target {TARGET_IP}/32"
TARGET6 = f"--target {netlab.TARGET_IP6}/128"
USAGE = 2
FAILED = 1
EARLIER_LINE = "printed by an earlier command\n"
TIMING = re.compile(r" in [\d.]+s( \(\d+ pps\))?")


def lines_of(text):
    """
    The lines of an output, sorted and without what differs between two runs
    """
    lines = TIMING.sub("", text).splitlines()
    return sorted(line for line in lines if not line.startswith("[up "))


class Options(LabCase):
    """
    An option is either understood or refused, never skipped
    """
    def test_an_equals_sign_works_like_a_space(self):
        seen = Capture(self.lab)
        ran = self.zingela(f"tx --target={SILENT_NET} --ports=22 --rate=100 --count=1")
        self.assertEqual(ran.code, 0, ran.out + ran.err)
        self.wait_until(seen.probes)
        self.assertEqual([probe.dport for probe in seen.probes()], [22])

    def test_a_command_line_with_a_mistake_sends_nothing(self):
        mistakes = {
            "--jsn": f"scan {TARGET} --jsn",
            "-p": f"scan {TARGET} -p 81",
            "--tarket": f"tx {TARGET} --tarket=1",
            "11.1.1.9/32": f"scan {TARGET} 11.1.1.9/32",
            "--ports": f"scan {TARGET} --ports --json",
            "--rate": f"scan {TARGET} --rate fast",
            "--rate must be": f"scan {TARGET} --rate 0",
            "--rate is given twice": f"tx {TARGET} --rate 5000 --rate=100",
            "--json": f"scan {TARGET} --json=yes",
            "--color": f"scan {TARGET} --color pink",
            "--gw-mac": f"tx {TARGET} --gw-mac 02:00",
            "--target": "scan --ports 80",
            "/32": f"scan --target {TARGET_IP}",
            "--backend": f"scan {TARGET} --backend xpd",
            "--scan-type": f"scan {TARGET} --authorized-scan --scan-type x",
            "--authorized-scan": f"scan {TARGET} --scan-type fin",
            "smoke": "smoke lo veth0",
            "scna": f"scna {TARGET}",
        }
        seen = Capture(self.lab)
        for mention, command in mistakes.items():
            with self.subTest(command):
                ran = self.zingela(command)
                self.assertEqual(ran.code, USAGE, ran.out + ran.err)
                self.assertIn(mention, ran.err)
        self.assertEqual(seen.probes(), [])

    def test_an_option_that_the_mode_cannot_honor_is_refused(self):
        self.lab.add_ipv6()
        for command in (f"scan --connect {TARGET} --authorized-scan --decoys RND:4",
                        f"scan --connect {TARGET} --udp",
                        f"scan --connect {TARGET} --iface veth0",
                        f"scan --udp {TARGET} --banners",
                        f"scan --udp {TARGET} --authorized-scan --scan-type fin",
                        f"scan {TARGET6} --banners",
                        f"scan {TARGET6} --udp",
                        f"scan {TARGET6} --authorized-scan --jitter poisson",
                        f"scan {TARGET} --concurrency 64",
                        f"tx {TARGET} --json"):
            with self.subTest(command):
                ran = self.zingela(command)
                self.assertEqual(ran.code, USAGE, ran.out + ran.err)
                self.assertIn("does not apply to", ran.err)

    def test_banners_need_a_full_handshake(self):
        ran = self.zingela(f"scan {TARGET} --banners --authorized-scan --scan-type fin")
        self.assertEqual(ran.code, USAGE)
        self.assertIn("--banners", ran.err)

    def test_help_after_a_command_is_help(self):
        overview = self.zingela("--help")
        self.assertIn("--ports <list>", overview.out)
        for command in ("scan", "tx", "smoke"):
            for flag in ("--help", "-h"):
                with self.subTest(command, flag = flag):
                    ran = self.zingela(f"{command} {flag}")
                    self.assertEqual((ran.code, ran.out), (0, overview.out))


class Safeguards(LabCase):
    """
    What can hurt others takes a deliberate choice
    """
    def test_a_rate_in_the_millions_draws_a_warning(self):
        for command in ("scan", "scan --connect", "tx"):
            with self.subTest(command):
                fast = self.zingela(f"{command} {TARGET} --rate 5000000")
                self.assertIn("warning: --rate 5000000", fast.err)
                self.assertEqual(fast.code, 0, fast.err)
                self.assertNotIn("warning", self.zingela(f"{command} {TARGET}").err)

    def test_a_forged_source_needs_an_acknowledgement(self):
        self.lab.add_ipv6()
        forged = f"--src-ip {netlab.UNOWNED_IP}"
        seen = Capture(self.lab)
        for command in (f"scan {TARGET} {forged}",
                        f"tx {TARGET} {forged}",
                        f"scan {TARGET6} --src-ip6 {netlab.UNOWNED_IP6}"):
            with self.subTest(command):
                ran = self.zingela(command)
                self.assertEqual(ran.code, USAGE, ran.out + ran.err)
                self.assertIn("--authorized-scan", ran.err)
        self.assertEqual(seen.probes(), [])
        self.zingela(f"tx {TARGET} {forged} --authorized-scan")
        self.wait_until(seen.probes)
        self.assertEqual([probe.src for probe in seen.probes()], [netlab.UNOWNED_IP])

    def test_every_address_of_this_machine_may_be_the_source(self):
        self.lab.add_ipv6()
        ip(f"addr add {netlab.UNOWNED_IP}/24 dev veth0")
        ip(f"addr add {netlab.UNOWNED_IP6}/64 dev veth0 nodad")
        for source in (netlab.HOST_IP, netlab.UNOWNED_IP):
            with self.subTest(source):
                ran = self.zingela(f"scan {TARGET} --ports 81 --src-ip {source}")
                self.assertEqual(ran.state(81), "CLOSED", ran.err)
        for source in (netlab.HOST_IP6, netlab.UNOWNED_IP6):
            with self.subTest(source):
                ran = self.zingela(f"scan {TARGET6} --ports 81 --src-ip6 {source}")
                self.assertEqual(ran.state(81, netlab.TARGET_IP6), "CLOSED", ran.err)


class ExitStatus(LabCase):
    """
    A script can tell a clean result from a scan that did not run
    """
    def test_a_range_that_is_never_scanned_is_an_error(self):
        for command in ("scan --target 10.0.0.0/24",
                        "scan --target 192.0.2.0/24 --udp",
                        "scan --target 2001:db8::/120",
                        "scan --target 64:ff9b::a00:0/120",
                        "scan --target 192.168.1.0/24 --connect",
                        "scan --target 2001:2::/120 --connect",
                        "tx --target 10.0.0.0/24"):
            with self.subTest(command):
                ran = self.zingela(command)
                self.assertEqual(ran.code, FAILED, ran.out + ran.err)
                self.assertIn("reserved", ran.err)

    def test_a_missing_capability_is_an_error_that_says_how_to_grant_it(self):
        installed = os.path.join(self.scratch(), "my tools", "zingela")
        os.mkdir(os.path.dirname(installed))
        shutil.copy(netlab.SCANNER[self.build], installed)
        grant = ["sudo", "setcap", "cap_net_raw,cap_net_admin=eip", installed]
        for command in (f"scan {TARGET} --backend afpacket --json",
                        f"scan {TARGET} --iface lo",
                        f"tx {TARGET}",
                        "smoke",
                        "--help"):
            with self.subTest(command):
                argv = [*netlab.NO_CAPS, installed, *command.split()]
                ran = subprocess.run(
                    argv,
                    capture_output = True,
                    text = True,
                    check = False
                )
                said = ran.stdout if command == "--help" else ran.stderr
                self.assertEqual(ran.returncode, 0 if command == "--help" else FAILED)
                self.assertNotIn("zig-out", said)
                advice = [line for line in said.splitlines() if "sudo setcap" in line]
                self.assertEqual([shlex.split(line) for line in advice], [grant], said)

    def test_a_backend_that_is_not_compiled_in_is_an_error(self):
        for command in ("scan", "tx"):
            with self.subTest(command):
                ran = self.zingela(f"{command} {TARGET} --backend xdp")
                self.assertEqual(ran.code, FAILED)
                self.assertIn("-Dxdp", ran.err)

    def test_an_ipv6_total_leaves_out_reserved_addresses(self):
        self.lab.add_ipv6()
        ran = self.zingela("scan --target ::/126 --wait 50 --iface veth0")
        self.assertIn("sent 2 / 2 ", ran.err)
        self.assertEqual(ran.code, 0, ran.err)


class Redirection(LabCase):
    """
    A file that takes all output ends up with every line of it
    """
    def added(self, command, prefix):
        """
        Run the scanner with stdout and stderr in one file that already holds a line
        and return what it has added
        """
        path = os.path.join(self.scratch(), "saved")
        argv = [*prefix, netlab.SCANNER[self.build], *command.split()]
        with open(path, "w+", encoding = "utf-8") as file:
            file.write(EARLIER_LINE)
            file.flush()
            subprocess.run(argv, stdout = file, stderr = file, check = False)
            file.seek(0)
            said = file.read()
        self.assertTrue(said.startswith(EARLIER_LINE), said)
        return said.removeprefix(EARLIER_LINE)

    def test_a_file_holds_the_lines_that_pipes_deliver(self):
        self.lab.listen(80)
        for command, prefix in ((f"scan {TARGET} --ports 80,81,82,83,84,85", ()),
                                (f"scan {TARGET} --ports 80,81", netlab.NO_CAPS),
                                (f"tx {TARGET} --rate 5000000", ()),
                                ("smoke", ()),
                                ("--help", ()),
                                ("--version", ())):
            with self.subTest(command, prefix = prefix):
                piped = self.zingela(command, prefix = prefix)
                said = self.added(command, prefix)
                self.assertEqual(lines_of(said), lines_of(piped.out + piped.err))


class Dashboard(LabCase):
    """
    A terminal gets a live view in color, everything else gets plain lines
    """
    def test_a_terminal_gets_the_live_view_and_a_pipe_the_results(self):
        self.lab.listen(80)
        screen, terminal = pty.openpty()
        self.addCleanup(os.close, screen)
        argv = [netlab.SCANNER[self.build], *f"scan {TARGET} --json".split()]
        env = {"TERM": "xterm-256color", "COLORTERM": "truecolor"}
        shown = b""
        with subprocess.Popen(argv,
                              env = env,
                              stdout = subprocess.PIPE,
                              stderr = terminal) as scan:
            os.close(terminal)
            with contextlib.suppress(OSError):
                while chunk := os.read(screen, 4096):
                    shown += chunk
            results = scan.stdout.read().splitlines()
        self.assertIn(b"scanning", shown)
        self.assertIn(b"\x1b[38;2;", shown)
        self.assertEqual(len(results), 1)
        self.assertIn(b'"state":"open"', results[0])
