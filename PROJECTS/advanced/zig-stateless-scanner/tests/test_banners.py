"""
©AngelaMos | 2026
test_banners.py

Tests for --banners, and for the rule that keeps its connections from being reset

The services are small servers in the lab. Two tests run the scanner like a user
whose only privilege is a capability on the file, which is how install.sh leaves
it. One of them fails in a sandbox such as bwrap, which mounts everything with
nosuid, because the kernel ignores capabilities on files there.

Tests:
  Services - SSH, HTTP and TLS are named, HTTP also on a port that no list has
  ResetSuppression - file capabilities are enough, rotating source ports are
    covered, no program from the PATH is run, and the rule ends with the scan

Connects to:
  netlab.py - LabCase, with_file_caps() and nft()
  service.zig, probe.zig - what --banners runs
  nftables.zig - the rule
"""

import os
import signal
import ssl
import subprocess

import netlab
from netlab import TARGET_IP, LabCase, nft

SCAN = f"scan --target {TARGET_IP}/32 --banners"
HTTP_REPLY = b"HTTP/1.0 200 OK\r\nServer: nginx/1.24.0\r\n\r\nhi"
MAKE_CERT = "openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=netlab"


def http(conn):
    """
    Answer any request the way a web server does
    """
    if conn.recv(500):
        conn.sendall(HTTP_REPLY)


def ssh(conn):
    """
    Greet first, the way sshd does
    """
    conn.sendall(b"SSH-2.0-OpenSSH_9.6p1 netlab\r\n")
    conn.recv(500)


def tls(folder):
    """
    Build a web server that speaks TLS with a throwaway certificate
    """
    key, cert = os.path.join(folder, "key"), os.path.join(folder, "cert")
    argv = [*MAKE_CERT.split(), "-keyout", key, "-out", cert]
    subprocess.run(argv, check = True, capture_output = True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)

    def answer(conn):
        """
        Finish the TLS handshake and then answer like a web server
        """
        with context.wrap_socket(conn, server_side = True) as wrapped:
            http(wrapped)

    return answer


class Services(LabCase):
    """
    An open port is named by what it answers
    """
    def test_ssh_http_and_tls_are_identified(self):
        secure = tls(self.scratch())
        served = {22: ssh, 80: http, 443: secure, 8443: secure, 9090: http}
        for port, answer in served.items():
            self.lab.listen(port, answer)
        ran = self.zingela(f"{SCAN} --ports {','.join(map(str, served))} --json")
        web = '"service":"http","info":"nginx/1.24.0","tls":false'
        encrypted = '"service":"ssl/tls","info":"","tls":true'
        expected = {
            22: '"service":"ssh","info":"OpenSSH_9.6p1 netlab","tls":false',
            80: web,
            443: encrypted,
            8443: encrypted,
            9090: web,
        }
        for port, service in expected.items():
            with self.subTest(port):
                self.assertIn(f'"port":{port},{service}', ran.out)


class ResetSuppression(LabCase):
    """
    The kernel stays quiet on the scan's source ports while the scan runs
    """
    def setUp(self):
        """
        Build a lab with a web server on port 80
        """
        super().setUp()
        self.lab.listen(80, http)

    def run_with_file_caps(self, path):
        """
        Scan like a user whose only privilege is the capability on the file
        """
        argv = [*netlab.FILE_CAPS_ONLY, self.with_file_caps(), *SCAN.split()]
        return subprocess.run(
            argv,
            env = {"PATH": path},
            capture_output = True,
            text = True,
            check = False
        )

    def test_file_capabilities_are_enough(self):
        for path in (netlab.SBIN, "/usr/local/bin:/usr/bin:/bin"):
            with self.subTest(path):
                ran = self.run_with_file_caps(path)
                self.assertIn("nginx", ran.stdout, ran.stderr)
                self.assertIn("RST-suppression active", ran.stderr)

    def test_every_source_port_of_a_rotating_scan_is_covered(self):
        self.lab.listen(81, http)
        self.lab.listen(8080, http)
        options = "--ports 80,81,8080 --authorized-scan --source-port-rotation"
        ran = self.zingela(f"{SCAN} {options}")
        self.assertEqual(ran.out.count("nginx/1.24.0"), 3, ran.out + ran.err)

    def test_the_caller_cannot_choose_a_program_to_run(self):
        folder = self.scratch()
        proof = os.path.join(folder, "ran")
        for name in ("iptables", "nft"):
            planted = os.path.join(folder, name)
            with open(planted, "w", encoding = "ascii") as script:
                script.write(f"#!/bin/sh\ntouch {proof}\n")
            os.chmod(planted, 0o755)
        self.run_with_file_caps(f"{folder}:/usr/bin")
        self.assertFalse(os.path.exists(proof))

    def test_the_rule_ends_with_the_process(self):
        blast = f"tx --target {netlab.SILENT_NET} --rate 100"
        for command in (f"{SCAN} --wait 5000",
                        f"{blast} --authorized-scan --suppress-rst"):
            for ending in (signal.SIGINT, signal.SIGTERM, signal.SIGKILL):
                with self.subTest(command, ending = ending):
                    running = self.start(command)
                    self.wait_until(lambda: "drop" in nft("list ruleset"))
                    running.send_signal(ending)
                    self.assertEqual(running.wait(), -ending)
                    self.wait_until(lambda: "drop" not in nft("list ruleset"))
