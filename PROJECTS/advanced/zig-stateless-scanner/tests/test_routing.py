"""
©AngelaMos | 2026
test_routing.py

Tests that a scan finds its way out by itself, or says why it cannot

A target should be all that a scan needs. The tests add links, gateways, IPv6 or a
tunnel, and only frames that take the right way get an answer. A scan that cannot
send raw frames to its target stops, or goes on with connect() and says so.

Tests:
  NextHop - interface, source and MAC address from the route, or from the options
  Refusals - no route or gateway, a bad interface, a silent hop, no capability
  Fallback - a plain scan that goes on with connect(), and says so

Connects to:
  netlab.py - LabCase, Capture, and the links that a test adds
  nexthop.zig - Search, which finds the way or explains what is missing
  route.zig, arp.zig, ndp.zig - ask the kernel and the next hop
"""

import socket

import netlab
from netlab import TARGET_IP, TARGET_IP6, Capture, LabCase, ip

TARGET = f"--target {TARGET_IP}/32"
TARGET6 = f"--target {TARGET_IP6}/128"
FIN_SCAN = "--authorized-scan --scan-type fin"


class NextHop(LabCase):
    """
    The scanner finds its interface, source address and next hop by itself
    """
    def test_a_target_is_all_a_scan_needs(self):
        self.lab.listen(80)
        ran = self.zingela(f"scan {TARGET} --ports 80,81 --rate 20000")
        self.assertEqual((ran.state(80), ran.state(81)), ("OPEN", "CLOSED"), ran.err)
        self.assertIn(" on veth0 ", ran.summary)
        self.assertEqual(ran.code, 0)

    def test_an_ipv6_target_is_all_a_scan_needs(self):
        self.lab.add_ipv6()
        self.lab.listen(80, family = socket.AF_INET6)
        ran = self.zingela(f"scan {TARGET6} --ports 80,81")
        self.assertEqual(ran.state(80, TARGET_IP6), "OPEN", ran.err)
        self.assertEqual(ran.state(81, TARGET_IP6), "CLOSED", ran.err)

    def test_frames_are_addressed_to_the_gateway(self):
        for command in ("scan", "tx"):
            with self.subTest(command):
                seen = Capture(self.lab)
                self.zingela(f"{command} --iface veth0 {TARGET}")
                self.wait_until(seen.probes)
                macs = [probe.dst_mac for probe in seen.probes()]
                self.assertEqual(macs, [self.lab.gateway_mac])

    def test_a_host_on_the_local_link_is_addressed_directly(self):
        self.lab.listen(80)
        host = netlab.ROUTER_IP
        ran = self.zingela(f"scan --target {host}/32 --ports 80,81")
        self.assertEqual(ran.state(80, host), "OPEN", ran.err)
        self.assertEqual(ran.state(81, host), "CLOSED", ran.err)

    def test_an_ipv6_host_on_the_local_link_is_addressed_directly(self):
        self.lab.add_ipv6()
        self.lab.listen(80, family = socket.AF_INET6)
        host = netlab.ROUTER_IP6
        ran = self.zingela(f"scan --target {host}/128 --ports 80,81")
        self.assertEqual(ran.state(80, host), "OPEN", ran.err)
        self.assertEqual(ran.state(81, host), "CLOSED", ran.err)

    def test_the_route_to_the_target_picks_the_interface(self):
        other = self.lab.namespace()
        self.lab.pair("veth2", "veth3", other)
        ip("addr add 9.9.8.1/24 dev veth2")
        ip("route add 13.0.0.0/8 via 9.9.8.2 dev veth2")
        with self.lab.inside(other):
            ip("addr add 9.9.8.2/24 dev veth3")
            ip("addr add 13.0.0.8/32 dev lo")
        ran = self.zingela("scan --target 13.0.0.8/32 --ports 81")
        self.assertEqual(ran.state(81, "13.0.0.8"), "CLOSED", ran.err)
        self.assertIn(" on veth2 ", ran.summary)

    def test_the_route_to_the_target_picks_the_source_address(self):
        source = netlab.UNOWNED_IP
        ip(f"addr add {source}/32 dev veth0")
        ip(f"route replace default via {netlab.ROUTER_IP} src {source}")
        seen = Capture(self.lab)
        self.zingela(f"tx {TARGET}")
        self.wait_until(seen.probes)
        self.assertEqual([probe.src for probe in seen.probes()], [source])

    def test_a_named_interface_and_next_hop_need_no_route(self):
        self.lab.add_ipv6()
        uplink, gateway = self.lab.namespace(), "2600:9::fe"
        self.lab.pair("veth2", "veth3", uplink)
        ip("addr add 2600:9::1/64 dev veth2 nodad")
        with self.lab.inside(uplink):
            ip(f"addr add {gateway}/64 dev veth3 nodad")
            ip(f"addr add {TARGET_IP6}/128 dev lo nodad")
        pins = f"--iface veth2 --gw-ip6 {gateway}"
        ran = self.zingela(f"scan {TARGET6} --ports 81 {pins}")
        self.assertEqual(ran.state(81, TARGET_IP6), "CLOSED", ran.err)
        self.assertIn(" on veth2 ", ran.summary)

    def test_an_interface_without_an_address_scans_from_a_given_source(self):
        ip("addr flush dev veth0")
        ip(f"addr add {netlab.HOST_IP}/32 dev lo")
        host = netlab.ROUTER_IP
        pins = f"--iface veth0 --src-ip {netlab.HOST_IP}"
        ran = self.zingela(f"scan --target {host}/32 {pins}")
        self.assertEqual(ran.state(80, host), "CLOSED", ran.err)

    def test_other_traffic_does_not_change_the_engine(self):
        self.lab.make_noise()
        pins = f"--iface veth0 --gw-mac {self.lab.gateway_mac}"
        for options in ("", pins):
            for attempt in range(3):
                with self.subTest(options, attempt = attempt):
                    ran = self.zingela(f"scan {TARGET} --ports 81 {FIN_SCAN} {options}")
                    self.assertNotIn("connect scan", ran.err)
                    self.assertEqual(ran.state(81), "CLOSED", ran.err)


class Refusals(LabCase):
    """
    Raw frames that could not reach the target are never sent
    """
    def refuse(self, command, **kwargs):
        """
        Run a command that has to stop before it probes anything
        """
        seen = Capture(self.lab)
        ran = self.zingela(command, **kwargs)
        self.assertEqual(ran.code, 1, ran.out + ran.err)
        self.assertNotIn("connect scan  target", ran.err)
        self.assertEqual(seen.probes(), [])
        return ran.err

    def test_a_range_without_a_gateway_has_no_single_next_hop(self):
        self.lab.pair("veth2", "veth3", self.lab.namespace())
        ip("addr add 9.9.8.1/24 dev veth2")
        for target in ("--target 9.9.9.0/24",
                       f"--iface veth2 --target {netlab.LIVE_NET}"):
            for command in ("scan", "tx"):
                with self.subTest(command, target = target):
                    said = self.refuse(f"{command} {target}")
                    self.assertIn("no gateway to this range", said)
                    self.assertIn("--gw-mac", said)

    def test_the_scanners_own_address(self):
        for command in ("scan", "tx"):
            with self.subTest(command):
                said = self.refuse(f"{command} --target {netlab.HOST_IP}/32")
                self.assertIn("this machine", said)

    def test_an_interface_that_does_not_exist(self):
        for command in (f"scan --iface vethO {TARGET}",
                        f"tx --iface vethO {TARGET}",
                        "smoke vethO"):
            with self.subTest(command):
                self.assertIn("no interface named vethO", self.refuse(command))

    def test_an_interface_that_is_down(self):
        ip("link add veth4 type veth peer name veth5")
        for command in (f"scan --iface veth4 {TARGET}",
                        f"tx --iface veth4 {TARGET}",
                        "smoke veth4"):
            with self.subTest(command):
                self.assertIn("veth4 is down", self.refuse(command))

    def test_a_tunnel_cannot_carry_ethernet_frames(self):
        tunnel = self.lab.tun("tun0", netlab.IFF_TUN, "9.9.6.1/24")
        ip("route add 13.0.0.0/8 dev tun0")
        target = "--target 13.0.0.1/32"
        for command in (f"scan --backend afpacket {target}",
                        f"scan --iface tun0 {target}",
                        f"tx {target}",
                        "smoke tun0"):
            with self.subTest(command):
                said = self.refuse(command)
                self.assertIn("tun0 is not Ethernet", said)
                self.assertIn("--connect", said)
        self.assertEqual(tunnel.tcp_frames, 0)

    def test_a_target_without_a_route(self):
        ip("route del default")
        for command in (f"scan {TARGET}", f"tx {TARGET}", f"scan {TARGET6}"):
            with self.subTest(command):
                self.assertIn("no route", self.refuse(command))

    def test_a_silent_gateway_when_the_options_need_raw_frames(self):
        self.lab.silence_gateway()
        forged = f"--src-ip {netlab.UNOWNED_IP} --authorized-scan"
        for options in ("--iface veth2", forged, "--udp", "--banners", FIN_SCAN):
            with self.subTest(options):
                said = self.refuse(f"scan {TARGET} {options}")
                self.assertIn(netlab.SILENT_GATEWAY, said)

    def test_a_lost_capability_when_the_options_need_raw_frames(self):
        for options in ("--iface veth0", "--backend afpacket", FIN_SCAN):
            with self.subTest(options):
                said = self.refuse(f"scan {TARGET} {options}", prefix = netlab.NO_CAPS)
                self.assertIn("CAP_NET_RAW", said)


class Fallback(LabCase):
    """
    A plain scan may switch to connect(), and says so
    """
    def test_without_the_capability(self):
        self.lab.listen(80)
        ran = self.zingela(f"scan {TARGET} --ports 80,81", prefix = netlab.NO_CAPS)
        self.assertEqual((ran.state(80), ran.state(81)), ("OPEN", "CLOSED"), ran.err)
        self.assertIn("falling back", ran.err)
        self.assertNotIn(" on ", ran.summary)

    def test_when_the_next_hop_is_silent(self):
        self.lab.add_ipv6()
        self.lab.silence_gateway()
        ip(f"-6 route replace default via {netlab.UNOWNED_IP6} dev veth0")
        for target, gateway in ((TARGET, netlab.SILENT_GATEWAY),
                                (TARGET6, netlab.UNOWNED_IP6)):
            with self.subTest(target):
                ran = self.zingela(f"scan {target}")
                self.assertIn(f"{gateway} does not answer", ran.err)
                self.assertIn("connect scan  target", ran.err)

    def test_through_a_tunnel(self):
        self.lab.tun("tun0", netlab.IFF_TUN, "9.9.6.1/24")
        ip("route add 13.0.0.0/8 dev tun0")
        ran = self.zingela("scan --target 13.0.0.1/32")
        self.assertIn("not Ethernet", ran.err)
        self.assertIn("connect scan  target", ran.err)
