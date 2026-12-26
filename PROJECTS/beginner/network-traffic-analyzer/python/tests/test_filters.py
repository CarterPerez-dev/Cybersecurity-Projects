"""
ⒸAngelaMos | 2026
test_filters.py

Tests for the BPF filter builder and filter validation

Covers FilterBuilder method chaining, logical operator selection, and
input validation. Tests confirm that invalid ports, IPs, and network
strings raise ValidationError, while valid boundary values and IPv6
addresses are accepted. Whole filters are compiled by libpcap, for the kind of
interface they are meant for.

Tests:
  TestFilterBuilder - filter construction for protocols, ports, hosts, networks, and chaining
  TestCombineFilters - combine_filters with empty, single, and multiple inputs
  TestFilterValidation - ValidationError for bad ports, IPs, and CIDRs; valid boundaries pass
  TestValidateBpfFilter - what compiles depends on the interface and needs libpcap

Connects to:
  models.py - imports Protocol
  filters.py - imports FilterBuilder, combine_filters, validate_bpf_filter under test
  exceptions.py - imports ValidationError for assertion
"""

import subprocess
import sys

import pytest

from scapy.config import conf
from scapy.interfaces import NetworkInterface

from netanal.models import Protocol
from netanal.exceptions import ValidationError
from netanal.filters import FilterBuilder, combine_filters, validate_bpf_filter


ARPHRD_ETHERNET = 1
ARPHRD_TUNNEL = 65534


class TestFilterBuilder:
    """
    Tests for the FilterBuilder class
    """
    def test_empty_filter(self):
        """
        Verify empty builder returns None
        """
        builder = FilterBuilder()
        assert builder.build() is None

    def test_single_protocol(self):
        """
        Verify single protocol filter
        """
        result = FilterBuilder().protocol(Protocol.TCP).build()
        assert result == "(tcp)"

    def test_icmp_covers_both_ip_versions(self):
        """
        Verify the ICMP filter matches what the analyzer counts as ICMP
        """
        result = FilterBuilder().protocol(Protocol.ICMP).build()
        assert result == "(icmp or icmp6)"

    def test_single_port(self):
        """
        Verify single port filter
        """
        result = FilterBuilder().port(80).build()
        assert result == "port 80"

    def test_src_port(self):
        """
        Verify source port filter
        """
        result = FilterBuilder().src_port(443).build()
        assert result == "src port 443"

    def test_dst_port(self):
        """
        Verify destination port filter
        """
        result = FilterBuilder().dst_port(8080).build()
        assert result == "dst port 8080"

    def test_host_filter(self):
        """
        Verify host IP filter
        """
        result = FilterBuilder().host("192.168.1.1").build()
        assert result == "host 192.168.1.1"

    def test_src_host(self):
        """
        Verify source host filter
        """
        result = FilterBuilder().src_host("10.0.0.1").build()
        assert result == "src host 10.0.0.1"

    def test_dst_host(self):
        """
        Verify destination host filter
        """
        result = FilterBuilder().dst_host("10.0.0.2").build()
        assert result == "dst host 10.0.0.2"

    def test_network_filter(self):
        """
        Verify network CIDR filter
        """
        result = FilterBuilder().net("192.168.0.0/24").build()
        assert result == "net 192.168.0.0/24"

    @pytest.mark.parametrize(
        ("network",
         "expected"),
        [
            ("192.168.1.5/24",
             "net 192.168.1.0/24"),
            ("192.168.1.5",
             "net 192.168.1.5/32"),
            ("10.0.0.0/255.0.0.0",
             "net 10.0.0.0/8"),
            ("2001:db8::5/64",
             "net 2001:db8::/64"),
        ],
    )
    def test_network_notations(self, network, expected):
        """
        Verify every accepted way to write a network becomes one that BPF accepts
        """
        result = FilterBuilder().net(network).build()

        assert result == expected
        assert validate_bpf_filter(result)

    @pytest.mark.parametrize("operator", ["and", "or"])
    def test_raw_expression_stays_one_condition(self, operator):
        """
        Verify a raw expression with an operator of its own keeps its grouping
        """
        builder = FilterBuilder().host("10.0.0.53").raw("port 80 or port 443").port(22)

        result = builder.build(operator = operator)

        assert result == (
            f"host 10.0.0.53 {operator} (port 80 or port 443) {operator} port 22"
        )
        assert validate_bpf_filter(result)

    @pytest.mark.parametrize("blank", ["", "  "])
    def test_blank_raw_expression_adds_nothing(self, blank):
        """
        Verify an empty expression neither filters nor breaks the filter
        """
        assert FilterBuilder().raw(blank).build() is None
        assert FilterBuilder().raw(blank).port(80).build() == "port 80"

    def test_chained_filters_and(self):
        """
        Verify multiple filters combine with AND by default
        """
        result = (FilterBuilder().protocol(Protocol.TCP).port(80).build())
        assert result == "(tcp) and port 80"

    def test_chained_filters_or(self):
        """
        Verify OR operator joins expressions
        """
        result = (FilterBuilder().port(80).port(443).build(operator = "or"))
        assert result == "port 80 or port 443"

    def test_complex_filter(self):
        """
        Verify complex filter chain builds correctly
        """
        result = (
            FilterBuilder().protocol(Protocol.TCP
                                     ).host("192.168.1.100").port(443).build()
        )
        assert "(tcp)" in result
        assert "host 192.168.1.100" in result
        assert "port 443" in result

    def test_reset(self):
        """
        Verify reset clears all expressions
        """
        builder = FilterBuilder().port(80).port(443)
        builder.reset()
        assert builder.build() is None


class TestCombineFilters:
    """
    Tests for the combine_filters helper function
    """
    def test_combine_empty(self):
        """
        Verify empty list returns None
        """
        assert combine_filters([]) is None

    def test_combine_single(self):
        """
        Verify single filter returns as-is
        """
        assert combine_filters(["tcp port 80"]) == "tcp port 80"

    def test_combine_multiple_and(self):
        """
        Verify multiple filters combine with AND
        """
        result = combine_filters(["tcp", "port 80"], operator = "and")
        assert result == "(tcp) and (port 80)"

    def test_combine_multiple_or(self):
        """
        Verify multiple filters combine with OR
        """
        result = combine_filters(["port 80", "port 443"], operator = "or")
        assert result == "(port 80) or (port 443)"

    def test_combine_leaves_out_blank_filters(self):
        """
        Verify a filter of nothing but spaces counts as empty
        """
        assert combine_filters(["", "  ", "tcp"]) == "tcp"
        assert combine_filters(["", "  "]) is None


class TestFilterValidation:
    """
    Tests for filter input validation
    """
    def test_invalid_port_too_high(self):
        """
        Verify port > 65535 raises ValidationError
        """
        with pytest.raises(ValidationError):
            FilterBuilder().port(70000)

    def test_invalid_port_negative(self):
        """
        Verify negative port raises ValidationError
        """
        with pytest.raises(ValidationError):
            FilterBuilder().port(-1)

    def test_invalid_ip_address(self):
        """
        Verify malformed IP raises ValidationError
        """
        with pytest.raises(ValidationError):
            FilterBuilder().host("not.an.ip")

    def test_invalid_network(self):
        """
        Verify malformed CIDR raises ValidationError
        """
        with pytest.raises(ValidationError):
            FilterBuilder().net("invalid/network")

    @pytest.mark.parametrize(
        ("method",
         "address"),
        [
            ("host",
             "fe80::1%eth0"),
            ("src_host",
             "fe80::1%eth0"),
            ("not_host",
             "fe80::1%eth0"),
            ("net",
             "fe80::%eth0/64"),
            ("net",
             "fe80::1%eth0/64"),
        ],
    )
    def test_ipv6_zone(self, method, address):
        """
        Verify a zone is refused, because it is not in a packet and not in BPF
        """
        with pytest.raises(ValidationError, match = address):
            getattr(FilterBuilder(), method)(address)

    def test_protocol_without_a_filter(self):
        """
        Verify a protocol that BPF cannot select does not silently select everything
        """
        with pytest.raises(ValidationError, match = "OTHER"):
            FilterBuilder().protocol(Protocol.OTHER)
        with pytest.raises(ValidationError, match = "OTHER"):
            FilterBuilder().protocols([Protocol.TCP, Protocol.OTHER])

    def test_valid_port_boundaries(self):
        """
        Verify port 0 and 65535 are valid
        """
        FilterBuilder().port(0)
        FilterBuilder().port(65535)

    def test_valid_ipv6(self):
        """
        Verify IPv6 addresses are accepted
        """
        FilterBuilder().host("::1")
        FilterBuilder().host("2001:db8::1")


class TestValidateBpfFilter:
    """
    Tests for validate_bpf_filter
    """
    @pytest.fixture
    def interfaces(self, monkeypatch):
        """
        Pretend to have a network card, and a VPN tunnel that is the default
        """
        for name, kind in (("card0", ARPHRD_ETHERNET), ("tunnel0", ARPHRD_TUNNEL)):
            data = {"name": name, "network_name": name, "type": kind}
            monkeypatch.setitem(conf.ifaces.data, name, NetworkInterface(None, data))
        monkeypatch.setattr(conf, "iface", conf.ifaces.data["tunnel0"])

    def in_fresh_interpreter(self, setup, filter_expr):
        """
        Validate a filter in a process that has imported nothing but the module
        """
        script = (
            f"{setup}\n"
            "from netanal.filters import validate_bpf_filter\n"
            f"print(validate_bpf_filter({filter_expr!r}))"
        )
        return subprocess.run(
            [sys.executable,
             "-c",
             script],
            capture_output = True,
            text = True,
            check = False,
        )

    @pytest.mark.usefixtures("interfaces")
    def test_filter_is_checked_for_the_interface_it_will_run_on(self):
        """
        Verify a VPN as the default route does not rule out Ethernet filters
        """
        assert validate_bpf_filter("arp", "card0")
        assert validate_bpf_filter("ether host 02:00:00:00:00:01", "card0")
        assert not validate_bpf_filter("arp", "tunnel0")
        assert validate_bpf_filter("tcp port 80", "tunnel0")

    @pytest.mark.usefixtures("interfaces")
    def test_filter_without_an_interface_is_checked_for_ethernet(self):
        """
        Verify the default route has no say when no interface is given
        """
        assert validate_bpf_filter("arp")
        assert not validate_bpf_filter("tcp port foobar")

    @pytest.mark.parametrize(
        ("filter_expr",
         "expected"),
        [
            ("tcp port 80",
             "True"),
            ("tcp port foobar",
             "False"),
        ],
    )
    def test_works_as_the_only_import(self, filter_expr, expected):
        """
        Verify the function does not depend on what other modules have set up
        """
        assert self.in_fresh_interpreter("", filter_expr).stdout.strip() == expected

    def test_missing_libpcap_is_not_an_invalid_filter(self):
        """
        Verify a system without libpcap gets told so
        """
        without_libpcap = (
            "import ctypes.util\n"
            "ctypes.util.find_library = lambda name: None"
        )

        result = self.in_fresh_interpreter(without_libpcap, "tcp port 80")

        assert "CaptureError" in result.stderr
        assert "libpcap" in result.stderr.splitlines()[-1]
