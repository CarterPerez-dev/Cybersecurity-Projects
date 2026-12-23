"""
ⒸAngelaMos | 2026
test_whois.py

Tests for reading WHOIS replies

Feeds hand-written replies in each registry's format through the real
python-whois parser, so the tests follow the field names that the library
really produces for a given domain ending.

Tests:
  TestRegistrant - registrant and country are found under every field name in use
  TestRepeatedFields - a field that appears twice becomes one string, a status one entry
  TestInternationalNames - the name on the wire is the one that was typed
  TestMissingData - a reply without registration data is an error
  TestConnections - a server that is off is reported and hides no other server's reply

Connects to:
  whois_lookup.py - lookup_whois and print_whois_result exercised here
  conftest.py - whois_replies supplies the raw text
"""

import errno
from collections.abc import Callable
from typing import Any

import pytest
import whois
from typer.testing import Result

from dnslookup.whois_lookup import lookup_whois


Run = Callable[..., Result]
Replies = dict[str, str]

REAL_LOOKUP = whois.NICClient.whois_lookup
IANA = "whois.iana.org"
REGISTRY = "whois.registry.example"

PERSON_COM = """Domain Name: PERSON.COM
Registrar: Example Registrar, Inc.
Registrant Name: Jane Doe
Registrant Organization:
Registrant Country: US
"""
COMPANY_COM = """Domain Name: COMPANY.COM
Registrar: Example Registrar, Inc.
Registrant Name: Jane Doe
Registrant Organization: Example Company
Registrant Country: US
"""
COMPANY_US = """Domain Name: company.us
Registrar: Example Registrar
Registrant Name: John Smith
Registrant Organization: Smith Company
Registrant Country: US
"""
COMPANY_IO = """Domain Name: company.io
Registrar: Example Registrar
Registrant Organization: Example Ltd
Registrant State/Province: London
Registrant Country: GB
"""
COMPANY_IN = """Domain Name: company.in
Registrar: Example Registrar
Registrant Organization: Example Private Limited
Registrant State/Province: Kerala
Registrant Country: IN
"""
COMPANY_JP = """Domain Information:
[Domain Name]                   COMPANY.JP

[Registrant]                    Example Company, Limited

[Name Server]                   ns1.example.net

[Created on]                    2001/01/01
[Expires on]                    2030/01/31
[Status]                        Active
"""
COMPANY_HK = """Domain Name: COMPANY.HK
Domain Status: Active
Registrar Name: Example Registrar

Registrant Contact Information:

Company English Name (as on the Business Register Certificate): EXAMPLE HOLDINGS LIMITED
Address: 1 Example Road
Country: Hong Kong (HK)

Administrative Contact Information:

Company name: EXAMPLE HOLDINGS LIMITED
Address: 1 Example Road
Country: Hong Kong (HK)

Technical Contact Information:

Company name: EXAMPLE HOSTING PTE LTD
Address: 2 Example Street
Country: Singapore (SG)
"""
COMPANY_UK = """
    Domain name:
        company.co.uk

    Registrant:
        Example Ltd

    Registrant's address:
        1 Example Street
        London
        W1A 1AA
        United Kingdom

    Data validation:
        Nominet was able to match the registrant's name and address

    Registrar:
        Example Registrar [Tag = EXAMPLE]
"""
COMPANY_TW = """Domain Name: company.com.tw
   Registrant:
      Example Co., Ltd.
      Domain Admin  admin@example.com
      +886.200000001
      1 Example Road
      Taipei, Taiwan
      TW

   Administrative Contact:
      Domain Admin  admin@example.com

   Record expires on 2030-01-31 (YYYY-MM-DD)
   Record created on 2001-01-01 (YYYY-MM-DD)
"""
PERSON_NZ = """Domain Name: person.nz
Registrar: Example Registrar
registrant_contact_name: Jane Kiwi
registrant_contact_country: NZ (NEW ZEALAND)
"""
PERSON_IS = """domain:       person.is
registrant:   JJ1-IS
created:      January  1 2010
expires:      January  1 2030

person:       Jon Jonsson
nic-hdl:      JJ1-IS
"""
COMPANY_BE = """Domain: company.be
Status: NOT AVAILABLE
Registered: Tue Dec 12 2000

Registrant:
\tNot shown, please visit www.dnsbelgium.be for webbased whois.

Registrar Technical Contacts:
\tOrganisation: Example Hosting

Registrar:
\tName: Example Registrar
\tWebsite: http://www.registrar.example
"""
TWO_CONTACTS_AT = """domain:         contacts.at
registrar:      Example Registrar ( https://nic.at/registrar/999 )
registrant:     EC1111111-NICAT
tech-c:         HA2222222-NICAT
nserver:        ns1.example.net
changed:        20240105 10:11:12

personname:     Max Mustermann
organization:   Muster GmbH
country:        Austria
nic-hdl:        EC1111111-NICAT

personname:     Hostmaster
organization:   Hoster AG
country:        Germany
nic-hdl:        HA2222222-NICAT
"""
TWO_REPLIES_INFO = """Domain Name: replies.info
Registrar: Example Registrar
Registrant Organization: Registry Copy Ltd
Registrant Country: GB
DNSSEC: signedDelegation

Domain Name: replies.info
Registrar: Example Registrar
Registrant Organization: Registrar Copy Ltd
Registrant Country: UK
DNSSEC: unsigned
"""
SIGNED_COM = """Domain Name: SIGNED.COM
Registrar: Example Registrar, Inc.
DNSSEC: signedDelegation

Domain Name: signed.com
Registrar: Example Registrar, Inc.
DNSSEC: unsigned
"""
LOCKED_COM = """Domain Name: LOCKED.COM
Registrar: Example Registrar, Inc.
Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited

Domain Name: locked.com
Registrar: Example Registrar, Inc.
Domain Status: clientdeleteprohibited
Domain Status: clientTransferProhibited (https://www.icann.org/epp#clientTransferProhibited)
"""
WITHDRAWN_CZ = """domain:       withdrawn.cz
registrar:    REG-EXAMPLE
status:       The domain is administratively kept out of zone
status:       The domain isn't generated in the zone
"""
ANY_DOMAIN = """Domain Name: any
Domain: any
Registrar: Example Registrar
"""


class ScriptedSocket:
    """
    Socket that reaches only the WHOIS servers it has a reply for
    """
    def __init__(self, servers: Replies) -> None:
        self._servers = servers
        self._unread = b""

    def connect(self, address: tuple[str, int]) -> None:
        """
        Stand in for socket.connect
        """
        server, _ = address
        if server not in self._servers:
            raise ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused")
        self._unread = self._servers[server].encode()

    def recv(self, _: int) -> bytes:
        """
        Stand in for socket.recv
        """
        received, self._unread = self._unread, b""
        return received

    def ignore(self, *_: Any) -> None:
        """
        Stand in for the methods that have no part in the reply
        """

    settimeout = send = close = ignore


class TestRegistrant:
    """
    Tests for finding who registered a domain and where
    """
    @pytest.mark.parametrize(
        ("domain",
         "text",
         "registrant",
         "country"),
        [
            ("person.com",
             PERSON_COM,
             "Jane Doe",
             "US"),
            ("company.com",
             COMPANY_COM,
             "Example Company",
             "US"),
            ("company.us",
             COMPANY_US,
             "Smith Company",
             "US"),
            ("company.io",
             COMPANY_IO,
             "Example Ltd",
             "GB"),
            ("company.in",
             COMPANY_IN,
             "Example Private Limited",
             "IN"),
            ("company.jp",
             COMPANY_JP,
             "Example Company, Limited",
             None),
            ("person.nz",
             PERSON_NZ,
             "Jane Kiwi",
             "NZ (NEW ZEALAND)"),
            ("person.is",
             PERSON_IS,
             "Jon Jonsson",
             None),
        ],
    )
    def test_registrant_is_found(
        self,
        whois_replies: Replies,
        domain: str,
        text: str,
        registrant: str,
        country: str | None
    ) -> None:
        """
        The organization comes first, then the person, then any other name
        """
        whois_replies[domain] = text
        result = lookup_whois(domain)
        assert result.error is None
        assert result.registrant == registrant
        assert result.registrant_country == country

    def test_registrar_is_not_taken_for_the_registrant(
        self,
        whois_replies: Replies
    ) -> None:
        """
        DNS Belgium hides the registrant, so none is reported for a .be domain
        """
        whois_replies["company.be"] = COMPANY_BE
        result = lookup_whois("company.be")
        assert result.error is None
        assert result.registrant is None

    @pytest.mark.parametrize(
        ("domain",
         "text",
         "registrant"),
        [
            ("company.hk",
             COMPANY_HK,
             "EXAMPLE HOLDINGS LIMITED"),
            ("company.co.uk",
             COMPANY_UK,
             "Example Ltd"),
            ("company.com.tw",
             COMPANY_TW,
             "Example Co., Ltd."),
        ],
    )
    def test_country_of_another_contact_is_not_reported(
        self,
        whois_replies: Replies,
        domain: str,
        text: str,
        registrant: str
    ) -> None:
        """
        No country is better than one from the wrong contact or from the next heading
        """
        whois_replies[domain] = text
        result = lookup_whois(domain)
        assert result.error is None
        assert result.registrant == registrant
        assert result.registrant_country is None


class TestRepeatedFields:
    """
    Tests for replies that hold a field more than once
    """
    @pytest.mark.parametrize(
        ("domain",
         "text",
         "registrant",
         "country"),
        [
            ("contacts.at",
             TWO_CONTACTS_AT,
             "Muster GmbH",
             "Austria"),
            ("replies.info",
             TWO_REPLIES_INFO,
             "Registry Copy Ltd",
             "GB"),
        ],
    )
    def test_first_value_is_shown(
        self,
        run: Run,
        whois_replies: Replies,
        domain: str,
        text: str,
        registrant: str,
        country: str
    ) -> None:
        """
        The registrant comes first in a reply, so later contacts are left out
        """
        whois_replies[domain] = text
        result = lookup_whois(domain)
        assert (result.registrant, result.registrant_country) == (registrant, country)

        table = run("whois", domain)
        assert table.exit_code == 0
        assert registrant in table.stdout
        assert country in table.stdout

    def test_dnssec_is_the_registry_value(self, whois_replies: Replies) -> None:
        """
        The registry decides whether a delegation is signed, not the registrar
        """
        whois_replies["signed.com"] = SIGNED_COM
        assert lookup_whois("signed.com").dnssec == "signedDelegation"

    def test_status_in_two_wordings_is_counted_once(
        self,
        run: Run,
        whois_replies: Replies
    ) -> None:
        """
        The registry and the registrar link the same status to different pages
        """
        whois_replies["locked.com"] = LOCKED_COM
        assert lookup_whois("locked.com").status == [
            "clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited",
            "clientTransferProhibited https://icann.org/epp#clientTransferProhibited",
        ]
        assert "2 statuses" in run("whois", "locked.com").stdout

    def test_statuses_that_start_alike_are_both_kept(
        self,
        whois_replies: Replies
    ) -> None:
        """
        Some registries write a status as a sentence, so its first word says little
        """
        whois_replies["withdrawn.cz"] = WITHDRAWN_CZ
        assert lookup_whois("withdrawn.cz").status == [
            "The domain is administratively kept out of zone",
            "The domain isn't generated in the zone",
        ]


class TestInternationalNames:
    """
    Tests for the name that is sent to the WHOIS server
    """
    @pytest.mark.parametrize(
        ("domain",
         "asked"),
        [
            ("faß.de",
             "xn--fa-hia.de"),
            ("www.βόλος.gr",
             "xn--nxasmm1c.gr"),
            ("bücher.de",
             "xn--bcher-kva.de"),
            ("\N{HOT BEVERAGE}.ws",
             "xn--53h.ws"),
            ("例.公司.cn",
             "xn--fsq.xn--55qx5d.cn"),
            ("пример.рф",
             "xn--e1afmkfd.xn--p1ai"),
        ],
    )
    def test_name_is_asked_as_a_browser_would(
        self,
        whois_replies: Replies,
        domain: str,
        asked: str
    ) -> None:
        """
        The registration shown belongs to the typed name, under any kind of suffix
        """
        whois_replies[asked] = ANY_DOMAIN
        assert lookup_whois(domain).error is None

    @pytest.mark.parametrize(
        "domain",
        ["faß\N{HOT BEVERAGE}.ws",
         "a\N{MONGOLIAN TODO SOFT HYPHEN}b.ws"]
    )
    def test_name_that_would_change_is_refused(self, domain: str) -> None:
        """
        A name that could only be asked as a different one is an error
        """
        result = lookup_whois(domain)
        assert result.error
        assert result.error.startswith("IDNA processing exception: ")


class TestMissingData:
    """
    Tests for replies that hold no registration
    """
    def test_reply_without_a_domain_name(self, whois_replies: Replies) -> None:
        """
        A reply that names no domain is reported as missing data
        """
        whois_replies["empty.com"] = "The queried object does not exist"
        result = lookup_whois("empty.com")
        assert result.error == "Domain not found or WHOIS data unavailable"


class TestConnections:
    """
    Tests for WHOIS servers that cannot be reached
    """
    @pytest.fixture(autouse = True)
    def servers(
        self,
        whois_replies: Replies,
        monkeypatch: pytest.MonkeyPatch
    ) -> Replies:
        """
        Let python-whois ask its servers, of which only the one of IANA is on
        """
        scripted = {IANA: f"whois: {REGISTRY}\n"}

        def get_socket(_: whois.NICClient) -> ScriptedSocket:
            return ScriptedSocket(scripted)

        monkeypatch.setattr(whois.NICClient, "whois_lookup", REAL_LOOKUP)
        monkeypatch.setattr(whois.NICClient, "get_socket", get_socket)
        return scripted

    @pytest.mark.parametrize("domain", ["example.de", "example.com"])
    def test_refused_connection_is_not_a_missing_domain(self, domain: str) -> None:
        """
        A blocked port must not look like a domain that is free to register
        """
        result = lookup_whois(domain)
        assert result.error
        assert "Connection refused" in result.error

    def test_registrar_that_is_off_does_not_hide_the_registry(
        self,
        servers: Replies
    ) -> None:
        """
        What the registry said is shown even if the server it refers to is gone
        """
        servers[REGISTRY] = f"{COMPANY_COM}Whois Server: whois.registrar.example\n"
        result = lookup_whois("company.com")
        assert result.error is None
        assert result.registrant == "Example Company"
