"""
ⒸAngelaMos | 2026
test_whois.py

Tests for reading WHOIS replies

Feeds hand-written replies in each registry's format through the real
python-whois parser, so the tests follow the field names that the library
really produces for a given domain ending.

Tests:
  TestRegistrant - registrant and country are found under every field name in use
  TestRepeatedFields - the first contact is shown, and statuses that start alike are all kept
  TestBlankFields - a field without a value does not get the text of the next line
  TestDnssec - the status is read from every reply that has one
  TestAskedName - the registered part of what was typed is on the wire
  TestInternationalNames - the name on the wire is the one that was typed
  TestMissingData - a reply without registration data is an error
  TestServerChoice - no ending is looked up at the registry of another one
  TestConnections - a server without an answer is named, and none can hold the tool
  TestRegistrar - the registrar fills gaps, and its failure hides nothing

Connects to:
  whois_lookup.py - lookup_whois(), ask_registrar(), and print_whois_result() exercised here
  whois_reader.py - READING_TIME is set low for replies that take far longer to read
  rdap_lookup.py - lookup_registration() turns what was typed into the name that is asked
  conftest.py - whois_replies supplies the raw text
"""

import dataclasses
import json
import time
from collections.abc import Callable
from datetime import UTC, datetime
from threading import Event
from typing import Any

import pytest
from typer.testing import Result

from dnslookup import whois_lookup, whois_reader
from dnslookup.rdap_lookup import lookup_registration
from dnslookup.whois_lookup import WhoisClient, WhoisResult, ask_registrar, lookup_whois
from tests.fake_network import (
    GAP,
    IANA_WHOIS,
    SLOW_REPLY,
    WHOIS_REGISTRY,
    Replies,
    refused,
)


Run = Callable[..., Result]

REGISTRAR = "whois.registrar.example"

REGISTRY_COM = f"""Domain Name: PERSON.COM
Registrar WHOIS Server: {REGISTRAR}
Updated Date: 2026-01-01T00:00:00Z
Creation Date: 2020-01-01T00:00:00Z
Registry Expiry Date: 2030-01-01T00:00:00Z
Registrar: Example Registrar, Inc.
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Name Server: NS1.EXAMPLE.NET
DNSSEC: signedDelegation
"""
REGISTRAR_COM = """Domain Name: person.com
Updated Date: 2026-01-02T00:00:00Z
Creation Date: 2020-01-02T00:00:00Z
Registrar Registration Expiration Date: 2030-01-02T00:00:00Z
Registrar: EXAMPLE REGISTRAR
Domain Status: clientHold (https://www.icann.org/epp#clientHold)
Registrant Name: Jane Doe
Registrant Organization:
Registrant Country: US
Name Server: ns2.example.net
DNSSEC: unsigned
"""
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
COMPANY_AI = """Domain Name: company.ai
Registrar: Example Registrar
Registrant Name: Jane Doe
Registrant Organization: Example Company
Registrant Street: 1 Example Road
Registrant Country: US
"""
COMPANY_JP = """Domain Information:
[Domain Name]                   COMPANY.JP

[Registrant]                    Example Company, Limited

[Name Server]                   ns1.example.net

[Created on]                    2001/01/01
[Expires on]                    2030/01/31
[Status]                        Active
"""
COMPANY_CO_JP = """Domain Information:
a. [Domain Name]                COMPANY.CO.JP
g. [Organization]               Example Company, Limited
p. [Name Server]                ns1.example.net
[State]                         Connected (2030/01/31)
"""
HEADING_JP = "Contact Information:"
CONTACT_JP = (
    "\r\n"
    f"{HEADING_JP}\r\n"
    "[Name]                          Example Company, Limited\r\n"
    "[Email]                         admin@example.com\r\n"
    "[Web Page]                      https://www.example.com/\r\n"
    "[Postal code]                   100-0001\r\n"
    "[Postal Address]                Example Building\r\n"
    "                                1-1 Example-cho\r\n"
    "                                Chiyoda-ku, Tokyo\r\n"
    "    Japan\r\n"
    "[Phone]                         03-0000-0000\r\n"
    "[Fax]                           03-0000-0001\r\n"
)
SLOW_JP = CONTACT_JP.replace(HEADING_JP, f"{HEADING_JP}\N{NO-BREAK SPACE}")
SLOW_EE = f"Domain:{'\n' * 50}name:{GAP * 8}status:{GAP * 8}registered:{GAP * 8}2020-01-01\n"
SLOW_LV = f"[Holder]\nType:{GAP * 4}Country:{GAP * 4}Name:{GAP * 4}\n"
SLOW_VE = f"Titular:{'\n' * 100}{GAP * 30}{', ' * 100}\n" * 6
SLOW_HK = "Please read this.\n" * 900
MISSING_JP = """[ JPRS database provides information on network administration. Its use is    ]
[ restricted to network administration purposes. For further information,     ]

No match!!

For IP address information, please refer to the following WHOIS servers:
    - JPNIC WHOIS (whois.nic.ad.jp)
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
SIGNED_COM = """Domain Name: SIGNED.COM
Registrar: Example Registrar, Inc.
DNSSEC: signedDelegation
"""
COMPANY_FI = """domain.............: company.fi
status.............: Registered
dnssec.............: no
"""
COMPANY_DK = """Domain:               company.dk
DNSSEC:               Signed delegation, no records
Status:               Active
"""
KEYS_MX = """Domain Name:       keys.mx
Created On:        2009-05-07
Registrar:         Example Registrar

DNSSEC DS Records:
   DS Record:      12345 8 2 0123456789ABCDEF
"""
WITHDRAWN_CZ = """domain:       withdrawn.cz
registrar:    REG-EXAMPLE
status:       The domain is administratively kept out of zone
status:       The domain isn't generated in the zone
"""
COMPANY_RF = """domain:        XN--E1AFMKFD.XN--P1AI
nserver:       ns1.example.net.
state:         REGISTERED, DELEGATED, VERIFIED
org:           Example Company
registrar:     EXAMPLE-RF
created:       2010-11-11T10:00:00Z
paid-till:     2030-11-11T10:00:00Z
"""
COMPANY_UA = """domain:           company.ua
status:           ok-until 20300131000000

% Registrar:
registrar:        ua.example
organization-loc: Example Registrar

% Registrant:
organization-loc: Example Company
country-loc:      UA
"""
ANY_DOMAIN = """Domain Name: any
Domain: any
[Domain Name] any
Registrar: Example Registrar
"""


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
    def test_first_value_is_shown(self, run: Run, whois_replies: Replies) -> None:
        """
        The registrant comes first in a reply, so later contacts are left out
        """
        whois_replies["contacts.at"] = TWO_CONTACTS_AT
        result = lookup_whois("contacts.at")
        assert result.registrant == "Muster GmbH"
        assert result.registrant_country == "Austria"

        table = run("whois", "contacts.at")
        assert table.exit_code == 0
        assert "Muster GmbH" in table.stdout
        assert "Austria" in table.stdout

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


class TestBlankFields:
    """
    Tests for replies that name a field and leave out its value
    """
    @pytest.mark.parametrize("line_end", ["\n", "\r\n"])
    @pytest.mark.parametrize(
        ("domain",
         "text",
         "value",
         "field",
         "shown"),
        [
            ("company.jp",
             COMPANY_JP,
             "ns1.example.net",
             "name_servers",
             []),
            ("company.jp",
             COMPANY_JP,
             "2030/01/31",
             "expiration_date",
             None),
            ("company.co.jp",
             COMPANY_CO_JP,
             "ns1.example.net",
             "name_servers",
             []),
            ("company.ai",
             COMPANY_AI,
             "Example Company",
             "registrant",
             "Jane Doe"),
        ],
    )
    def test_next_line_is_not_the_value(
        self,
        whois_replies: Replies,
        domain: str,
        text: str,
        value: str,
        field: str,
        shown: Any,
        line_end: str
    ) -> None:
        """
        A suspended domain has no nameserver, and a person has no organization
        """
        reply = text.replace("\n", line_end)
        whois_replies[domain] = reply
        complete = lookup_whois(domain)

        whois_replies[domain] = reply.replace(value, "")
        assert lookup_whois(domain) == dataclasses.replace(complete, **{field: shown})

    def test_sentence_is_not_a_field(self, whois_replies: Replies) -> None:
        """
        What a registry says about a missing domain is shown to the last line
        """
        whois_replies["missing.jp"] = MISSING_JP
        assert lookup_whois("missing.jp").error == MISSING_JP


class TestDnssec:
    """
    Tests for whether the delegation of a domain is signed
    """
    @pytest.mark.parametrize("ending", ["com", "io", "ai", "us", "info"])
    @pytest.mark.parametrize("indent", ["", "   ", "\t"])
    def test_registry_value_is_read(
        self,
        whois_replies: Replies,
        ending: str,
        indent: str
    ) -> None:
        """
        Most parsers of python-whois skip the line, although the registries send it
        """
        domain = f"signed.{ending}"
        text = SIGNED_COM.replace("SIGNED.COM", domain.upper())
        whois_replies[domain] = text.replace("DNSSEC", f"{indent}DNSSEC")
        assert lookup_whois(domain).dnssec == "signedDelegation"

    @pytest.mark.parametrize(
        ("domain",
         "text",
         "dnssec"),
        [
            ("company.fi",
             COMPANY_FI,
             "no"),
            ("company.dk",
             COMPANY_DK,
             "Signed delegation, no records"),
        ],
    )
    def test_registry_with_words_of_its_own_is_quoted(
        self,
        whois_replies: Replies,
        domain: str,
        text: str,
        dnssec: str
    ) -> None:
        """
        A parser that knows the line of its registry knows where the value ends as well
        """
        whois_replies[domain] = text
        assert lookup_whois(domain).dnssec == dnssec

    def test_heading_is_not_a_status(self, whois_replies: Replies) -> None:
        """
        A reply can list keys under a heading and say nothing about their state
        """
        whois_replies["keys.mx"] = KEYS_MX
        result = lookup_whois("keys.mx")
        assert result.error is None
        assert result.dnssec is None


class TestAskedName:
    """
    Tests for the name that is sent when more or something else was typed
    """
    @pytest.mark.parametrize(
        ("typed",
         "asked"),
        [
            ("www.example.com",
             "example.com"),
            ("WWW.Example.COM.",
             "example.com"),
            ("www.example.co.uk",
             "example.co.uk"),
            ("my-site.github.io",
             "github.io"),
            ("www.city.sapporo.jp",
             "city.sapporo.jp"),
            ("www.company.newending",
             "company.newending"),
            ("xn--zzzzzz.example.de",
             "example.de"),
            ("https://www.example.com:8443/about",
             "example.com"),
        ],
    )
    def test_registered_part_is_asked_for(
        self,
        whois_replies: Replies,
        typed: str,
        asked: str
    ) -> None:
        """
        A registry knows no subdomain, and an ending that a company offers is a domain
        """
        whois_replies[asked] = ANY_DOMAIN
        result = lookup_registration(typed)
        assert result.error is None
        assert result.domain == typed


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
            ("faß\N{HOT BEVERAGE}.ws",
             "xn--fa-hia8129a.ws"),
            ("例.公司.cn",
             "xn--fsq.xn--55qx5d.cn"),
            ("www.xn--fsq.xn--55qx5d.cn",
             "xn--fsq.xn--55qx5d.cn"),
            ("пример.рф",
             "xn--e1afmkfd.xn--p1ai"),
            ("ᏣᎳᎩ.ws",
             "xn--f9dt7l.ws"),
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
        assert lookup_registration(domain).error is None

    @pytest.mark.parametrize(
        "domain",
        ["xn--f9dt7l.ws",
         "xn--1-znc0alp.ws",
         "xn--hqbpi0jcw.ws"],
        ids = ["Cherokee",
               "Arabic with a digit",
               "Dhivehi"],
    )
    def test_encoded_name_is_asked_as_it_was_typed(
        self,
        whois_replies: Replies,
        domain: str
    ) -> None:
        """
        IDNA 2003 has another encoding for the first name and none for the other two
        """
        whois_replies[domain] = ANY_DOMAIN
        assert lookup_registration(domain).error is None

    @pytest.mark.parametrize("domain", ["пример.рф", "xn--e1afmkfd.xn--p1ai"])
    def test_reply_is_read_in_the_format_of_the_ending(
        self,
        whois_replies: Replies,
        domain: str
    ) -> None:
        """
        python-whois knows the format of this registry under the ending in Unicode
        """
        whois_replies["xn--e1afmkfd.xn--p1ai"] = COMPANY_RF
        result = lookup_registration(domain)
        assert result.error is None
        assert result.registrar == "EXAMPLE-RF"
        assert result.registrant == "Example Company"

    @pytest.mark.parametrize(
        "domain",
        ["\N{HOT BEVERAGE}\N{TRADE MARK SIGN}.ws",
         "exam\N{NO-BREAK SPACE}ple.ws"]
    )
    def test_name_that_would_change_is_refused(self, domain: str) -> None:
        """
        The registration of a similar name must not be shown under the one that was typed
        """
        result = lookup_registration(domain)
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

    def test_missing_list_is_empty_in_the_json(
        self,
        run: Run,
        whois_replies: Replies
    ) -> None:
        """
        A script can go through the statuses of any domain, also if it has none
        """
        whois_replies["person.com"] = PERSON_COM
        data = json.loads(run("whois", "person.com", "--json").stdout)
        assert (data["status"], data["name_servers"]) == ([], [])

    @pytest.mark.parametrize("name", ["missing.com", "a[b.com"])
    def test_registry_without_a_match(self, whois_replies: Replies, name: str) -> None:
        """
        What the registry says is shown, whatever characters are in the name
        """
        whois_replies[name] = f'No match for "{name.upper()}".'
        assert lookup_whois(name).error == f'No match for "{name.upper()}".'

    @pytest.mark.parametrize("reply", ["", "\r\n"])
    def test_empty_reply(self, whois_replies: Replies, reply: str) -> None:
        """
        A server that has had too many questions may hang up without a word
        """
        whois_replies["company.io"] = reply
        assert lookup_whois("company.io").error == (
            f"{WHOIS_REGISTRY} gave no usable answer: it sent an empty reply"
        )

    def test_empty_reply_of_iana(self, whois_replies: Replies) -> None:
        """
        A question that IANA did not answer says nothing about the ending
        """
        whois_replies[IANA_WHOIS] = ""
        assert lookup_whois("company.io").error == (
            f"{IANA_WHOIS} gave no usable answer: it sent an empty reply"
        )

    @pytest.mark.parametrize("name", ["company.mil", "localhost", "id"])
    def test_name_that_no_registry_has(self, whois_replies: Replies, name: str) -> None:
        """
        Nobody can be asked about an unknown ending, or about a name that has none
        """
        whois_replies["mil"] = "domain: MIL\nremarks: No whois: ask by phone\n"
        assert lookup_whois(name) is None


class TestServerChoice:
    """
    Tests for finding the server that is responsible for an ending
    """
    @pytest.mark.parametrize(
        "domain",
        [
            "company.android",
            "company.bid",
            "company.madrid",
            "company.pid",
            "company.ruhr",
            "company.bz",
            "company.city",
            "company.group",
            "company.style",
            "company.xn--p1acf",
        ],
    )
    def test_iana_is_asked_where_python_whois_has_the_wrong_server(
        self,
        whois_replies: Replies,
        domain: str
    ) -> None:
        """
        The registry of Indonesia knows .id, and would call every .bid domain missing
        """
        whois_replies[WHOIS_REGISTRY] = ANY_DOMAIN
        result = lookup_whois(domain)
        assert result.error is None
        assert result.registrar == "Example Registrar"

    @pytest.mark.parametrize(
        ("domain",
         "server"),
        [
            ("company.id",
             "whois.pandi.or.id"),
            ("company.co.id",
             "whois.pandi.or.id"),
            ("company.hr",
             "whois.dns.hr"),
            ("company.de",
             "whois.denic.de"),
        ],
    )
    def test_server_that_python_whois_knows_is_asked_without_iana(
        self,
        whois_replies: Replies,
        domain: str,
        server: str
    ) -> None:
        """
        An ending with a server of its own does not depend on IANA
        """
        whois_replies[IANA_WHOIS] = refused()
        result = lookup_whois(domain)
        assert result.error == f"{server} gave no usable answer: {refused()}"

    def test_ending_that_iana_has_no_server_for_is_left_alone(
        self,
        whois_replies: Replies
    ) -> None:
        """
        A registry without WHOIS is no reason to ask the one of another ending
        """
        whois_replies["bz"] = "domain: BZ\nstatus: ACTIVE\n"
        assert lookup_whois("company.bz") is None

    @pytest.mark.parametrize("name", ["3.400", "1.8", r"b.a\."])
    def test_end_that_is_no_ending_has_no_registry(self, name: str) -> None:
        """
        A mistyped address ends with a number, and the registry of addresses has no domains
        """
        assert lookup_whois(name) is None


class TestConnections:
    """
    Tests for WHOIS servers that give no answer
    """
    @pytest.mark.parametrize(
        ("domain",
         "server"),
        [("example.de",
          "whois.denic.de"),
         ("example.com",
          WHOIS_REGISTRY)],
    )
    def test_refused_connection_is_not_a_missing_domain(
        self,
        caplog: pytest.LogCaptureFixture,
        domain: str,
        server: str
    ) -> None:
        """
        A blocked port is reported once, and python-whois adds no message of its own
        """
        result = lookup_whois(domain)
        assert result.error == f"{server} gave no usable answer: {refused()}"
        assert caplog.records == []

    def test_iana_that_is_off_is_named(self, whois_replies: Replies) -> None:
        """
        Without IANA nobody knows which server to ask for most endings
        """
        whois_replies[IANA_WHOIS] = refused()
        result = lookup_whois("example.com")
        assert result.error == f"{IANA_WHOIS} gave no usable answer: {refused()}"

    def test_server_that_never_finishes_is_given_up(
        self,
        monkeypatch: pytest.MonkeyPatch,
        whois_replies: Replies,
        endless: Event
    ) -> None:
        """
        A server gets a limited time for its whole reply, however busy it looks
        """
        monkeypatch.setattr(whois_lookup, "DEADLINE", 0.01)
        whois_replies["company.de"] = endless
        error = lookup_whois("company.de").error
        assert error
        assert "gave no usable answer: no complete reply within 0.01 seconds" in error

    def test_iana_that_never_finishes_is_given_up(
        self,
        monkeypatch: pytest.MonkeyPatch,
        whois_replies: Replies,
        endless: Event
    ) -> None:
        """
        The question for the right server has the same limit as the one that follows
        """
        monkeypatch.setattr(whois_lookup, "DEADLINE", 0.01)
        whois_replies[IANA_WHOIS] = endless
        assert lookup_whois("company.com").error == (
            f"{IANA_WHOIS} gave no usable answer: no complete reply within 0.01 seconds"
        )

    def test_reply_that_is_far_too_long_is_not_read(
        self,
        whois_replies: Replies
    ) -> None:
        """
        A registry needs a few thousand characters, and nobody wants to be shown a megabyte
        """
        whois_replies["company.com"] = COMPANY_COM + "Please read this.\n" * 4_000
        assert lookup_whois("company.com").error == (
            f"{WHOIS_REGISTRY} gave no usable answer: it sent more than 65536 characters"
        )

    def test_terms_of_use_do_not_make_a_reply_too_long(
        self,
        whois_replies: Replies
    ) -> None:
        """
        Many registries send more of them than of anything else
        """
        whois_replies["company.com"] = COMPANY_COM + "Please read this.\n" * 3_000
        assert lookup_whois("company.com").registrant == "Example Company"

    @pytest.mark.parametrize(
        ("domain",
         "server",
         "text"),
        [
            ("company.eu",
             WHOIS_REGISTRY,
             SLOW_REPLY),
            ("company.ee",
             WHOIS_REGISTRY,
             SLOW_EE),
            ("company.lv",
             WHOIS_REGISTRY,
             SLOW_LV),
            ("company.ve",
             WHOIS_REGISTRY,
             SLOW_VE),
            ("company.hk",
             "whois.hkirc.hk",
             SLOW_HK),
            ("company.jp",
             "whois.jprs.jp",
             SLOW_JP),
        ],
        ids = ["eu",
               "ee",
               "lv",
               "ve",
               "hk",
               "jp"],
    )
    def test_reply_cannot_hold_the_tool(
        self,
        monkeypatch: pytest.MonkeyPatch,
        whois_replies: Replies,
        domain: str,
        server: str,
        text: str
    ) -> None:
        """
        The library takes far longer than the limit for each of these texts
        """
        monkeypatch.setattr(whois_reader, "READING_TIME", 0.5)
        whois_replies[domain] = text
        assert lookup_whois(domain).error == (
            f"{server} gave no usable answer: its reply takes too long to read"
        )

    def test_address_in_an_ordinary_reply_is_no_problem(
        self,
        whois_replies: Replies
    ) -> None:
        """
        The registry of Japan sends one with many domains, and the library would take too long
        """
        whois_replies["company.jp"] = COMPANY_JP
        expected = lookup_whois("company.jp")
        whois_replies["company.jp"] = COMPANY_JP + CONTACT_JP
        assert lookup_whois("company.jp") == expected

    def test_iana_cannot_hold_the_tool(self, whois_replies: Replies) -> None:
        """
        The tool searches this reply itself, so there is no process that could be stopped
        """
        whois_replies[IANA_WHOIS] = "% " + "whois: " * 9_000
        start = time.process_time()
        assert lookup_whois("company.io") is None
        assert time.process_time() - start < 1


class TestRegistrar:
    """
    Tests for asking the registrar for what the registry leaves out
    """
    def test_registrar_adds_to_the_registry(self, whois_replies: Replies) -> None:
        """
        The registry stays the source of everything that it does publish
        """
        whois_replies["person.com"] = REGISTRY_COM
        whois_replies[REGISTRAR] = REGISTRAR_COM
        assert lookup_whois("person.com") == WhoisResult(
            domain = "person.com",
            registrar = "Example Registrar, Inc.",
            creation_date = datetime(2020,
                                     1,
                                     1,
                                     tzinfo = UTC),
            expiration_date = datetime(2030,
                                       1,
                                       1,
                                       tzinfo = UTC),
            updated_date = datetime(2026,
                                    1,
                                    1,
                                    tzinfo = UTC),
            status = [
                "clientTransferProhibited https://icann.org/epp#clientTransferProhibited"
            ],
            name_servers = ["ns1.example.net"],
            registrant = "Jane Doe",
            registrant_country = "US",
            dnssec = "signedDelegation",
        )

    @pytest.mark.parametrize(
        ("known",
         "registrant",
         "country"),
        [
            ("Registrant Organization: Registry Copy\n",
             "Registry Copy",
             "US"),
            ("Registrant Country: GB\n",
             "Jane Doe",
             "GB"),
        ],
        ids = ["name only",
               "country only"],
    )
    def test_registrar_fills_a_gap_and_replaces_nothing(
        self,
        whois_replies: Replies,
        known: str,
        registrant: str,
        country: str
    ) -> None:
        """
        A registrar that has something else on record does not have the last word
        """
        whois_replies["person.com"] = REGISTRY_COM + known
        whois_replies[REGISTRAR] = REGISTRAR_COM
        result = lookup_whois("person.com")
        assert (result.registrant, result.registrant_country) == (registrant, country)

    def test_registrar_is_not_asked_without_a_reason(
        self,
        whois_replies: Replies
    ) -> None:
        """
        A registrar that is off is no problem if there is nothing to ask it for
        """
        known = "Registrant Organization: Registry Copy\nRegistrant Country: GB\n"
        whois_replies["person.com"] = REGISTRY_COM + known
        whois_replies[REGISTRAR] = refused()
        result = lookup_whois("person.com")
        assert (result.registrant, result.registrant_country) == ("Registry Copy", "GB")
        assert result.warnings == []

    @pytest.mark.parametrize("name", ["company.org", "company.io"])
    @pytest.mark.parametrize(
        "line",
        [
            f"   Registrar WHOIS Server: {REGISTRAR}",
            f"Registrar WHOIS Server: http://{REGISTRAR}",
            f"Registrar WHOIS Server: {REGISTRAR}/",
            f"Whois Server:{REGISTRAR}",
        ],
        ids = ["indented",
               "URL",
               "slash at the end",
               "short"],
    )
    def test_server_of_the_registrar_is_found_in_any_form(
        self,
        whois_replies: Replies,
        line: str,
        name: str
    ) -> None:
        """
        A registrar that is not asked would leave a gap that looks like a hidden owner
        """
        reply = REGISTRY_COM.replace("PERSON.COM", name)
        whois_replies[name] = reply.replace(
            f"Registrar WHOIS Server: {REGISTRAR}",
            line
        )
        whois_replies[REGISTRAR] = COMPANY_COM
        result = lookup_whois(name)
        assert result.registrant == "Example Company"
        assert result.registrant_country == "US"

    @pytest.mark.parametrize("text", ["NIRA", "not defined"])
    def test_word_that_is_no_server_name_is_not_asked(
        self,
        whois_replies: Replies,
        text: str
    ) -> None:
        """
        Some registries write something else where others name the registrar's server
        """
        whois_replies["person.com"] = REGISTRY_COM.replace(REGISTRAR, text)
        whois_replies[text.split()[0]] = refused()
        result = lookup_whois("person.com")
        assert (result.error, result.warnings) == (None, [])

    @pytest.mark.parametrize(
        ("reply",
         "reason"),
        [
            (refused(),
             str(refused())),
            (TypeError("encoding of hostname failed"),
             "encoding of hostname failed"),
            ("",
             "it sent an empty reply"),
            (
                'No match for "PERSON.COM".\r\nTerms of use: ...',
                "it sent no record of person.com\n"
            ),
            (
                "The queried object does not exist:\r\n",
                "it sent no record of person.com\n",
            ),
            (
                REGISTRAR_COM.replace("2020-01-02",
                                      "0000-00-00"),
                "Unknown date format: 0000-00-00T00:00:00Z",
            ),
            ('Look it up with "=xxx"',
             "maximum recursion depth exceeded"),
        ],
        ids = [
            "off",
            "name that is no host name",
            "empty",
            "not found",
            "not found in other words",
            "date that is none",
            "request to ask again",
        ],
    )
    def test_registrar_without_an_answer_hides_nothing(
        self,
        run: Run,
        whois_replies: Replies,
        reply: str | Exception,
        reason: str
    ) -> None:
        """
        What the registry said is shown, and a warning says what may be missing from it
        """
        whois_replies["person.com"] = REGISTRY_COM
        whois_replies[REGISTRAR] = reply
        result = run("whois", "person.com", "--json", width = 200)
        assert result.exit_code == 0

        data = json.loads(result.stdout)
        assert data["registrar"] == "Example Registrar, Inc."
        assert data["creation_date"] == "2020-01-01T00:00:00+00:00"
        assert (data["registrant"], data["error"]) == (None, None)
        assert (
            "Warning: The registrant may be missing or incomplete. "
            f"{REGISTRAR} gave no usable answer: {reason}"
        ) in result.stderr

    def test_registrar_cannot_hold_the_tool(
        self,
        monkeypatch: pytest.MonkeyPatch,
        whois_replies: Replies
    ) -> None:
        """
        The search for a mail address in a word of this length takes far longer than the limit
        """
        monkeypatch.setattr(whois_reader, "READING_TIME", 0.5)
        whois_replies[REGISTRAR] = "a" * 60_000
        result = WhoisResult(domain = "person.com")
        ask_registrar(WhoisClient(), REGISTRAR, result)
        assert result.warnings == [
            "The registrant may be missing or incomplete. "
            f"{REGISTRAR} gave no usable answer: its reply takes too long to read"
        ]

    def test_registrar_that_hides_the_registrant_is_no_problem(
        self,
        whois_replies: Replies
    ) -> None:
        """
        An owner who is hidden everywhere is an answer and needs no warning
        """
        whois_replies["person.com"] = REGISTRY_COM
        whois_replies[REGISTRAR] = "Domain Name: person.com\nRegistrant Name:\n"
        result = lookup_whois("person.com")
        assert (result.registrant, result.error, result.warnings) == (None, None, [])
