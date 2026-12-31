"""
ⒸAngelaMos | 2026
test_rdap.py

Tests for registrations that are looked up over RDAP

Feeds hand-written replies in the form that registries send through the real
HTTP client, so the tests cover the request, redirects, and status codes as
well as the reading of a record.

Tests:
  TestRecord - every fact reads the same as in a WHOIS reply
  TestContacts - companies, people, countries, and contacts that are hidden
  TestRegistrar - the registrar is asked for what the registry leaves out
  TestAskedName - the part of a typed name that was registered is what is asked for
  TestServerChoice - the server comes from IANA's list and is asked over HTTPS
  TestSecondChoice - WHOIS takes over, unless RDAP has no record of the domain
  TestFailures - the error names the reason of each service that gave no answer
  TestServerListCopy - IANA's list is kept for as long as IANA allows

Connects to:
  rdap_lookup.py - lookup_registration() exercised here
  conftest.py - web holds the pages, whois_replies the replies of the second choice
"""

import dataclasses
import json
import os
import ssl
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from http import HTTPStatus
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import dns.reversename
import pytest
from typer.testing import Result

from dnslookup import rdap_lookup, whois_lookup
from dnslookup.rdap_lookup import (
    MAX_REPLY_SIZE,
    SERVER_LIST_URL,
    TIMEOUT,
    RdapError,
    load_record,
    lookup_registration,
)
from dnslookup.whois_lookup import WhoisResult
from tests.fake_network import (
    SYSTEM_RESOLVER,
    WHOIS_REGISTRY,
    FakeNetwork,
    FakeWeb,
    Replies,
    answers,
    page,
    refused,
)


Run = Callable[..., Result]
Json = dict[str, Any]

REGISTRY = "https://rdap.registry.example/"
OTHER_REGISTRY = "https://rdap.other-registry.example/"
COMPANY_URL = "https://rdap.registry.example/domain/company.dev"
MOVED_URL = "https://rdap.other-registry.example/domain/company.dev"
REGISTRAR_URL = "https://rdap.registrar.example/domain/company.dev"
WEBSITE_URL = "https://www.registrar.example/"
RDAP_TYPE = "application/rdap+json"

COMPANY = json.loads(
    """
    {
      "rdapConformance": ["rdap_level_0"],
      "objectClassName": "domain",
      "handle": "2E35D5AB3-DEV",
      "ldhName": "company.dev",
      "links": [
        {
          "rel": "self",
          "type": "application/rdap+json",
          "href": "https://rdap.registry.example/domain/company.dev"
        },
        {
          "rel": "related",
          "type": "application/rdap+json",
          "href": "https://rdap.registrar.example/domain/company.dev"
        }
      ],
      "status": ["client transfer prohibited", "active"],
      "events": [
        {"eventAction": "last update of RDAP database", "eventDate": "2026-12-26T15:38:22.901Z"},
        {"eventAction": "registration", "eventDate": "2018-10-29T15:57:39.435Z"},
        {"eventAction": "expiration", "eventDate": "2027-10-29T15:57:39.435Z"},
        {"eventAction": "last changed", "eventDate": "2026-10-03T10:22:38.601Z"}
      ],
      "entities": [
        {
          "objectClassName": "entity",
          "handle": "9999",
          "roles": ["registrar"],
          "vcardArray": ["vcard", [
            ["version", {}, "text", "4.0"],
            ["fn", {}, "text", "Example Registrar, Inc."]
          ]],
          "entities": [
            {
              "objectClassName": "entity",
              "roles": ["abuse"],
              "vcardArray": ["vcard", [
                ["version", {}, "text", "4.0"],
                ["fn", {}, "text", "Abuse Desk"]
              ]]
            }
          ]
        },
        {
          "objectClassName": "entity",
          "roles": ["registrant"],
          "vcardArray": ["vcard", [
            ["version", {}, "text", "4.0"],
            ["fn", {}, "text", "Jane Doe"],
            ["org", {"type": "work"}, "text", "Example Company"],
            ["adr", {"cc": "US"}, "text", ["", "", ["1 Example Road", ""], "Example City", "", "10001", ""]]
          ]]
        }
      ],
      "nameservers": [
        {"objectClassName": "nameserver", "ldhName": "NS1.EXAMPLE.NET"},
        {"objectClassName": "nameserver", "ldhName": "ns2.example.net."}
      ],
      "secureDNS": {"delegationSigned": true}
    }
    """
)
REGISTRAR_CONTACT, COMPANY_CONTACT = COMPANY["entities"]
COMPANY_WHOIS = """Domain Name: company.dev
Registrar: Example Registrar, Inc.
Updated Date: 2026-10-03T10:22:38Z
Creation Date: 2018-10-29T15:57:39Z
Registry Expiry Date: 2027-10-29T15:57:39Z
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Domain Status: ok https://icann.org/epp#ok
Registrant Name: Jane Doe
Registrant Organization: Example Company
Registrant Country: US
Name Server: NS1.EXAMPLE.NET
Name Server: NS2.EXAMPLE.NET
DNSSEC: signedDelegation
"""
SHOP_PP_UA = """Domain Name: SHOP.PP.UA
Sponsoring Registrar: Example Registrar
Registrant Organization: Example Shop
Created On: 01-Jan-2020 00:00:00 UTC
"""
COMPANY_RESULT = WhoisResult(
    domain = "company.dev",
    registrar = "Example Registrar, Inc.",
    creation_date = datetime.fromisoformat("2018-10-29T15:57:39Z"),
    expiration_date = datetime.fromisoformat("2027-10-29T15:57:39Z"),
    updated_date = datetime.fromisoformat("2026-10-03T10:22:38Z"),
    status = [
        "clientTransferProhibited https://icann.org/epp#clientTransferProhibited",
        "ok https://icann.org/epp#ok",
    ],
    name_servers = ["ns1.example.net",
                    "ns2.example.net"],
    registrant = "Example Company",
    registrant_country = "US",
    dnssec = "signedDelegation",
)
COMPANY_TABLE = [
    "Registrar │ Example Registrar, Inc.",
    "Registrant │ Example Company",
    "Country │ US",
    "Created │ 2018-10-29",
    "Expires │ 2027-10-29",
    "Updated │ 2026-10-03",
    "Status │ 2 statuses",
    "Name Servers │ ns1.example.net",
    "ns2.example.net",
    "DNSSEC │ signedDelegation",
]
COMPANY_JSON = """
{
  "domain": "company.dev",
  "registrar": "Example Registrar, Inc.",
  "creation_date": "2018-10-29T15:57:39+00:00",
  "expiration_date": "2027-10-29T15:57:39+00:00",
  "updated_date": "2026-10-03T10:22:38+00:00",
  "status": [
    "clientTransferProhibited https://icann.org/epp#clientTransferProhibited",
    "ok https://icann.org/epp#ok"
  ],
  "name_servers": ["ns1.example.net", "ns2.example.net"],
  "registrant": "Example Company",
  "registrant_country": "US",
  "dnssec": "signedDelegation",
  "error": null
}
"""

RFC_8056 = """
addPeriod = add period
autoRenewPeriod = auto renew period
clientDeleteProhibited = client delete prohibited
clientHold = client hold
clientRenewProhibited = client renew prohibited
clientTransferProhibited = client transfer prohibited
clientUpdateProhibited = client update prohibited
inactive = inactive
ok = active
pendingCreate = pending create
pendingDelete = pending delete
pendingRenew = pending renew
pendingRestore = pending restore
pendingTransfer = pending transfer
pendingUpdate = pending update
redemptionPeriod = redemption period
renewPeriod = renew period
serverDeleteProhibited = server delete prohibited
serverRenewProhibited = server renew prohibited
serverTransferProhibited = server transfer prohibited
serverUpdateProhibited = server update prohibited
serverHold = server hold
transferPeriod = transfer period
"""

REDIRECTS = [
    HTTPStatus.MOVED_PERMANENTLY,
    HTTPStatus.FOUND,
    HTTPStatus.SEE_OTHER,
    HTTPStatus.TEMPORARY_REDIRECT,
    HTTPStatus.PERMANENT_REDIRECT,
]
REFUSED_ADDRESSES = [
    "http://rdap.other-registry.example/domain/company.dev",
    "about:blank",
    "file:///etc/hostname",
]
NO_WHOIS_SERVER = "status: ACTIVE\n"
NO_NAME_RESOLUTION = "[Errno -3] Temporary failure in name resolution"


def company(**members: Any) -> Json:
    """
    Build the record of the company with some of its members replaced
    """
    return COMPANY | members


def related(url: str, **members: Any) -> Json:
    """
    Build the link that leads from the record of a domain to something else about it
    """
    return {"rel": "related", "href": url, **members}


def server_list(*addresses: str,
                endings: tuple[str,
                               ...] = ("dev",
                                       )) -> Json:
    """
    Build IANA's list with one service, which has the given addresses
    """
    return {"version": "1.0", "services": [[endings, addresses]]}


def without_encryption(url: str) -> str:
    """
    Turn an address into the one that anybody on the way can read and answer
    """
    return url.replace("https://", "http://")


def use_proxy(monkeypatch: pytest.MonkeyPatch, variable: str, address: str) -> None:
    """
    Name a proxy for one scheme, and drop those that the machine may have
    """
    for name in ("no_proxy", "http_proxy", "https_proxy"):
        monkeypatch.delenv(name, raising = False)
        monkeypatch.delenv(name.upper(), raising = False)
    monkeypatch.setenv(variable, address)


@pytest.fixture(autouse = True)
def registry(web: FakeWeb) -> None:
    """
    Script a registry that stands in IANA's list and knows one domain
    """
    web.pages[SERVER_LIST_URL] = page(server_list(REGISTRY))
    web.pages[COMPANY_URL] = page(COMPANY)


class TestRecord:
    """
    Tests for reading the record of a domain
    """
    @pytest.mark.parametrize("service", ["RDAP", "WHOIS"])
    def test_registration_reads_the_same_over_both_services(
        self,
        web: FakeWeb,
        whois_replies: Replies,
        service: str
    ) -> None:
        """
        Nobody has to know which service has answered
        """
        if service == "WHOIS":
            web.pages[SERVER_LIST_URL] = page({"services": []})
            whois_replies["company.dev"] = COMPANY_WHOIS
        assert lookup_registration("company.dev") == COMPANY_RESULT

    def test_table_shows_the_record(self, run: Run) -> None:
        """
        The command prints a record like any WHOIS reply and exits with 0
        """
        result = run("whois", "company.dev")
        assert result.exit_code == 0

        rows = [line.strip("│ ") for line in result.stdout.splitlines() if "│" in line]
        assert [" ".join(row.split()) for row in rows] == COMPANY_TABLE

    def test_json_has_the_fields_that_scripts_rely_on(self, run: Run) -> None:
        """
        The names and the types stay the same, whichever service has answered
        """
        result = run("whois", "company.dev", "--json")
        assert json.loads(result.stdout) == json.loads(COMPANY_JSON)

    def test_status_has_the_name_that_whois_uses(self, web: FakeWeb) -> None:
        """
        ICANN has an explanation for every status that the RFC gives to a domain
        """
        pairs = [line.split(" = ") for line in RFC_8056.split("\n") if line]
        web.pages[COMPANY_URL] = page(company(status = [sent for _, sent in pairs]))
        assert lookup_registration("company.dev").status == [
            f"{name} https://icann.org/epp#{name}" for name, _ in pairs
        ]

    @pytest.mark.parametrize(
        ("sent",
         "shown"),
        [
            ("server recover prohibited",
             "serverRecoverProhibited"),
            ("pending delete restorable",
             "pendingDeleteRestorable"),
        ],
    )
    def test_status_that_icann_does_not_explain_has_no_link(
        self,
        web: FakeWeb,
        sent: str,
        shown: str
    ) -> None:
        """
        A registry can have a status of its own, which it names by the same pattern
        """
        web.pages[COMPANY_URL] = page(company(status = [sent]))
        assert lookup_registration("company.dev").status == [shown]

    def test_text_that_shows_nothing_is_left_out(self, web: FakeWeb) -> None:
        """
        A space in place of a text would become a line in the table without a value
        """
        blank = json.loads(
            """
            {
              "status": [" ", "active"],
              "nameservers": [{"ldhName": "\\n"}, {"ldhName": " ns1.example.net. "}],
              "entities": [{"roles": ["registrar"], "handle": " "}]
            }
            """
        )
        web.pages[COMPANY_URL] = page(company(**blank))
        result = lookup_registration("company.dev")
        assert result.status == ["ok https://icann.org/epp#ok"]
        assert result.name_servers == ["ns1.example.net"]
        assert result.registrar is None

    @pytest.mark.parametrize(
        ("sent",
         "read"),
        [
            ("2018-10-29T15:57:39.435Z",
             "2018-10-29T15:57:39+00:00"),
            ("2018-10-29T15:57:39.989082185Z",
             "2018-10-29T15:57:39+00:00"),
            ("2018-10-29T17:57:39+02:00",
             "2018-10-29T17:57:39+02:00"),
            ("2018-10-29",
             "2018-10-29T00:00:00+00:00"),
            ("soon",
             None),
        ],
    )
    def test_date_has_whole_seconds_and_an_offset(
        self,
        run: Run,
        web: FakeWeb,
        sent: str,
        read: str | None
    ) -> None:
        """
        A date in the JSON always has the same form, however precise the registry is
        """
        events = [{"eventAction": "registration", "eventDate": sent}]
        web.pages[COMPANY_URL] = page(company(events = events))
        result = run("whois", "company.dev", "--json")
        assert json.loads(result.stdout)["creation_date"] == read

    def test_age_of_the_database_is_not_the_last_change(self, web: FakeWeb) -> None:
        """
        A server says how fresh its data is in the same list as what happened to the domain
        """
        web.pages[COMPANY_URL] = page(company(events = COMPANY["events"][: 1]))
        assert lookup_registration("company.dev").updated_date is None

    @pytest.mark.parametrize(
        ("signed",
         "shown"),
        [(True,
          "signedDelegation"),
         (False,
          "unsigned"),
         (None,
          None)],
    )
    def test_dnssec_is_about_the_delegation(
        self,
        web: FakeWeb,
        signed: bool | None,
        shown: str | None
    ) -> None:
        """
        The registry signs its own zone whether or not the domain in it is signed
        """
        secure_dns = {"zoneSigned": True, "delegationSigned": signed}
        web.pages[COMPANY_URL] = page(company(secureDNS = secure_dns))
        assert lookup_registration("company.dev").dnssec == shown

    @pytest.mark.parametrize("member", ["links", "status", "events", "nameservers"])
    def test_malformed_member_hides_no_other(self, web: FakeWeb, member: str) -> None:
        """
        A mistake in one part of a record does not cost the rest of it
        """
        for junk in (None, True, 7, "text", {}, [None], [7], [[]], [{}], [{"rel": 7}]):
            web.pages[COMPANY_URL] = page(company(**{member: junk}))
            result = lookup_registration("company.dev")
            assert result.error is None
            assert result.registrar == COMPANY_RESULT.registrar
            assert result.registrant == COMPANY_RESULT.registrant
            assert result.dnssec == COMPANY_RESULT.dnssec


class TestContacts:
    """
    Tests for finding the registrar, the registrant, and the country in contact cards
    """
    @pytest.mark.parametrize(
        ("card",
         "registrant",
         "country"),
        [
            (
                """["fn", {}, "text", "Jane Doe"],
                   ["org", {}, "text", "Example Company"],
                   ["adr", {"cc": "US"}, "text", ["", "", "", "", "", "", ""]]""",
                "Example Company",
                "US",
            ),
            (
                """["fn", {}, "text", "Jane Doe"],
                   ["org", {}, "text", ""]""",
                "Jane Doe",
                None,
            ),
            (
                """["fn", {}, "text", ""],
                   ["org", {}, "text", ["Example Company", "Sales"]]""",
                "Example Company",
                None,
            ),
            (
                """["fn", {}, "text", "Jane Doe"],
                   ["adr", {}, "text", ["", "", "", "", "", "", "Canada"]]""",
                "Jane Doe",
                "Canada",
            ),
            (
                """["fn", {}, "text", "Jane Doe"],
                   ["adr", {"cc": " CA "}, "text", ["", "", "", "", "", "", "Canada"]]""",
                "Jane Doe",
                "CA",
            ),
            (
                """["fn", {}, "text", ""],
                   ["adr", {"cc": "GB"}, "text", ["", "", "", "", "", "", ""]]""",
                None,
                "GB",
            ),
            (
                """["fn", {}, "text", ""],
                   ["adr", {"cc": ""}, "text", ["", "", "", "", "", "", ""]]""",
                None,
                None,
            ),
            (
                """["fn", {}, "text", " "],
                   ["org", {}, "text", [" ", ""]],
                   ["adr", {"cc": " "}, "text", ["", "", "", "", "", "", " "]]""",
                None,
                None,
            ),
            (
                """["fn", {}, "text", " Jane Doe "],
                   ["org", {}, "text", " "],
                   ["adr", {"cc": " "}, "text", ["", "", "", "", "", "", "Canada "]]""",
                "Jane Doe",
                "Canada",
            ),
            (
                """["fn", {}, "text", "REDACTED REGISTRANT"],
                   ["org", {}, "text", "REDACTED FOR PRIVACY"]""",
                "REDACTED FOR PRIVACY",
                None,
            ),
            (
                """["fn"], ["org", {}, "text", null], ["adr", null, "text", null], 7""",
                None,
                None,
            ),
        ],
        ids = [
            "company before person",
            "person",
            "company and department",
            "country by name",
            "country by code",
            "hidden name",
            "hidden contact",
            "hidden by white space",
            "white space around the text",
            "placeholder",
            "malformed",
        ],
    )
    def test_registrant_is_read_from_the_card(
        self,
        web: FakeWeb,
        card: str,
        registrant: str | None,
        country: str | None
    ) -> None:
        """
        An empty value is no value, while a text in its place is shown as it is
        """
        contact = {
            "roles": ["registrant"],
            "vcardArray": ["vcard",
                           json.loads(f"[{card}]")]
        }
        web.pages[COMPANY_URL] = page(
            company(entities = [REGISTRAR_CONTACT,
                                contact],
                    links = [])
        )
        result = lookup_registration("company.dev")
        assert result.error is None
        assert result.registrar == "Example Registrar, Inc."
        assert (result.registrant, result.registrant_country) == (registrant, country)

    def test_contact_without_a_card_is_shown_by_its_handle(self, web: FakeWeb) -> None:
        """
        Some registries name a contact only by its identifier, over WHOIS as well
        """
        registrar = {"roles": ["registrar"], "handle": "REG-EXAMPLE"}
        registrant = {"roles": ["registrant"], "handle": "EXAMPLE-1"}
        record = company(entities = [registrar, registrant], links = [])
        web.pages[COMPANY_URL] = page(record)
        result = lookup_registration("company.dev")
        assert (result.registrar, result.registrant) == ("REG-EXAMPLE", "EXAMPLE-1")

    def test_contact_can_have_several_roles(self, web: FakeWeb) -> None:
        """
        A company is often its own technical contact
        """
        contact = COMPANY_CONTACT | {"roles": ["technical", "registrant"]}
        web.pages[COMPANY_URL] = page(company(entities = [contact]))
        assert lookup_registration("company.dev").registrant == "Example Company"

    @pytest.mark.parametrize(
        "entities",
        [
            "null",
            '"text"',
            "[null]",
            "[{}]",
            '[{"roles": null}]',
            '[{"roles": ["registrant"], "vcardArray": "vcard"}]',
            '[{"roles": ["registrar", "registrant"], "handle": ""}]',
        ],
    )
    def test_malformed_contacts_are_left_out(self, web: FakeWeb, entities: str) -> None:
        """
        A record whose contacts cannot be read still has its dates
        """
        web.pages[COMPANY_URL] = page(company(entities = json.loads(entities)))
        result = lookup_registration("company.dev")
        assert (result.registrar, result.registrant) == (None, None)
        assert result.creation_date == COMPANY_RESULT.creation_date


class TestRegistrar:
    """
    Tests for following the link from the registry to the registrar
    """
    def test_registrar_adds_what_the_registry_leaves_out(self, web: FakeWeb) -> None:
        """
        The registry stays the source of everything that it does publish
        """
        web.pages[COMPANY_URL] = page(company(entities = [REGISTRAR_CONTACT]))
        web.pages[REGISTRAR_URL] = page(
            company(
                entities = [COMPANY_CONTACT],
                status = ["client hold"],
                secureDNS = {"delegationSigned": False},
            )
        )
        assert lookup_registration("company.dev") == COMPANY_RESULT

    @pytest.mark.parametrize(
        ("contact",
         "registrant",
         "country"),
        [
            (
                """{"vcardArray": ["vcard", [["fn", {}, "text", "Registry Copy"]]]}""",
                "Registry Copy",
                "US",
            ),
            (
                """{"vcardArray": ["vcard", [["fn", {}, "text", ""],
                                             ["adr", {"cc": "GB"}, "text", [""]]]]}""",
                "Example Company",
                "GB",
            ),
            ("""{"handle": "EXAMPLE-1"}""",
             "Example Company",
             "US"),
        ],
        ids = ["name only",
               "country only",
               "handle only"],
    )
    def test_registrar_fills_a_gap_and_replaces_nothing(
        self,
        web: FakeWeb,
        contact: str,
        registrant: str,
        country: str
    ) -> None:
        """
        A registrar that has something else on record does not have the last word
        """
        entity = json.loads(contact) | {"roles": ["registrant"]}
        web.pages[COMPANY_URL] = page(company(entities = [entity]))
        web.pages[REGISTRAR_URL] = page(COMPANY)
        result = lookup_registration("company.dev")
        assert (result.registrant, result.registrant_country) == (registrant, country)

    @pytest.mark.parametrize(
        ("handle",
         "shown"),
        [("EXAMPLE-1",
          "EXAMPLE-1"),
         (" ",
          "98765")]
    )
    def test_handle_is_shown_if_nobody_has_a_name(
        self,
        web: FakeWeb,
        handle: str,
        shown: str
    ) -> None:
        """
        An identifier says little about an owner, but more than an empty line
        """
        contact = {"roles": ["registrant"], "handle": handle}
        web.pages[COMPANY_URL] = page(company(entities = [contact]))
        contact = {"roles": ["registrant"], "handle": "98765"}
        web.pages[REGISTRAR_URL] = page(company(entities = [contact]))
        assert lookup_registration("company.dev").registrant == shown

    def test_registrar_is_not_asked_without_a_reason(self, web: FakeWeb) -> None:
        """
        A registry that names the registrant and the country leaves nothing open
        """
        lookup_registration("company.dev")
        assert web.urls == [SERVER_LIST_URL, COMPANY_URL]

    @pytest.mark.parametrize(
        "links",
        [
            [related(REGISTRAR_URL)],
            [related(REGISTRAR_URL,
                     type = None)],
            [related(REGISTRAR_URL,
                     type = "Application/JSON;charset=utf-8")],
            [related(REGISTRAR_URL),
             related(WEBSITE_URL)],
            [related(WEBSITE_URL),
             related(REGISTRAR_URL,
                     type = RDAP_TYPE)],
        ],
        ids = [
            "no type",
            "empty type",
            "type in other words",
            "before a website",
            "after a website",
        ],
    )
    def test_link_to_the_registrar_is_found(
        self,
        web: FakeWeb,
        links: list[Json]
    ) -> None:
        """
        A link does not need a type, and one to a website can have the same relation
        """
        record = company(entities = [REGISTRAR_CONTACT], links = links)
        web.pages[COMPANY_URL] = page(record)
        web.pages[REGISTRAR_URL] = page(COMPANY)
        result = lookup_registration("company.dev")
        assert result.registrant == "Example Company"
        assert result.registrant_country == "US"
        assert result.warnings == []

    @pytest.mark.parametrize(
        ("relation",
         "media_type",
         "url"),
        [
            ("self",
             RDAP_TYPE,
             REGISTRAR_URL),
            ("related",
             "text/html",
             REGISTRAR_URL),
            ("related",
             RDAP_TYPE,
             without_encryption(REGISTRAR_URL)),
            ("related",
             RDAP_TYPE,
             "rdap.registrar.example"),
            ("related",
             RDAP_TYPE,
             "https://[rdap.registrar.example"),
        ],
        ids = [
            "to itself",
            "to a website",
            "without encryption",
            "without a scheme",
            "malformed"
        ],
    )
    def test_other_links_are_not_followed(
        self,
        web: FakeWeb,
        relation: str,
        media_type: str,
        url: str
    ) -> None:
        """
        Only a link to another RDAP record over HTTPS can add something
        """
        links = [{"rel": relation, "type": media_type, "href": url}]
        record = company(entities = [REGISTRAR_CONTACT], links = links)
        web.pages[COMPANY_URL] = page(record)
        web.pages[REGISTRAR_URL] = page(COMPANY)
        web.pages[without_encryption(REGISTRAR_URL)] = page(COMPANY)
        result = lookup_registration("company.dev")
        assert result.error is None
        assert result.registrant is None
        assert web.urls == [SERVER_LIST_URL, COMPANY_URL]

    @pytest.mark.parametrize(
        ("reply",
         "reason"),
        [
            (TimeoutError("timed out"),
             "timed out"),
            (page("",
                  HTTPStatus.NOT_FOUND),
             "404 Not Found"),
            (
                page("",
                     HTTPStatus.TOO_MANY_REQUESTS,
                     {"Retry-After": "60"}),
                "429 Too Many Requests, try again in 60 seconds",
            ),
            (
                page("",
                     HTTPStatus.FOUND,
                     {"Location": "about:blank"}),
                "302 Found, which leads to about:blank",
            ),
            (page("",
                  HTTPStatus.FOUND),
             "302 Found"),
            (page("<html>"),
             "it sent no JSON"),
            (page([]),
             "it sent no domain record"),
        ],
        ids = [
            "silent",
            "not found",
            "rate limit",
            "refused redirect",
            "redirect to nowhere",
            "website",
            "list",
        ],
    )
    def test_registrar_without_an_answer_hides_nothing(
        self,
        run: Run,
        web: FakeWeb,
        reply: bytes | Exception,
        reason: str
    ) -> None:
        """
        What the registry said is shown, and a warning says what may be missing from it
        """
        web.pages[COMPANY_URL] = page(company(entities = [REGISTRAR_CONTACT]))
        web.pages[REGISTRAR_URL] = reply
        result = run("whois", "company.dev", "--json", width = 200)
        assert web.urls[-1] == REGISTRAR_URL
        assert result.exit_code == 0

        data = json.loads(result.stdout)
        assert data["registrar"] == "Example Registrar, Inc."
        assert data["creation_date"] == "2018-10-29T15:57:39+00:00"
        assert (data["registrant"], data["error"]) == (None, None)
        assert (
            "Warning: The registrant may be missing or incomplete. "
            f"rdap.registrar.example gave no usable answer: {reason}\n"
        ) in result.stderr

    @pytest.mark.parametrize(
        ("url",
         "named"),
        [
            ("https://[rdap.registrar.example/",
             "[rdap.registrar.example"),
            ("https:///domain/company.dev",
             "https:///domain/company.dev"),
        ],
        ids = ["malformed server",
               "no server"],
    )
    def test_link_that_leads_nowhere_is_named(
        self,
        web: FakeWeb,
        url: str,
        named: str
    ) -> None:
        """
        A warning without a name would leave open whose mistake it is
        """
        links = [{"rel": "related", "type": RDAP_TYPE, "href": url}]
        record = company(entities = [REGISTRAR_CONTACT], links = links)
        web.pages[COMPANY_URL] = page(record)
        warning, = lookup_registration("company.dev").warnings
        assert f"incomplete. {named} gave no usable answer: " in warning

    def test_registrar_that_hides_the_registrant_is_no_problem(
        self,
        run: Run,
        web: FakeWeb
    ) -> None:
        """
        An owner who is hidden everywhere is an answer and needs no warning
        """
        web.pages[COMPANY_URL] = page(company(entities = [REGISTRAR_CONTACT]))
        web.pages[REGISTRAR_URL] = page({"objectClassName": "domain"})
        result = run("whois", "company.dev", "--json")
        assert web.urls[-1] == REGISTRAR_URL
        assert json.loads(result.stdout)["registrant"] is None
        assert "Warning" not in result.stderr


class TestAskedName:
    """
    Tests for the name that is asked for when more or something else was typed
    """
    @pytest.mark.parametrize(
        ("typed",
         "asked"),
        [
            ("company.dev",
             "company.dev"),
            ("a.b.www.company.dev",
             "company.dev"),
            ("WWW.Company.DEV.",
             "company.dev"),
            ("www.company.co.uk",
             "company.co.uk"),
            ("co.uk",
             "co.uk"),
            ("my-site.pages.dev",
             "pages.dev"),
            ("pp.ua",
             "pp.ua"),
            ("www.school.county.sch.uk",
             "school.county.sch.uk"),
            ("mail.www.ck",
             "www.ck"),
            ("www.company.newending",
             "company.newending"),
            ("faß.dev",
             "xn--fa-hia.dev"),
            ("www.例.公司.cn",
             "xn--fsq.xn--55qx5d.cn"),
            ("www.xn--fsq.xn--55qx5d.cn",
             "xn--fsq.xn--55qx5d.cn"),
            ("xn--zzzzzz.company.dev",
             "company.dev"),
            ("a%2fb.dev",
             "a%252fb.dev"),
        ],
    )
    def test_registered_part_is_asked_for(
        self,
        web: FakeWeb,
        typed: str,
        asked: str
    ) -> None:
        """
        A registry knows no subdomain, and an ending that a company offers is a domain
        """
        endings = ("dev", "uk", "ck", "cn", "ua", "newending")
        web.pages[SERVER_LIST_URL] = page(server_list(REGISTRY, endings = endings))
        web.pages[f"{REGISTRY}domain/{asked}"] = page(COMPANY)
        result = lookup_registration(typed)
        assert web.urls == [SERVER_LIST_URL, f"{REGISTRY}domain/{asked}"]
        assert result.error is None
        assert result.domain == typed

    @pytest.mark.parametrize(
        ("typed",
         "registered",
         "customer"),
        [
            ("company.uk.com",
             "uk.com",
             "company.uk.com"),
            ("www.my-site.pages.dev",
             "pages.dev",
             "my-site.pages.dev"),
            (
                "ec2-192-0-2-80.compute-1.amazonaws.com",
                "amazonaws.com",
                "ec2-192-0-2-80.compute-1.amazonaws.com",
            ),
            (
                "abc123.execute-api.us-east-1.amazonaws.com",
                "amazonaws.com",
                "abc123.execute-api.us-east-1.amazonaws.com",
            ),
        ],
        ids = ["registry",
               "websites",
               "machines",
               "one rule below another"],
    )
    def test_name_of_a_customer_comes_with_a_warning(
        self,
        run: Run,
        web: FakeWeb,
        typed: str,
        registered: str,
        customer: str
    ) -> None:
        """
        A page that went up yesterday must not pass for as old as the domain it is on
        """
        endings = ("com", "dev")
        web.pages[SERVER_LIST_URL] = page(server_list(REGISTRY, endings = endings))
        web.pages[f"{REGISTRY}domain/{registered}"] = page(COMPANY)
        result = run("whois", typed, "--json", width = 200)
        assert result.exit_code == 0
        assert json.loads(result.stdout) == json.loads(COMPANY_JSON) | {"domain": typed}
        assert (
            f"Warning: This is the registration of {registered}. "
            f"{customer} can belong to somebody else.\n"
        ) in result.stderr

    @pytest.mark.parametrize(
        "typed",
        [
            "company.dev",
            "www.company.com",
            "uk.com",
            "s3.amazonaws.com",
            "execute-api.us-east-1.amazonaws.com",
        ]
    )
    def test_name_with_the_same_owner_comes_without_a_warning(
        self,
        web: FakeWeb,
        typed: str
    ) -> None:
        """
        A company that has customers below a name still owns the name itself
        """
        endings = ("com", "dev")
        web.pages[SERVER_LIST_URL] = page(server_list(REGISTRY, endings = endings))
        for name in ("uk.com", "company.com", "amazonaws.com", "company.dev"):
            web.pages[f"{REGISTRY}domain/{name}"] = page(COMPANY)
        result = lookup_registration(typed)
        assert (result.error, result.warnings) == (None, [])

    def test_failed_lookup_says_nothing_about_a_customer(self, web: FakeWeb) -> None:
        """
        A warning about the data that is shown makes no sense if none is
        """
        web.pages[f"{REGISTRY}domain/pages.dev"] = page("", HTTPStatus.NOT_FOUND)
        result = lookup_registration("my-site.pages.dev")
        assert result.error == "rdap.registry.example has no record of pages.dev"
        assert result.warnings == []

    def test_each_warning_is_shown(self, run: Run, web: FakeWeb) -> None:
        """
        An owner can be missing from the registration of a domain with customers
        """
        record = company(entities = [REGISTRAR_CONTACT])
        web.pages[f"{REGISTRY}domain/pages.dev"] = page(record)
        web.pages[REGISTRAR_URL] = page("", HTTPStatus.TOO_MANY_REQUESTS)
        warnings = run("whois", "my-site.pages.dev", width = 200).stderr
        assert "Warning: The registrant may be missing or incomplete. " in warnings
        assert "Warning: This is the registration of pages.dev. " in warnings

    @pytest.mark.parametrize("typed", ["shop.pp.ua", "www.shop.pp.ua"])
    def test_suffix_with_its_own_whois_server_is_asked_there(
        self,
        web: FakeWeb,
        whois_replies: Replies,
        typed: str
    ) -> None:
        """
        IANA's list only has the registry of .ua, and these names have one of their own
        """
        endings = ("dev", "ua")
        web.pages[SERVER_LIST_URL] = page(server_list(REGISTRY, endings = endings))
        assert lookup_registration(typed).error == (
            f"whois.pp.ua gave no usable answer: {refused()}"
        )

        whois_replies["shop.pp.ua"] = SHOP_PP_UA
        result = lookup_registration(typed)
        assert (result.registrant, result.warnings) == ("Example Shop", [])
        assert web.requests == []

    @pytest.mark.parametrize(
        "typed",
        [
            "https://www.company.dev/about",
            "https://www.company.dev:8443/about",
            "https://company.dev?utm_source=mail",
            "https://company.dev#top",
            "https://jane:secret@company.dev/",
            "https://company.dev/?next=https://other.dev/",
            "company.dev/?next=https://other.dev/",
            r"https://company.dev\@other.dev/",
            r"https:\\company.dev\@other.dev/",
            "company.dev/@jane",
            "company.dev:443",
            "jane@company.dev",
            ".company.dev",
        ],
    )
    def test_host_is_taken_out_of_what_was_pasted(
        self,
        web: FakeWeb,
        typed: str
    ) -> None:
        """
        Whatever stands around the host in a link or a log has no say in the domain
        """
        result = lookup_registration(typed)
        assert web.urls == [SERVER_LIST_URL, COMPANY_URL]
        assert result == dataclasses.replace(COMPANY_RESULT, domain = typed)

    @pytest.mark.parametrize(
        ("typed",
         "address"),
        [
            ("192.0.2.80",
             "192.0.2.80"),
            ("http://192.0.2.80:8080/login",
             "192.0.2.80"),
            ("2001:db8::80",
             "2001:db8::80"),
            ("https://[2001:db8::80]:8443/",
             "2001:db8::80"),
        ],
    )
    def test_ip_address_leads_to_the_domain_of_its_host(
        self,
        run: Run,
        network: FakeNetwork,
        web: FakeWeb,
        typed: str,
        address: str
    ) -> None:
        """
        Whoever runs an address can give it the name of any domain, so a warning names both
        """
        network.servers[SYSTEM_RESOLVER] = answers(
            f"""
            {dns.reversename.from_address("192.0.2.80")} 300 IN PTR www.company.dev.
            {dns.reversename.from_address("2001:db8::80")} 300 IN PTR www.company.dev.
            """
        )
        result = run("whois", typed, "--json", width = 200)
        assert web.urls == [SERVER_LIST_URL, COMPANY_URL]
        assert result.exit_code == 0
        assert json.loads(result.stdout) == json.loads(COMPANY_JSON) | {"domain": typed}
        assert (
            "Warning: This is the registration of company.dev. "
            f"The host name of {address} is www.company.dev, "
            "and whoever runs the address chooses that name.\n"
        ) in result.stderr

    def test_ip_address_can_lead_to_a_customer(
        self,
        network: FakeNetwork,
        web: FakeWeb
    ) -> None:
        """
        Neither the address nor its host name has to belong to the owner of the domain
        """
        reverse_name = dns.reversename.from_address("192.0.2.80")
        network.servers[SYSTEM_RESOLVER] = answers(
            f"{reverse_name} 300 IN PTR my-site.pages.dev."
        )
        web.pages[f"{REGISTRY}domain/pages.dev"] = page(COMPANY)
        assert lookup_registration("192.0.2.80").warnings == [
            "This is the registration of pages.dev. "
            "The host name of 192.0.2.80 is my-site.pages.dev, "
            "and whoever runs the address chooses that name. "
            "my-site.pages.dev can belong to somebody else."
        ]

    def test_failed_lookup_still_names_the_host_of_an_ip_address(
        self,
        run: Run,
        network: FakeNetwork,
        whois_replies: Replies
    ) -> None:
        """
        The error of a registry does not have to say which domain it is about
        """
        reverse_name = dns.reversename.from_address("192.0.2.80")
        network.servers[SYSTEM_RESOLVER] = answers(
            f"{reverse_name} 300 IN PTR my-site.github.io."
        )
        whois_replies["github.io"] = "Domain not found."
        result = run("whois", "192.0.2.80", width = 200)
        assert result.exit_code == 1
        assert "github.io" not in result.stdout
        assert result.stderr.strip() == (
            "Warning: The host name of 192.0.2.80 is my-site.github.io, "
            "and whoever runs the address chooses that name."
        )

    @pytest.mark.parametrize(
        ("resolv_conf",
         "reason"),
        [
            (
                f"nameserver {SYSTEM_RESOLVER}",
                "The DNS query name does not exist: 80.2.0.192.in-addr.arpa.",
            ),
            ("",
             "No system DNS server is configured: "),
        ],
        ids = ["no host name",
               "no DNS server"],
    )
    def test_ip_address_without_a_host_name_is_an_error(
        self,
        run: Run,
        network: FakeNetwork,
        web: FakeWeb,
        resolv_conf: str,
        reason: str
    ) -> None:
        """
        No registry can be asked about an address that belongs to no domain
        """
        network.resolv_conf = resolv_conf
        network.servers[SYSTEM_RESOLVER] = answers("")
        result = run("whois", "192.0.2.80", "--json")
        assert result.exit_code == 1
        assert json.loads(result.stdout)["error"].startswith(reason)
        assert web.requests == []

    @pytest.mark.parametrize(
        "typed",
        ["no..name",
         "a\N{ZERO WIDTH JOINER}b.dev",
         "x" * 64]
    )
    def test_name_that_cannot_exist_is_not_sent(self, web: FakeWeb, typed: str) -> None:
        """
        A mistyped name is refused before anything goes out
        """
        assert lookup_registration(typed).error
        assert web.requests == []


class TestServerChoice:
    """
    Tests for finding the server that is responsible for an ending
    """
    def test_request_asks_for_rdap(self, web: FakeWeb) -> None:
        """
        A server may answer with a web page if the request names no format
        """
        lookup_registration("company.dev")
        assert RDAP_TYPE in web.requests[-1].headers["Accept"]

    def test_request_does_not_come_in_the_name_of_urllib(self, web: FakeWeb) -> None:
        """
        A registry can refuse all scripts by the name that Python gives them, as .org does
        """
        web.pages[COMPANY_URL] = page(company(entities = [REGISTRAR_CONTACT]))
        lookup_registration("company.dev")
        assert web.urls == [SERVER_LIST_URL, COMPANY_URL, REGISTRAR_URL]
        for request in web.requests:
            assert request.headers["User-Agent"]
            assert "python" not in request.headers["User-Agent"].lower()

    def test_server_has_to_prove_its_name_and_must_not_be_silent(
        self,
        web: FakeWeb
    ) -> None:
        """
        This holds for IANA, the registry, and the registrar
        """
        web.pages[COMPANY_URL] = page(company(entities = [REGISTRAR_CONTACT]))
        lookup_registration("company.dev")
        assert web.urls == [SERVER_LIST_URL, COMPANY_URL, REGISTRAR_URL]
        for connection in web.connections:
            context = connection._context
            assert context.verify_mode == ssl.CERT_REQUIRED
            assert context.check_hostname
            assert connection.timeout == TIMEOUT

    def test_request_goes_through_the_proxy(
        self,
        monkeypatch: pytest.MonkeyPatch,
        web: FakeWeb
    ) -> None:
        """
        Some networks let nothing out that does not go through their proxy
        """
        use_proxy(monkeypatch, "https_proxy", "http://proxy.example:3128")
        lookup_registration("company.dev")
        assert web.urls == ["https://proxy.example/rdap/dns.json"]

    def test_longest_ending_wins(self, web: FakeWeb) -> None:
        """
        One server can have a whole ending and another one a part of it
        """
        services = [[["uk"], [REGISTRY]], [["co.uk"], [OTHER_REGISTRY]]]
        web.pages[SERVER_LIST_URL] = page({"services": services})
        lookup_registration("company.co.uk")
        assert web.urls[-1] == f"{OTHER_REGISTRY}domain/company.co.uk"

    def test_encrypted_address_is_chosen(self, web: FakeWeb) -> None:
        """
        A server with two addresses is asked over HTTPS, wherever that stands in the list
        """
        addresses = server_list(without_encryption(REGISTRY), REGISTRY)
        web.pages[SERVER_LIST_URL] = page(addresses)
        assert lookup_registration("company.dev") == COMPANY_RESULT

    def test_server_without_encryption_is_not_asked(
        self,
        web: FakeWeb,
        whois_replies: Replies
    ) -> None:
        """
        An ending whose only server has no HTTPS is looked up over WHOIS
        """
        web.pages[SERVER_LIST_URL] = page(server_list(without_encryption(REGISTRY)))
        web.pages[without_encryption(COMPANY_URL)] = page(company(status = []))
        whois_replies["company.dev"] = COMPANY_WHOIS
        assert lookup_registration("company.dev") == COMPANY_RESULT

    @pytest.mark.parametrize("status", REDIRECTS)
    @pytest.mark.parametrize("location", [MOVED_URL, MOVED_URL.removeprefix("https:")])
    def test_redirect_is_followed(
        self,
        web: FakeWeb,
        status: HTTPStatus,
        location: str
    ) -> None:
        """
        A registry can send a client on to the one that has the domain
        """
        web.pages[COMPANY_URL] = page("", status, {"Location": location})
        web.pages[MOVED_URL] = page(COMPANY)
        assert lookup_registration("company.dev") == COMPANY_RESULT

    @pytest.mark.parametrize("status", REDIRECTS)
    def test_text_of_a_redirect_is_not_read(
        self,
        web: FakeWeb,
        status: HTTPStatus
    ) -> None:
        """
        A server could send more of it than fits into memory, and nobody needs it
        """
        moved = {"Location": MOVED_URL, "Content-Length": "1000000000"}
        web.pages[COMPANY_URL] = page("Moved", status, moved)
        web.pages[MOVED_URL] = page(COMPANY)
        assert lookup_registration("company.dev") == COMPANY_RESULT

    @pytest.mark.parametrize("status", REDIRECTS)
    @pytest.mark.parametrize("header", ["Location", "URI"])
    @pytest.mark.parametrize("address", REFUSED_ADDRESSES)
    def test_redirect_to_anything_but_https_is_not_followed(
        self,
        web: FakeWeb,
        whois_replies: Replies,
        address: str,
        header: str,
        status: HTTPStatus
    ) -> None:
        """
        An answer that anybody on the way could have written is worth no more than WHOIS
        """
        web.pages[COMPANY_URL] = page("", status, {header: address})
        web.pages[address] = page(company(status = []))
        whois_replies["company.dev"] = COMPANY_WHOIS
        assert lookup_registration("company.dev") == COMPANY_RESULT
        assert web.urls == [SERVER_LIST_URL, COMPANY_URL]

    def test_proxy_is_not_asked_for_a_page_without_encryption(
        self,
        monkeypatch: pytest.MonkeyPatch,
        web: FakeWeb,
        whois_replies: Replies
    ) -> None:
        """
        The connection to a proxy can be encrypted while the one behind it is not
        """
        use_proxy(monkeypatch, "http_proxy", "https://proxy.example:3128")
        moved = {"Location": without_encryption(MOVED_URL)}
        web.pages[COMPANY_URL] = page("", HTTPStatus.FOUND, moved)
        whois_replies["company.dev"] = COMPANY_WHOIS
        assert lookup_registration("company.dev") == COMPANY_RESULT
        assert web.urls == [SERVER_LIST_URL, COMPANY_URL]


class TestSecondChoice:
    """
    Tests for when WHOIS is asked in place of RDAP
    """
    @pytest.mark.parametrize(
        "reply",
        [
            TimeoutError("timed out"),
            ssl.SSLCertVerificationError("certificate has expired"),
            b"",
            b"SSH-2.0-OpenSSH_10.0\r\n",
            page("",
                 HTTPStatus.BAD_REQUEST),
            page("",
                 HTTPStatus.TOO_MANY_REQUESTS),
            page("",
                 HTTPStatus.INTERNAL_SERVER_ERROR),
            page("",
                 HTTPStatus.FOUND,
                 {"Location": COMPANY_URL}),
            page("",
                 HTTPStatus.FOUND),
            page("<html>Down for maintenance</html>"),
            page(
                "<html>Not found</html>",
                HTTPStatus.NOT_FOUND,
                {"Content-Type": "text/html"}
            ),
            page("[" * 100_000),
            page([]),
            page(COMPANY_CONTACT),
            page(company(status = [],
                         remarks = "x" * MAX_REPLY_SIZE)),
        ],
        ids = [
            "silent",
            "bad certificate",
            "closed",
            "not a web server",
            "bad request",
            "rate limit",
            "server error",
            "redirect loop",
            "redirect to nowhere",
            "website",
            "website without this page",
            "nested",
            "list",
            "other object",
            "too large",
        ],
    )
    def test_whois_is_asked_if_rdap_has_no_usable_answer(
        self,
        web: FakeWeb,
        whois_replies: Replies,
        reply: bytes | Exception
    ) -> None:
        """
        The user gets the registration and not the reason why it took longer
        """
        web.pages[COMPANY_URL] = reply
        whois_replies["company.dev"] = COMPANY_WHOIS
        assert lookup_registration("company.dev") == COMPANY_RESULT
        assert web.urls[-1] == COMPANY_URL

    @pytest.mark.parametrize(
        "reply",
        [
            TimeoutError("timed out"),
            page("",
                 HTTPStatus.NOT_FOUND),
            page("",
                 HTTPStatus.FOUND,
                 {"Location": "about:blank"}),
            page([]),
            page({"services": None}),
            page({"services": [None,
                               [["dev"]],
                               [["dev"],
                                None]]}),
        ],
        ids = [
            "silent",
            "not found",
            "refused redirect",
            "list",
            "no services",
            "malformed services"
        ],
    )
    def test_whois_is_asked_without_iana(
        self,
        web: FakeWeb,
        whois_replies: Replies,
        reply: bytes | Exception
    ) -> None:
        """
        A lookup does not depend on a list that is out of reach
        """
        web.pages[SERVER_LIST_URL] = reply
        whois_replies["company.dev"] = COMPANY_WHOIS
        assert lookup_registration("company.dev") == COMPANY_RESULT
        assert web.urls == [SERVER_LIST_URL]

    @pytest.mark.parametrize(
        "media_type",
        [None,
         RDAP_TYPE,
         "Application/JSON;charset=utf-8"]
    )
    def test_missing_record_is_an_answer(
        self,
        run: Run,
        web: FakeWeb,
        whois_replies: Replies,
        media_type: str | None
    ) -> None:
        """
        The error says who has no record, because somebody else may have one
        """
        headers = {"Content-Type": media_type} if media_type else {}
        web.pages[COMPANY_URL] = page("", HTTPStatus.NOT_FOUND, headers)
        whois_replies["company.dev"] = COMPANY_WHOIS
        result = run("whois", "www.company.dev")
        assert result.exit_code == 1
        assert "rdap.registry.example has no record of company.dev" in result.stdout

    def test_missing_record_is_told_by_the_server_that_looked_for_it(
        self,
        web: FakeWeb
    ) -> None:
        """
        A registry that sends a client on does not say whether there is a record
        """
        moved = {"Location": MOVED_URL}
        web.pages[COMPANY_URL] = page("", HTTPStatus.FOUND, moved)
        web.pages[MOVED_URL] = page("", HTTPStatus.NOT_FOUND)
        assert lookup_registration("company.dev").error == (
            "rdap.other-registry.example has no record of company.dev"
        )


class TestFailures:
    """
    Tests for the error if no service has an answer
    """
    @pytest.mark.parametrize(
        ("status",
         "delay",
         "shown"),
        [
            (
                HTTPStatus.TOO_MANY_REQUESTS,
                "60",
                "429 Too Many Requests, try again in 60 seconds",
            ),
            (
                HTTPStatus.SERVICE_UNAVAILABLE,
                "Sun, 27 Dec 2026 08:05:48 GMT",
                "503 Service Unavailable, try again after Sun, 27 Dec 2026 08:05:48 GMT",
            ),
            (HTTPStatus.TOO_MANY_REQUESTS,
             "",
             "429 Too Many Requests"),
        ],
    )
    def test_busy_server_says_when_to_come_back(
        self,
        web: FakeWeb,
        whois_replies: Replies,
        status: HTTPStatus,
        delay: str,
        shown: str
    ) -> None:
        """
        An ending without WHOIS leaves only what the RDAP server said
        """
        services = server_list(REGISTRY, endings = ("dev", "uk"))
        web.pages[SERVER_LIST_URL] = page(services)
        busy = page("", status, {"Retry-After": delay})
        web.pages[f"{REGISTRY}domain/company.co.uk"] = busy
        whois_replies["uk"] = NO_WHOIS_SERVER
        assert lookup_registration("company.co.uk").error == (
            f"rdap.registry.example gave no usable answer: {shown}"
        )

    @pytest.mark.parametrize(
        ("url",
         "server"),
        [
            (COMPANY_URL,
             "rdap.registry.example"),
            (MOVED_URL,
             "rdap.other-registry.example"),
        ],
        ids = ["first server",
               "server behind a redirect"],
    )
    @pytest.mark.parametrize(
        ("reply",
         "reason"),
        [
            (refused(),
             str(refused())),
            (TimeoutError("timed out"),
             "timed out"),
            (b"",
             "Remote end closed connection without response"),
            (page("",
                  HTTPStatus.BAD_GATEWAY),
             "502 Bad Gateway"),
            (page("<html>"),
             "it sent no JSON"),
            (page([]),
             "it sent no domain record"),
        ],
        ids = ["off",
               "silent",
               "closed",
               "server error",
               "website",
               "list"],
    )
    def test_reason_of_each_service_is_named(
        self,
        web: FakeWeb,
        url: str,
        server: str,
        reply: bytes | Exception,
        reason: str
    ) -> None:
        """
        A failed lookup never looks like a domain that is free to register
        """
        web.pages[COMPANY_URL] = page("", HTTPStatus.FOUND, {"Location": MOVED_URL})
        web.pages[url] = reply
        assert lookup_registration("company.dev").error == (
            f"{server} gave no usable answer: {reason}. "
            f"WHOIS: whois.nic.google gave no usable answer: {refused()}"
        )

    @pytest.mark.parametrize("address", REFUSED_ADDRESSES)
    def test_refused_redirect_is_an_error_of_the_server_that_sent_it(
        self,
        web: FakeWeb,
        address: str
    ) -> None:
        """
        Neither the first server nor the refused address has anything to do with it
        """
        web.pages[COMPANY_URL] = page("", HTTPStatus.FOUND, {"Location": MOVED_URL})
        web.pages[MOVED_URL] = page("", HTTPStatus.FOUND, {"Location": address})
        assert lookup_registration("company.dev").error == (
            "rdap.other-registry.example gave no usable answer: "
            f"302 Found, which leads to {address}. "
            f"WHOIS: whois.nic.google gave no usable answer: {refused()}"
        )

    @pytest.mark.parametrize(
        ("reply",
         "reason"),
        [
            ("",
             "whois.nic.google gave no usable answer: it sent an empty reply"),
            ("Too many queries",
             "Domain not found or WHOIS data unavailable"),
        ],
        ids = ["empty",
               "no domain"],
    )
    def test_whois_reply_without_data_is_named_as_well(
        self,
        web: FakeWeb,
        whois_replies: Replies,
        reply: str,
        reason: str
    ) -> None:
        """
        A WHOIS server has no status code to say that it refuses to answer
        """
        web.pages[COMPANY_URL] = page("", HTTPStatus.TOO_MANY_REQUESTS)
        whois_replies["company.dev"] = reply
        assert lookup_registration("company.dev").error == (
            "rdap.registry.example gave no usable answer: 429 Too Many Requests. "
            f"WHOIS: {reason}"
        )

    def test_server_that_never_finishes_is_given_up(
        self,
        monkeypatch: pytest.MonkeyPatch,
        web: FakeWeb,
        endless: threading.Event
    ) -> None:
        """
        A server gets a limited time for its whole reply and cannot stop the program from ending
        """
        monkeypatch.setattr(whois_lookup, "DEADLINE", 0.01)
        web.pages[COMPANY_URL] = endless
        others = set(threading.enumerate())
        with pytest.raises(RdapError, match = "no complete reply within 0.01 seconds"):
            load_record(COMPANY_URL)

        waiting = set(threading.enumerate()) - others
        assert [thread.daemon for thread in waiting] == [True]

    def test_server_that_is_asked_last_misses_the_deadline(
        self,
        monkeypatch: pytest.MonkeyPatch,
        web: FakeWeb
    ) -> None:
        """
        A server that has sent the client on in time is not the one to complain about
        """
        def run_out_of_time(action: Callable[..., Any], *args: Any) -> None:
            action(*args)
            raise TimeoutError("no complete reply")

        monkeypatch.setattr(rdap_lookup, "in_time", run_out_of_time)
        web.pages[COMPANY_URL] = page("", HTTPStatus.FOUND, {"Location": MOVED_URL})
        web.pages[MOVED_URL] = page(COMPANY)
        with pytest.raises(RdapError, match = "^rdap.other-registry.example gave no "):
            load_record(COMPANY_URL)

    def test_unusable_list_is_an_error_of_the_server_that_sent_it(
        self,
        web: FakeWeb
    ) -> None:
        """
        IANA can send a client on just like a registry
        """
        moved = {"Location": "https://data.other.example/rdap/dns.json"}
        web.pages[SERVER_LIST_URL] = page("", HTTPStatus.FOUND, moved)
        web.pages[moved["Location"]] = page([])
        assert lookup_registration("company.dev").error == (
            "data.other.example gave no usable answer: it sent no list of servers. "
            f"WHOIS: whois.nic.google gave no usable answer: {refused()}"
        )

    @pytest.mark.parametrize(
        ("typed",
         "named"),
        [
            ("www.company.mil",
             "company.mil"),
            ("localhost",
             "localhost"),
            ("https://",
             "."),
        ],
    )
    def test_name_without_any_service_is_named(
        self,
        run: Run,
        whois_replies: Replies,
        typed: str,
        named: str
    ) -> None:
        """
        Some registries offer neither service, and some names have no registry
        """
        whois_replies["mil"] = NO_WHOIS_SERVER
        result = run("whois", typed, "--json")
        assert result.exit_code == 1
        error = json.loads(result.stdout)["error"]
        assert error == f"No RDAP or WHOIS server is known for {named}"

    def test_whois_error_stands_alone_without_an_rdap_server(self) -> None:
        """
        An ending that never had RDAP needs no word about it
        """
        assert lookup_registration("company.io").error == (
            f"{WHOIS_REGISTRY} gave no usable answer: {refused()}"
        )

    def test_missing_network_is_not_a_missing_domain(
        self,
        run: Run,
        web: FakeWeb,
        whois_replies: Replies
    ) -> None:
        """
        A laptop without a connection gets the reason in place of a wrong answer
        """
        web.pages[SERVER_LIST_URL] = OSError(NO_NAME_RESOLUTION)
        whois_replies["whois.nic.google"] = OSError(NO_NAME_RESOLUTION)
        result = run("whois", "company.dev", "--json")
        assert result.exit_code == 1
        assert json.loads(result.stdout)["error"] == (
            f"data.iana.org gave no usable answer: {NO_NAME_RESOLUTION}. "
            f"WHOIS: whois.nic.google gave no usable answer: {NO_NAME_RESOLUTION}"
        )


class TestServerListCopy:
    """
    Tests for the copy of IANA's list that is kept between two runs
    """
    @pytest.fixture
    def current_list(self, web: FakeWeb) -> None:
        """
        Script a list that is valid for a day, as the one of IANA is
        """
        tomorrow = datetime.now(UTC) + timedelta(days = 1)
        expires = {"Expires": format_datetime(tomorrow, usegmt = True)}
        web.pages[SERVER_LIST_URL] = page(server_list(REGISTRY), headers = expires)

    @pytest.fixture
    def outdated_list(self, web: FakeWeb) -> None:
        """
        Script a list whose copy is too old by the time of the next lookup
        """
        yesterday = datetime.now(UTC) - timedelta(days = 1)
        expires = {"Expires": format_datetime(yesterday, usegmt = True)}
        web.pages[SERVER_LIST_URL] = page(server_list(REGISTRY), headers = expires)

    @pytest.mark.usefixtures("current_list")
    def test_current_copy_is_used(self, web: FakeWeb) -> None:
        """
        A hundred lookups cost IANA one request a day
        """
        assert lookup_registration("company.dev") == COMPANY_RESULT
        assert lookup_registration("company.dev") == COMPANY_RESULT
        assert web.urls == [SERVER_LIST_URL, COMPANY_URL, COMPANY_URL]

    @pytest.mark.usefixtures("outdated_list")
    def test_outdated_copy_is_replaced(self, web: FakeWeb) -> None:
        """
        A registry that moves its server is found again
        """
        lookup_registration("company.dev")
        web.pages[SERVER_LIST_URL] = page(server_list(OTHER_REGISTRY))
        web.pages[MOVED_URL] = page(COMPANY)
        assert lookup_registration("company.dev") == COMPANY_RESULT
        assert web.urls[-2 :] == [SERVER_LIST_URL, MOVED_URL]

    @pytest.mark.usefixtures("outdated_list")
    def test_outdated_copy_is_better_than_none(self, web: FakeWeb) -> None:
        """
        Servers seldom move, so an old list still works while IANA is out of reach
        """
        lookup_registration("company.dev")
        web.pages[SERVER_LIST_URL] = TimeoutError("timed out")
        assert lookup_registration("company.dev") == COMPANY_RESULT

    @pytest.mark.parametrize("expires", [None, "0"])
    def test_copy_without_a_date_is_replaced(
        self,
        web: FakeWeb,
        expires: str | None
    ) -> None:
        """
        A list that is kept for good would name servers that are long gone
        """
        headers = {"Expires": expires} if expires else {}
        web.pages[SERVER_LIST_URL] = page(server_list(REGISTRY), headers = headers)
        assert lookup_registration("company.dev") == COMPANY_RESULT
        assert lookup_registration("company.dev") == COMPANY_RESULT
        assert web.urls.count(SERVER_LIST_URL) == 2

    @pytest.mark.usefixtures("current_list")
    @pytest.mark.parametrize(
        "damage",
        [
            b"",
            b"\xff\xfe\x00",
            b"[]",
            b'{"expires": 1e300}',
            b'{"expires": "never", "services": []}',
            b"[" * 100_000,
        ],
        ids = ["empty",
               "binary",
               "list",
               "no services",
               "no date",
               "nested"],
    )
    def test_damaged_copy_is_replaced(
        self,
        web: FakeWeb,
        cache_folder: Path,
        damage: bytes
    ) -> None:
        """
        A run that was interrupted while it saved the list does not break the next one
        """
        lookup_registration("company.dev")
        (cache_folder / "dnslookup" / "rdap-servers.json").write_bytes(damage)
        assert lookup_registration("company.dev") == COMPANY_RESULT
        assert lookup_registration("company.dev") == COMPANY_RESULT
        assert web.urls.count(SERVER_LIST_URL) == 2

    @pytest.mark.usefixtures("current_list")
    def test_unusable_cache_folder_costs_only_a_request(
        self,
        web: FakeWeb,
        cache_folder: Path
    ) -> None:
        """
        A read-only system can look up a domain as well
        """
        cache_folder.write_text("a file in place of the folder")
        assert lookup_registration("company.dev") == COMPANY_RESULT
        assert lookup_registration("company.dev") == COMPANY_RESULT
        assert web.urls.count(SERVER_LIST_URL) == 2

    @pytest.mark.usefixtures("current_list")
    def test_user_without_a_home_folder_costs_only_a_request(
        self,
        monkeypatch: pytest.MonkeyPatch,
        web: FakeWeb
    ) -> None:
        """
        A container can run under a user id that the system has no entry for
        """
        for variable in ("XDG_CACHE_HOME", "LOCALAPPDATA"):
            monkeypatch.delenv(variable)
        monkeypatch.setattr(os.path, "expanduser", lambda path: path)
        assert lookup_registration("company.dev") == COMPANY_RESULT
        assert lookup_registration("company.dev") == COMPANY_RESULT
        assert web.urls.count(SERVER_LIST_URL) == 2

    @pytest.mark.parametrize(
        ("platform",
         "variable"),
        [
            ("linux",
             "XDG_CACHE_HOME"),
            ("darwin",
             "XDG_CACHE_HOME"),
            ("win32",
             "LOCALAPPDATA"),
        ],
    )
    def test_copy_is_kept_in_the_folder_that_is_named(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        platform: str,
        variable: str
    ) -> None:
        """
        Whoever moves the caches of the system moves this one as well
        """
        monkeypatch.setattr(rdap_lookup, "sys", SimpleNamespace(platform = platform))
        monkeypatch.setenv(variable, str(tmp_path / "named"))
        lookup_registration("company.dev")
        assert (tmp_path / "named" / "dnslookup" / "rdap-servers.json").is_file()

    @pytest.mark.parametrize("named", [None, "", "relative/folder"])
    @pytest.mark.parametrize(
        ("platform",
         "folder"),
        [("linux",
          ".cache"),
         ("darwin",
          "Library/Caches"),
         ("win32",
          "AppData/Local")],
    )
    def test_copy_is_kept_where_the_system_keeps_caches(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        platform: str,
        folder: str,
        named: str | None
    ) -> None:
        """
        Without a usable name for the folder, the usual one of the system is taken
        """
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(rdap_lookup, "sys", SimpleNamespace(platform = platform))
        for variable in ("HOME", "USERPROFILE"):
            monkeypatch.setenv(variable, str(home))
        for variable in ("XDG_CACHE_HOME", "LOCALAPPDATA"):
            monkeypatch.delenv(variable)
            if named is not None:
                monkeypatch.setenv(variable, named)

        lookup_registration("company.dev")
        saved = [path for path in tmp_path.rglob("*") if path.is_file()]
        assert saved == [home / folder / "dnslookup" / "rdap-servers.json"]
