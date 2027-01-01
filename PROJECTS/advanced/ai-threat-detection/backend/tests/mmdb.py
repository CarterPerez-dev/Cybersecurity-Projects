"""
©AngelaMos | 2026
mmdb.py

Small databases in the MMDB format that MaxMind invented and
DB-IP uses as well

city_database and asn_database return the bytes of a file with
the records and the metadata of the real ones, by default the
Lite editions of DB-IP. The search tree is a single node. Both
of its sides lead to the only record, so every IPv4 address is
in the same place and network. With complete = False, the side
for addresses from 128.0.0.0 on leads nowhere

Connects to:
  tests/dbip_server - databases that the stand-in for DB-IP serves
  tests/test_geoip  - databases in files
"""

import struct
from typing import Any


TEXT, DOUBLE, UINT16, UINT32, MAP, UINT64, ARRAY = 2, 3, 5, 6, 7, 9, 11
LONG_SIZE = 29
METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"
RECORD_BYTES = 3
NODE_COUNT = 1
SEPARATOR = bytes(16)


def city_database(
    country: str = "US",
    country_name: str = "United States",
    city: str = "Mountain View",
    kind: str = "DBIP-City-Lite",
    complete: bool = True,
) -> bytes:
    """
    A database that says where an address is
    """
    record = {
        "city": {
            "names": {
                "en": city
            }
        },
        "country": {
            "iso_code": country,
            "names": {
                "en": country_name
            }
        },
        "location": {
            "latitude": 37.422,
            "longitude": -122.085
        },
    }
    return _database(record, kind, complete)


def asn_database(
    number: int = 15169,
    owner: str = "Google LLC",
    kind: str = "DBIP-ASN-Lite (compat=GeoLite2-ASN)",
    complete: bool = True,
) -> bytes:
    """
    A database that says whose network an address belongs to
    """
    record = {
        "autonomous_system_number": number,
        "autonomous_system_organization": owner,
    }
    return _database(record, kind, complete)


def _database(record: dict[str, Any], kind: str, complete: bool) -> bytes:
    """
    Search tree, the record, and metadata
    """
    metadata = {
        "node_count": NODE_COUNT,
        "record_size": _number(UINT16,
                               RECORD_BYTES * 8),
        "ip_version": _number(UINT16,
                              4),
        "database_type": kind,
        "languages": _field(ARRAY,
                            b"",
                            0),
        "binary_format_major_version": _number(UINT16,
                                               2),
        "binary_format_minor_version": _number(UINT16,
                                               0),
        "build_epoch": _number(UINT64,
                               1),
        "description": {},
    }
    found = (NODE_COUNT + len(SEPARATOR)).to_bytes(RECORD_BYTES)
    nothing = NODE_COUNT.to_bytes(RECORD_BYTES)
    tree = found + (found if complete else nothing)
    return tree + SEPARATOR + _encode(record) + METADATA_MARKER + _encode(metadata)


def _encode(value: dict[str, Any] | str | float | bytes) -> bytes:
    """
    A value in the data format. Bytes are encoded already
    """
    match value:
        case bytes():
            return value
        case dict():
            entries = b"".join(_encode(name) + _encode(value[name]) for name in value)
            return _field(MAP, entries, len(value))
        case str():
            return _field(TEXT, value.encode(), len(value.encode()))
        case int():
            return _number(UINT32, value)
        case float():
            return _field(DOUBLE, struct.pack(">d", value), 8)


def _number(kind: int, value: int) -> bytes:
    """
    An unsigned number without leading zeros
    """
    data = value.to_bytes(8).lstrip(b"\0")
    return _field(kind, data, len(data))


def _field(kind: int, data: bytes, size: int) -> bytes:
    """
    Data behind its type and size. A size of up to 284 fits this way
    """
    if kind > MAP:
        return bytes([size, kind - MAP]) + data
    if size < LONG_SIZE:
        return bytes([kind << 5 | size]) + data
    return bytes([kind << 5 | LONG_SIZE, size - LONG_SIZE]) + data
