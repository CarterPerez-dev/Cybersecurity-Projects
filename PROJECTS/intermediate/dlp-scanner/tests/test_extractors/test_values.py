"""
©AngelaMos | 2026
test_values.py

Tests for label_values()

They compare the lines that come out of a document with the expected ones.
Hypothesis nests lists and mappings at random, and every value has to come
out in order. A container that is used twice, or that holds itself, is read
only once.

Tests:
  label_values() - labels, types, shared containers, and deep nesting

Connects to:
  values.py - label_values()
  registry.py - DetectorRegistry, for keys that must not run together
"""

from datetime import datetime, UTC
from decimal import Decimal
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.extractors.values import label_values


def _label(document: Any) -> list[str]:
    """
    List the labeled values of a document
    """
    return list(label_values(document))


class TestLabels:
    def test_value_is_named_after_its_keys(self) -> None:
        document = {"user": {"name": "Jane", "ids": [{"ssn": "456-78-9012"}]}}
        assert _label(document) == [
            "user/name: Jane",
            "user/ids/ssn: 456-78-9012",
        ]

    def test_items_of_a_list_share_its_name(self) -> None:
        document = {"emails": ["a@b.com", "c@d.com"], "last": "x"}
        assert _label(document) == ["emails: a@b.com", "emails: c@d.com", "last: x"]

    def test_values_without_a_key_have_no_label(self) -> None:
        assert _label(["a", ["b"]]) == ["a", "b"]
        assert _label("a") == ["a"]

    def test_name_of_the_document_comes_first(self) -> None:
        assert list(label_values([1, {"b": 2}], "a")) == ["a: 1", "a/b: 2"]

    @pytest.mark.parametrize(
        ("document",
         "expected"),
        [
            ({
                "eslint@9.39.1": {
                    "resolution": "sha512"
                }
            },
             []),
            ({
                "ann@corp.org": {
                    "role": "admin"
                }
            },
             ["ann@corp.org"]),
            ({
                "3": {
                    "4532015112830366": "Ann"
                }
            },
             ["4532015112830366"]),
        ],
        ids = ["package",
               "address",
               "card"],
    )
    def test_keys_stay_apart_from_each_other(
        self,
        document: Any,
        expected: list[str],
    ) -> None:
        matches = DetectorRegistry().detect("\n".join(_label(document)))
        assert [match.matched_text for match in matches] == expected


class TestTypes:
    @pytest.mark.parametrize(
        ("value",
         "text"),
        [
            (4532015112830366,
             "4532015112830366"),
            (456789012.0,
             "456789012.0"),
            (Decimal("4532015112830366"),
             "4532015112830366"),
            (Decimal("4.532015112830366E+15"),
             "4532015112830366"),
            (Decimal("1" + "0" * 40),
             "1" + "0" * 40),
            (b"456-78-9012",
             "456-78-9012"),
            (b"caf\xe9",
             "caf\ufffd"),
        ],
    )
    def test_text_and_whole_numbers_are_kept(self, value: Any, text: str) -> None:
        assert _label({"a": value}) == [f"a: {text}"]

    @pytest.mark.parametrize(
        "value",
        [
            None,
            True,
            "",
            "  ",
            b"",
            0.4532015112830366,
            float("nan"),
            float("inf"),
            Decimal("0.4532015112830366"),
            Decimal("NaN"),
            datetime(2026,
                     12,
                     23,
                     tzinfo = UTC),
            datetime(2026,
                     12,
                     23,
                     tzinfo = UTC).date(),
            {},
            [],
        ],
    )
    def test_what_cannot_be_an_identifier_is_left_out(self, value: Any) -> None:
        assert _label({"a": value, "b": "x"}) == ["b: x"]


class TestSharedContainers:
    def test_container_is_read_once(self) -> None:
        shared = {"ssn": "456-78-9012"}
        assert _label({"a": shared, "b": shared}) == ["a/ssn: 456-78-9012"]

    def test_number_of_values_does_not_multiply(self) -> None:
        level: list[Any] = ["lol"] * 9
        for _ in range(50):
            level = [level] * 9
        assert _label(level) == ["lol"] * 9

    def test_container_that_holds_itself(self) -> None:
        document: dict[str, Any] = {"ssn": "456-78-9012"}
        document["self"] = [document]
        assert _label(document) == ["ssn: 456-78-9012"]


scalars = st.text(alphabet = "abc", min_size = 1) | st.integers()
documents = st.recursive(
    scalars,
    lambda inner: st.lists(inner, max_size = 4)
    | st.dictionaries(st.sampled_from("xyz"), inner, max_size = 3),
)


@given(documents)
def test_every_value_of_any_document_is_found_in_order(document: Any) -> None:
    def walk(node: Any) -> list[str]:
        """
        List the values below a node as text, in their order
        """
        if isinstance(node, dict):
            return [text for value in node.values() for text in walk(value)]
        if isinstance(node, list):
            return [text for item in node for text in walk(item)]
        return [str(node)]

    assert [line.rpartition(": ")[2]
            for line in label_values(document)] == walk(document)


def test_deep_nesting_does_not_exhaust_the_stack() -> None:
    document: Any = "456-78-9012"
    for _ in range(100_000):
        document = [document]
    assert _label(document) == ["456-78-9012"]
    while isinstance(document, list):
        document = document.pop()
