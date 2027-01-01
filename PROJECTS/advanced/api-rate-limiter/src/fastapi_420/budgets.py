"""
ⒸAngelaMos | 2026
budgets.py

Decides whose budgets a request is charged to

By default a budget only belongs to something a client cannot choose:
the address it connects from, or a token whose signature was checked.
User-Agent, API keys, cookies and unsigned tokens are text in the
request. If they owned a budget, changing the text would open a new
one. They only tell the clients behind one address apart, and only
within the budget of that address.

Every owner has one budget per rule. Whether the request fits into
all of them is decided by the storage in one step. Equal limits from
one source on one route have the same budgets and count a request in
them once.

Key exports:
  budget_owners() - lists who pays for a request
  build_budgets() - gives every owner and rule a counter
  charge() - counts a request, once for all limits that share a budget
  tightest() - picks the result a client has to know about

Connects to:
  algorithms/base.py - counts with check_all()
  limiter.py - charges decorator, dependency and middleware limits
  defense/layers.py - charges the user and the endpoint layer
  types.py - imports BudgetOwner, Layer, RateLimitKey, RateLimitRule
"""

from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
from typing import TYPE_CHECKING

from fastapi_420.types import (
    BudgetOwner,
    FingerprintLevel,
    Layer,
    RateLimitKey,
    RateLimitRule,
)

if TYPE_CHECKING:
    from collections.abc import Collection

    from starlette.requests import Request

    from fastapi_420.algorithms.base import BaseAlgorithm
    from fastapi_420.config import RateLimiterSettings
    from fastapi_420.types import (
        FingerprintData,
        LimitSource,
        RateLimitResult,
        StorageBackend,
    )


MAX_KEY_PART_LENGTH = 128
CHARGES = "fastapi_420.charges"


@dataclass(slots = True)
class Charge:
    """
    The answer of a budget to a request, and the limits that have it
    """
    result: RateLimitResult
    limits: list[object] = field(default_factory = list)


def budget_owners(
    fingerprint: FingerprintData,
    settings: RateLimiterSettings,
) -> list[BudgetOwner]:
    """
    List who pays for a request

    The key of a preset level only has room for the components of that
    level. If a USE_* setting changes them, the custom key names the
    client, because it has room for all of them
    """
    if fingerprint.auth_verified:
        return [BudgetOwner(f"auth:{fingerprint.auth_identifier}")]

    level = settings.fingerprint.LEVEL
    if settings.fingerprint.overrides:
        level = FingerprintLevel.CUSTOM

    client = BudgetOwner(fingerprint.to_composite_key(level))
    if not fingerprint.ip_normalized:
        return [client]

    multiplier = settings.fingerprint.IP_LIMIT_MULTIPLIER
    address = BudgetOwner(fingerprint.ip_normalized, multiplier)
    return [address] if multiplier == 1 else [client, address]


def build_budgets(
    owners: list[BudgetOwner],
    rules: list[RateLimitRule],
    endpoint: str,
    source: LimitSource,
    settings: RateLimiterSettings,
    layer: Layer = Layer.USER,
) -> dict[str,
          RateLimitRule]:
    """
    Map the key of every owner and rule to the limit it is held to
    """
    budgets = {}

    for owner in owners:
        for rule in rules:
            budget = RateLimitRule(
                requests = rule.requests * owner.multiplier,
                window_seconds = rule.window_seconds,
            )
            key = RateLimitKey(
                prefix = settings.KEY_PREFIX,
                version = settings.KEY_VERSION,
                layer = layer,
                source = source,
                endpoint = _shorten(endpoint),
                identifier = _shorten(owner.identifier),
                window = budget.window_seconds,
                requests = budget.requests,
            ).build()
            budgets[key] = budget

    return budgets


async def charge(
    request: Request,
    declared_by: object | None,
    budgets: dict[str,
                  RateLimitRule],
    algorithm: BaseAlgorithm,
    storage: StorageBackend,
) -> dict[str,
          RateLimitResult]:
    """
    Count a request in its budgets, once for all limits that share one

    If two equal limits both counted, they would be used up at half
    their number. So the second one takes over the answer of the first.

    A limit that already has an answer counts again. It asks because
    its function was called once more, and that must not be free. A
    check that no limit stands behind always counts
    """
    if declared_by is None:
        return await algorithm.check_all(storage, budgets)

    counters = (type(algorithm), _locate(storage))
    charges: dict[str, Charge]
    charges = request.scope.setdefault(CHARGES, {}).setdefault(counters, {})

    due = {
        key: rule
        for key, rule in budgets.items()
        if key not in charges or declared_by in charges[key].limits
    }
    if due:
        for key, result in (await algorithm.check_all(storage, due)).items():
            charges[key] = Charge(result)

    for key in budgets:
        charges[key].limits.append(declared_by)
    return {key: charges[key].result for key in budgets}


def tightest(results: Collection[RateLimitResult]) -> RateLimitResult:
    """
    Pick the longest wait if a budget is used up, or else the budget
    that will be used up first
    """
    denied = [result for result in results if not result.allowed]
    if denied:
        return max(denied, key = lambda result: result.retry_after or 0)

    return min(results, key = lambda result: (result.remaining, -result.reset_after))


def _locate(storage: StorageBackend) -> int:
    """
    Identify the place where a storage keeps its counters

    Two limiters on one Redis have a storage object each, but the same
    key is the same counter for both
    """
    url = getattr(storage, "url", None)
    return id(storage) if url is None else hash(url)


def _shorten(text: str) -> str:
    """
    Replace text that is long or cannot be printed with its hash

    Clients choose most of what is in a key. They must not be able to
    choose how much memory it takes, and Redis cannot store surrogates
    """
    if len(text) <= MAX_KEY_PART_LENGTH and text.isprintable():
        return text

    digest = sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    return f"sha256:{digest}"
