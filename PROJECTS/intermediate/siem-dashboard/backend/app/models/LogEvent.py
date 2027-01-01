"""
©AngelaMos | 2026
LogEvent.py

MongoEngine model for ingested log events

Stores normalized log events from all source types with fields for
network context, severity, MITRE mappings, and scenario linkage.
Provides class methods for search, pivot queries, and MongoDB
aggregation pipelines used by dashboard endpoints. A source can make up
as many event types as it likes, so the list of them ends after
EVENT_TYPES_MAX and says whether something is missing.

Key exports:
  LogEvent - main log event document with query and aggregation methods
  Severity - StrEnum of severity levels (critical through info)
  SourceType - StrEnum of supported log source categories

Connects to:
  models/Base.py - extends BaseDocument, uses JSONField
  config.py - reads DEFAULT_PAGE_SIZE, EVENT_TYPES_MAX, TIMELINE_*, TOP_SOURCES_LIMIT
  controllers/log_ctrl.py, controllers/dashboard_ctrl.py - query methods
  controllers/rule_ctrl.py - walks over stored events to test a rule
  engine/pipeline.py - creates events and publishes their summary
  engine/correlation.py - passes the rule_fields of an event to every rule
"""

import re
from collections.abc import Iterator
from typing import Any
from datetime import datetime, timedelta, UTC
from enum import StrEnum

from mongoengine import (
    BooleanField,
    StringField,
    DateTimeField,
    IntField,
    ListField,
    ObjectIdField,
)

from app.config import settings
from app.models.Base import BaseDocument, JSONField


SUMMARY_FIELDS = (
    "source_type",
    "severity",
    "event_type",
    "source_ip",
    "dest_ip",
    "hostname",
    "username",
)
RULE_FIELDS = (
    *SUMMARY_FIELDS,
    "source_port",
    "dest_port",
    "mitre_tactic",
    "mitre_technique",
)
STREAM_FIELDS = (*SUMMARY_FIELDS, "timestamp", "scenario_run_id")
SOURCE_DICTS = ("raw", "metadata", "normalized")
SEARCH_FIELDS = ("event_type", "source_ip", "dest_ip", "username", "hostname")
WALK_BATCH = 1_000

DATE_TRUNC_ORIGIN = datetime(2000, 1, 1, tzinfo = UTC)


class SourceType(StrEnum):
    """
    Supported log source categories
    """
    FIREWALL = "firewall"
    IDS = "ids"
    AUTH = "auth"
    ENDPOINT = "endpoint"
    DNS = "dns"
    PROXY = "proxy"
    GENERIC = "generic"


class Severity(StrEnum):
    """
    Event severity levels from critical to informational
    """
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class LogEvent(BaseDocument):
    """
    Log event document with query and aggregation methods
    """
    meta: dict[str, Any] = {  # noqa: RUF012
        "collection":
        "log_events",
        "ordering": ["-timestamp"],
        "indexes": [
            "timestamp",
            "source_type",
            "severity",
            "source_ip",
            "dest_ip",
            "username",
            "hostname",
            "event_type",
            "scenario_run_id",
            {
                "fields": ["is_waiting"],
                "sparse": True
            },
        ],
    }

    timestamp = DateTimeField(
        default = lambda: datetime.now(UTC),
    )
    source_type = StringField(
        required = True,
        choices = [s.value for s in SourceType],
    )
    source_ip = StringField()
    dest_ip = StringField()
    source_port = IntField()
    dest_port = IntField()
    severity = StringField(
        choices = [s.value for s in Severity],
        default = Severity.INFO,
    )
    event_type = StringField()
    raw = JSONField()
    normalized = JSONField()
    metadata = JSONField()
    hostname = StringField()
    username = StringField()
    mitre_tactic = StringField()
    mitre_technique = StringField()
    scenario_run_id = ObjectIdField()
    matched_alert_ids = ListField(ObjectIdField())
    is_waiting = BooleanField()

    @classmethod
    def create_event(cls, **fields: Any) -> LogEvent:
        """
        Create and persist a new log event
        """
        event = cls(**fields)
        event.save()  # type: ignore[no-untyped-call]
        return event

    def summary(self) -> dict[str, Any]:
        """
        The short form sent over the log stream to the browser and engine
        """
        run_id = self.scenario_run_id
        return {
            "id": str(self.id),
            "timestamp": self.timestamp.isoformat(),
            **{
                field: getattr(self,
                               field)
                for field in SUMMARY_FIELDS
            },
            "scenario_run_id": str(run_id) if run_id else None,
        }

    @staticmethod
    def rule_fields(event: LogEvent | dict[str, Any]) -> dict[str, Any]:
        """
        Every field a correlation rule can refer to, in one flat dict

        Anything the source sent is available under its own name, so a
        rule can group by a DNS query or a process name as easily as by
        an address
        """
        fields: dict[str, Any] = {}
        for source in SOURCE_DICTS:
            if source in event:
                fields |= event[source]
        return fields | {name: event[name] for name in RULE_FIELDS if name in event}

    @classmethod
    def walk(cls, since: datetime) -> Iterator[dict[str, Any]]:
        """
        Yield stored events as plain dicts, oldest first, without keeping them
        """
        found = cls._get_collection().find(
            {"timestamp": {
                "$gte": since
            }},
            batch_size = WALK_BATCH,
        )
        yield from found.sort("timestamp")

    @classmethod
    def search(
        cls,
        query: str,
        page: int = 1,
        per_page: int = settings.DEFAULT_PAGE_SIZE
    ) -> dict[str,
              Any]:
        """
        Case-insensitive substring search across key fields
        """
        contains = {"$regex": re.escape(query), "$options": "i"}
        qs = cls.objects.filter(  # type: ignore[no-untyped-call]
            __raw__ = {"$or": [{field: contains} for field in SEARCH_FIELDS]}
        )
        return cls.paginate(queryset = qs, page = page, per_page = per_page)

    @classmethod
    def event_types(cls) -> dict[str, Any]:
        """
        The first event types in the order of their index, and whether that is all
        """
        limit = settings.EVENT_TYPES_MAX
        pipeline = [
            {
                "$match": {
                    "event_type": {
                        "$gt": ""
                    }
                }
            },
            {
                "$sort": {
                    "event_type": 1
                }
            },
            {
                "$group": {
                    "_id": "$event_type"
                }
            },
            {
                "$limit": limit + 1
            },
        ]
        found = cls.objects.aggregate(pipeline)  # type: ignore[no-untyped-call]
        names = sorted(group["_id"] for group in found)
        return {"event_types": names[: limit], "is_complete": len(names) <= limit}

    @classmethod
    def pivot(cls, page: int, per_page: int, **shared: str) -> dict[str, Any]:
        """
        Events that have a value in common, newest first
        """
        qs = cls.objects(**shared).order_by("-timestamp")  # type: ignore[no-untyped-call]
        return cls.paginate(queryset = qs, page = page, per_page = per_page)

    @classmethod
    def timeline_aggregation(
        cls,
        hours: int = settings.TIMELINE_DEFAULT_HOURS,
        bucket_minutes: int = settings.TIMELINE_BUCKET_MINUTES,
    ) -> list[dict[str,
                   Any]]:
        """
        Aggregate event counts into time buckets for charting

        Quiet periods come back as buckets with a count of zero. Without
        them a chart draws a line straight across the gap
        """
        now = datetime.now(UTC)
        start = now - timedelta(hours = hours)
        pipeline = [
            {
                "$match": {
                    "timestamp": {
                        "$gte": start,
                        "$lte": now,
                    }
                }
            },
            {
                "$group": {
                    "_id": {
                        "$dateTrunc": {
                            "date": "$timestamp",
                            "unit": "minute",
                            "binSize": bucket_minutes,
                        }
                    },
                    "count": {
                        "$sum": 1
                    },
                }
            },
        ]
        counts = {
            doc["_id"]: doc["count"]
            for doc in cls.objects.aggregate(pipeline)  # type: ignore[no-untyped-call]
        }
        size = timedelta(minutes = bucket_minutes)
        first = DATE_TRUNC_ORIGIN + (start - DATE_TRUNC_ORIGIN) // size * size
        return [
            {
                "bucket": bucket,
                "count": counts.get(bucket,
                                    0)
            } for bucket in
            (first + index * size for index in range((now - first) // size + 1))
        ]

    @classmethod
    def severity_breakdown(cls) -> list[dict[str, Any]]:
        """
        Count events grouped by severity level, the most severe first
        """
        pipeline = [
            {
                "$group": {
                    "_id": "$severity",
                    "count": {
                        "$sum": 1
                    },
                }
            },
        ]
        counts = {
            group["_id"]: group["count"]
            for group in cls.objects.aggregate(pipeline)  # type: ignore[no-untyped-call]
        }
        return [
            {
                "severity": severity,
                "count": counts[severity]
            } for severity in Severity if severity in counts
        ]

    @classmethod
    def top_sources(cls,
                    limit: int = settings.TOP_SOURCES_LIMIT) -> list[dict[str,
                                                                          Any]]:
        """
        Return the most frequent source IPs
        """
        pipeline = [
            {
                "$match": {
                    "source_ip": {
                        "$ne": None
                    }
                }
            },
            {
                "$group": {
                    "_id": "$source_ip",
                    "count": {
                        "$sum": 1
                    },
                }
            },
            {
                "$sort": {
                    "count": -1
                }
            },
            {
                "$limit": limit
            },
            {
                "$project": {
                    "_id": 0,
                    "source_ip": "$_id",
                    "count": 1,
                }
            },
        ]
        return list(cls.objects.aggregate(pipeline))  # type: ignore[no-untyped-call]
